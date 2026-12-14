// Package observationwindow aggregates collector evidence into bounded, standalone CBOM snapshots.
package observationwindow

import (
	"crypto/sha256"
	"errors"
	"math/bits"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/google/uuid"
)

// Config sets UTC event-time window boundaries and per-window retention limits.
// Limits are required. The grace and future skew may be zero and must be at
// most one window each. A nil Clock uses time.Now.
type Config struct {
	Duration, LateGrace, MaxFutureSkew time.Duration
	MaxGroups, MaxEventIDs, MaxPending int
	MaxEventBytes, MaxDocumentBytes    int
	Clock                              func() time.Time
	Attribution                        Attribution
}

// Attribution identifies the approved source and listener of a windowed feed.
// Use the zero value to omit attribution from snapshots.
type Attribution struct {
	Source   model.SourceID       `json:"source"`
	Scope    model.SourceID       `json:"scope"`
	Listener netip.AddrPort       `json:"listener"`
	Side     model.ConnectionSide `json:"side"`
}

func (a Attribution) valid() bool {
	return a.Source.Valid() && a.Scope.Valid() &&
		a.Listener.IsValid() && a.Listener.Port() != 0 && a.Listener.Addr().Zone() == "" &&
		(a.Side == model.ConnectionClientFacing || a.Side == model.ConnectionServerFacing)
}

// Event carries a discrete observation and its publishable detection. ID is
// optional and, when supplied, must identify an immutable delivery across the
// collector's sources. It never appears in an exported document.
type Event struct {
	ID         string
	ObservedAt time.Time
	Detection  model.Detection
}

// WindowLosses counts lost windows and their recorded non-replay deliveries.
type WindowLosses struct {
	Windows    uint64 `json:"windows"`
	Deliveries uint64 `json:"deliveries"`
}

func (loss *WindowLosses) add(other WindowLosses) {
	loss.Windows = addCounts(loss.Windows, other.Windows)
	loss.Deliveries = addCounts(loss.Deliveries, other.Deliveries)
}

type snapshotLosses struct {
	backlog, discarded WindowLosses
}

func (loss *snapshotLosses) add(other snapshotLosses) {
	loss.backlog.add(other.backlog)
	loss.discarded.add(other.discarded)
}

type windowLoss struct {
	Late        uint64 `json:"late,omitempty"`
	InvalidTime uint64 `json:"invalidTime,omitempty"`
	InvalidData uint64 `json:"invalidData,omitempty"`
	EventSize   uint64 `json:"eventSize,omitempty"`
	IDLimit     uint64 `json:"idLimit,omitempty"`
	IDConflict  uint64 `json:"idConflict,omitempty"`
	GroupLimit  uint64 `json:"groupLimit,omitempty"`
}

func (loss windowLoss) total() uint64 {
	return loss.Late + loss.InvalidTime + loss.InvalidData + loss.EventSize +
		loss.IDLimit + loss.IDConflict + loss.GroupLimit
}

type eventIdentity struct {
	group digest
	at    time.Time
}

type window struct {
	start            time.Time
	groups           map[digest]*group
	ids              map[digest]eventIdentity
	coverage         stats.CoverageRecord
	loss             windowLoss
	accepted, replay uint64
}

type sealedWindow struct {
	*window
	serial       string
	losses       snapshotLosses
	export       *publication
	renderFailed bool
}

// WindowSet owns one running collector's windows and pending exports in
// memory. Its methods may be called concurrently. Use New to start a run.
type WindowSet struct {
	closed     bool
	mu         sync.Mutex
	intake     sync.Mutex
	publishing sync.Mutex
	config     Config
	startedAt  time.Time
	now        time.Time
	next       time.Time
	open       map[time.Time]*window
	pending    []*sealedWindow
	deferred   snapshotLosses
	lost       snapshotLosses
}

// New starts a run at the current clock time.
func New(config Config) (*WindowSet, error) {
	if config.Duration <= 0 ||
		config.LateGrace < 0 || config.LateGrace > config.Duration ||
		config.MaxFutureSkew < 0 || config.MaxFutureSkew > config.Duration {
		return nil, errors.New("window duration must be positive and grace and skew must be between zero and one window")
	}
	if config.MaxGroups <= 0 || config.MaxEventIDs <= 0 || config.MaxPending <= 0 ||
		config.MaxEventBytes <= 0 || config.MaxDocumentBytes <= 0 {
		return nil, errors.New("window limits must be positive")
	}
	if config.Attribution != (Attribution{}) && !config.Attribution.valid() {
		return nil, errors.New("invalid observation window attribution")
	}
	if config.Clock == nil {
		config.Clock = time.Now
	}
	now := config.Clock().UTC()
	return &WindowSet{
		config: config, startedAt: now, now: now, next: now.Truncate(config.Duration),
		open: make(map[time.Time]*window),
	}, nil
}

// Add records one delivery. Exact replays with stable IDs succeed without
// adding to observation counts. A window that closes during preparation
// rejects the delivery as late in the current receipt window.
func (set *WindowSet) Add(event Event) error {
	_, err := set.AddAttributed(event)
	return err
}

// AddAttributed records a delivery and reports whether it was assigned to
// its event-time window. This includes replays and rejections recorded in
// that window after validating the timestamp.
func (set *WindowSet) AddAttributed(event Event) (bool, error) {
	// Limit temporary preparation to one delivery while other operations
	// continue to use the window state independently.
	set.intake.Lock()
	defer set.intake.Unlock()

	at := event.ObservedAt.UTC()
	set.mu.Lock()
	rejection := set.checkDeliveryTime(at)
	set.mu.Unlock()
	if rejection != nil {
		return false, rejection
	}

	key, payload, err := prepareDetection(event.Detection, set.config.MaxEventBytes-len(event.ID))
	var id digest
	stable := event.ID != ""
	if stable && err == nil {
		id = sha256.Sum256([]byte(event.ID))
	}
	return set.commitDelivery(at, stable, id, key, payload, err)
}

func (set *WindowSet) checkDeliveryTime(at time.Time) error {
	if set.closed {
		return errors.New("observation intake is closed")
	}
	set.advance()
	switch {
	case at.IsZero() || at.Year() < 1 || at.Year() > 9999 || at.After(set.now.Add(set.config.MaxFutureSkew)):
		set.receiptWindow().loss.InvalidTime++
		return errors.New("observation time is absent or outside permitted clock skew")
	case at.Before(set.next):
		set.receiptWindow().loss.Late++
		return errors.New("observation window has already closed or precedes the first interval")
	default:
		return nil
	}
}

func (set *WindowSet) commitDelivery(at time.Time, stable bool, id, key digest, payload []byte, preparationErr error) (bool, error) {
	set.mu.Lock()
	defer set.mu.Unlock()

	if err := set.checkDeliveryTime(at); err != nil {
		return false, err
	}
	current := set.windowAt(at.Truncate(set.config.Duration))
	if preparationErr != nil {
		if errors.Is(preparationErr, errEventSize) {
			current.loss.EventSize++
		} else {
			current.loss.InvalidData++
		}
		return true, preparationErr
	}

	identity := eventIdentity{group: key, at: at}
	if stable {
		if replay, err := set.checkStableID(current, id, identity); replay || err != nil {
			return true, err
		}
	}

	entry := current.groups[key]
	if entry == nil {
		if len(current.groups) == set.config.MaxGroups {
			current.loss.GroupLimit++
			return true, errors.New("observation window group limit reached")
		}
		entry = &group{payload: payload, first: at, last: at}
		current.groups[key] = entry
	}
	if stable {
		current.ids[id] = identity
	}
	entry.add(at, !stable)
	current.accepted++
	return true, nil
}

func (set *WindowSet) checkStableID(current *window, hash digest, identity eventIdentity) (bool, error) {
	for _, other := range set.open {
		previous, found := other.ids[hash]
		if !found {
			continue
		}
		if previous != identity {
			current.loss.IDConflict++
			return false, errors.New("observation ID conflicts with an earlier delivery")
		}
		current.replay++
		return true, nil
	}
	if len(current.ids) == set.config.MaxEventIDs {
		current.loss.IDLimit++
		return false, errors.New("observation window ID limit reached")
	}
	return false, nil
}

// SetCoverage records the collector's final coverage for the given window
// start. Call it before the end of the grace period. A later update before
// sealing replaces the earlier one.
func (set *WindowSet) SetCoverage(start time.Time, event stats.CoverageEvent) error {
	set.mu.Lock()
	defer set.mu.Unlock()

	set.advance()
	start = start.UTC()
	if set.closed || start.Before(set.next) || start.After(set.now.Truncate(set.config.Duration)) ||
		start != start.Truncate(set.config.Duration) {
		return errors.New("coverage must name a started, open observation window")
	}
	event.Kind, event.Scope = stats.SourceObservation, stats.ScopeObservationWindow
	var coverage stats.Coverage
	coverage.Add(event)
	set.windowAt(start).coverage = coverage.Report().Sources[0]
	return nil
}

// Advance updates the receipt clock and closes all windows whose grace elapsed.
func (set *WindowSet) Advance() {
	set.mu.Lock()
	defer set.mu.Unlock()
	set.advance()
}

// Close ends intake and seals the last started window and any open windows
// containing accepted future-skew events. The collector supplies interruption
// coverage before closing intake. Closing is idempotent.
func (set *WindowSet) Close() {
	set.intake.Lock()
	defer set.intake.Unlock()
	set.mu.Lock()
	defer set.mu.Unlock()
	if set.closed {
		return
	}
	set.advance()
	latest := set.now.Truncate(set.config.Duration)
	for start := range set.open {
		if start.After(latest) {
			latest = start
		}
	}
	set.seal(latest.Add(set.config.Duration))
	set.closed = true
}

// Dropped returns cumulative publication queue losses, including losses that
// have occurred since the last snapshot was sealed.
func (set *WindowSet) Dropped() WindowLosses {
	set.mu.Lock()
	defer set.mu.Unlock()
	return set.lost.backlog
}

// Discarded returns cumulative losses from explicitly discarded failed snapshots.
func (set *WindowSet) Discarded() WindowLosses {
	set.mu.Lock()
	defer set.mu.Unlock()
	return set.lost.discarded
}

func (set *WindowSet) receiptWindow() *window {
	return set.windowAt(set.now.Truncate(set.config.Duration))
}

func (set *WindowSet) windowAt(start time.Time) *window {
	if active := set.open[start]; active != nil {
		return active
	}
	active := &window{
		start: start, groups: make(map[digest]*group), ids: make(map[digest]eventIdentity),
	}
	set.open[start] = active
	return active
}

func (set *WindowSet) advance() {
	if set.closed {
		return
	}
	if now := set.config.Clock().UTC(); now.After(set.now) {
		set.now = now
	}
	duration := set.config.Duration
	set.seal(set.now.Add(-set.config.LateGrace).Truncate(duration))
}

func (set *WindowSet) seal(end time.Time) {
	if !set.next.Before(end) {
		return
	}

	starts := set.closingStarts(end)
	for _, start := range starts {
		active := set.open[start]
		if active == nil {
			active = &window{start: start}
		}
		active.ids = nil
		set.pending = append(set.pending, &sealedWindow{window: active, serial: "urn:uuid:" + uuid.NewString()})
		delete(set.open, start)
	}
	set.discardClosed(end, len(starts))
	if len(starts) != 0 {
		set.pending[len(set.pending)-1].losses = set.deferred
		set.deferred = snapshotLosses{}
	}
}

func (set *WindowSet) closingStarts(end time.Time) []time.Time {
	free := set.config.MaxPending - len(set.pending)
	if free == 0 {
		return nil
	}
	var starts []time.Time
	// Only windows with recorded evidence, coverage or losses have open entries.
	for start := range set.open {
		if start.Before(end) {
			starts = append(starts, start)
		}
	}
	slices.SortFunc(starts, time.Time.Compare)
	if len(starts) >= free {
		return starts[:free]
	}
	for start := set.next; len(starts) < free && start.Before(end); start = start.Add(set.config.Duration) {
		if set.open[start] == nil {
			starts = append(starts, start)
		}
	}
	slices.SortFunc(starts, time.Time.Compare)
	return starts
}

func (set *WindowSet) discardClosed(end time.Time, kept int) {
	loss := WindowLosses{Windows: intervalCount(set.next, end, set.config.Duration) - uint64(kept)}
	for start, active := range set.open {
		if start.Before(end) {
			loss.Deliveries = addCounts(loss.Deliveries, active.recordedDeliveries())
			delete(set.open, start)
		}
	}
	set.next = end
	set.deferred.backlog.add(loss)
	set.lost.backlog.add(loss)
}

func (active *window) recordedDeliveries() uint64 {
	return addCounts(active.accepted, active.loss.total())
}

// intervalCount counts aligned windows even across gaps longer than a Go
// time.Duration can represent.
func intervalCount(start, end time.Time, duration time.Duration) uint64 {
	seconds := end.Unix() - start.Unix()
	nanos := int64(end.Nanosecond() - start.Nanosecond())
	if nanos < 0 {
		seconds--
		nanos += int64(time.Second)
	}
	high, low := bits.Mul64(uint64(seconds), uint64(time.Second))
	low, carry := bits.Add64(low, uint64(nanos), 0)
	high += carry
	width := uint64(duration)
	if high >= width {
		return ^uint64(0)
	}
	count, _ := bits.Div64(high, low, width)
	return count
}

func addCounts(left, right uint64) uint64 {
	sum, overflow := bits.Add64(left, right, 0)
	if overflow != 0 {
		return ^uint64(0)
	}
	return sum
}
