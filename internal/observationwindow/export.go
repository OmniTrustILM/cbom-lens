package observationwindow

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/bom"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
)

var errDocumentSize = errors.New("observation snapshot exceeds the document size limit")

type publicationKey struct {
	version string
	source  model.SourceID
	subject model.BOMSubject
}

type publication struct {
	key publicationKey
	raw []byte
}

type windowMetadata struct {
	Start             time.Time    `json:"start"`
	End               time.Time    `json:"end"`
	RunStartedAt      time.Time    `json:"runStartedAt"`
	Accepted          uint64       `json:"accepted"`
	Replays           uint64       `json:"replays"`
	Loss              windowLoss   `json:"loss"`
	BacklogLoss       WindowLosses `json:"backlogLoss"`
	DiscardedWindows  WindowLosses `json:"discardedWindows,omitzero"`
	OmittedGroups     int          `json:"omittedGroups"`
	OmittedDeliveries uint64       `json:"omittedDeliveries"`
	Truncated         bool         `json:"truncated"`
	CoverageTruncated bool         `json:"coverageTruncated"`
	Incomplete        bool         `json:"incomplete"`
	Attribution       Attribution  `json:"attribution,omitzero"`
}

// ExportNext publishes the oldest sealed window and acknowledges it only
// after publish succeeds. A failed publication retains the same bytes and
// requires the same BOM configuration on retry. The callback may keep its
// byte slice. It must not call ExportNext or DiscardFailed on this set.
func (set *WindowSet) ExportNext(ctx context.Context, config model.CBOM, publish func([]byte) error) (bool, error) {
	if publish == nil {
		return false, errors.New("observation snapshot publisher is required")
	}
	set.publishing.Lock()
	defer set.publishing.Unlock()

	if err := ctx.Err(); err != nil {
		return false, err
	}
	set.mu.Lock()
	if len(set.pending) == 0 {
		set.mu.Unlock()
		return false, nil
	}
	next := set.pending[0]
	exportedAt := set.now
	if now := set.config.Clock().UTC(); now.After(exportedAt) {
		exportedAt = now
	}
	set.mu.Unlock()

	if err := config.Validate(); err != nil {
		return false, err
	}
	key := publicationKey{version: config.Version, source: config.SourceID}
	if config.Subject != nil {
		key.subject = *config.Subject
		config.Subject = &key.subject
	}
	if next.export == nil {
		raw, err := set.render(ctx, next, config, exportedAt)
		if err != nil {
			return false, err
		}
		next.export = &publication{key: key, raw: raw}
	} else if next.export.key != key {
		return false, errors.New("snapshot retry requires the original BOM configuration")
	}

	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := publish(bytes.Clone(next.export.raw)); err != nil {
		return false, err
	}
	set.mu.Lock()
	set.removePending()
	set.mu.Unlock()
	return true, nil
}

// DiscardFailed removes the oldest snapshot after a failed render. Publisher
// failures and canceled exports do not make a snapshot eligible for discard.
// The loss and any earlier losses reported with that snapshot are carried
// forward to the next pending or newly queued snapshot.
func (set *WindowSet) DiscardFailed() bool {
	set.publishing.Lock()
	defer set.publishing.Unlock()
	set.mu.Lock()
	defer set.mu.Unlock()
	if len(set.pending) == 0 || !set.pending[0].renderFailed {
		return false
	}

	failed := set.pending[0]
	loss := WindowLosses{Windows: 1, Deliveries: failed.recordedDeliveries()}
	set.lost.discarded.add(loss)
	carried := failed.losses
	carried.discarded.add(loss)
	set.removePending()
	if len(set.pending) == 0 {
		set.deferred.add(carried)
	} else {
		set.pending[0].losses.add(carried)
	}
	return true
}

func (set *WindowSet) removePending() {
	set.pending[0] = nil
	set.pending = set.pending[1:]
}

func (set *WindowSet) render(ctx context.Context, snapshot *sealedWindow, config model.CBOM, exportedAt time.Time) ([]byte, error) {
	keys := slices.SortedFunc(maps.Keys(snapshot.groups), func(left, right digest) int {
		return bytes.Compare(left[:], right[:])
	})
	end := snapshot.start.Add(set.config.Duration)
	metadata := windowMetadata{
		Start: snapshot.start, End: end, RunStartedAt: set.startedAt,
		Accepted: snapshot.accepted, Replays: snapshot.replay,
		Loss: snapshot.loss, BacklogLoss: snapshot.losses.backlog,
		DiscardedWindows:  snapshot.losses.discarded,
		CoverageTruncated: snapshot.coverage.Truncated,
		Attribution:       set.config.Attribution,
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		builder, err := bom.NewBuilder(config)
		if err != nil {
			return nil, err
		}
		builder.WithSerial(func() string { return snapshot.serial }).
			WithClock(func() time.Time { return exportedAt })
		raw, err := set.renderDocument(ctx, builder, snapshot, keys, metadata)
		if !errors.Is(err, errDocumentSize) || len(keys) == 0 {
			snapshot.renderFailed = err != nil && ctx.Err() == nil
			return raw, err
		}
		keep := len(keys) / 2
		for _, key := range keys[keep:] {
			metadata.OmittedDeliveries += snapshot.groups[key].count
		}
		metadata.OmittedGroups += len(keys) - keep
		metadata.Truncated = true
		keys = keys[:keep]
	}
}

func (set *WindowSet) renderDocument(ctx context.Context, builder *bom.Builder, snapshot *sealedWindow, keys []digest, metadata windowMetadata) ([]byte, error) {
	coverage := snapshot.report(metadata.OmittedDeliveries, metadata.End, set.startedAt)
	metadata.Incomplete = coverage.Report().Sources[0].Outcome != stats.OutcomeComplete
	value, err := json.Marshal(metadata)
	if err != nil {
		return nil, err
	}
	builder.WithCoverage(coverage).WithObservationWindow(string(value))
	for _, key := range keys {
		detection, err := snapshot.groups[key].detection(key)
		if err != nil {
			return nil, err
		}
		builder.AppendDetections(ctx, detection)
	}
	document := limitedDocument{limit: set.config.MaxDocumentBytes}
	err = builder.AsJSON(ctx, &document)
	return document.Bytes(), err
}

func (snapshot *sealedWindow) report(omitted uint64, end, runStart time.Time) *stats.Coverage {
	event := snapshot.coverage.CoverageEvent
	event.Kind, event.Scope = stats.SourceObservation, stats.ScopeObservationWindow

	obs := stats.CoverageObservation{}
	if event.Observation != nil {
		obs = *event.Observation
	}
	discarded := addCounts(snapshot.loss.total(), omitted)
	if discarded != 0 {
		if obs.Discarded != nil {
			discarded = addCounts(discarded, *obs.Discarded)
		}
		obs.Discarded = &discarded
		event.Observation = &obs
		event.Reasons = append(slices.Clone(event.Reasons), snapshot.loss.reasons(omitted)...)
	}
	gap := hasCoverageGap(obs, snapshot.start, end, runStart)
	knownLoss := obs.Discarded != nil && *obs.Discarded > 0
	if event.Outcome == stats.OutcomeComplete && (gap || knownLoss) ||
		(event.Outcome == "" || event.Outcome == stats.OutcomeUnknown) && knownLoss && snapshot.accepted > 0 {
		event.Outcome = stats.OutcomePartial
	}

	coverage := new(stats.Coverage)
	coverage.AddRecord(stats.CoverageRecord{CoverageEvent: event, Truncated: snapshot.coverage.Truncated})
	return coverage
}

func hasCoverageGap(observation stats.CoverageObservation, start, end, runStart time.Time) bool {
	available := observation.Available
	return len(observation.Gaps) > 0 ||
		(available.Start != nil && available.Start.After(start)) ||
		(available.End != nil && available.End.Before(end)) ||
		(start.Before(runStart) && (available.Start == nil || available.End == nil))
}

func (loss windowLoss) reasons(omitted uint64) []stats.CoverageReason {
	var reasons []stats.CoverageReason
	if loss.Late != 0 || loss.IDLimit != 0 || loss.GroupLimit != 0 {
		reasons = append(reasons, stats.ReasonRetention)
	}
	if loss.EventSize != 0 || omitted != 0 {
		reasons = append(reasons, stats.ReasonSizeLimit)
	}
	if loss.InvalidTime != 0 || loss.InvalidData != 0 || loss.IDConflict != 0 {
		reasons = append(reasons, stats.ReasonReadError)
	}
	return reasons
}

type limitedDocument struct {
	bytes.Buffer
	limit int
}

func (document *limitedDocument) Write(p []byte) (int, error) {
	if len(p) > document.limit-document.Len() {
		return 0, errDocumentSize
	}
	return document.Buffer.Write(p)
}
