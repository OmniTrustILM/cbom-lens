package passivetls

import (
	"math"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/observationwindow"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
)

type windowHealth struct {
	report                         *feedStatus
	delivered, malformed, overflow uint64
	interrupted                    bool
}

type feedHealth struct {
	config      observationwindow.Config
	set         *observationwindow.WindowSet
	loss        *inputLoss
	start, last time.Time
	active      map[time.Time]*windowHealth
	ahead       uint64
}

func newFeedHealth(config observationwindow.Config, set *observationwindow.WindowSet, loss *inputLoss) *feedHealth {
	start := config.Clock().UTC()
	return &feedHealth{config: config, set: set, loss: loss, start: start, last: start, active: make(map[time.Time]*windowHealth)}
}

func (h *feedHealth) refresh(interrupted bool) {
	duration := h.config.Duration
	aheadStart := h.last.Truncate(duration).Add(duration)
	if now := h.config.Clock().UTC(); now.After(h.last) {
		h.last = now
	}
	start := h.last.Truncate(duration)
	earliest := h.last.Add(-h.config.LateGrace).Truncate(duration)
	for previous := range h.active {
		if previous.Before(earliest) {
			delete(h.active, previous)
		}
	}
	// A scheduling gap may skip a window that can still receive a coverage report.
	previous := start.Add(-duration)
	if !previous.Before(earliest) && !previous.Before(h.start.Truncate(duration)) {
		if window, first := h.trackWindow(previous, aheadStart); first {
			h.record(previous, window)
		}
	}
	window, first := h.trackWindow(start, aheadStart)
	if !start.Before(aheadStart) {
		h.ahead = 0
	}
	malformed, overflow := h.loss.malformed.Swap(0), h.loss.overflow.Swap(0)
	if first || interrupted || malformed != 0 || overflow != 0 {
		window.malformed = addCount(window.malformed, malformed)
		window.overflow = addCount(window.overflow, overflow)
		window.interrupted = interrupted
		h.record(start, window)
	}
}

func (h *feedHealth) trackWindow(start, aheadStart time.Time) (*windowHealth, bool) {
	if window := h.active[start]; window != nil {
		return window, false
	}
	window := new(windowHealth)
	if start.Equal(aheadStart) {
		window.delivered = h.ahead
	}
	h.active[start] = window
	return window, true
}

func (h *feedHealth) add(event observationwindow.Event) {
	attributed, _ := h.set.AddAttributed(event)
	duration := h.config.Duration
	start := event.ObservedAt.UTC().Truncate(duration)
	if window := h.active[start]; window != nil {
		window.delivered++
		if window.report != nil {
			h.record(start, window)
		}
	} else if attributed && start.Equal(h.last.Truncate(duration).Add(duration)) {
		// Future timestamps can only reach the next window. Set its coverage after it starts.
		h.ahead++
	}
}

func (h *feedHealth) apply(status *feedStatus) {
	start := status.WindowStart.UTC()
	end := start.Add(h.config.Duration)
	window := h.active[start]
	if window != nil && validStatus(status, start, end, h.last) {
		// Reports can be repeated or refined before sealing.
		window.report = status
		if h.record(start, window) {
			return
		}
	}
	h.loss.malformed.Add(1)
}

func validStatus(status *feedStatus, start, end, now time.Time) bool {
	if start.IsZero() || end.After(now) || len(status.Gaps) > stats.MaxCoverageGaps {
		return false
	}
	var previousEnd time.Time
	for _, gap := range status.Gaps {
		if gap.Start.Before(start) || gap.Start.Before(previousEnd) ||
			!gap.End.After(gap.Start) || gap.End.After(end) {
			return false
		}
		previousEnd = gap.End
	}
	return true
}

func (h *feedHealth) record(start time.Time, window *windowHealth) bool {
	event := stats.CoverageEvent{
		Outcome: stats.OutcomePartial, Selection: stats.SelectionExplicit,
		Observation: &stats.CoverageObservation{
			VisibilityLimits: []stats.CoverageReason{stats.ReasonCapabilityUnavailable},
		},
	}
	observation := event.Observation
	localLoss := addCount(window.malformed, window.overflow)
	if localLoss != 0 {
		observation.Discarded = &localLoss
	}
	if window.malformed != 0 {
		event.Reasons = append(event.Reasons, stats.ReasonReadError)
	}
	if window.overflow != 0 {
		event.Reasons = append(event.Reasons, stats.ReasonSizeLimit)
	}
	report := window.report
	if report == nil {
		event.Reasons = append(event.Reasons, stats.ReasonUnavailable)
		return h.set.SetCoverage(start, event) == nil
	}
	h.applyReport(&event, start, window, localLoss)
	return h.set.SetCoverage(start, event) == nil
}

func (h *feedHealth) applyReport(event *stats.CoverageEvent, start time.Time, window *windowHealth, localLoss uint64) {
	report := window.report
	observation := event.Observation
	availableStart := start
	if start.Before(h.start) {
		availableStart = h.start
	}
	end := start.Add(h.config.Duration)
	observation.Available = stats.CoverageInterval{Start: &availableStart, End: &end}
	if report.Gaps != nil {
		observation.Gaps = make([]stats.CoverageInterval, 0, len(report.Gaps))
		for _, gap := range report.Gaps {
			observation.Gaps = append(observation.Gaps, stats.CoverageInterval{Start: &gap.Start, End: &gap.End})
		}
	}
	countsKnown := report.Observations != nil
	if countsKnown && *report.Observations > window.delivered {
		localLoss = max(localLoss, *report.Observations-window.delivered)
		observation.Discarded = &localLoss
	}
	if report.Discarded != nil {
		observation.Discarded = new(addCount(*report.Discarded, localLoss))
	}
	if countsKnown && *report.Observations != window.delivered {
		event.Reasons = append(event.Reasons, stats.ReasonReadError)
	}
	if report.Interrupted || window.interrupted || len(report.Gaps) != 0 || report.Discarded == nil || report.Gaps == nil || !countsKnown {
		event.Reasons = append(event.Reasons, stats.ReasonUnavailable)
	}
	if report.Restarted {
		event.Reasons = append(event.Reasons, stats.ReasonRetention)
	}
	if report.Overloaded {
		event.Reasons = append(event.Reasons, stats.ReasonSizeLimit)
	}
	if availableStart.Equal(start) && len(event.Reasons) == 0 && *observation.Discarded == 0 {
		event.Outcome = stats.OutcomeComplete
		event.Counts.Inspected = new(window.delivered)
	}
}

func addCount(a, b uint64) uint64 {
	if math.MaxUint64-a < b {
		return math.MaxUint64
	}
	return a + b
}
