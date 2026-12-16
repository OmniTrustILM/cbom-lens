package main

import (
	"context"
	"errors"
	"io/fs"
	"slices"
	"sync"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/service"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
)

// sourceCoverage collects one content scope. Walk-level events and completed
// scanner results can arrive on separate goroutines.
type sourceCoverage struct {
	mu             sync.Mutex
	kind           stats.CoverageSourceKind
	scope          stats.CoverageScope
	selection      stats.CoverageSelection
	analyses       []sourceAnalysis
	requested      bool
	considered     uint64
	inspected      uint64
	excluded       uint64
	failed         uint64
	incompleteWalk bool
	reasons        []stats.CoverageReason
}

type sourceAnalysis struct {
	name      model.DetectorName
	requested bool
	enabled   bool
	totals    detectorRunStats
}

func newSourceCoverage(kind stats.CoverageSourceKind, scope stats.CoverageScope, policy service.DetectorPolicy, tlsRequested bool) *sourceCoverage {
	coverage := &sourceCoverage{kind: kind, scope: scope, selection: stats.SelectionLegacy}
	if policy.Explicit {
		coverage.selection = stats.SelectionExplicit
	}
	for _, name := range model.ContentDetectorNames() {
		requested := slices.Contains(policy.Requested, name)
		coverage.analyses = append(coverage.analyses, sourceAnalysis{name: name, requested: requested, enabled: requested})
		coverage.requested = coverage.requested || requested
	}
	if policy.TrackTLSConfig {
		coverage.analyses = append(coverage.analyses, sourceAnalysis{name: model.DetectorTLSConfig, requested: tlsRequested, enabled: tlsRequested})
		coverage.requested = coverage.requested || tlsRequested
	}
	if slices.Contains(policy.Requested, model.DetectorJVMPolicy) {
		coverage.analyses = append(coverage.analyses, sourceAnalysis{name: model.DetectorJVMPolicy, requested: true, enabled: true})
		coverage.requested = true
	}
	return coverage
}

func (c *sourceCoverage) recordAnalysis(event service.DetectorExecution) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range c.analyses {
		analysis := &c.analyses[i]
		if analysis.name == event.Detector {
			analysis.requested, analysis.enabled = event.Requested, event.Enabled
			analysis.totals.record(event)
			return
		}
	}
}

// recordError records a source or traversal failure with an unknown number
// of affected units.
func (c *sourceCoverage) recordError(err error) {
	c.recordSourceFailure(coverageReason(err))
}

func (c *sourceCoverage) recordSourceFailure(reason stats.CoverageReason) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.incompleteWalk = true
	c.addReason(reason)
}

func (c *sourceCoverage) recordUnreadableRoot() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.addReason(stats.ReasonRootUnreadable)
}

func (c *sourceCoverage) recordArchive(reason stats.CoverageReason) {
	if reason != "" {
		c.recordExcluded(reason)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.considered++
	if c.requested {
		c.inspected++
	} else {
		c.excluded++
	}
}

func (c *sourceCoverage) recordExcluded(reason stats.CoverageReason) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.considered++
	c.excluded++
	c.addReason(reason)
	for i := range c.analyses {
		analysis := &c.analyses[i]
		if analysis.enabled {
			analysis.totals.record(service.DetectorExecution{SkipReason: service.DetectorSkipInputUnavailable})
		}
	}
}

func (c *sourceCoverage) recordEntry(event service.EntryExecution) {
	if !event.Mapped {
		c.recordError(event.Err)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.considered++
	if event.Inspected {
		c.inspected++
	}
	if event.MissingCapability {
		c.addReason(stats.ReasonCapabilityUnavailable)
	}
	switch {
	case errors.Is(event.Err, model.ErrTooBig), entryAnalysisSizeLimit(event.Err):
		c.excluded++
		c.addReason(stats.ReasonSizeLimit)
	case event.Err != nil:
		c.failed++
		c.addReason(coverageReason(event.Err))
	case event.MissingCapability:
		c.failed++
	case !event.Inspected:
		c.excluded++
	}
}

func (c *sourceCoverage) addReason(reason stats.CoverageReason) {
	if !slices.Contains(c.reasons, reason) {
		c.reasons = append(c.reasons, reason)
	}
}

func (c *sourceCoverage) finish(ctx context.Context) stats.CoverageEvent {
	c.mu.Lock()
	defer c.mu.Unlock()
	counts := stats.CoverageCounts{
		Considered: new(c.considered), Inspected: new(c.inspected),
		Excluded: new(c.excluded), Failed: new(c.failed),
	}
	if c.incompleteWalk {
		counts.Considered, counts.Failed = nil, nil
	}
	interrupted := ctx.Err() != nil
	if interrupted {
		counts = stats.CoverageCounts{}
		c.addReason(coverageReason(ctx.Err()))
	}
	outcome := stats.OutcomeComplete
	switch {
	case interrupted || c.incompleteWalk || c.failed != 0:
		outcome = stats.OutcomeFailed
		if c.inspected != 0 {
			outcome = stats.OutcomePartial
		}
	case !c.requested:
		outcome = stats.OutcomeExcluded
		c.addReason(stats.ReasonDisabled)
	case c.excluded != 0:
		outcome = stats.OutcomeExcluded
		if c.inspected != 0 {
			outcome = stats.OutcomePartial
		}
	}
	event := stats.CoverageEvent{
		Kind: c.kind, Scope: c.scope, Selection: c.selection, Outcome: outcome,
		Counts: counts, Reasons: slices.Sorted(slices.Values(c.reasons)),
	}
	for _, analysis := range c.analyses {
		event.Analyses = append(event.Analyses, analysis.evidence(interrupted))
	}
	return event
}

func (analysis sourceAnalysis) evidence(interrupted bool) stats.AnalysisEvidence {
	totals := analysis.totals
	evidence := stats.AnalysisEvidence{
		Name: stats.CoverageAnalysis(analysis.name), Requested: coverageState(analysis.requested),
		Enabled: coverageState(analysis.enabled), Executed: coverageState(totals.executed != 0),
	}
	for reason := range totals.skipped {
		evidence.SkipReasons = append(evidence.SkipReasons, coverageSkipReason(reason))
	}
	slices.Sort(evidence.SkipReasons)
	if totals.executed != 0 && len(totals.skipped) != 0 {
		evidence.Executed = stats.StateMixed
	}
	switch {
	case interrupted && analysis.enabled:
		// The parallel iterator may drop completed results during cancellation.
		if evidence.Executed != stats.StateMixed {
			evidence.Executed = stats.StateUnknown
		}
	case totals.executed != 0 && totals.unknownResults == 0:
		evidence.Findings = new(uint64(totals.findings))
	}
	return evidence
}

func coverageState(yes bool) stats.CoverageState {
	if yes {
		return stats.StateYes
	}
	return stats.StateNo
}

func coverageSkipReason(reason service.DetectorSkipReason) stats.CoverageReason {
	switch reason {
	case service.DetectorSkipDisabled:
		return stats.ReasonDisabled
	case service.DetectorSkipEarlierMatch:
		return stats.ReasonEarlierMatch
	case service.DetectorSkipInputUnavailable:
		return stats.ReasonUnavailable
	case service.DetectorSkipUnavailable:
		return stats.ReasonCapabilityUnavailable
	default:
		return stats.ReasonUnknown
	}
}

func coverageReason(err error) stats.CoverageReason {
	var timeout interface{ Timeout() bool }
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return stats.ReasonTimeout
	case errors.Is(err, context.Canceled):
		return stats.ReasonCancelled
	case errors.Is(err, fs.ErrPermission):
		return stats.ReasonPermissionDenied
	case errors.Is(err, fs.ErrNotExist):
		return stats.ReasonUnavailable
	case errors.Is(err, errors.ErrUnsupported):
		return stats.ReasonUnsupported
	default:
		return stats.ReasonReadError
	}
}
