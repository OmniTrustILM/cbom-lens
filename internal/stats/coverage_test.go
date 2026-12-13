package stats_test

import (
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/stretchr/testify/require"
)

func TestCoverageOutcomesAndUnits(t *testing.T) {
	tests := []struct {
		kind    stats.CoverageSourceKind
		scope   stats.CoverageScope
		outcome stats.CoverageOutcome
		reason  stats.CoverageReason
		unit    string
	}{
		{stats.SourceFilesystem, stats.ScopeFilesystemRoot, stats.OutcomeComplete, "", "filesystem_entries"},
		{stats.SourceRegistry, stats.ScopeRegistrySubtree, stats.OutcomeFailed, stats.ReasonPermissionDenied, "registry_values"},
		{stats.SourceContainerEngine, stats.ScopeExplicitImages, stats.OutcomePartial, stats.ReasonUnavailable, "images"},
		{stats.SourceContainerImage, stats.ScopeImage, stats.OutcomeExcluded, stats.ReasonSizeLimit, "image_entries"},
		{stats.SourceNetwork, stats.ScopeNetworkTarget, stats.OutcomeFailed, stats.ReasonTimeout, "tcp_endpoints"},
		{stats.SourceObservation, stats.ScopeObservationWindow, stats.OutcomeUnknown, "", "observation_records"},
	}

	var collector stats.Coverage
	for _, tt := range tests {
		event := stats.CoverageEvent{Kind: tt.kind, Scope: tt.scope, Outcome: tt.outcome}
		if tt.reason != "" {
			event.Reasons = []stats.CoverageReason{tt.reason}
		}
		collector.Add(event)
	}
	report := collector.Report()
	require.Len(t, report.Sources, len(tests))
	require.False(t, report.Truncated)
	for idx, source := range report.Sources {
		tt := tests[idx]
		require.Equal(t, tt.kind, source.Kind)
		require.Equal(t, tt.scope, source.Scope)
		require.Equal(t, tt.outcome, source.Outcome)
		require.Equal(t, tt.unit, source.Unit)
		if tt.reason != "" {
			require.Equal(t, []stats.CoverageReason{tt.reason}, source.Reasons)
		}
	}
}

func TestCoverageSanitizesAndBoundsReport(t *testing.T) {
	const secret = "https://user:password@host/private/path"
	invalidTime := time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)

	var collector stats.Coverage
	collector.Add(stats.CoverageEvent{
		Kind: secret, Scope: secret, Outcome: secret, Selection: secret,
		Reasons: []stats.CoverageReason{secret, stats.ReasonTimeout, secret},
		Analyses: []stats.AnalysisEvidence{
			{Name: secret, Requested: secret, Enabled: secret, Executed: secret, SkipReasons: []stats.CoverageReason{secret}},
			{Name: secret},
		},
		Observation: &stats.CoverageObservation{
			Available:        stats.CoverageInterval{End: &invalidTime},
			Gaps:             make([]stats.CoverageInterval, stats.MaxCoverageGaps+1),
			VisibilityLimits: []stats.CoverageReason{secret},
		},
	})
	for range stats.MaxCoverageSources + 2 {
		collector.Add(stats.CoverageEvent{})
	}

	report := collector.Report()
	require.Len(t, report.Sources, stats.MaxCoverageSources)
	require.EqualValues(t, 3, report.OmittedSources)
	require.True(t, report.Truncated)
	source := report.Sources[0]
	require.Equal(t, "source-1", source.ID)
	require.Equal(t, stats.SourceUnknown, source.Kind)
	require.Equal(t, stats.ScopeUnknown, source.Scope)
	require.Equal(t, stats.OutcomeUnknown, source.Outcome)
	require.Equal(t, stats.SelectionUnknown, source.Selection)
	require.True(t, source.Truncated)
	require.Equal(t, []stats.CoverageReason{stats.ReasonUnknown, stats.ReasonTimeout}, source.Reasons)
	require.Equal(t, []stats.AnalysisEvidence{{
		Name: stats.AnalysisUnknown, Requested: stats.StateUnknown, Enabled: stats.StateUnknown, Executed: stats.StateUnknown,
		SkipReasons: []stats.CoverageReason{stats.ReasonUnknown},
	}}, source.Analyses)
	require.Len(t, source.Observation.Gaps, stats.MaxCoverageGaps)
	require.Nil(t, source.Observation.Available.End)
	require.Nil(t, source.Observation.Discarded)
	encoded, err := json.Marshal(report)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), secret)
}

func TestCoverageKeepsSnapshotsIndependent(t *testing.T) {
	zero := uint64(0)
	findings := uint64(1)
	start := time.Date(2026, 12, 13, 9, 15, 0, 0, time.FixedZone("private", 3600))
	end := start.Add(time.Hour)
	expectedStart := start.UTC()

	var collector stats.Coverage
	collector.Add(stats.CoverageEvent{
		Kind: stats.SourceObservation, Scope: stats.ScopeObservationWindow, Outcome: stats.OutcomeComplete,
		Counts:    stats.CoverageCounts{Inspected: &zero},
		Selection: stats.SelectionExplicit,
		Analyses: []stats.AnalysisEvidence{
			{Name: stats.AnalysisX509, Requested: stats.StateYes, Enabled: stats.StateYes, Executed: stats.StateYes, Findings: &zero},
			{Name: stats.AnalysisPEM, Requested: stats.StateYes, Enabled: stats.StateYes, Executed: stats.StateMixed, Findings: &findings, SkipReasons: []stats.CoverageReason{stats.ReasonEarlierMatch}},
			{Name: stats.AnalysisLeaks, Requested: stats.StateYes, Enabled: stats.StateNo, Executed: stats.StateNo, Findings: &zero, SkipReasons: []stats.CoverageReason{stats.ReasonCapabilityUnavailable}},
		},
		Observation: &stats.CoverageObservation{
			Available: stats.CoverageInterval{Start: &start, End: &end},
			Gaps:      []stats.CoverageInterval{}, Discarded: &zero,
			VisibilityLimits: []stats.CoverageReason{},
		},
	})

	zero = 10
	start = end
	snapshot := collector.Report()
	*snapshot.Sources[0].Counts.Inspected = 3
	snapshot.Sources[0].Analyses[1].SkipReasons[0] = stats.ReasonDisabled
	*snapshot.Sources[0].Observation.Available.Start = time.Time{}
	report := collector.Report().Sources[0]
	require.Zero(t, *report.Counts.Inspected)
	require.Nil(t, report.Counts.Considered)
	require.Zero(t, *report.Analyses[0].Findings)
	require.EqualValues(t, 1, *report.Analyses[1].Findings)
	require.Equal(t, []stats.CoverageReason{stats.ReasonEarlierMatch}, report.Analyses[1].SkipReasons)
	require.Nil(t, report.Analyses[2].Findings)
	require.Equal(t, expectedStart, *report.Observation.Available.Start)
	require.NotNil(t, report.Observation.Gaps)
	require.Empty(t, report.Observation.Gaps)
	require.NotNil(t, report.Observation.VisibilityLimits)
	require.Zero(t, *report.Observation.Discarded)
}

func TestCoverageConcurrentCollection(t *testing.T) {
	var collector stats.Coverage
	var workers sync.WaitGroup
	for range 2 * stats.MaxCoverageSources {
		workers.Go(func() {
			collector.Add(stats.CoverageEvent{Kind: stats.SourceNetwork, Scope: stats.ScopeLoopback})
			collector.Report()
		})
	}
	workers.Wait()
	report := collector.Report()
	require.Len(t, report.Sources, stats.MaxCoverageSources)
	require.EqualValues(t, stats.MaxCoverageSources, report.OmittedSources)
	ids := make(map[string]bool)
	for _, source := range report.Sources {
		require.False(t, ids[source.ID])
		require.Equal(t, stats.ScopeLoopback, source.Scope)
		ids[source.ID] = true
	}
}
