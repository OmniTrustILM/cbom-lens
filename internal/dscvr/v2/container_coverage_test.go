//go:build !sensor_minimal

package dscvrv2

import (
	"testing"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/stretchr/testify/require"
)

func TestExplicitImageCoverage(t *testing.T) {
	unreadable := imageReport(stats.OutcomeFailed, stats.ReasonUnavailable, stats.ReasonImageUnreadable)
	uncertain := imageReport(stats.OutcomeFailed, stats.ReasonUnavailable)
	complete := imageReport(stats.OutcomeComplete)
	partial := imageReport(stats.OutcomePartial, stats.ReasonReadError)

	for _, tc := range []struct {
		name       string
		engines    model.ContainersConfig
		sources    []stats.CoverageRecord
		truncated  bool
		failed     int64
		incomplete bool
	}{
		{
			name: "same reference on the same daemon counts once",
			engines: model.ContainersConfig{
				{Host: "engine-a", Images: []string{"readable", "missing", "missing"}},
				{Host: "engine-a", Images: []string{"missing"}},
				{Host: "engine-b", Images: []string{"missing"}},
			},
			sources: []stats.CoverageRecord{
				explicitImageSummary(stats.OutcomePartial, 3, 2), complete, unreadable, unreadable,
				explicitImageSummary(stats.OutcomeFailed, 1, 1), unreadable,
				explicitImageSummary(stats.OutcomeFailed, 1, 1), unreadable,
			},
			failed: 2,
		},
		{
			name: "partially inspected duplicate proves the image could be loaded",
			engines: model.ContainersConfig{
				{Host: "engine-a", Images: []string{"recovered", "missing"}},
				{Host: "engine-a", Images: []string{"recovered"}},
			},
			sources: []stats.CoverageRecord{
				explicitImageSummary(stats.OutcomeFailed, 2, 2), unreadable, unreadable,
				explicitImageSummary(stats.OutcomeComplete, 1, 0), partial,
			},
			failed:     1,
			incomplete: true,
		},
		{
			name:       "engine failure does not identify a failed image load",
			engines:    model.ContainersConfig{{Host: "engine-a", Images: []string{"first", "second"}}},
			sources:    []stats.CoverageRecord{explicitImageSummary(stats.OutcomeFailed, 2, 2), uncertain, uncertain},
			incomplete: true,
		},
		{
			name:    "unseen duplicate in truncated report remains unresolved",
			engines: model.ContainersConfig{{Host: "engine-a", Images: []string{"missing", "uncertain", "uncertain"}}},
			sources: []stats.CoverageRecord{
				explicitImageSummary(stats.OutcomePartial, 3, 2), unreadable, unreadable,
			},
			truncated:  true,
			failed:     1,
			incomplete: true,
		},
		{
			name:    "discovered images do not count as configured targets",
			engines: model.ContainersConfig{{Host: "engine-a"}},
			sources: []stats.CoverageRecord{
				{CoverageEvent: stats.CoverageEvent{
					Kind: stats.SourceContainerEngine, Scope: stats.ScopeDiscoveredImages, Outcome: stats.OutcomeFailed,
				}},
				uncertain,
			},
			incomplete: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var result completion
			result.addReport(stats.CoverageReport{Sources: tc.sources, Truncated: tc.truncated},
				model.Scan{Containers: model.Containers{Enabled: true, Config: tc.engines}})
			require.Equal(t, tc.failed, result.TargetsFailed)
			require.Equal(t, tc.incomplete, result.CoverageIncomplete)
		})
	}
}

func imageReport(outcome stats.CoverageOutcome, reasons ...stats.CoverageReason) stats.CoverageRecord {
	return stats.CoverageRecord{CoverageEvent: stats.CoverageEvent{
		Kind: stats.SourceContainerImage, Scope: stats.ScopeImage, Outcome: outcome, Reasons: reasons,
	}}
}

func explicitImageSummary(outcome stats.CoverageOutcome, considered, failed uint64) stats.CoverageRecord {
	return stats.CoverageRecord{CoverageEvent: stats.CoverageEvent{
		Kind: stats.SourceContainerEngine, Scope: stats.ScopeExplicitImages, Outcome: outcome,
		Counts: stats.CoverageCounts{Considered: &considered, Inspected: new(considered - failed), Failed: &failed},
	}}
}
