package stats

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCoverageReserveKeepsParentWhenChildRecordsAreTruncated(t *testing.T) {
	var coverage Coverage
	finish := coverage.Reserve(SourceContainerEngine, ScopeExplicitImages)
	for range MaxCoverageSources {
		coverage.Add(CoverageEvent{Kind: SourceContainerImage, Scope: ScopeImage, Outcome: OutcomeComplete})
	}
	coverage.Reserve(SourceRegistry, ScopeRegistrySubtree)(CoverageEvent{Outcome: OutcomeFailed})
	finish(CoverageEvent{Outcome: OutcomePartial})
	report := coverage.Report()
	require.Len(t, report.Sources, MaxCoverageSources)
	require.EqualValues(t, 2, report.OmittedSources)
	require.True(t, report.Truncated)
	require.Equal(t, CoverageRecord{
		ID: "source-1", Unit: "images",
		CoverageEvent: CoverageEvent{
			Kind: SourceContainerEngine, Scope: ScopeExplicitImages, Outcome: OutcomePartial, Selection: SelectionUnknown,
		},
	}, report.Sources[0])
}
