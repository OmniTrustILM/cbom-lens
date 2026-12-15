package observations

import (
	"testing"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/stretchr/testify/require"
)

func TestDiscoveryWindowSelectsObservedAssetsAndDependencies(t *testing.T) {
	since := time.Date(2026, 12, 14, 8, 0, 0, 0, time.UTC)
	until := since.Add(time.Hour)
	d := Document{data: document{
		Assets: []asset{{ID: "previous"}, {ID: "latest"}, {ID: "algorithm"}, {ID: "deferred"}},
		Observations: []observation{
			{AssetID: "previous", ObservedAt: &since},
			{AssetID: "latest", ObservedAt: &until},
			{AssetID: "deferred", ObservedAt: &until, ObservedUntil: new(until.Add(time.Nanosecond))},
		},
		Relationships: []relationship{{From: "latest", To: "algorithm"}, {From: "previous", To: "algorithm"}},
		Coverage: &coverage{
			Outcome:   stats.OutcomeComplete,
			Available: &stats.CoverageInterval{Start: new(since.Add(-time.Hour)), End: &until},
			Counts:    &stats.CoverageCounts{Inspected: new(uint64(3))},
		},
	}}
	filtered, found, err := d.DiscoveryWindow(since, until)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, []asset{{ID: "latest"}, {ID: "algorithm"}}, filtered.data.Assets)
	require.Equal(t, []relationship{{From: "latest", To: "algorithm"}}, filtered.data.Relationships)
	require.Equal(t, &stats.CoverageInterval{Start: &since, End: &until}, filtered.data.Coverage.Available)
	require.Nil(t, filtered.data.Coverage.Counts)
	require.Equal(t, stats.OutcomeComplete, filtered.DiscoveryCoverage())
	require.Len(t, d.data.Assets, 4)
	require.NotNil(t, d.data.Coverage.Counts)

	d.data.Coverage.Gaps = []stats.CoverageInterval{
		{Start: new(since.Add(-time.Hour)), End: &since},
		{Start: &until, End: new(until.Add(time.Hour))},
	}
	filtered, _, err = d.DiscoveryWindow(since, until)
	require.NoError(t, err)
	require.Equal(t, []stats.CoverageInterval{{Start: &until, End: &until}}, filtered.data.Coverage.Gaps)
	require.Equal(t, stats.OutcomePartial, filtered.DiscoveryCoverage())

	d.data.Observations[0].ObservedAt = nil
	_, _, err = d.DiscoveryWindow(since, until)
	require.ErrorContains(t, err, "timestamped")
}
