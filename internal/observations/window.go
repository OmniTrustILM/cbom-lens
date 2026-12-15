package observations

import (
	"errors"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/stats"
)

// CanFilterByTime identifies a document containing timestamped observations
// without a timeless TLS configuration snapshot.
func (d Document) CanFilterByTime() bool {
	if d.data.TLSConfiguration != nil {
		return false
	}
	for _, observed := range d.data.Observations {
		if observed.ObservedAt == nil {
			return false
		}
	}
	return true
}

// DiscoveryWindow selects observations ending in (since, until], plus the
// assets referenced by them and their dependencies.
func (d Document) DiscoveryWindow(since, until time.Time) (Document, bool, error) {
	if !d.CanFilterByTime() {
		return Document{}, false, errors.New("discovery window requires timestamped observations")
	}
	filtered := Document{data: document{provenance: d.data.provenance, Coverage: clipDiscoveryCoverage(d.data.Coverage, since, until)}}

	selected := make(map[string]bool)
	for _, observed := range d.data.Observations {
		at := observed.ObservedAt
		if observed.ObservedUntil != nil {
			at = observed.ObservedUntil
		}
		if !at.After(since) || at.After(until) {
			continue
		}
		filtered.data.Observations = append(filtered.data.Observations, observed)
		if observed.AssetID != "" {
			selected[observed.AssetID] = true
		}
	}
	d.includeDiscoveryDependencies(selected)
	for _, item := range d.data.Assets {
		if selected[item.ID] {
			filtered.data.Assets = append(filtered.data.Assets, item)
		}
	}
	for _, edge := range d.data.Relationships {
		if selected[edge.From] {
			filtered.data.Relationships = append(filtered.data.Relationships, edge)
		}
	}
	return filtered, len(filtered.data.Observations) != 0, nil
}

func (d Document) includeDiscoveryDependencies(selected map[string]bool) {
	edges := make(map[string][]string)
	for _, edge := range d.data.Relationships {
		if edge.To != "" {
			edges[edge.From] = append(edges[edge.From], edge.To)
		}
	}
	pending := make([]string, 0, len(selected))
	for asset := range selected {
		pending = append(pending, asset)
	}
	for index := 0; index < len(pending); index++ {
		for _, dependency := range edges[pending[index]] {
			if !selected[dependency] {
				selected[dependency] = true
				pending = append(pending, dependency)
			}
		}
	}
}

// DiscoveryCoverage reports the coverage of the selected observation input.
// Without an explicit coverage statement a full file import still completes.
func (d Document) DiscoveryCoverage() stats.CoverageOutcome {
	if d.data.Coverage == nil {
		return stats.OutcomeUnknown
	}
	return d.data.Coverage.Outcome
}

func clipDiscoveryCoverage(input *coverage, since, until time.Time) *coverage {
	if input == nil {
		return nil
	}
	// The collection-wide counts describe a different time range.
	result := &coverage{Outcome: input.Outcome, Reasons: input.Reasons}
	if input.Available != nil {
		result.Available = intersectDiscoveryInterval(*input.Available, since, until)
		if result.Available == nil || input.Available.Start == nil || input.Available.Start.After(since) ||
			input.Available.End == nil || input.Available.End.Before(until) {
			result.Outcome = stats.OutcomePartial
		}
	}
	for _, gap := range input.Gaps {
		if overlap := intersectDiscoveryInterval(gap, since, until); overlap != nil {
			result.Gaps = append(result.Gaps, *overlap)
		}
	}
	if result.Outcome == stats.OutcomeComplete && (len(result.Gaps) > 0 ||
		(input.Discarded != nil && *input.Discarded != 0)) {
		result.Outcome = stats.OutcomePartial
	}
	return result
}

func intersectDiscoveryInterval(interval stats.CoverageInterval, since, until time.Time) *stats.CoverageInterval {
	if interval.End != nil && !interval.End.After(since) {
		return nil
	}
	if interval.Start != nil && interval.Start.After(since) {
		since = *interval.Start
	}
	if interval.End != nil && interval.End.Before(until) {
		until = *interval.End
	}
	if until.Before(since) {
		return nil
	}
	return &stats.CoverageInterval{Start: &since, End: &until}
}
