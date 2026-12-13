package bom

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/stretchr/testify/require"
)

const coveragePropertyName = "cbom-lens:scan:coverage:v1"

func TestStandaloneSourceCoverage(t *testing.T) {
	zero := new(uint64(0))
	one := new(uint64(1))
	two := new(uint64(2))
	start := time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)
	end := start.Add(time.Hour)
	interval := stats.CoverageInterval{Start: &start, End: &end}

	selectedFile := stats.CoverageEvent{
		Kind: stats.SourceFilesystem, Scope: stats.ScopeFilesystemRoot, Outcome: stats.OutcomeComplete,
		Counts: stats.CoverageCounts{Considered: one, Inspected: one, Excluded: zero, Failed: zero},
	}
	rootA := selectedFile
	rootA.Selection = stats.SelectionExplicit
	rootA.Analyses = []stats.AnalysisEvidence{
		{Name: stats.AnalysisX509, Requested: stats.StateYes, Enabled: stats.StateYes, Executed: stats.StateYes, Findings: zero},
		{Name: stats.AnalysisPEM, Requested: stats.StateYes, Enabled: stats.StateYes, Executed: stats.StateYes, Findings: one},
		{Name: stats.AnalysisLeaks, Requested: stats.StateNo, Enabled: stats.StateNo, Executed: stats.StateNo,
			SkipReasons: []stats.CoverageReason{stats.ReasonDisabled}},
	}
	rootB := selectedFile
	rootB.Selection = stats.SelectionLegacy
	rootB.Analyses = []stats.AnalysisEvidence{
		{Name: stats.AnalysisX509, Requested: stats.StateYes, Enabled: stats.StateYes, Executed: stats.StateYes, Findings: one},
		{Name: stats.AnalysisPEM, Requested: stats.StateYes, Enabled: stats.StateYes, Executed: stats.StateNo,
			SkipReasons: []stats.CoverageReason{stats.ReasonEarlierMatch}},
	}

	cases := []struct {
		label string
		unit  string
		event stats.CoverageEvent
	}{
		{"root-a", "filesystem_entries", rootA},
		{"root-b", "filesystem_entries", rootB},
		{"empty root", "filesystem_entries", stats.CoverageEvent{
			Kind: stats.SourceFilesystem, Scope: stats.ScopeFilesystemRoot, Outcome: stats.OutcomeComplete,
			Counts: stats.CoverageCounts{Considered: zero, Inspected: zero, Excluded: zero, Failed: zero},
		}},
		{"unreadable root", "filesystem_entries", stats.CoverageEvent{
			Kind: stats.SourceFilesystem, Scope: stats.ScopeFilesystemRoot, Outcome: stats.OutcomeFailed,
			Reasons: []stats.CoverageReason{stats.ReasonPermissionDenied},
		}},
		{"oversize file", "filesystem_entries", stats.CoverageEvent{
			Kind: stats.SourceFilesystem, Scope: stats.ScopeFilesystemRoot, Outcome: stats.OutcomePartial,
			Counts:  stats.CoverageCounts{Considered: two, Inspected: one, Excluded: one, Failed: zero},
			Reasons: []stats.CoverageReason{stats.ReasonSizeLimit},
			Analyses: []stats.AnalysisEvidence{{
				Name: stats.AnalysisPEM, Requested: stats.StateYes, Enabled: stats.StateYes,
				Executed: stats.StateMixed, Findings: one, SkipReasons: []stats.CoverageReason{stats.ReasonSizeLimit},
			}},
		}},
		{"engine with mixed image outcomes", "images", stats.CoverageEvent{
			Kind: stats.SourceContainerEngine, Scope: stats.ScopeExplicitImages, Outcome: stats.OutcomePartial,
			Counts:  stats.CoverageCounts{Considered: two, Inspected: one, Excluded: zero, Failed: one},
			Reasons: []stats.CoverageReason{stats.ReasonUnavailable},
		}},
		{"unavailable image", "image_entries", stats.CoverageEvent{
			Kind: stats.SourceContainerImage, Scope: stats.ScopeImage, Outcome: stats.OutcomeFailed,
			Reasons: []stats.CoverageReason{stats.ReasonUnavailable},
		}},
		{"timed-out target", "tcp_endpoints", stats.CoverageEvent{
			Kind: stats.SourceNetwork, Scope: stats.ScopeNetworkTarget, Outcome: stats.OutcomeFailed,
			Counts:  stats.CoverageCounts{Considered: one, Failed: one},
			Reasons: []stats.CoverageReason{stats.ReasonTimeout},
			Analyses: []stats.AnalysisEvidence{{
				Name: stats.AnalysisTLS, Requested: stats.StateYes, Enabled: stats.StateNo, Executed: stats.StateNo,
				SkipReasons: []stats.CoverageReason{stats.ReasonCapabilityUnavailable},
			}, {
				Name: stats.AnalysisSSH, Requested: stats.StateYes, Enabled: stats.StateYes, Executed: stats.StateUnknown,
			}},
		}},
		{"excluded subtree", "registry_values", stats.CoverageEvent{
			Kind: stats.SourceRegistry, Scope: stats.ScopeRegistrySubtree, Outcome: stats.OutcomeExcluded,
			Counts:  stats.CoverageCounts{Considered: two, Inspected: zero, Excluded: two},
			Reasons: []stats.CoverageReason{stats.ReasonFilter},
		}},
		{"idle observation", "observation_records", stats.CoverageEvent{
			Kind: stats.SourceObservation, Scope: stats.ScopeObservationWindow, Outcome: stats.OutcomeComplete,
			Counts: stats.CoverageCounts{Considered: zero, Inspected: zero, Excluded: zero, Failed: zero},
			Observation: &stats.CoverageObservation{
				Available: interval, Gaps: []stats.CoverageInterval{}, Discarded: zero, VisibilityLimits: []stats.CoverageReason{},
			},
		}},
		{"loss in observation", "observation_records", stats.CoverageEvent{
			Kind: stats.SourceObservation, Scope: stats.ScopeObservationWindow, Outcome: stats.OutcomePartial,
			Observation: &stats.CoverageObservation{
				Available: interval, Gaps: []stats.CoverageInterval{{Start: &start, End: new(start.Add(time.Minute))}},
				Discarded: two, VisibilityLimits: []stats.CoverageReason{stats.ReasonSampling},
			},
		}},
		{"unavailable observation", "observation_records", stats.CoverageEvent{
			Kind: stats.SourceObservation, Scope: stats.ScopeObservationWindow, Outcome: stats.OutcomeFailed,
			Reasons: []stats.CoverageReason{stats.ReasonUnavailable}, Observation: &stats.CoverageObservation{},
		}},
		{"unknown coverage", "filesystem_entries", stats.CoverageEvent{
			Kind: stats.SourceFilesystem, Scope: stats.ScopeFilesystemRoot, Outcome: stats.OutcomeUnknown,
		}},
	}

	coverage := new(stats.Coverage)
	for _, test := range cases {
		coverage.Add(test.event)
	}
	counter := stats.New(fmt.Sprintf("test_coverage_%d", time.Now().UnixNano()))
	counter.IncSources()
	counter.IncErrSources()
	counter.IncFiles()
	counter.IncExcludedFiles()
	counter.IncErrFiles()
	cert := certFromPEMFixture(t, "testdata/fixtures/ec-p256-cert.pem")
	detection := cdxprops.NewConverter().CertHit(t.Context(), model.CertHit{Cert: cert, Source: "PEM"})
	require.NotNil(t, detection)

	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			builder, err := NewBuilder(model.CBOM{Version: version, Extensions: []string{}, SourceID: "test-source"})
			require.NoError(t, err)
			builder.WithCounter(counter).AppendDetections(t.Context(), *detection)
			var without, empty, mixed cdx.BOM
			require.NoError(t, json.Unmarshal(encodedObservationBOM(t, builder), &without))
			require.NoError(t, json.Unmarshal(encodedObservationBOM(t, builder.WithCoverage(new(stats.Coverage))), &empty))
			require.Equal(t, *without.Metadata.Properties, *empty.Metadata.Properties)
			require.NoError(t, json.Unmarshal(encodedObservationBOM(t, builder.WithCoverage(coverage)), &mixed))
			require.Equal(t, version, mixed.SpecVersion.String())
			require.NotEmpty(t, *mixed.Components)
			require.Equal(t, without.Components, mixed.Components)

			remaining, property := sourceCoverageProperty(t, mixed)
			require.Equal(t, *without.Metadata.Properties, remaining)
			require.Len(t, remaining, 6)
			require.Contains(t, remaining, cdx.Property{Name: "cbom-lens:source:id", Value: "test-source"})
			for name, value := range counter.Stats() {
				require.Equal(t, "1", value)
				require.Contains(t, remaining, cdx.Property{Name: name, Value: value})
			}
			require.Contains(t, property, `"findings":null`)
			require.Contains(t, property, `"discarded":null`)
			require.Contains(t, property, `"inspected":null`)
			require.Contains(t, property, `"truncated":false`)
			var report stats.CoverageReport
			require.NoError(t, json.Unmarshal([]byte(property), &report))
			require.False(t, report.Truncated)
			require.Zero(t, report.OmittedSources)
			require.Len(t, report.Sources, len(cases))
			for i, test := range cases {
				want := test.event
				if want.Selection == "" {
					want.Selection = stats.SelectionUnknown
				}
				require.Equal(t, stats.CoverageRecord{
					ID: fmt.Sprintf("source-%d", i+1), Unit: test.unit, CoverageEvent: want,
				}, report.Sources[i], test.label)
			}
		})
	}
}

func TestStandaloneSourceCoverageSanitizationAndBounds(t *testing.T) {
	const sensitive = "user:secret@/private/synthetic-root"
	at := time.Date(2026, 12, 13, 9, 0, 0, 0, time.FixedZone("private", 3600))
	coverage := new(stats.Coverage)
	coverage.Add(stats.CoverageEvent{
		Kind: stats.SourceObservation, Scope: sensitive, Outcome: stats.OutcomePartial, Selection: sensitive,
		Reasons: []stats.CoverageReason{sensitive, stats.ReasonRetention, sensitive},
		Observation: &stats.CoverageObservation{
			Available: stats.CoverageInterval{Start: &at},
			Gaps:      make([]stats.CoverageInterval, stats.MaxCoverageGaps+1),
		},
	})
	for range stats.MaxCoverageSources {
		coverage.Add(stats.CoverageEvent{})
	}
	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			builder, err := NewBuilder(model.CBOM{Version: version})
			require.NoError(t, err)
			var document cdx.BOM
			raw := encodedObservationBOM(t, builder.WithCoverage(coverage))
			require.NotContains(t, string(raw), sensitive)
			require.NoError(t, json.Unmarshal(raw, &document))
			require.Empty(t, *document.Components)

			remaining, property := sourceCoverageProperty(t, document)
			require.Empty(t, remaining)
			require.Contains(t, property, "2026-12-13T08:00:00Z")
			var report stats.CoverageReport
			require.NoError(t, json.Unmarshal([]byte(property), &report))
			require.True(t, report.Truncated)
			require.EqualValues(t, 1, report.OmittedSources)
			require.Len(t, report.Sources, stats.MaxCoverageSources)
			source := report.Sources[0]
			require.True(t, source.Truncated)
			require.Equal(t, stats.OutcomePartial, source.Outcome)
			require.Equal(t, stats.ScopeUnknown, source.Scope)
			require.Equal(t, stats.SelectionUnknown, source.Selection)
			require.Equal(t, []stats.CoverageReason{stats.ReasonUnknown, stats.ReasonRetention}, source.Reasons)
			require.Len(t, source.Observation.Gaps, stats.MaxCoverageGaps)
		})
	}
}

func sourceCoverageProperty(t *testing.T, document cdx.BOM) ([]cdx.Property, string) {
	t.Helper()
	require.NotNil(t, document.Metadata)
	require.NotNil(t, document.Metadata.Properties)
	var other []cdx.Property
	var coverage string
	for _, property := range *document.Metadata.Properties {
		if property.Name == coveragePropertyName {
			require.Empty(t, coverage)
			coverage = property.Value
		} else {
			other = append(other, property)
		}
	}
	require.NotEmpty(t, coverage)
	return other, coverage
}
