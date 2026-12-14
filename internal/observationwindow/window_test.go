package observationwindow

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/bom"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/OmniTrustILM/cbom-lens/internal/tlsrecords"
	"github.com/stretchr/testify/require"
)

var testEpoch = time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)

func testConfig(now *time.Time) Config {
	return Config{
		Duration: time.Minute, LateGrace: 10 * time.Second, MaxFutureSkew: 2 * time.Second,
		MaxGroups: 64, MaxEventIDs: 2048, MaxPending: 4, MaxEventBytes: 16 << 10, MaxDocumentBytes: 128 << 10,
		Clock: func() time.Time { return *now },
	}
}

func certificateEvent(id, certificate string, at time.Time) Event {
	ref := "crypto/certificate/" + certificate
	return Event{ID: id, ObservedAt: at, Detection: model.Detection{
		Source: "synthetic",
		Components: []cdx.Component{{
			BOMRef: ref, Name: certificate, Type: cdx.ComponentTypeCryptographicAsset,
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetTypeCertificate,
				CertificateProperties: &cdx.CertificateProperties{
					CertificateFormat: "X.509", SubjectName: "CN=window-fixture",
				},
			},
		}},
		Observations: []model.Observation{{
			AssetRef: ref,
			Context: model.ObservationContext{
				Origin: model.ObservationOrigin{Kind: model.OriginNetwork, Scope: "scope-a", Source: "synthetic"},
				Method: "offline-example", Target: model.ObservationTarget{Endpoint: "tcp://192.0.2.10:443", Service: "tls"},
				Role: model.EvidenceObservedTraffic, Side: model.ConnectionClientFacing, ObservedAt: at,
			},
		}},
	}}
}

func testExport(t testing.TB, set *WindowSet, version string) ([]byte, cdx.BOM) {
	t.Helper()
	var raw []byte
	published, err := set.ExportNext(t.Context(), model.CBOM{Version: version}, func(data []byte) error {
		raw = bytes.Clone(data)
		return nil
	})
	require.NoError(t, err)
	require.True(t, published)
	var document cdx.BOM
	require.NoError(t, json.Unmarshal(raw, &document))
	return raw, document
}

func testProperty(t testing.TB, document cdx.BOM, name string, into any) {
	t.Helper()
	require.NotNil(t, document.Metadata)
	require.NotNil(t, document.Metadata.Properties)
	for _, property := range *document.Metadata.Properties {
		if property.Name == name {
			require.NoError(t, json.Unmarshal([]byte(property.Value), into))
			return
		}
	}
	t.Fatalf("metadata property %q missing", name)
}

type testWindowMetadata struct {
	Start     time.Time `json:"start"`
	End       time.Time `json:"end"`
	Truncated bool      `json:"truncated"`
}

type testOccurrence struct {
	model.ObservationContext
	Count          uint64 `json:"count"`
	CountUncertain bool   `json:"countUncertain"`
}

func testOccurrences(t testing.TB, component cdx.Component) []testOccurrence {
	t.Helper()
	require.NotNil(t, component.Evidence)
	require.NotNil(t, component.Evidence.Occurrences)
	result := make([]testOccurrence, 0, len(*component.Evidence.Occurrences))
	for _, occurrence := range *component.Evidence.Occurrences {
		var details testOccurrence
		require.NoError(t, json.Unmarshal([]byte(occurrence.AdditionalContext), &details))
		result = append(result, details)
	}
	return result
}

func testCoverage(t testing.TB, document cdx.BOM) stats.CoverageRecord {
	t.Helper()
	var report stats.CoverageReport
	testProperty(t, document, "cbom-lens:scan:coverage:v1", &report)
	require.Len(t, report.Sources, 1)
	return report.Sources[0]
}

func TestWindowBoundariesAndReplay(t *testing.T) {
	now := testEpoch
	set, err := New(testConfig(&now))
	require.NoError(t, err)

	now = testEpoch.Add(40 * time.Second)
	first := certificateEvent("stable-first", "first-certificate", testEpoch)
	middle := certificateEvent("stable-middle", "first-certificate", now)
	unkeyed := certificateEvent("", "first-certificate", testEpoch.Add(10*time.Second))
	for _, event := range []Event{middle, first, middle, unkeyed, unkeyed} {
		require.NoError(t, set.Add(event))
	}
	require.Error(t, set.Add(certificateEvent(middle.ID, "conflicting-certificate", now)))
	require.Error(t, set.Add(certificateEvent("future", "future-certificate", now.Add(3*time.Second))))

	nextStart := testEpoch.Add(time.Minute)
	now = nextStart
	require.NoError(t, set.Add(certificateEvent("next", "next-certificate", nextStart)))
	set.Advance()
	published, err := set.ExportNext(t.Context(), model.CBOM{Version: "1.7"}, func([]byte) error {
		t.Error("window exported before grace elapsed")
		return nil
	})
	require.NoError(t, err)
	require.False(t, published)

	now = nextStart.Add(9 * time.Second)
	last := nextStart.Add(-time.Nanosecond)
	require.NoError(t, set.Add(certificateEvent("grace", "first-certificate", last)))
	now = nextStart.Add(10 * time.Second)
	set.Advance()
	_, firstDocument := testExport(t, set, "1.7")

	var window testWindowMetadata
	testProperty(t, firstDocument, "cbom-lens:observation:window:v1", &window)
	require.Equal(t, testEpoch, window.Start)
	require.Equal(t, nextStart, window.End)
	require.Len(t, *firstDocument.Components, 1)
	occurrences := testOccurrences(t, (*firstDocument.Components)[0])
	require.Len(t, occurrences, 1)
	require.Equal(t, testEpoch, occurrences[0].ObservedAt)
	require.Equal(t, last, occurrences[0].ObservedUntil)
	require.Equal(t, uint64(5), occurrences[0].Count)
	require.True(t, occurrences[0].CountUncertain)
	require.NotNil(t, firstDocument.Metadata)
	exportedAt, err := time.Parse(time.RFC3339, firstDocument.Metadata.Timestamp)
	require.NoError(t, err)
	require.Equal(t, now, exportedAt)

	require.Error(t, set.Add(certificateEvent("late", "late-certificate", last)))
	now = nextStart.Add(70 * time.Second)
	set.Advance()
	_, nextDocument := testExport(t, set, "1.7")
	testProperty(t, nextDocument, "cbom-lens:observation:window:v1", &window)
	require.Equal(t, nextStart, window.Start)
	require.Len(t, *nextDocument.Components, 1)
	require.Equal(t, "next-certificate", (*nextDocument.Components)[0].Name)
	nextOccurrences := testOccurrences(t, (*nextDocument.Components)[0])
	require.Len(t, nextOccurrences, 1)
	require.Equal(t, uint64(1), nextOccurrences[0].Count)
	require.False(t, nextOccurrences[0].CountUncertain)
}

func TestWindowCloseSealsAcceptedEvidenceAndEndsIntake(t *testing.T) {
	now := testEpoch.Add(time.Minute - time.Second)
	set, err := New(testConfig(&now))
	require.NoError(t, err)
	next := testEpoch.Add(time.Minute)
	present := certificateEvent("present", "present", now)
	ahead := certificateEvent("ahead", "ahead", next.Add(500*time.Millisecond))
	require.NoError(t, set.Add(present))
	require.NoError(t, set.Add(ahead))

	set.Close()
	set.Close()
	require.ErrorContains(t, set.Add(present), "intake is closed")
	require.Error(t, set.SetCoverage(testEpoch, stats.CoverageEvent{Outcome: stats.OutcomeComplete}))

	now = next.Add(time.Hour)
	set.Advance()
	for _, expected := range []struct {
		start time.Time
		event Event
	}{{testEpoch, present}, {next, ahead}} {
		_, document := testExport(t, set, "1.7")
		var metadata testWindowMetadata
		testProperty(t, document, "cbom-lens:observation:window:v1", &metadata)
		require.Equal(t, expected.start, metadata.Start)
		require.NotNil(t, document.Components)
		require.Len(t, *document.Components, 1)
		occurrences := testOccurrences(t, (*document.Components)[0])
		require.Len(t, occurrences, 1)
		require.Equal(t, expected.event.ObservedAt, occurrences[0].ObservedAt)
	}
	exported, err := set.ExportNext(t.Context(), model.CBOM{Version: "1.7"}, func([]byte) error {
		t.Error("closed intake queued another snapshot")
		return nil
	})
	require.NoError(t, err)
	require.False(t, exported)
}

func TestWindowPreservesRotationAndAttribution(t *testing.T) {
	now := testEpoch
	set, err := New(testConfig(&now))
	require.NoError(t, err)

	now = testEpoch.Add(30 * time.Second)
	first := certificateEvent("original", "certificate-a", testEpoch.Add(time.Second))
	rotated := certificateEvent("rotated", "certificate-b", testEpoch.Add(20*time.Second))
	otherScope := certificateEvent("scope", "certificate-a", first.ObservedAt)
	otherScope.Detection.Observations[0].Context.Origin.Scope = "scope-b"
	otherTarget := certificateEvent("target", "certificate-a", first.ObservedAt)
	otherTarget.Detection.Observations[0].Context.Target.Endpoint = "tcp://192.0.2.12:443"
	otherSide := certificateEvent("side", "certificate-a", first.ObservedAt)
	otherSide.Detection.Observations[0].Context.Side = model.ConnectionServerFacing
	otherMethod := certificateEvent("method", "certificate-a", first.ObservedAt)
	otherMethod.Detection.Observations[0].Context.Method = "offline-other-method"
	configuration := func(id, setting string) Event {
		event := certificateEvent(id, "configured-tls", now)
		event.Detection.Observations[0].Context.Role = model.EvidenceConfiguration
		event.Detection.Components[0].CryptoProperties = &cdx.CryptoProperties{
			AssetType:          cdx.CryptoAssetTypeProtocol,
			ProtocolProperties: &cdx.CryptoProtocolProperties{Type: cdx.CryptoProtocolTypeTLS, Version: setting},
		}
		return event
	}
	for _, event := range []Event{rotated, first, otherScope, otherTarget, otherSide, otherMethod,
		configuration("configuration-old", "1.2"), configuration("configuration-new", "1.3")} {
		require.NoError(t, set.Add(event))
	}

	now = testEpoch.Add(70 * time.Second)
	set.Advance()
	_, document := testExport(t, set, "1.7")
	require.NotNil(t, document.Components)
	var original, rotation []testOccurrence
	var versions []string
	for _, component := range *document.Components {
		switch component.Name {
		case "certificate-a":
			original = append(original, testOccurrences(t, component)...)
		case "certificate-b":
			rotation = append(rotation, testOccurrences(t, component)...)
		case "configured-tls":
			versions = append(versions, component.CryptoProperties.ProtocolProperties.Version)
		}
	}
	require.Len(t, original, 5)
	for _, occurrence := range original {
		require.Equal(t, first.ObservedAt, occurrence.ObservedAt)
		require.Equal(t, uint64(1), occurrence.Count)
	}
	require.Len(t, rotation, 1)
	require.Equal(t, rotated.ObservedAt, rotation[0].ObservedAt)
	require.ElementsMatch(t, []string{"1.2", "1.3"}, versions)
}

func TestWindowExportsOfflineNegotiations(t *testing.T) {
	raw, err := os.ReadFile("../tlsrecords/testdata/paired.jsonl")
	require.NoError(t, err)
	evidence, report := tlsrecords.Import(bytes.NewReader(raw))
	require.Empty(t, report.Issues)
	require.Len(t, evidence, 2)

	nextConnections := strings.NewReplacer(
		"00.100Z", "00.300Z", "00.200Z", "00.400Z",
		"front-internal-id", "second-front-id", "back-internal-id", "second-back-id",
	).Replace(string(raw))
	repeated, report := tlsrecords.Import(strings.NewReader(nextConnections))
	require.Empty(t, report.Issues)
	require.Len(t, repeated, 2)
	changed, report := tlsrecords.Import(strings.NewReader(strings.Replace(nextConnections, "X25519MLKEM768", "secp256r1", 1)))
	require.Empty(t, report.Issues)
	require.Len(t, changed, 2)

	now := testEpoch
	set, err := New(testConfig(&now))
	require.NoError(t, err)
	now = now.Add(time.Second)
	detections := append(evidence, repeated...)
	for _, detection := range changed {
		if detection.Observations[0].Context.Side == model.ConnectionClientFacing {
			detections = append(detections, detection)
		}
	}
	for index, detection := range detections {
		require.Len(t, detection.Observations, 1)
		at := detection.Observations[0].Context.ObservedAt
		require.NoError(t, set.Add(Event{ID: fmt.Sprintf("record-%d", index), ObservedAt: at, Detection: detection}))
	}
	now = testEpoch.Add(70 * time.Second)
	set.Advance()
	wire, document := testExport(t, set, "1.7")
	require.NotNil(t, document.Components)

	groupsBySide := make(map[model.ConnectionSide]map[string]uint64)
	for _, component := range *document.Components {
		if component.Name != "TLS connection observation" {
			continue
		}
		occurrences := testOccurrences(t, component)
		require.Len(t, occurrences, 1)
		occurrence := occurrences[0]
		if occurrence.Count == 2 {
			require.Equal(t, 200*time.Millisecond, occurrence.ObservedUntil.Sub(occurrence.ObservedAt))
		}
		if groupsBySide[occurrence.Side] == nil {
			groupsBySide[occurrence.Side] = make(map[string]uint64)
		}
		for _, property := range *component.Properties {
			if property.Name == "cbom-lens:tls-connection:record" {
				var record struct{ Group string }
				require.NoError(t, json.Unmarshal([]byte(property.Value), &record))
				require.NotContains(t, groupsBySide[occurrence.Side], record.Group)
				groupsBySide[occurrence.Side][record.Group] = occurrence.Count
			}
		}
	}
	require.Equal(t, map[model.ConnectionSide]map[string]uint64{
		model.ConnectionClientFacing: {"X25519MLKEM768": 2, "secp256r1": 1},
		model.ConnectionServerFacing: {"x25519": 2},
	}, groupsBySide)
	for _, private := range []string{"front-internal-id", "back-internal-id", "CANARY-payload", "CANARY-header"} {
		require.NotContains(t, string(wire), private)
	}
}

func TestWindowCoverageDistinguishesIdleOutageAndUnknown(t *testing.T) {
	now := testEpoch
	set, err := New(testConfig(&now))
	require.NoError(t, err)
	idleEnd := testEpoch.Add(time.Minute)
	require.NoError(t, set.SetCoverage(testEpoch, stats.CoverageEvent{
		Kind: stats.SourceObservation, Scope: stats.ScopeObservationWindow, Outcome: stats.OutcomeComplete,
		Counts: stats.CoverageCounts{Inspected: new(uint64)},
		Observation: &stats.CoverageObservation{
			Available: stats.CoverageInterval{Start: new(testEpoch), End: &idleEnd},
			Gaps:      []stats.CoverageInterval{}, Discarded: new(uint64),
		},
	}))
	now = idleEnd
	require.NoError(t, set.SetCoverage(idleEnd, stats.CoverageEvent{
		Kind: stats.SourceObservation, Scope: stats.ScopeObservationWindow, Outcome: stats.OutcomeFailed,
		Reasons: []stats.CoverageReason{stats.ReasonUnavailable},
	}))
	now = testEpoch.Add(190 * time.Second)
	set.Advance()

	_, idle := testExport(t, set, "1.6")
	_, failed := testExport(t, set, "1.6")
	_, unknown := testExport(t, set, "1.6")
	idleCoverage := testCoverage(t, idle)
	require.Equal(t, stats.OutcomeComplete, idleCoverage.Outcome)
	require.NotNil(t, idleCoverage.Counts.Inspected)
	require.Zero(t, *idleCoverage.Counts.Inspected)
	failedCoverage := testCoverage(t, failed)
	require.Equal(t, stats.OutcomeFailed, failedCoverage.Outcome)
	require.Contains(t, failedCoverage.Reasons, stats.ReasonUnavailable)
	require.Equal(t, stats.OutcomeUnknown, testCoverage(t, unknown).Outcome)
	for _, document := range []cdx.BOM{idle, failed, unknown} {
		if document.Components != nil {
			require.Empty(t, *document.Components)
		}
	}
}

func TestWindowCoverageUsesKnownLossRegardlessOfSource(t *testing.T) {
	for _, test := range []struct {
		name      string
		collector bool
		accepted  bool
		outcome   stats.CoverageOutcome
		want      stats.CoverageOutcome
	}{
		{"collector loss with accepted delivery", true, true, stats.OutcomeUnknown, stats.OutcomePartial},
		{"local loss with accepted delivery", false, true, stats.OutcomeUnknown, stats.OutcomePartial},
		{"collector loss without accepted delivery", true, false, stats.OutcomeUnknown, stats.OutcomeUnknown},
		{"collector loss with reported failure", true, true, stats.OutcomeFailed, stats.OutcomeFailed},
	} {
		t.Run(test.name, func(t *testing.T) {
			now := testEpoch
			set, err := New(testConfig(&now))
			require.NoError(t, err)
			coverage := stats.CoverageEvent{Outcome: test.outcome}
			if test.collector {
				coverage.Observation = &stats.CoverageObservation{Discarded: new(uint64(1))}
			}
			require.NoError(t, set.SetCoverage(now, coverage))
			if !test.collector {
				rejected := certificateEvent("rejected", "certificate", now)
				rejected.Detection.Observations = nil
				require.Error(t, set.Add(rejected))
			}
			if test.accepted {
				require.NoError(t, set.Add(certificateEvent("accepted", "certificate", now)))
			}

			now = now.Add(70 * time.Second)
			set.Advance()
			_, document := testExport(t, set, "1.7")
			source := testCoverage(t, document)
			require.Equal(t, test.want, source.Outcome)
			require.NotNil(t, source.Observation)
			require.NotNil(t, source.Observation.Discarded)
			require.Equal(t, uint64(1), *source.Observation.Discarded)
		})
	}
}

func TestWindowPreservesCoverageTruncation(t *testing.T) {
	now := testEpoch
	set, err := New(testConfig(&now))
	require.NoError(t, err)
	gaps := make([]stats.CoverageInterval, 0, stats.MaxCoverageGaps+1)
	for i := range stats.MaxCoverageGaps + 1 {
		start := now.Add(time.Duration(i) * time.Second)
		gaps = append(gaps, stats.CoverageInterval{Start: &start, End: new(start.Add(time.Second))})
	}
	require.NoError(t, set.SetCoverage(now, stats.CoverageEvent{
		Outcome: stats.OutcomePartial, Observation: &stats.CoverageObservation{Gaps: gaps},
	}))

	now = now.Add(70 * time.Second)
	set.Advance()
	_, document := testExport(t, set, "1.7")
	var report stats.CoverageReport
	testProperty(t, document, "cbom-lens:scan:coverage:v1", &report)
	require.True(t, report.Truncated)
	require.Len(t, report.Sources, 1)
	source := report.Sources[0]
	require.True(t, source.Truncated)
	require.NotNil(t, source.Observation)
	require.Len(t, source.Observation.Gaps, stats.MaxCoverageGaps)

	var window windowMetadata
	testProperty(t, document, "cbom-lens:observation:window:v1", &window)
	require.True(t, window.CoverageTruncated)
}

func TestWindowRejectsUnidentifiableComponents(t *testing.T) {
	now := testEpoch
	set, err := New(testConfig(&now))
	require.NoError(t, err)
	require.NoError(t, set.SetCoverage(now, stats.CoverageEvent{Outcome: stats.OutcomeComplete}))
	for _, component := range []cdx.Component{{Name: "no-reference"}, {BOMRef: "no-name"}} {
		event := certificateEvent("", "partially-invalid", now)
		event.Detection.Components = append(event.Detection.Components, component)
		require.ErrorContains(t, set.Add(event), "BOM reference and name")
	}
	require.NoError(t, set.Add(certificateEvent("valid", "certificate", now)))

	now = now.Add(70 * time.Second)
	set.Advance()
	_, document := testExport(t, set, "1.7")
	require.NotNil(t, document.Components)
	require.Len(t, *document.Components, 1)
	require.Equal(t, "certificate", (*document.Components)[0].Name)
	coverage := testCoverage(t, document)
	require.Equal(t, stats.OutcomePartial, coverage.Outcome)
	require.NotNil(t, coverage.Observation)
	require.NotNil(t, coverage.Observation.Discarded)
	require.Equal(t, uint64(2), *coverage.Observation.Discarded)

	var window windowMetadata
	testProperty(t, document, "cbom-lens:observation:window:v1", &window)
	require.Equal(t, uint64(1), window.Accepted)
	require.Equal(t, uint64(2), window.Loss.InvalidData)
}

func TestWindowRejectsDanglingObservationReferences(t *testing.T) {
	now := testEpoch
	set, err := New(testConfig(&now))
	require.NoError(t, err)
	require.NoError(t, set.SetCoverage(now, stats.CoverageEvent{Outcome: stats.OutcomeComplete}))

	event := certificateEvent("dangling", "certificate", now)
	dangling := event.Detection.Observations[0]
	dangling.AssetRef = "crypto/certificate/missing"
	event.Detection.Observations = append(event.Detection.Observations, dangling)
	require.ErrorContains(t, set.Add(event), "refers to a missing component")

	now = now.Add(70 * time.Second)
	set.Advance()
	_, document := testExport(t, set, "1.7")
	require.Empty(t, document.Components)
	coverage := testCoverage(t, document)
	require.Equal(t, stats.OutcomePartial, coverage.Outcome)
	require.NotNil(t, coverage.Observation)
	require.NotNil(t, coverage.Observation.Discarded)
	require.Equal(t, uint64(1), *coverage.Observation.Discarded)

	var window windowMetadata
	testProperty(t, document, "cbom-lens:observation:window:v1", &window)
	require.Zero(t, window.Accepted)
	require.Equal(t, uint64(1), window.Loss.InvalidData)
	require.True(t, window.Incomplete)
}

func TestWindowAcceptsMixedWildcardAndExplicitObservationReferences(t *testing.T) {
	now := testEpoch
	set, err := New(testConfig(&now))
	require.NoError(t, err)

	event := certificateEvent("matched", "first", now)
	other := certificateEvent("", "second", now)
	event.Detection.Components = append(event.Detection.Components, other.Detection.Components...)
	wildcard := event.Detection.Observations[0]
	wildcard.AssetRef = ""
	event.Detection.Observations = append(event.Detection.Observations, wildcard)
	require.NoError(t, set.Add(event))

	now = now.Add(70 * time.Second)
	set.Advance()
	_, document := testExport(t, set, "1.7")
	require.NotNil(t, document.Components)
	require.Len(t, *document.Components, 2)
	for _, component := range *document.Components {
		occurrences := testOccurrences(t, component)
		require.Len(t, occurrences, 1)
		require.Equal(t, uint64(1), occurrences[0].Count)
	}
}

func TestWindowRejectsObservationWithoutPublishableLocation(t *testing.T) {
	now := testEpoch
	set, err := New(testConfig(&now))
	require.NoError(t, err)
	require.NoError(t, set.SetCoverage(now, stats.CoverageEvent{Outcome: stats.OutcomeComplete}))

	event := certificateEvent("missing-location", "certificate", now)
	event.Detection.Location = "filesystem://"
	unpublishable := event.Detection.Observations[0]
	unpublishable.Location = "tcp:///occurrence"
	unpublishable.Context.Target.Endpoint = "tcp:///listener"
	unpublishable.Context.Origin.Scope = ""
	event.Detection.Observations = append(event.Detection.Observations, unpublishable)
	require.ErrorContains(t, set.Add(event), "requires a publishable location")

	now = now.Add(70 * time.Second)
	set.Advance()
	_, document := testExport(t, set, "1.7")
	require.Empty(t, document.Components)
	coverage := testCoverage(t, document)
	require.Equal(t, stats.OutcomePartial, coverage.Outcome)
	require.NotNil(t, coverage.Observation)
	require.NotNil(t, coverage.Observation.Discarded)
	require.Equal(t, uint64(1), *coverage.Observation.Discarded)

	var window windowMetadata
	testProperty(t, document, "cbom-lens:observation:window:v1", &window)
	require.Zero(t, window.Accepted)
	require.Equal(t, uint64(1), window.Loss.InvalidData)
	require.True(t, window.Incomplete)
}

func TestWindowAcceptsSanitizedDetectionLocationFallback(t *testing.T) {
	now := testEpoch
	set, err := New(testConfig(&now))
	require.NoError(t, err)

	event := certificateEvent("fallback-location", "certificate", now)
	event.Detection.Location = "filesystem:///captures/trace?unused=redacted"
	observation := &event.Detection.Observations[0]
	observation.Location = "tcp:///occurrence"
	observation.Context.Target.Endpoint = "tcp:///listener"
	observation.Context.Origin.Scope = ""
	require.NoError(t, set.Add(event))

	now = now.Add(70 * time.Second)
	set.Advance()
	_, document := testExport(t, set, "1.7")
	require.NotNil(t, document.Components)
	require.Len(t, *document.Components, 1)
	component := (*document.Components)[0]
	require.Len(t, testOccurrences(t, component), 1)
	require.Equal(t, "filesystem:///captures/trace", (*component.Evidence.Occurrences)[0].Location)
}

func TestFirstWindowCoverageRequiresAvailabilityBeforeStartup(t *testing.T) {
	windowEnd := testEpoch.Add(time.Minute)
	for _, tt := range []struct {
		name        string
		observation *stats.CoverageObservation
		outcome     stats.CoverageOutcome
	}{
		{name: "unknown availability", outcome: stats.OutcomePartial},
		{
			name: "backfilled start without a known end",
			observation: &stats.CoverageObservation{
				Available: stats.CoverageInterval{Start: new(testEpoch)},
			},
			outcome: stats.OutcomePartial,
		},
		{
			name: "whole window backfilled",
			observation: &stats.CoverageObservation{
				Available: stats.CoverageInterval{Start: new(testEpoch), End: &windowEnd},
			},
			outcome: stats.OutcomeComplete,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			now := testEpoch.Add(20 * time.Second)
			set, err := New(testConfig(&now))
			require.NoError(t, err)
			require.NoError(t, set.SetCoverage(testEpoch, stats.CoverageEvent{
				Outcome: stats.OutcomeComplete, Observation: tt.observation,
			}))
			now = windowEnd.Add(10 * time.Second)
			set.Advance()
			_, document := testExport(t, set, "1.6")
			require.Equal(t, tt.outcome, testCoverage(t, document).Outcome)
		})
	}
}

func TestWindowExportRetryAndRestart(t *testing.T) {
	for version, spec := range map[string]cdx.SpecVersion{"1.6": cdx.SpecVersion1_6, "1.7": cdx.SpecVersion1_7} {
		t.Run(version, func(t *testing.T) {
			now := testEpoch
			set, err := New(testConfig(&now))
			require.NoError(t, err)
			event := certificateEvent("replay-after-restart", "certificate", now)
			require.NoError(t, set.Add(event))
			now = now.Add(70 * time.Second)
			set.Advance()

			canceled, cancel := context.WithCancel(t.Context())
			cancel()
			_, err = set.ExportNext(canceled, model.CBOM{Version: version}, func([]byte) error {
				t.Error("canceled export reached publisher")
				return nil
			})
			require.ErrorIs(t, err, context.Canceled)
			require.False(t, set.DiscardFailed())

			var firstAttempt []byte
			publisherError := errors.New("publication interrupted")
			_, err = set.ExportNext(t.Context(), model.CBOM{Version: version}, func(data []byte) error {
				firstAttempt = bytes.Clone(data)
				return publisherError
			})
			require.ErrorIs(t, err, publisherError)
			require.False(t, set.DiscardFailed())
			now = now.Add(time.Second)
			retried, document := testExport(t, set, version)
			require.Equal(t, firstAttempt, retried)
			require.Regexp(t, "^urn:uuid:[0-9a-f-]{36}$", document.SerialNumber)
			require.Equal(t, 1, document.Version)
			require.Equal(t, spec, document.SpecVersion)
			validator, err := bom.NewValidator(spec)
			require.NoError(t, err)
			require.NoError(t, validator.ValidateBytes(retried))

			now = testEpoch
			restarted, err := New(testConfig(&now))
			require.NoError(t, err)
			require.NoError(t, restarted.Add(event))
			now = now.Add(70 * time.Second)
			restarted.Advance()
			_, afterRestart := testExport(t, restarted, version)
			require.NotEqual(t, document.SerialNumber, afterRestart.SerialNumber)
			require.Equal(t, uint64(1), testOccurrences(t, (*afterRestart.Components)[0])[0].Count)
		})
	}
}

func TestDiscardFailedWindowAndContinuePublishing(t *testing.T) {
	for _, successorQueued := range []bool{false, true} {
		t.Run(fmt.Sprintf("successor queued: %t", successorQueued), func(t *testing.T) {
			now := testEpoch
			set, err := New(testConfig(&now))
			require.NoError(t, err)
			invalid := certificateEvent("invalid", "invalid-type", now)
			invalid.Detection.Components[0].Type = "invalid"
			require.NoError(t, set.Add(invalid))
			require.NoError(t, set.Add(invalid))
			require.Error(t, set.Add(Event{ObservedAt: now}))
			successorStart := testEpoch.Add(time.Minute)
			now = successorStart
			require.NoError(t, set.Add(certificateEvent("valid", "valid-type", now)))
			now = successorStart.Add(10 * time.Second)
			if successorQueued {
				now = now.Add(time.Minute)
			}
			set.Advance()
			require.False(t, set.DiscardFailed())

			publish := func([]byte) error {
				t.Error("unrenderable snapshot reached publisher")
				return nil
			}
			_, err = set.ExportNext(t.Context(), model.CBOM{Version: "invalid"}, publish)
			require.Error(t, err)
			require.False(t, set.DiscardFailed())
			published, err := set.ExportNext(t.Context(), model.CBOM{Version: "1.7"}, publish)
			require.Error(t, err)
			require.False(t, published)
			require.True(t, set.DiscardFailed())
			require.False(t, set.DiscardFailed())
			wantLoss := WindowLosses{Windows: 1, Deliveries: 2}
			require.Equal(t, wantLoss, set.Discarded())
			require.Empty(t, set.Dropped())

			now = successorStart.Add(70 * time.Second)
			set.Advance()
			_, document := testExport(t, set, "1.7")
			require.Len(t, *document.Components, 1)
			require.Equal(t, "valid-type", (*document.Components)[0].Name)
			var metadata struct {
				DiscardedWindows WindowLosses `json:"discardedWindows"`
			}
			testProperty(t, document, "cbom-lens:observation:window:v1", &metadata)
			require.Equal(t, wantLoss, metadata.DiscardedWindows)
		})
	}
}

func TestWindowIngestionAndPublicationLimits(t *testing.T) {
	t.Run("event and group limits report loss", func(t *testing.T) {
		now := testEpoch
		config := testConfig(&now)
		config.MaxGroups, config.MaxEventIDs = 1, 2
		set, err := New(config)
		require.NoError(t, err)
		require.NoError(t, set.Add(certificateEvent("first", "retained", now)))
		require.NoError(t, set.Add(certificateEvent("second", "retained", now)))
		require.Error(t, set.Add(certificateEvent("overflow-id", "retained", now)))
		require.Error(t, set.Add(certificateEvent("", "overflow-group", now)))
		oversized := certificateEvent("", "retained", now)
		oversized.Detection.Components[0].Description = strings.Repeat("x", config.MaxEventBytes)
		require.Error(t, set.Add(oversized))
		now = now.Add(70 * time.Second)
		set.Advance()

		_, document := testExport(t, set, "1.6")
		require.Len(t, *document.Components, 1)
		require.Equal(t, uint64(2), testOccurrences(t, (*document.Components)[0])[0].Count)
		coverage := testCoverage(t, document)
		require.NotEqual(t, stats.OutcomeComplete, coverage.Outcome)
		require.NotNil(t, coverage.Observation)
		require.NotNil(t, coverage.Observation.Discarded)
		require.Equal(t, uint64(3), *coverage.Observation.Discarded)
	})

	t.Run("bounded document preserves truncation evidence", func(t *testing.T) {
		now := testEpoch
		config := testConfig(&now)
		config.MaxDocumentBytes = 8 << 10
		set, err := New(config)
		require.NoError(t, err)
		for index := 0; index < 5; index++ {
			identity := fmt.Sprintf("asset-%d", index)
			event := certificateEvent(identity, identity, now)
			event.Detection.Components[0].Description = strings.Repeat("x", 3<<10)
			require.NoError(t, set.Add(event))
		}
		now = now.Add(70 * time.Second)
		set.Advance()

		raw, document := testExport(t, set, "1.7")
		require.LessOrEqual(t, len(raw), config.MaxDocumentBytes)
		var window testWindowMetadata
		testProperty(t, document, "cbom-lens:observation:window:v1", &window)
		require.True(t, window.Truncated)
		coverage := testCoverage(t, document)
		require.NotNil(t, coverage.Observation)
		require.NotNil(t, coverage.Observation.Discarded)
		require.Positive(t, *coverage.Observation.Discarded)
	})

	t.Run("a clock jump preserves evidence ahead of empty windows", func(t *testing.T) {
		now := testEpoch
		config := testConfig(&now)
		config.MaxPending = 2
		set, err := New(config)
		require.NoError(t, err)
		require.NoError(t, set.Add(certificateEvent("first", "retained", now)))
		now = testEpoch.Add(2 * time.Minute)
		require.NoError(t, set.Add(certificateEvent("second", "retained-after-jump", now)))
		now = testEpoch.Add(45 * time.Minute)
		set.Advance()

		wantLoss := WindowLosses{Windows: 42}
		require.Equal(t, wantLoss, set.Dropped())
		_, first := testExport(t, set, "1.6")
		_, second := testExport(t, set, "1.6")
		var window struct {
			BacklogLoss WindowLosses `json:"backlogLoss"`
		}
		testProperty(t, first, "cbom-lens:observation:window:v1", &window)
		require.Empty(t, window.BacklogLoss)
		testProperty(t, second, "cbom-lens:observation:window:v1", &window)
		require.Equal(t, wantLoss, window.BacklogLoss)
		require.Len(t, *second.Components, 1)
		require.Equal(t, "retained-after-jump", (*second.Components)[0].Name)
		published, err := set.ExportNext(t.Context(), model.CBOM{Version: "1.6"}, func([]byte) error {
			t.Error("published another snapshot beyond the queue capacity")
			return nil
		})
		require.NoError(t, err)
		require.False(t, published)
	})

	t.Run("a full queue reports lost evidence windows", func(t *testing.T) {
		now := testEpoch
		config := testConfig(&now)
		config.MaxPending = 1
		set, err := New(config)
		require.NoError(t, err)
		require.NoError(t, set.Add(certificateEvent("first", "retained", now)))
		now = testEpoch.Add(2 * time.Minute)
		require.NoError(t, set.Add(certificateEvent("second", "dropped", now)))
		now = testEpoch.Add(45 * time.Minute)
		set.Advance()
		wantLoss := WindowLosses{Windows: 43, Deliveries: 1}
		require.Equal(t, wantLoss, set.Dropped())
		testExport(t, set, "1.6")
		now = now.Add(10 * time.Second)
		set.Advance()
		_, next := testExport(t, set, "1.6")
		var metadata struct {
			BacklogLoss WindowLosses `json:"backlogLoss"`
		}
		testProperty(t, next, "cbom-lens:observation:window:v1", &metadata)
		require.Equal(t, wantLoss, metadata.BacklogLoss)
	})
}
