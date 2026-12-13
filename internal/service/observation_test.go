package service

import (
	"encoding/json"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/bom"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/stretchr/testify/require"
)

func TestAddSourceEvidenceKeepsExplicitRoles(t *testing.T) {
	detection := model.Detection{
		Components: []cdx.Component{{BOMRef: "detector"}, {BOMRef: "source"}},
		Observations: []model.Observation{{
			AssetRef: "detector", Context: model.ObservationContext{Role: model.EvidenceSuccessfulProbe},
		}},
	}
	source := model.Observation{Context: model.ObservationContext{Role: model.EvidenceConfiguration}}
	addSourceEvidence(&detection, source)
	require.Len(t, detection.Observations, 2)
	require.Equal(t, model.EvidenceSuccessfulProbe, detection.Observations[0].Context.Role)
	require.Equal(t, model.EvidenceConfiguration, detection.Observations[1].Context.Role)

	untyped := model.Detection{Components: []cdx.Component{{BOMRef: "fallback"}}}
	addSourceEvidence(&untyped, model.Observation{})
	require.Len(t, untyped.Observations, 1)
	require.Equal(t, model.EvidenceStoredArtifact, untyped.Observations[0].Context.Role)
}

func TestEntryContextPreservesScopedOrigins(t *testing.T) {
	detectorImage := model.ImageIdentity{Repository: "registry.example/detector/app", Digest: "sha256:detector"}
	entryImage := model.ImageIdentity{Repository: "registry.example/entry/app", Digest: "sha256:entry"}
	detector := model.ObservationContext{Origin: model.ObservationOrigin{
		NetworkID: "detector-network", LayerDiffID: "sha256:detector-layer", Image: detectorImage,
	}}
	entry := model.ObservationContext{Origin: model.ObservationOrigin{
		NetworkID: "entry-network", LayerDiffID: "sha256:entry-layer", Image: entryImage,
	}}
	require.Equal(t, detector, entryContext(detector, model.ObservationContext{}))
	require.Equal(t, entry, entryContext(model.ObservationContext{}, entry))
	require.Equal(t, entry, entryContext(detector, entry))
	detector.Origin.Image = model.ImageIdentity{Digest: detectorImage.Digest}
	entry.Origin.Image = model.ImageIdentity{Repository: entryImage.Repository}
	require.Equal(t, entry, entryContext(detector, entry))
}

func TestDetectorNetworkScopeSurvivesEntryEvidence(t *testing.T) {
	const networkID = "east-vpc"
	detection := model.Detection{
		Components: []cdx.Component{{BOMRef: "test-asset", Type: cdx.ComponentTypeFile, Name: "asset"}},
		Observations: []model.Observation{{Context: model.ObservationContext{
			Origin: model.ObservationOrigin{Kind: model.OriginNetwork, NetworkID: networkID},
			Target: model.ObservationTarget{Endpoint: "tcp://192.0.2.1:443", Service: "tls"},
		}}},
	}
	addSourceEvidence(&detection, model.Observation{Location: "filesystem:///opt/app/evidence.json"})
	builder, err := bom.NewBuilder(model.CBOM{Version: "1.7"})
	require.NoError(t, err)
	report := builder.AppendDetections(t.Context(), detection).BOM(t.Context())
	property := cdx.Property{Name: "cbom-lens:network:id", Value: networkID}
	require.NotNil(t, report.Metadata.Properties)
	require.Contains(t, *report.Metadata.Properties, property)
	require.NotNil(t, report.Services)
	require.Len(t, *report.Services, 1)
	require.Contains(t, *(*report.Services)[0].Properties, property)
	occurrences := *(*report.Components)[0].Evidence.Occurrences
	require.Len(t, occurrences, 1)
	var details model.ObservationContext
	require.NoError(t, json.Unmarshal([]byte(occurrences[0].AdditionalContext), &details))
	require.Equal(t, networkID, details.Origin.NetworkID)
}

func TestEntryContextInheritsMissingSourceTimes(t *testing.T) {
	started := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	ended := started.Add(time.Second)
	source := model.ObservationContext{ObservedAt: started, ObservedUntil: ended}
	knownStart, knownEnd := started.Add(time.Millisecond), ended.Add(-time.Millisecond)

	for _, test := range []struct {
		name                   string
		started, ended         time.Time
		wantStarted, wantEnded time.Time
	}{
		{"inherit both", time.Time{}, time.Time{}, started, ended},
		{"preserve start", knownStart, time.Time{}, knownStart, ended},
		{"preserve end", time.Time{}, knownEnd, started, knownEnd},
		{"preserve both", knownStart, knownEnd, knownStart, knownEnd},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := entryContext(model.ObservationContext{ObservedAt: test.started, ObservedUntil: test.ended}, source)
			require.Equal(t, test.wantStarted, got.ObservedAt)
			require.Equal(t, test.wantEnded, got.ObservedUntil)
		})
	}
}

func TestEntryContextInheritsOnlyCompatibleTargetContext(t *testing.T) {
	const endpoint = "tcp://192.0.2.1:443"
	source := model.ObservationContext{
		Target: model.ObservationTarget{Ref: "listener", Endpoint: endpoint, Service: "https"},
		Side:   model.ConnectionServerFacing, Protocol: "TLSv1.3",
	}
	t.Run("detector target missing", func(t *testing.T) {
		require.Equal(t, source, entryContext(model.ObservationContext{}, source))
	})
	t.Run("same reference", func(t *testing.T) {
		detector := model.ObservationContext{Target: model.ObservationTarget{Ref: "listener"}}
		require.Equal(t, source, entryContext(detector, source))
	})
	t.Run("same endpoint and explicit detector fields", func(t *testing.T) {
		detector := model.ObservationContext{
			Target: model.ObservationTarget{Endpoint: endpoint, Service: "tls"},
			Side:   model.ConnectionClientFacing, Protocol: "TLSv1.2",
		}
		want := detector
		want.Target.Ref = "listener"
		require.Equal(t, want, entryContext(detector, source))
		require.Equal(t, detector, entryContext(detector, model.ObservationContext{}))
	})
	t.Run("unspecified source target permits general context", func(t *testing.T) {
		detector := model.ObservationContext{Target: model.ObservationTarget{Ref: "listener"}}
		want := model.ObservationContext{Target: detector.Target, Side: source.Side, Protocol: source.Protocol}
		general := model.ObservationContext{Side: source.Side, Protocol: source.Protocol}
		require.Equal(t, want, entryContext(detector, general))
	})
	for _, target := range []model.ObservationTarget{
		{Ref: "different", Endpoint: endpoint},
		{Ref: "listener", Endpoint: "tcp://192.0.2.2:443"},
		{Service: "https"},
	} {
		detector := model.ObservationContext{Target: target, Protocol: "TLSv1.2"}
		require.Equal(t, detector, entryContext(detector, source))
	}
}

func TestEntryContextOnlyInheritsCompatibleOrderedTimes(t *testing.T) {
	start := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	end := start.Add(time.Minute)
	earlier, later := start.Add(-time.Second), end.Add(time.Second)
	const matching = "target"
	source := model.ObservationContext{
		Target: model.ObservationTarget{Ref: matching}, ObservedAt: start, ObservedUntil: end,
	}
	for _, test := range []struct {
		name, target           string
		started, ended         time.Time
		wantStarted, wantEnded time.Time
	}{
		{"compatible target", matching, time.Time{}, later, start, later},
		{"conflicting target", "different", earlier, time.Time{}, earlier, time.Time{}},
		{"inherited start after detector end", matching, time.Time{}, earlier, time.Time{}, earlier},
		{"inherited end before detector start", matching, later, time.Time{}, later, time.Time{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			detector := model.ObservationContext{
				Target: model.ObservationTarget{Ref: test.target}, ObservedAt: test.started, ObservedUntil: test.ended,
			}
			got := entryContext(detector, source)
			require.Equal(t, test.wantStarted, got.ObservedAt)
			require.Equal(t, test.wantEnded, got.ObservedUntil)
		})
	}
}
