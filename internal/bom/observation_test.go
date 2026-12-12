package bom

import (
	"bytes"
	"cmp"
	"encoding/json"
	"slices"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/stretchr/testify/require"
)

func TestBuilderPreservesOccurrencePositions(t *testing.T) {
	makeDetection := func(location string, occurrences ...cdx.EvidenceOccurrence) model.Detection {
		return model.Detection{
			Location: location,
			Components: []cdx.Component{{
				BOMRef: "crypto/position-example", Type: cdx.ComponentTypeCryptographicAsset, Name: "position example",
				Evidence: &cdx.Evidence{Occurrences: &occurrences},
			}},
		}
	}
	const file = "src/settings.conf"
	first := cdx.EvidenceOccurrence{Location: file, Line: new(2), Offset: new(0), Symbol: "certificate"}
	second := cdx.EvidenceOccurrence{Location: file, Line: new(5)}
	duplicate := cdx.EvidenceOccurrence{Location: file, Line: new(2), Offset: new(0), Symbol: "certificate"}
	locationOnly := cdx.EvidenceOccurrence{Location: "other/settings.conf"}
	legacyOccurrence := first
	legacyOccurrence.AdditionalContext = "sensitive input snippet"
	firstDetection := makeDetection(file, legacyOccurrence)
	secondDetection := makeDetection(file, second)
	input := []model.Detection{
		firstDetection, secondDetection, makeDetection(file, duplicate), makeDetection(locationOnly.Location), makeDetection(""),
	}

	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			builder, err := NewBuilder(model.CBOM{Version: version})
			require.NoError(t, err)
			builder.AppendDetections(t.Context(), input...)
			var document cdx.BOM
			require.NoError(t, json.Unmarshal(encodedObservationBOM(t, builder), &document))
			require.Len(t, *document.Components, 1)
			require.Equal(t, []cdx.EvidenceOccurrence{locationOnly, first, second},
				*(*document.Components)[0].Evidence.Occurrences)
			require.Equal(t, []cdx.EvidenceOccurrence{legacyOccurrence},
				*firstDetection.Components[0].Evidence.Occurrences)
		})
	}
}

func TestBuilderSortsIndexedOccurrencesOnRender(t *testing.T) {
	const file = "bundle.pem"
	const positions = 128
	asset := cdx.Component{BOMRef: "shared", Type: cdx.ComponentTypeFile, Name: "shared bundle"}
	position := func(line, offset *int) cdx.EvidenceOccurrence {
		return cdx.EvidenceOccurrence{Location: file, Line: line, Offset: offset}
	}
	detection := func(line, offset *int) model.Detection {
		return model.Detection{
			Components:   []cdx.Component{asset},
			Observations: []model.Observation{{Location: file, Line: line, Offset: offset}},
		}
	}

	want := []cdx.EvidenceOccurrence{position(nil, nil), position(new(0), nil), position(new(0), new(0))}
	detections := []model.Detection{detection(new(0), new(0)), detection(nil, nil)}
	for line := 1; line < positions; line++ {
		want = append(want, position(new(line), nil))
	}
	for line := positions - 1; line >= 0; line-- {
		detections = append(detections, detection(new(line), nil))
	}

	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			builder, err := NewBuilder(model.CBOM{Version: version})
			require.NoError(t, err)
			builder.AppendDetections(t.Context(), detections...)
			var document cdx.BOM
			require.NoError(t, json.Unmarshal(encodedObservationBOM(t, builder), &document))
			require.Equal(t, want, *(*document.Components)[0].Evidence.Occurrences)

			rendered := builder.BOM(t.Context())
			renderedOccurrences := *(*rendered.Components)[0].Evidence.Occurrences
			*renderedOccurrences[2].Line = positions
			builder.AppendDetections(t.Context(), detections...)
			require.NoError(t, json.Unmarshal(encodedObservationBOM(t, builder), &document))
			require.Equal(t, want, *(*document.Components)[0].Evidence.Occurrences)
		})
	}
}

func TestBuilderMergesDuplicateComponentEvidenceWithinDetection(t *testing.T) {
	const file = "bundle.pem"
	cert := certFromPEMFixture(t, "testdata/fixtures/ec-p256-cert.pem")
	builder, err := NewBuilder(model.CBOM{Version: "1.7"})
	require.NoError(t, err)
	detection := cdxprops.NewConverter().CertHit(t.Context(), model.CertHit{Cert: cert, Source: "PEM"})
	require.NotNil(t, detection)
	index := slices.IndexFunc(detection.Components, func(component cdx.Component) bool {
		return component.CryptoProperties.AssetType == cdx.CryptoAssetTypeCertificate
	})
	require.NotEqual(t, -1, index)
	first, repeated := detection.Components[index], detection.Components[index]
	first.Evidence = &cdx.Evidence{Occurrences: &[]cdx.EvidenceOccurrence{{Location: file, Line: new(2)}}}
	repeated.Evidence = &cdx.Evidence{Occurrences: &[]cdx.EvidenceOccurrence{{Location: file, Line: new(3)}}}
	detection.Location = "fallback.pem"
	detection.Components = []cdx.Component{first, repeated}
	detection.Observations = []model.Observation{
		{AssetRef: first.BOMRef, Location: file, Line: new(4)},
		{AssetRef: first.BOMRef, Location: file, Line: new(5)},
		{Location: file, Line: new(6)},
		{AssetRef: "unknown", Location: file, Line: new(7)},
	}
	builder.AppendDetections(t.Context(), *detection)
	document := builder.BOM(t.Context())
	require.Len(t, *document.Components, 1)
	require.Equal(t, []cdx.EvidenceOccurrence{
		{Location: file, Line: new(2)}, {Location: file, Line: new(3)},
		{Location: file, Line: new(4)}, {Location: file, Line: new(5)}, {Location: file, Line: new(6)},
	}, *(*document.Components)[0].Evidence.Occurrences)

	fallback, err := NewBuilder(model.CBOM{Version: "1.7"})
	require.NoError(t, err)
	detection.Observations = nil
	detection.Location = file
	detection.Components[1].Evidence = nil
	fallback.AppendDetections(t.Context(), *detection)
	require.Equal(t, []cdx.EvidenceOccurrence{{Location: file}, {Location: file, Line: new(2)}},
		*(*fallback.BOM(t.Context()).Components)[0].Evidence.Occurrences)
}

func TestBuilderSharesCertificateAcrossStoredAndListenerObservations(t *testing.T) {
	const fingerprint = "51d8b8bddad33e1ea775b73e7461514b3b33cf215340481b919f03847bfe4994"
	const front = "tcp://192.0.2.10:443"
	const back = "tcp://192.0.2.11:8443"
	const unrelated = "unrelated component"
	cert := certFromPEMFixture(t, "testdata/fixtures/ec-p256-cert.pem")
	exported := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	at := exported.Add(-time.Hour)
	until := at.Add(time.Minute)

	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			detection := cdxprops.NewConverter().CertHit(t.Context(), model.CertHit{Cert: cert, Source: "PEM"})
			require.NotNil(t, detection)
			certIndex := slices.IndexFunc(detection.Components, func(component cdx.Component) bool {
				return component.CryptoProperties.AssetType == cdx.CryptoAssetTypeCertificate
			})
			require.NotEqual(t, -1, certIndex)
			ref := detection.Components[certIndex].BOMRef
			detection.Location = "unscoped fallback"
			detection.Components = append(detection.Components, cdx.Component{
				BOMRef: "unrelated", Name: unrelated, Type: cdx.ComponentTypeFile,
			})
			detection.Observations = []model.Observation{
				{
					AssetRef: ref, Location: "etc/tls/leaf.pem", Line: new(2),
					Context: model.ObservationContext{
						Origin: model.ObservationOrigin{Kind: model.OriginFile, Scope: "host:node"},
						Method: "file-parse", Detector: "pem", Role: model.EvidenceStoredArtifact,
					},
				},
				{
					AssetRef: ref, Location: "app/leaf.der",
					Context: model.ObservationContext{
						Origin: model.ObservationOrigin{Kind: model.OriginImage, Scope: "registry.example/app:latest"},
						Method: "artifact-parse", Detector: "der", Role: model.EvidenceStoredArtifact,
					},
				},
				{
					AssetRef: ref,
					Context: model.ObservationContext{
						Origin: model.ObservationOrigin{Kind: model.OriginNetwork, Scope: "test-network"},
						Target: model.ObservationTarget{Ref: "frontend", Endpoint: front, Service: "tls"},
						Method: "tls-probe", Detector: "native-tls", Role: model.EvidenceSuccessfulProbe,
						Side: model.ConnectionClientFacing, ObservedAt: at,
					},
				},
				{
					AssetRef: ref,
					Context: model.ObservationContext{
						Origin: model.ObservationOrigin{Kind: model.OriginNetwork, Scope: "test-network"},
						Target: model.ObservationTarget{Ref: "backend", Endpoint: back, Service: "tls"},
						Method: "traffic-inspection", Role: model.EvidenceObservedTraffic,
						Side: model.ConnectionServerFacing, ObservedAt: at, ObservedUntil: until,
					},
				},
			}

			builder, err := NewBuilder(model.CBOM{Version: version})
			require.NoError(t, err)
			builder.WithClock(func() time.Time { return exported }).
				WithSerial(func() string { return "urn:uuid:11111111-1111-1111-1111-111111111111" })
			builder.AppendDetections(t.Context(), *detection)
			first := encodedObservationBOM(t, builder)
			reverse := *detection
			reverse.Observations = slices.Clone(detection.Observations)
			slices.Reverse(reverse.Observations)
			reverse.Observations[1].Context.ObservedAt = at.In(time.FixedZone("one-hour-east", 3600))
			builder.AppendDetections(t.Context(), reverse)
			raw := encodedObservationBOM(t, builder)
			require.Equal(t, first, raw)

			var document cdx.BOM
			require.NoError(t, json.Unmarshal(raw, &document))
			require.Equal(t, exported.Format(time.RFC3339), document.Metadata.Timestamp)
			occurrences := mixedCertificateOccurrences(t, document, fingerprint, unrelated, detection.Location)
			serviceRefs := mixedListenerRefs(t, document, front, back)
			assertMixedOccurrenceContexts(t, occurrences, detection.Observations, serviceRefs)
		})
	}
}

func mixedCertificateOccurrences(t *testing.T, document cdx.BOM, fingerprint, unrelated, fallback string) []cdx.EvidenceOccurrence {
	t.Helper()
	var certificates []cdx.Component
	for _, component := range *document.Components {
		if component.Name == unrelated {
			require.Equal(t, []cdx.EvidenceOccurrence{{Location: fallback}}, *component.Evidence.Occurrences)
		}
		if component.CryptoProperties != nil && component.CryptoProperties.AssetType == cdx.CryptoAssetTypeCertificate {
			certificates = append(certificates, component)
		}
	}
	require.Len(t, certificates, 1)
	require.Contains(t, *certificates[0].Hashes, cdx.Hash{Algorithm: cdx.HashAlgoSHA256, Value: fingerprint})
	occurrences := *certificates[0].Evidence.Occurrences
	require.Len(t, occurrences, 4)

	return occurrences
}

func mixedListenerRefs(t *testing.T, document cdx.BOM, front, back string) map[string]string {
	t.Helper()
	require.NotNil(t, document.Services)
	require.Len(t, *document.Services, 2)
	serviceRefs := make(map[string]string)
	for _, service := range *document.Services {
		require.Equal(t, "tls", service.Name)
		require.Len(t, *service.Endpoints, 1)
		serviceRefs[(*service.Endpoints)[0]] = service.BOMRef
	}
	require.NotEmpty(t, serviceRefs[front])
	require.NotEmpty(t, serviceRefs[back])
	require.NotEqual(t, serviceRefs[front], serviceRefs[back])
	return serviceRefs
}

func assertMixedOccurrenceContexts(t *testing.T, occurrences []cdx.EvidenceOccurrence, observations []model.Observation, serviceRefs map[string]string) {
	t.Helper()
	expected := make(map[string]model.Observation)
	for _, observation := range observations {
		expected[cmp.Or(observation.Location, observation.Context.Target.Endpoint)] = observation
	}
	for _, occurrence := range occurrences {
		observation, known := expected[occurrence.Location]
		require.True(t, known, occurrence.Location)
		require.Equal(t, observation.Line, occurrence.Line)
		require.Nil(t, occurrence.Offset)
		var details struct {
			model.ObservationContext
			ServiceRef string `json:"serviceRef,omitempty"`
		}
		require.NoError(t, json.Unmarshal([]byte(occurrence.AdditionalContext), &details))
		require.Equal(t, observation.Context, details.ObservationContext)
		require.Equal(t, serviceRefs[observation.Context.Target.Endpoint], details.ServiceRef)
		delete(expected, occurrence.Location)
	}
	require.Empty(t, expected)
}

func TestBuilderDistinguishesClaimsAtOneLocation(t *testing.T) {
	const location = "etc/leaf.pem"
	base := model.Observation{
		Location: location,
		Context: model.ObservationContext{
			Origin: model.ObservationOrigin{Kind: model.OriginImage, Scope: "first.example/app:latest"},
			Role:   model.EvidenceConfiguration,
		},
	}
	otherOrigin, otherRole := base, base
	otherOrigin.Context.Origin.Scope = "second.example/app:latest"
	otherRole.Context.Role = model.EvidenceAdvertisedOption
	detection := model.Detection{
		Components: []cdx.Component{{
			BOMRef: "same-ref", Type: cdx.ComponentTypeFile, Name: "certificate file",
		}},
		Observations: []model.Observation{base, otherOrigin, otherRole, base},
	}
	builder, err := NewBuilder(model.CBOM{Version: "1.7"})
	require.NoError(t, err)
	builder.AppendDetections(t.Context(), detection)
	var document cdx.BOM
	require.NoError(t, json.Unmarshal(encodedObservationBOM(t, builder), &document))
	require.Nil(t, document.Services)
	occurrences := *(*document.Components)[0].Evidence.Occurrences
	require.Len(t, occurrences, 3)
	var contexts []model.ObservationContext
	for _, occurrence := range occurrences {
		require.Equal(t, location, occurrence.Location)
		var details model.ObservationContext
		require.NoError(t, json.Unmarshal([]byte(occurrence.AdditionalContext), &details))
		contexts = append(contexts, details)
	}
	require.ElementsMatch(t, []model.ObservationContext{base.Context, otherOrigin.Context, otherRole.Context}, contexts)
}

func TestBuilderDistinguishesListenersInDifferentScopes(t *testing.T) {
	target := model.ObservationTarget{Ref: "listener", Endpoint: "tcp://10.0.0.10:443", Service: "tls"}
	first := model.Observation{Context: model.ObservationContext{
		Origin: model.ObservationOrigin{Kind: model.OriginNetwork, Scope: "site-a"},
		Target: target,
		Role:   model.EvidenceSuccessfulProbe,
	}}
	second := first
	second.Context.Origin.Scope = "site-b"
	detection := model.Detection{
		Components: []cdx.Component{{
			BOMRef: "scoped-certificate", Type: cdx.ComponentTypeCryptographicAsset, Name: "certificate",
			CryptoProperties: &cdx.CryptoProperties{
				AssetType:             cdx.CryptoAssetTypeCertificate,
				CertificateProperties: &cdx.CertificateProperties{CertificateFormat: "X.509"},
			},
		}},
		Observations: []model.Observation{first, second},
	}
	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			builder, err := NewBuilder(model.CBOM{Version: version})
			require.NoError(t, err)
			builder.WithClock(func() time.Time { return time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC) }).
				WithSerial(func() string { return "urn:uuid:11111111-1111-1111-1111-111111111111" })
			builder.AppendDetections(t.Context(), detection)
			encoded := encodedObservationBOM(t, builder)
			reverse := detection
			reverse.Observations = []model.Observation{second, first}
			reverseBuilder, err := NewBuilder(model.CBOM{Version: version})
			require.NoError(t, err)
			reverseBuilder.WithClock(builder.clock).WithSerial(builder.serial).
				AppendDetections(t.Context(), reverse, detection)
			require.Equal(t, encoded, encodedObservationBOM(t, reverseBuilder))

			var document cdx.BOM
			require.NoError(t, json.Unmarshal(encoded, &document))
			require.NotNil(t, document.Services)
			require.Len(t, *document.Services, 2)
			var serviceRefs []string
			for _, service := range *document.Services {
				require.Equal(t, []string{target.Endpoint}, *service.Endpoints)
				serviceRefs = append(serviceRefs, service.BOMRef)
			}
			require.Len(t, *document.Components, 1)
			occurrences := *(*document.Components)[0].Evidence.Occurrences
			require.Len(t, occurrences, 2)
			refsByScope := make(map[string]string)
			for _, occurrence := range occurrences {
				var details observationContext
				require.NoError(t, json.Unmarshal([]byte(occurrence.AdditionalContext), &details))
				require.Equal(t, target, details.Target)
				refsByScope[details.Origin.Scope] = details.ServiceRef
			}
			require.Contains(t, refsByScope, first.Context.Origin.Scope)
			require.Contains(t, refsByScope, second.Context.Origin.Scope)
			firstRef, secondRef := refsByScope[first.Context.Origin.Scope], refsByScope[second.Context.Origin.Scope]
			require.NotEmpty(t, firstRef)
			require.NotEmpty(t, secondRef)
			require.NotEqual(t, firstRef, secondRef)
			require.ElementsMatch(t, serviceRefs, []string{firstRef, secondRef})
		})
	}
}

func TestBuilderSanitizesTypedListenerURIs(t *testing.T) {
	const endpoint = "tcp://192.0.2.10:443/known%2Fpath"
	const location = "tcp://192.0.2.10:443/explicit"
	const fallback = "tcp://192.0.2.10:443/fallback"
	const ordinaryFile = "etc/keys?current#fragment.pem"
	tests := []struct {
		name, endpoint, location, fallback       string
		wantEndpoint, wantLocation, wantFallback string
	}{
		{
			name:         "endpoint and explicit location",
			endpoint:     "tcp://fixture-user:fixture-password@192.0.2.10:443/known%2Fpath?token=fixture-query#fixture-fragment",
			location:     "tcp://fixture-user:fixture-password@192.0.2.10:443/explicit?token=fixture-query#fixture-fragment",
			wantEndpoint: endpoint, wantLocation: location,
		},
		{
			name:         "endpoint supplies location",
			endpoint:     "tcp://fixture-user:fixture-password@192.0.2.10:443/known%2Fpath?token=fixture-query#fixture-fragment",
			wantEndpoint: endpoint, wantLocation: endpoint,
		},
		{
			name:         "invalid listener URI uses detection fallback",
			endpoint:     "tcp://fixture-user:fixture-password@[bad?token=fixture-query#fixture-fragment",
			location:     "tcp://fixture-user:fixture-password@[bad?token=fixture-query#fixture-fragment",
			fallback:     "tcp://fixture-user:fixture-password@192.0.2.10:443/fallback?token=fixture-query#fixture-fragment",
			wantLocation: fallback, wantFallback: fallback,
		},
		{
			name:     "file punctuation",
			location: ordinaryFile, wantLocation: ordinaryFile,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			builder, err := NewBuilder(model.CBOM{Version: "1.7"})
			require.NoError(t, err)
			detection := model.Detection{
				Location: tt.fallback,
				Components: []cdx.Component{
					{BOMRef: "typed", Name: "typed", Type: cdx.ComponentTypeFile},
					{BOMRef: "legacy", Name: "legacy", Type: cdx.ComponentTypeFile},
				},
				Observations: []model.Observation{{
					AssetRef: "typed", Location: tt.location,
					Context: model.ObservationContext{Target: model.ObservationTarget{Endpoint: tt.endpoint, Service: "tls"}},
				}},
			}
			builder.AppendDetections(t.Context(), detection)
			raw := encodedObservationBOM(t, builder)
			for _, secret := range []string{"fixture-user", "fixture-password", "fixture-query", "fixture-fragment"} {
				require.NotContains(t, string(raw), secret)
			}
			assertSanitizedListener(t, raw, tt.wantEndpoint, tt.wantLocation, tt.wantFallback)
		})
	}
}

func TestBuilderSanitizesLegacyOccurrenceAndFallbackURIs(t *testing.T) {
	const artifact = "https://example.invalid/keys/client.pem"
	const rawArtifact = "https://fixture-user:fixture-password@example.invalid/keys/client.pem?token=fixture-query#fixture-fragment"
	const malformed = "https://fixture-user:fixture-password@[bad?token=fixture-query#fixture-fragment"
	const localURI = "file:///C:/Data/client.pem"
	const driveRelative = `C:keys\client.pem`
	const relative = "etc/keys?current#fragment.pem"

	detections := []model.Detection{
		{
			Components: []cdx.Component{{
				BOMRef: "mixed", Name: "mixed", Type: cdx.ComponentTypeFile,
				Evidence: &cdx.Evidence{Occurrences: &[]cdx.EvidenceOccurrence{
					{Location: rawArtifact, Line: new(2), Offset: new(0), Symbol: "certificate"},
					{Location: malformed, Line: new(7)},
					{Location: localURI + "?fixture-query#fixture-fragment", Line: new(3)},
					{Location: driveRelative, Offset: new(3)},
					{Location: relative, Line: new(8)},
				}},
			}},
			Observations: []model.Observation{{Location: "typed.pem", Line: new(1)}},
		},
		{
			Location:   rawArtifact,
			Components: []cdx.Component{{BOMRef: "fallback", Name: "fallback", Type: cdx.ComponentTypeFile}},
		},
		{
			Location:   malformed,
			Components: []cdx.Component{{BOMRef: "discarded", Name: "discarded", Type: cdx.ComponentTypeFile}},
		},
	}
	want := map[string][]cdx.EvidenceOccurrence{
		"mixed": {
			{Location: artifact, Line: new(2), Offset: new(0), Symbol: "certificate"},
			{Location: localURI, Line: new(3)},
			{Location: driveRelative, Offset: new(3)},
			{Location: relative, Line: new(8)},
			{Location: "typed.pem", Line: new(1)},
		},
		"fallback": {{Location: artifact}},
	}
	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			builder, err := NewBuilder(model.CBOM{Version: version})
			require.NoError(t, err)
			builder.AppendDetections(t.Context(), detections...)
			raw := encodedObservationBOM(t, builder)
			for _, secret := range []string{"fixture-user", "fixture-password", "fixture-query", "fixture-fragment"} {
				require.NotContains(t, string(raw), secret)
			}
			var document cdx.BOM
			require.NoError(t, json.Unmarshal(raw, &document))
			require.Len(t, *document.Components, len(detections))
			for _, component := range *document.Components {
				expected := want[component.Name]
				if expected == nil {
					require.Nil(t, component.Evidence)
					continue
				}
				require.ElementsMatch(t, expected, *component.Evidence.Occurrences)
			}
		})
	}
}

func assertSanitizedListener(t *testing.T, raw []byte, endpoint, location, fallback string) {
	t.Helper()
	var document cdx.BOM
	require.NoError(t, json.Unmarshal(raw, &document))
	for _, component := range *document.Components {
		if component.Name == "legacy" {
			if fallback == "" {
				require.Nil(t, component.Evidence)
			} else {
				require.Equal(t, []cdx.EvidenceOccurrence{{Location: fallback}}, *component.Evidence.Occurrences)
			}
			continue
		}
		require.Len(t, *component.Evidence.Occurrences, 1)
		occurrence := (*component.Evidence.Occurrences)[0]
		require.Equal(t, location, occurrence.Location)
		var details observationContext
		require.NoError(t, json.Unmarshal([]byte(occurrence.AdditionalContext), &details))
		require.Equal(t, endpoint, details.Target.Endpoint)
		if endpoint == "" {
			require.Empty(t, details.ServiceRef)
			require.Nil(t, document.Services)
		} else {
			require.Len(t, *document.Services, 1)
			service := (*document.Services)[0]
			require.Equal(t, []string{endpoint}, *service.Endpoints)
			require.Equal(t, service.BOMRef, details.ServiceRef)
		}
	}
}

func TestBuilderKeepsConflictingServiceNamesOnOccurrences(t *testing.T) {
	const endpoint = "tcp://192.0.2.10:443/known%2Fpath"
	first := model.Observation{Context: model.ObservationContext{
		Target: model.ObservationTarget{Ref: "listener", Endpoint: endpoint + "?token=first#transient", Service: "tls"},
	}}
	second := first
	second.Context.Target.Endpoint = endpoint + "?token=second"
	second.Context.Target.Service = "https"
	detection := model.Detection{
		Components:   []cdx.Component{{BOMRef: "asset", Type: cdx.ComponentTypeFile, Name: "asset"}},
		Observations: []model.Observation{first, second},
	}
	builder, err := NewBuilder(model.CBOM{Version: "1.7"})
	require.NoError(t, err)
	builder.WithClock(func() time.Time { return time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC) }).
		WithSerial(func() string { return "urn:uuid:11111111-1111-1111-1111-111111111111" })
	builder.AppendDetections(t.Context(), detection)
	raw := encodedObservationBOM(t, builder)
	reverse := detection
	reverse.Observations = []model.Observation{second, first}
	reverseBuilder, err := NewBuilder(model.CBOM{Version: "1.7"})
	require.NoError(t, err)
	reverseBuilder.WithClock(builder.clock).WithSerial(builder.serial).AppendDetections(t.Context(), reverse, detection)
	require.Equal(t, raw, encodedObservationBOM(t, reverseBuilder))

	var document cdx.BOM
	require.NoError(t, json.Unmarshal(raw, &document))
	require.Len(t, *document.Services, 1)
	service := (*document.Services)[0]
	require.Equal(t, endpoint, service.Name)
	require.Equal(t, []string{endpoint}, *service.Endpoints)
	occurrences := *(*document.Components)[0].Evidence.Occurrences
	require.Len(t, occurrences, 2)
	var names []string
	for _, occurrence := range occurrences {
		require.Equal(t, endpoint, occurrence.Location)
		var details observationContext
		require.NoError(t, json.Unmarshal([]byte(occurrence.AdditionalContext), &details))
		require.Equal(t, endpoint, details.Target.Endpoint)
		require.Equal(t, service.BOMRef, details.ServiceRef)
		names = append(names, details.Target.Service)
	}
	require.ElementsMatch(t, []string{"https", "tls"}, names)
}

func encodedObservationBOM(t *testing.T, builder *Builder) []byte {
	t.Helper()
	var output bytes.Buffer
	require.NoError(t, builder.AsJSON(t.Context(), &output))
	return output.Bytes()
}
