package bom

import (
	"encoding/json"
	"slices"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/stretchr/testify/require"
)

func TestMetadataSummarizesPublishedSourceObservations(t *testing.T) {
	const endpoint = "tcp://10.0.0.10:443"
	observations := []model.Observation{
		{Location: endpoint, Context: model.ObservationContext{
			Origin: model.ObservationOrigin{Kind: model.OriginNetwork, NetworkID: "east-vpc"},
			Target: model.ObservationTarget{Endpoint: endpoint, Service: "tls"},
		}},
		{Location: "filesystem:///opt/app/cert.pem", Context: model.ObservationContext{
			Origin: model.ObservationOrigin{Kind: model.OriginFile, Source: "worker-a"},
		}},
		{Location: "image://engine/app/cert.pem", Context: model.ObservationContext{
			Origin: model.ObservationOrigin{Kind: model.OriginImage, Source: "engine://192.0.2.1:2376"},
		}},
	}
	detection := model.Detection{
		Components: []cdx.Component{{BOMRef: "bundle", Type: cdx.ComponentTypeFile, Name: "bundle.pem"}},
	}
	want := []cdx.Property{
		{Name: "cbom-lens:network:id", Value: "east-vpc"},
		{Name: "cbom-lens:network:id", Value: "west-vpc"},
		{Name: "cbom-lens:source:id", Value: "worker-a"},
		{Name: "cbom-lens:source:id", Value: "worker-b"},
	}

	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			for _, reversed := range []bool{false, true} {
				builder, err := NewBuilder(model.CBOM{Version: version, SourceID: "worker-b"})
				require.NoError(t, err)
				builder.WithSourceMetadata("worker-a", "west-vpc").
					WithSourceMetadata("worker-b", "bad network")
				detection.Observations = slices.Clone(observations)
				if reversed {
					slices.Reverse(detection.Observations)
				}
				builder.AppendDetections(t.Context(), detection, detection)
				var document cdx.BOM
				require.NoError(t, json.Unmarshal(encodedObservationBOM(t, builder), &document))
				require.Equal(t, &want, document.Metadata.Properties)
				require.Nil(t, document.Metadata.Component)
				require.NotNil(t, document.Metadata.Tools)
				require.Len(t, *document.Services, 1)
				occurrences := *(*document.Components)[0].Evidence.Occurrences
				require.Len(t, occurrences, 3)
				listener := slices.IndexFunc(occurrences, func(occurrence cdx.EvidenceOccurrence) bool {
					return occurrence.Location == endpoint
				})
				require.NotEqual(t, -1, listener)
				var context observationContext
				require.NoError(t, json.Unmarshal([]byte(occurrences[listener].AdditionalContext), &context))
				require.Equal(t, want[0].Value, context.Origin.NetworkID)
				require.Equal(t, (*document.Services)[0].BOMRef, context.ServiceRef)
				require.Equal(t, &[]cdx.Property{want[0]}, (*document.Services)[0].Properties)
			}
		})
	}
}
