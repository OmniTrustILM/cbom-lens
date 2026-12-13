package bom

import (
	"encoding/json"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/stretchr/testify/require"
)

func TestSameLocationOnDifferentSourcesRemainsDistinct(t *testing.T) {
	const file = "filesystem:///opt/app/cert.pem"
	const registry = "registry://HKLM:64/SOFTWARE/App/cert"
	const image = "container://image/registry.example/team/app:1.0/etc/app/cert.pem"
	detection := model.Detection{
		Components: []cdx.Component{{BOMRef: "asset", Type: cdx.ComponentTypeFile, Name: "test asset"}},
	}
	sources := map[string][]string{
		file:     {"server-a", "server-b"},
		registry: {"workstation-a", "workstation-b"},
		image:    {"docker prod", "docker staging"},
	}
	for location, origins := range sources {
		for _, source := range origins {
			obs := model.Observation{Location: location, Context: model.ObservationContext{Origin: model.ObservationOrigin{Source: source}}}
			detection.Observations = append(detection.Observations, obs, obs)
		}
	}
	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			builder, err := NewBuilder(model.CBOM{Version: version})
			require.NoError(t, err)
			builder.AppendDetections(t.Context(), detection)
			var document cdx.BOM
			require.NoError(t, json.Unmarshal(encodedObservationBOM(t, builder), &document))
			require.Len(t, *document.Components, 1)
			occurrences := *(*document.Components)[0].Evidence.Occurrences
			require.Len(t, occurrences, 6)
			got := make(map[string][]string)
			for _, occurrence := range occurrences {
				var context model.ObservationContext
				require.NoError(t, json.Unmarshal([]byte(occurrence.AdditionalContext), &context))
				got[occurrence.Location] = append(got[occurrence.Location], context.Origin.Source)
			}
			require.Equal(t, sources, got)
		})
	}
}
