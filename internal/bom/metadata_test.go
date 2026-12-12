package bom

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/stretchr/testify/require"
)

func TestMixedScanSubjectMetadata(t *testing.T) {
	const generatorVersion = "v9.8.7"
	const serialNumber = "urn:uuid:11111111-1111-1111-1111-111111111111"
	timestamp := time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)

	for _, spec := range []cdx.SpecVersion{cdx.SpecVersion1_6, cdx.SpecVersion1_7} {
		t.Run(spec.String(), func(t *testing.T) {
			detections := fixtureDetections(t)
			generate := func(subject *model.BOMSubject) (cdx.BOM, map[string]json.RawMessage) {
				t.Helper()
				builder, err := NewBuilder(model.CBOM{Version: spec.String(), Subject: subject})
				require.NoError(t, err)
				builder.WithGeneratorVersion(generatorVersion).
					WithClock(func() time.Time { return timestamp }).
					WithSerial(func() string { return serialNumber }).
					AppendDetections(t.Context(), detections...)

				var output bytes.Buffer
				require.NoError(t, builder.AsJSON(t.Context(), &output))
				var document cdx.BOM
				require.NoError(t, json.Unmarshal(output.Bytes(), &document))
				var wire struct {
					Metadata map[string]json.RawMessage `json:"metadata"`
				}
				require.NoError(t, json.Unmarshal(output.Bytes(), &wire))
				return document, wire.Metadata
			}

			withoutSubject, metadata := generate(nil)
			require.NotContains(t, metadata, "component")
			require.Equal(t, spec, withoutSubject.SpecVersion)
			require.Equal(t, serialNumber, withoutSubject.SerialNumber)
			require.Equal(t, 1, withoutSubject.Version)
			require.NotEmpty(t, withoutSubject.Dependencies)
			assertNoDanglingRefs(t, &withoutSubject)
			require.NotNil(t, withoutSubject.Metadata.Tools)
			require.NotNil(t, withoutSubject.Metadata.Tools.Components)
			require.Len(t, *withoutSubject.Metadata.Tools.Components, 1)
			tool := (*withoutSubject.Metadata.Tools.Components)[0]
			require.Equal(t, "CBOM-Lens", tool.Name)
			require.Equal(t, cdx.ComponentTypeApplication, tool.Type)
			require.Equal(t, generatorVersion, tool.Version)

			withSubject, _ := generate(&model.BOMSubject{Type: "application", Name: "inventory", Version: "2.4.0"})
			withoutSubject.Metadata.Component = &cdx.Component{
				Type: cdx.ComponentTypeApplication, Name: "inventory", Version: "2.4.0",
			}
			require.Equal(t, withoutSubject, withSubject)
		})
	}
}
