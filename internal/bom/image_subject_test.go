package bom

import (
	"encoding/json"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/stretchr/testify/require"
)

func TestImageSubjectOutput(t *testing.T) {
	const image = "registry.example/team/app:1.0"
	identity := model.ImageIdentity{
		Repository: "registry.example/team/app",
		Digest:     "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}
	declared := &model.BOMSubject{Type: "application", Name: "payments", Version: "1.0"}
	singleImage := model.ContainersConfig{{Images: []string{image}}}
	tests := []struct {
		name          string
		engines       model.ContainersConfig
		extraSource   string
		declared      *model.BOMSubject
		resolved      bool
		wantSubject   *model.BOMSubject
		wantInventory int
	}{
		{
			name: "explicit image without crypto findings", engines: singleImage, resolved: true,
			wantSubject: &model.BOMSubject{Type: "container", Name: identity.Repository, Version: identity.Digest},
		},
		{
			name: "declared subject takes precedence", engines: singleImage, resolved: true,
			declared: declared, wantSubject: declared, wantInventory: 1,
		},
		{
			name: "filesystem enabled without findings", engines: singleImage, extraSource: "filesystem",
			resolved: true, wantInventory: 1,
		},
		{
			name: "network enabled without findings", engines: singleImage, extraSource: "ports",
			resolved: true, wantInventory: 1,
		},
		{
			name: "registry enabled without findings", engines: singleImage, extraSource: "registry",
			resolved: true, wantInventory: 1,
		},
		{
			name: "only one of two configured images resolves", resolved: true, wantInventory: 1,
			engines: model.ContainersConfig{{Images: []string{image, "registry.example/team/other:1.0"}}},
		},
		{
			name: "only one of two configured engines resolves", resolved: true, wantInventory: 1,
			engines: model.ContainersConfig{{Name: "first", Images: []string{image}}, {Name: "second", Images: []string{image}}},
		},
		{name: "daemon enumeration finds one image", engines: model.ContainersConfig{{}}, resolved: true, wantInventory: 1},
		{name: "explicit image has no verified identity", engines: singleImage},
	}
	for _, spec := range []cdx.SpecVersion{cdx.SpecVersion1_6, cdx.SpecVersion1_7} {
		t.Run(spec.String(), func(t *testing.T) {
			for _, tc := range tests {
				t.Run(tc.name, func(t *testing.T) {
					config := model.Scan{
						Filesystem: model.Filesystem{Enabled: tc.extraSource == "filesystem"},
						Ports:      model.Ports{Enabled: tc.extraSource == "ports"},
						Registry:   model.Registry{Enabled: tc.extraSource == "registry"},
						Containers: model.Containers{Enabled: true, Config: tc.engines},
						CBOM:       model.CBOM{Version: spec.String(), Subject: tc.declared},
					}
					var resolutions []model.Detection
					if tc.resolved {
						resolution := model.Detection{Image: identity}
						resolutions = []model.Detection{resolution, resolution}
					}
					document := renderImageSubjectFixture(t, config, resolutions)
					require.Equal(t, spec, document.SpecVersion)
					requireImageSubjectOutput(t, document, tc.wantSubject, identity, tc.wantInventory)
				})
			}
		})
	}
}

func TestImageOccurrenceBeforeResolution(t *testing.T) {
	const scope = "registry.example/team/app:1.0"
	identity := model.ImageIdentity{
		Repository: "registry.example/team/app",
		Digest:     "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}
	finding := model.Detection{
		Components: []cdx.Component{{BOMRef: "config", Type: cdx.ComponentTypeFile, Name: "config"}},
		Observations: []model.Observation{{
			Location: "container://engine/" + scope + "/config.pem",
			Context: model.ObservationContext{Origin: model.ObservationOrigin{
				Kind: model.OriginImage, Scope: scope, Digest: identity.Digest, Image: identity,
			}},
		}},
	}
	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			builder, err := NewBuilder(model.CBOM{Version: version})
			require.NoError(t, err)
			builder.WithImageSubject(true)

			builder.AppendDetections(t.Context(), finding)
			firstRef := requireImageOccurrenceLink(t, builder, identity)

			builder.AppendDetections(t.Context(), model.Detection{Image: identity}, finding)
			require.Equal(t, firstRef, requireImageOccurrenceLink(t, builder, identity))
		})
	}
}

func requireImageOccurrenceLink(t *testing.T, builder *Builder, identity model.ImageIdentity) string {
	t.Helper()
	var document cdx.BOM
	require.NoError(t, json.Unmarshal(encodedObservationBOM(t, builder), &document))
	require.NotNil(t, document.Metadata)
	require.NotNil(t, document.Metadata.Component)
	require.Equal(t, identity.Repository, document.Metadata.Component.Name)
	require.Equal(t, identity.Digest, document.Metadata.Component.Version)
	require.NotEmpty(t, document.Metadata.Component.BOMRef)
	require.NotNil(t, document.Components)
	require.Len(t, *document.Components, 1)
	evidence := (*document.Components)[0].Evidence
	require.NotNil(t, evidence)
	require.NotNil(t, evidence.Occurrences)
	require.Len(t, *evidence.Occurrences, 1)
	var details observationContext
	require.NoError(t, json.Unmarshal([]byte((*evidence.Occurrences)[0].AdditionalContext), &details))
	require.Equal(t, document.Metadata.Component.BOMRef, details.ComponentRef)
	return details.ComponentRef
}

func renderImageSubjectFixture(t *testing.T, config model.Scan, resolutions []model.Detection) cdx.BOM {
	t.Helper()
	builder, err := NewBuilder(config.CBOM)
	require.NoError(t, err)
	builder.WithImageSubject(config.CanInferImageSubject())
	builder.AppendDetections(t.Context(), resolutions...)
	var document cdx.BOM
	require.NoError(t, json.Unmarshal(encodedObservationBOM(t, builder), &document))
	return document
}

func requireImageSubjectOutput(t *testing.T, document cdx.BOM, subject *model.BOMSubject, identity model.ImageIdentity, wantInventory int) {
	t.Helper()
	require.NotNil(t, document.Metadata)
	if subject == nil {
		require.Nil(t, document.Metadata.Component)
	} else {
		require.NotNil(t, document.Metadata.Component)
		require.Equal(t, cdx.ComponentType(subject.Type), document.Metadata.Component.Type)
		require.Equal(t, subject.Name, document.Metadata.Component.Name)
		require.Equal(t, subject.Version, document.Metadata.Component.Version)
		if subject.Type == "container" {
			require.NotEmpty(t, document.Metadata.Component.BOMRef)
		}
	}
	require.NotNil(t, document.Components)
	require.Len(t, *document.Components, wantInventory)
	for _, component := range *document.Components {
		require.Equal(t, cdx.ComponentTypeContainer, component.Type)
		require.NotEmpty(t, component.BOMRef)
		require.Equal(t, identity.Repository, component.Name)
		require.Equal(t, identity.Digest, component.Version)
	}
}
