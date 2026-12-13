package bom

import (
	"context"
	"fmt"
	"slices"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model/cbom"
)

// Emitter renders the version-neutral BOMModel into a cdx.BOM for one spec version.
type Emitter interface {
	SpecVersion() cdx.SpecVersion
	Emit(ctx context.Context, m cbom.BOMModel) cdx.BOM
}

// emitterFor returns the Emitter for a supported spec version.
func emitterFor(v cdx.SpecVersion) (Emitter, error) {
	switch v {
	case cdx.SpecVersion1_6:
		return emit16{}, nil
	case cdx.SpecVersion1_7:
		return emit17{}, nil
	default:
		return nil, fmt.Errorf("no emitter for spec version %s", v)
	}
}

func emitMetadata(m cbom.BOMModel) *cdx.Metadata {
	version := m.GeneratorVersion
	if version == "" {
		version = "dev"
	}

	metadata := &cdx.Metadata{
		Timestamp:  m.Timestamp,
		Lifecycles: &[]cdx.Lifecycle{{Phase: cdx.LifecyclePhaseOperations}},
		Tools: &cdx.ToolsChoice{
			Components: &[]cdx.Component{{
				Type:    cdx.ComponentTypeApplication,
				Name:    "CBOM-Lens",
				Version: version,
				Manufacturer: &cdx.OrganizationalEntity{
					Name:    "OmniTrust",
					Address: &cdx.PostalAddress{},
					URL:     &[]string{"https://www.omnitrust.com"},
				},
			}},
		},
	}
	if m.Subject != nil {
		metadata.Component = new(*m.Subject)
	}
	properties := m.StatsProps
	if len(m.SourceProps) != 0 {
		properties = append(slices.Clone(properties), m.SourceProps...)
	}
	if properties != nil {
		metadata.Properties = &properties
	}
	return metadata
}
