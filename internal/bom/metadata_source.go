package bom

import (
	"cmp"
	"maps"
	"slices"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

const (
	networkIDProperty = "cbom-lens:network:id"
	sourceIDProperty  = "cbom-lens:source:id"
)

// WithSourceMetadata records known public identifiers even if the scan finds no assets.
func (b *Builder) WithSourceMetadata(sourceID, networkID model.SourceID) *Builder {
	b.addSourceProperty(sourceIDProperty, sourceID)
	b.addSourceProperty(networkIDProperty, networkID)
	return b
}

// WithExternalObservationMetadata attaches supplied source and coverage claims
// separately from native scanner coverage and source identifiers.
func (b *Builder) WithExternalObservationMetadata(properties ...cdx.Property) *Builder {
	if b.sourceMetadata == nil {
		b.sourceMetadata = make(map[cdx.Property]struct{})
	}
	for _, property := range properties {
		b.sourceMetadata[property] = struct{}{}
	}
	return b
}

func (b *Builder) addSourceProperty(name string, id model.SourceID) {
	if !id.Valid() {
		return
	}
	if b.sourceMetadata == nil {
		b.sourceMetadata = make(map[cdx.Property]struct{})
	}
	b.sourceMetadata[cdx.Property{Name: name, Value: string(id)}] = struct{}{}
}

func (b *Builder) sourceProperties() []cdx.Property {
	return slices.SortedFunc(maps.Keys(b.sourceMetadata), func(a, b cdx.Property) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Value, b.Value))
	})
}
