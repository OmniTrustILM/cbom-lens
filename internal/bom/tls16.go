package bom

import (
	"maps"
	"slices"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

func (b *Builder) componentForRender(component *cdx.Component) cdx.Component {
	occurrences := sortedOccurrences(component.Evidence)
	if b.tls16Properties(component) != nil {
		// Keep the raw references available for future port observations.
		return cloneOnStore(*component, occurrences)
	}
	rendered := *component
	if component.Evidence != nil {
		evidence := *component.Evidence
		evidence.Occurrences = occurrences
		rendered.Evidence = &evidence
	}
	return rendered
}

func (b *Builder) tls16Properties(component *cdx.Component) *cdx.CryptoProtocolProperties {
	if b.version != cdx.SpecVersion1_6 || component.CryptoProperties == nil {
		return nil
	}
	properties := component.CryptoProperties.ProtocolProperties
	if properties == nil || properties.Type != cdx.CryptoProtocolTypeTLS {
		return nil
	}
	return properties
}

// CBOM-Lens groups TLS by protocol version in CycloneDX 1.6 output. Add the
// suites and certificates from each endpoint that uses that version.
func (b *Builder) mergeTLS16(detectionType model.DetectionType, stored, incoming *cdx.Component) {
	if detectionType != model.DetectionTypePort {
		return
	}
	first, next := b.tls16Properties(stored), b.tls16Properties(incoming)
	if first == nil || next == nil || first.Version != next.Version {
		return
	}
	first.CryptoRefArray = mergeTLSRefs(first.CryptoRefArray, next.CryptoRefArray)
	first.CipherSuites = mergeTLSCipherSuites(first.CipherSuites, next.CipherSuites)
}

func mergeTLSCipherSuites(first, next *[]cdx.CipherSuite) *[]cdx.CipherSuite {
	if first == nil && next == nil {
		return nil
	}
	byName := make(map[string]cdx.CipherSuite)
	for _, list := range []*[]cdx.CipherSuite{first, next} {
		if list == nil {
			continue
		}
		for _, suite := range *list {
			mergeTLSCipherSuite(byName, suite)
		}
	}
	merged := make([]cdx.CipherSuite, 0, len(byName))
	for _, name := range slices.Sorted(maps.Keys(byName)) {
		merged = append(merged, byName[name])
	}
	return &merged
}

func mergeTLSCipherSuite(byName map[string]cdx.CipherSuite, suite cdx.CipherSuite) {
	merged, exists := byName[suite.Name]
	if !exists {
		merged = suite
		merged.Algorithms = nil
		merged.Identifiers = nil
	}
	merged.Algorithms = mergeTLSRefs(merged.Algorithms, suite.Algorithms)
	if ids := suite.Identifiers; ids != nil && len(*ids) != 0 &&
		(merged.Identifiers == nil || slices.Compare(*ids, *merged.Identifiers) < 0) {
		merged.Identifiers = cloneBackingArray(ids)
	}
	byName[suite.Name] = merged
}

func mergeTLSRefs(first, next *[]cdx.BOMReference) *[]cdx.BOMReference {
	if next == nil || len(*next) == 0 {
		return first
	}
	refs := slices.Clone(*next)
	if first != nil {
		refs = append(refs, (*first)...)
	}
	slices.Sort(refs)
	refs = slices.Compact(refs)
	return &refs
}
