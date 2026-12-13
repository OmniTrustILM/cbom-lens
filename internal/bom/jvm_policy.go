package bom

import (
	"slices"

	cdx "github.com/CycloneDX/cyclonedx-go"
)

type jvmPolicyProperties struct {
	metadata   []cdx.Property
	algorithms map[string][]cdx.Property
}

// WithJVMPolicy supplies the policy metadata and the assertions keyed by raw
// algorithm reference. Rendering leaves the original component evidence intact.
func (b *Builder) WithJVMPolicy(metadata []cdx.Property, algorithms map[string][]cdx.Property) {
	b.jvmPolicy = jvmPolicyProperties{metadata: metadata, algorithms: algorithms}
}

func (b *Builder) componentWithJVMPolicy(component cdx.Component) cdx.Component {
	if policy := b.jvmPolicy.algorithms[component.BOMRef]; len(policy) != 0 {
		properties := policy
		if component.Properties != nil {
			properties = append(slices.Clone(*component.Properties), policy...)
		}
		component.Properties = &properties
	}
	return component
}
