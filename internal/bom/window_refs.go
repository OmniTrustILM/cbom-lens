package bom

import (
	"reflect"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

// QualifyProtocolRefs gives a window claim's protocol components distinct refs
// so Builder can retain differing facts about the same protocol or profile.
// It updates matching endpoints in the detached detection in place. Other
// assets retain their usual content identities.
func QualifyProtocolRefs(detection *model.Detection, claim string) {
	refs := make(map[string]string)
	for i := range detection.Components {
		component := &detection.Components[i]
		if component.BOMRef != "" && component.CryptoProperties != nil &&
			component.CryptoProperties.AssetType == cdx.CryptoAssetTypeProtocol {
			old := component.BOMRef
			component.BOMRef = old + "@observation-" + claim
			refs[old] = component.BOMRef
		}
	}
	if len(refs) == 0 {
		return
	}
	replaceBOMReferences(refs, reflect.ValueOf(detection))
	for i := range detection.Observations {
		observation := &detection.Observations[i]
		if ref, ok := refs[observation.AssetRef]; ok {
			observation.AssetRef = ref
		}
	}
	for i := range detection.Dependencies {
		dep := &detection.Dependencies[i]
		rebaseRef(refs, &dep.Ref)
		if dep.Dependencies != nil {
			for i := range *dep.Dependencies {
				rebaseRef(refs, &(*dep.Dependencies)[i])
			}
		}
	}
	for i := range detection.Rels {
		rel := &detection.Rels[i]
		rebaseRef(refs, &rel.From)
		rebaseRef(refs, &rel.To)
	}
}

func rebaseRef[T ~string](refs map[string]string, ref *T) {
	if replacement, ok := refs[string(*ref)]; ok {
		*ref = T(replacement)
	}
}
