package enrichment

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/model/cbom"
)

// observationAssetKey reports an asset claim marker even when its key is
// unusable. A collector-supplied fingerprint is never a native identity.
func observationAssetKey(value object) (key string, supplied bool) {
	for _, raw := range arrayField(value, "properties") {
		property, _ := raw.(map[string]any)
		if stringField(property, "name") != model.ExternalObservationAssetProperty {
			continue
		}
		supplied = true
		var claim struct {
			AssetKey string `json:"assetKey"`
		}
		err := json.Unmarshal([]byte(stringField(property, "value")), &claim)
		assetKey := strings.ToLower(claim.AssetKey)
		if err != nil || !isSHA256(assetKey) || key != "" && key != assetKey {
			return "", true
		}
		key = assetKey
	}
	return key, supplied
}

func mergeObservationMetadata(base, scan object) {
	properties := selectObservationProperties(objectField(scan, "metadata"),
		model.ExternalObservationSourceProperty, model.ExternalObservationCoverageProperty,
		model.ExternalObservationTLSConfigurationProperty)
	if len(properties) > 0 {
		metadata := ensureObject(base, "metadata")
		metadata["properties"] = union(arrayField(metadata, "properties"), properties)
	}
}

func mergeObservationAssetClaims(base, scan object) {
	if _, supplied := observationAssetKey(scan); supplied {
		properties := selectObservationProperties(scan,
			model.ExternalObservationAssetProperty, model.ExternalObservationRelationshipProperty)
		base["properties"] = union(arrayField(base, "properties"), properties)
	}
}

// reconcileObservationSignatures runs after all scanned entities are retained
// and their refs have been rewritten. External asset keys identify claim
// targets even if enrichment reassigned their incoming BOM refs.
func reconcileObservationSignatures(base object, incoming []*entity) {
	var algorithmKeys map[string]string
	for _, item := range incoming {
		targets := observationSignatureTargets(item.target)
		if len(targets) < 2 {
			continue
		}
		if algorithmKeys == nil {
			algorithmKeys = observationAlgorithmKeys(base)
		}
		cert := objectField(objectField(item.target, "cryptoProperties"), "certificateProperties")
		removeCompetingSignatureLinks(cert, targets, algorithmKeys)
	}
}

func observationSignatureTargets(certificate object) map[string]struct{} {
	if stringField(objectField(certificate, "cryptoProperties"), "assetType") != "certificate" {
		return nil
	}
	key, _ := observationAssetKey(certificate)
	if key == "" {
		return nil
	}

	targets := make(map[string]struct{})
	for _, raw := range selectObservationProperties(certificate, model.ExternalObservationRelationshipProperty) {
		property := raw.(map[string]any)
		var claim struct {
			Kind       cbom.RelationshipKind `json:"kind"`
			FromKey    string                `json:"fromAssetKey"`
			ToKey      string                `json:"toAssetKey"`
			Unresolved string                `json:"unresolved"`
		}
		err := json.Unmarshal([]byte(stringField(property, "value")), &claim)
		if err != nil || claim.Kind != cbom.RelSignatureAlgorithm || !strings.EqualFold(claim.FromKey, key) || claim.Unresolved != "" {
			continue
		}
		target := strings.ToLower(claim.ToKey)
		if isSHA256(target) {
			targets[target] = struct{}{}
		}
	}
	return targets
}

func observationAlgorithmKeys(base object) map[string]string {
	keys := make(map[string]string)
	for _, item := range entities(base) {
		if stringField(objectField(item.value, "cryptoProperties"), "assetType") != "algorithm" {
			continue
		}
		ref := stringField(item.value, bomRefField)
		if key, _ := observationAssetKey(item.value); ref != "" && key != "" {
			keys[ref] = key
		}
	}
	return keys
}

func removeCompetingSignatureLinks(cert object, targets map[string]struct{}, algorithmKeys map[string]string) {
	delete(cert, "signatureAlgorithmRef")
	const related = "relatedCryptographicAssets"
	links := arrayField(cert, related)
	if len(links) == 0 {
		return
	}
	links = slices.DeleteFunc(links, func(raw any) bool {
		link := raw.(map[string]any)
		_, competing := targets[algorithmKeys[stringField(link, "ref")]]
		return stringField(link, "type") == "algorithm" && competing
	})
	if len(links) == 0 {
		delete(cert, related)
	} else {
		cert[related] = links
	}
}

func selectObservationProperties(value object, names ...string) []any {
	var selected []any
	for _, raw := range arrayField(value, "properties") {
		property, _ := raw.(map[string]any)
		if slices.Contains(names, stringField(property, "name")) {
			selected = append(selected, raw)
		}
	}
	return selected
}
