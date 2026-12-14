package enrichment

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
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
		model.ExternalObservationSourceProperty, model.ExternalObservationCoverageProperty)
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
