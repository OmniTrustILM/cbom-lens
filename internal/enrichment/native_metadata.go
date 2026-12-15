package enrichment

import "encoding/json"

const nativeEvidenceProperty = "cbom-lens:enrichment:native-evidence:v1"

func mergeNativeMetadata(base, scan object) {
	scanMetadata := objectField(scan, "metadata")
	var groups, properties []any
	for _, raw := range arrayField(scanMetadata, "properties") {
		property := raw.(object)
		if stringField(property, "value") == "" {
			continue
		}
		switch stringField(property, "name") {
		case nativeEvidenceProperty:
			groups = append(groups, property)
		case "cbom-lens:scan:coverage:v1", "cbom-lens:observation:window:v1",
			"cbom-lens:appliance-tls:export:v1", "cbom-lens:jvm-policy:file:v1",
			"cbom-lens:source:id", "cbom-lens:network:id":
			properties = append(properties, property)
		}
	}
	if len(properties) > 0 {
		group := object{"version": json.Number("1"), "properties": properties}
		if revision, ok := scan["version"].(json.Number); ok {
			group["version"] = revision
		}
		if serial := stringField(scan, "serialNumber"); serial != "" {
			group["serialNumber"] = serial
		}
		if timestamp := stringField(scanMetadata, "timestamp"); timestamp != "" {
			group["timestamp"] = timestamp
		}
		groups = append(groups, object{"name": nativeEvidenceProperty, "value": jsonKey(group)})
	}
	if len(groups) > 0 {
		metadata := ensureObject(base, "metadata")
		metadata["properties"] = union(arrayField(metadata, "properties"), groups)
	}
}
