package observationwindow

import (
	"slices"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

// Keep protocol references stable within an offline fact group across per-record refs.
func normalizeOfflineRecord(detection *model.Detection) {
	if detection.Source != "TLS-CONNECTION-RECORDS" || len(detection.Components) != 1 ||
		len(detection.Observations) != 1 {
		return
	}
	component := detection.Components[0]
	observation := &detection.Observations[0]
	if observation.AssetRef != component.BOMRef || component.Properties == nil ||
		!slices.ContainsFunc(*component.Properties, func(property cdx.Property) bool {
			return property.Name == "cbom-lens:tls-connection:record"
		}) {
		return
	}
	component.BOMRef = "crypto/protocol/tls-connection"
	detection.Components = []cdx.Component{component}
	observation.AssetRef = component.BOMRef
}
