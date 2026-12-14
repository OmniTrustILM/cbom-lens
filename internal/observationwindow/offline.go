package observationwindow

import (
	"crypto/sha256"
	"slices"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

const offlineTLSProtocolRef = "crypto/protocol/tls-connection"

// Keep protocol references stable within an offline fact group across per-record refs.
func normalizeOfflineRecord(detection *model.Detection, limit int) {
	if detection.Source != "TLS-CONNECTION-RECORDS" || len(detection.Components) != 1 ||
		len(detection.Observations) != 1 {
		return
	}
	component := detection.Components[0]
	observation := detection.Observations[0]
	maxComparedRef := max(limit, len(offlineTLSProtocolRef)+1+2*sha256.Size)
	if len(component.BOMRef) > maxComparedRef || len(observation.AssetRef) > maxComparedRef ||
		component.Properties == nil || len(*component.Properties) > limit ||
		component.BOMRef == "" || observation.AssetRef != component.BOMRef ||
		!slices.ContainsFunc(*component.Properties, func(property cdx.Property) bool {
			return property.Name == "cbom-lens:tls-connection:record"
		}) {
		return
	}
	component.BOMRef = offlineTLSProtocolRef
	observation.AssetRef = component.BOMRef
	detection.Components = []cdx.Component{component}
	detection.Observations = []model.Observation{observation}
}
