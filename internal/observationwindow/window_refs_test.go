package observationwindow

import (
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/model/cbom"
	"github.com/stretchr/testify/require"
)

func TestWindowProtocolChangesKeepTheirRelationships(t *testing.T) {
	for _, spec := range []string{"1.6", "1.7"} {
		t.Run(spec, func(t *testing.T) {
			now := testEpoch
			set, err := New(testConfig(&now))
			require.NoError(t, err)
			const protocol = "crypto/protocol/tls-config"
			first, last := now.Add(time.Second), now.Add(2*time.Second)
			for _, version := range []string{"1.2", "1.3"} {
				id, at := version, last
				if version == "1.3" {
					id, at = "", first
				}
				event := certificateEvent(id, "certificate", at)
				certificate := event.Detection.Components[0].BOMRef
				event.Detection.Components = append(event.Detection.Components, cdx.Component{
					BOMRef: protocol, Name: "TLS profile", Type: cdx.ComponentTypeCryptographicAsset,
					CryptoProperties: &cdx.CryptoProperties{
						AssetType: cdx.CryptoAssetTypeProtocol,
						ProtocolProperties: &cdx.CryptoProtocolProperties{
							Type: cdx.CryptoProtocolTypeTLS, Version: version,
							CryptoRefArray: &[]cdx.BOMReference{cdx.BOMReference(certificate)},
						},
					},
				})
				event.Detection.Dependencies = []cdx.Dependency{
					{Ref: protocol, Dependencies: &[]string{certificate}},
				}
				event.Detection.Rels = []cbom.Relationship{
					{From: cbom.AssetRef(certificate), To: protocol, Kind: cbom.RelDependsOn},
				}
				observation := event.Detection.Observations[0]
				observation.AssetRef = protocol
				observation.Context.Role = model.EvidenceConfiguration
				event.Detection.Observations = append(event.Detection.Observations, event.Detection.Observations[0], observation)
				require.NoError(t, set.Add(event))
			}
			now = now.Add(70 * time.Second)
			set.Advance()
			_, document := testExport(t, set, spec)
			require.NotNil(t, document.Components)
			require.Len(t, *document.Components, 3)

			var certificate string
			for _, component := range *document.Components {
				if component.Name == "certificate" {
					certificate = component.BOMRef
					occurrences := testOccurrences(t, component)
					require.Len(t, occurrences, 1)
					require.Equal(t, uint64(2), occurrences[0].Count)
					require.Equal(t, first, occurrences[0].ObservedAt)
					require.Equal(t, last, occurrences[0].ObservedUntil)
					require.True(t, occurrences[0].CountUncertain)
				}
			}
			require.NotEmpty(t, certificate)
			var protocols []string
			for _, component := range *document.Components {
				if component.Name != "TLS profile" {
					continue
				}
				protocols = append(protocols, component.BOMRef)
				properties := component.CryptoProperties.ProtocolProperties
				if spec == "1.6" {
					require.Equal(t, []cdx.BOMReference{cdx.BOMReference(certificate)}, *properties.CryptoRefArray)
				} else {
					require.Equal(t, []cdx.RelatedCryptographicAsset{{Ref: certificate, Type: "certificate"}},
						*properties.RelatedCryptographicAssets)
				}
			}
			require.Len(t, protocols, 2)
			require.NotNil(t, document.Dependencies)
			dependencies := make(map[string][]string)
			for _, edge := range *document.Dependencies {
				dependencies[edge.Ref] = *edge.Dependencies
			}
			require.ElementsMatch(t, protocols, dependencies[certificate])
			for _, ref := range protocols {
				require.Equal(t, []string{certificate}, dependencies[ref])
			}
		})
	}
}
