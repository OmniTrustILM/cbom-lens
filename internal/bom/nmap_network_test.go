package bom

import (
	"encoding/json"
	"slices"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/stretchr/testify/require"
)

type expectedNetworkTLS struct {
	suite, certRef string
}

type networkTLSRefs struct {
	service, protocol string
}

type networkTLSOrigin struct {
	network, source string
}

func TestTLSProtocolReferencesDistinguishNetworkNamespaces(t *testing.T) {
	const address = "10.0.0.10"
	const endpoint = "tcp://10.0.0.10:443"
	eastScope, westScope := networkTLSOrigin{network: "east-vpc"}, networkTLSOrigin{network: "west-vpc"}
	first, east := tlsNetworkInventory(t, address, endpoint, eastScope, "TLS_AES_128_GCM_SHA256", "testdata/fixtures/ec-p256-cert.pem", false)
	second, west := tlsNetworkInventory(t, address, endpoint, westScope, "TLS_AES_256_GCM_SHA384", "testdata/fixtures/ed25519-cert.pem", true)
	require.NotEqual(t, east.certRef, west.certRef)
	checkScopedTLSVersions(t, endpoint, map[networkTLSOrigin]expectedNetworkTLS{eastScope: east, westScope: west}, first, second)

	first.NetworkID, second.NetworkID = "", ""
	legacy, _ := nmapTLSBOM(t, "1.6", first, second)
	require.Len(t, legacy, 1)
	for _, properties := range legacy {
		require.Len(t, *properties.CipherSuites, 2)
		require.Len(t, *properties.CryptoRefArray, 2)
	}
}

func TestTLSProtocolReferencesDistinguishNetworkLinks(t *testing.T) {
	const address = "169.254.0.10"
	const endpoint = "tcp://169.254.0.10:443"
	firstScope := networkTLSOrigin{network: "east-vpc", source: "worker-a"}
	secondScope := networkTLSOrigin{network: "east-vpc", source: "worker-b"}
	first, firstTLS := tlsNetworkInventory(t, address, endpoint, firstScope, "TLS_AES_128_GCM_SHA256", "testdata/fixtures/ec-p256-cert.pem", false)
	second, secondTLS := tlsNetworkInventory(t, address, endpoint, secondScope, "TLS_AES_256_GCM_SHA384", "testdata/fixtures/ed25519-cert.pem", true)
	checkScopedTLSVersions(t, endpoint, map[networkTLSOrigin]expectedNetworkTLS{firstScope: firstTLS, secondScope: secondTLS}, first, second)
}

func checkScopedTLSVersions(t *testing.T, endpoint string, want map[networkTLSOrigin]expectedNetworkTLS, first, second model.Nmap) {
	t.Helper()
	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			refs := checkNetworkTLS(t, version, endpoint, want, first, second, first)
			require.Equal(t, refs, checkNetworkTLS(t, version, endpoint, want, second, first, second))
			firstRef := refs[networkTLSOrigin{network: first.NetworkID, source: first.LocalSourceID}]
			secondRef := refs[networkTLSOrigin{network: second.NetworkID, source: second.LocalSourceID}]
			require.NotEqual(t, firstRef.service, secondRef.service)
			require.NotEqual(t, firstRef.protocol, secondRef.protocol)
		})
	}
}

func tlsNetworkInventory(t *testing.T, address, endpoint string, scope networkTLSOrigin,
	suite, certificate string, native bool,
) (model.Nmap, expectedNetworkTLS) {
	t.Helper()
	leaf := model.CertHit{Cert: certFromPEMFixture(t, certificate), Source: "NMAP", Location: endpoint}
	port := model.NmapPort{PortNumber: 443, Protocol: "tcp", Service: model.NmapService{Name: "https"},
		Ciphers: []model.SSLEnumCiphers{{Name: "TLSv1.3", Ciphers: []model.SSLCipher{{Name: suite}}}},
	}
	var source string
	if native {
		source = model.NativeTCPScanSource
		leaf.Source, port.DirectTLS = "TLS", true
		port.Ciphers[0].DirectProbe, port.Ciphers[0].Certificate = true, &leaf
	} else {
		port.Ciphers[0].NmapReported = true
		port.TLSCerts = []model.CertHit{leaf}
	}
	components := cdxprops.NewConverter().CertHit(t.Context(), leaf).Components
	index := slices.IndexFunc(components, func(component cdx.Component) bool {
		return component.CryptoProperties.AssetType == cdx.CryptoAssetTypeCertificate
	})
	require.NotEqual(t, -1, index)
	return model.Nmap{Address: address, NetworkID: scope.network, LocalSourceID: scope.source, Source: source, Ports: []model.NmapPort{port}},
		expectedNetworkTLS{suite: suite, certRef: safeRef(components[index].BOMRef)}
}

func checkNetworkTLS(t *testing.T, version, endpoint string, want map[networkTLSOrigin]expectedNetworkTLS, scans ...model.Nmap) map[networkTLSOrigin]networkTLSRefs {
	t.Helper()
	_, output := nmapTLSBOM(t, version, scans...)
	var doc cdx.BOM
	require.NoError(t, json.Unmarshal([]byte(output), &doc))
	require.Len(t, *doc.Services, 2)
	services := make(map[string]string)
	for _, service := range *doc.Services {
		require.Equal(t, []string{endpoint}, *service.Endpoints)
		require.Len(t, *service.Properties, 1)
		property := (*service.Properties)[0]
		require.Equal(t, "cbom-lens:network:id", property.Name)
		services[service.BOMRef] = property.Value
	}

	refs := make(map[networkTLSOrigin]networkTLSRefs)
	for _, component := range *doc.Components {
		if cp := component.CryptoProperties; cp != nil && cp.ProtocolProperties != nil {
			origin, ref := checkNetworkTLSProtocol(t, component, version, endpoint, services, want)
			require.NotContains(t, refs, origin)
			refs[origin] = ref
		}
	}
	require.Len(t, refs, 2)
	return refs
}

func checkNetworkTLSProtocol(t *testing.T, component cdx.Component, version, endpoint string,
	services map[string]string, want map[networkTLSOrigin]expectedNetworkTLS,
) (networkTLSOrigin, networkTLSRefs) {
	t.Helper()
	property := component.CryptoProperties.ProtocolProperties
	require.Len(t, *property.CipherSuites, 1)
	require.Len(t, *component.Evidence.Occurrences, 1)
	occurrence := (*component.Evidence.Occurrences)[0]
	var details observationContext
	require.NoError(t, json.Unmarshal([]byte(occurrence.AdditionalContext), &details))
	origin := networkTLSOrigin{network: details.Origin.NetworkID, source: details.Origin.Source}
	require.Equal(t, endpoint, occurrence.Location)
	require.Equal(t, endpoint, details.Target.Endpoint)
	require.Contains(t, want, origin)
	require.Equal(t, origin.network, services[details.ServiceRef])
	require.Equal(t, want[origin].suite, (*property.CipherSuites)[0].Name)
	if version == "1.6" {
		require.Equal(t, []cdx.BOMReference{cdx.BOMReference(want[origin].certRef)}, *property.CryptoRefArray)
	} else {
		require.Equal(t, []cdx.RelatedCryptographicAsset{{Type: "certificate", Ref: want[origin].certRef}}, *property.RelatedCryptographicAssets)
	}
	return origin, networkTLSRefs{service: details.ServiceRef, protocol: component.BOMRef}
}
