package bom

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/stretchr/testify/require"
)

type loopbackTLSIdentity struct {
	suite, certificate, protocolRef, serviceRef string
}

func TestTLSProtocolReferencesDistinguishLoopbackSources(t *testing.T) {
	const endpoint = "tcp://127.0.0.1:443"
	var scans []model.Nmap
	want := make(map[string]loopbackTLSIdentity)
	for _, fixture := range []struct{ source, suite, certificate string }{
		{"host-a", "TLS_AES_128_GCM_SHA256", "testdata/fixtures/ec-p256-cert.pem"},
		{"host-b", "TLS_AES_256_GCM_SHA384", "testdata/fixtures/ed25519-cert.pem"},
	} {
		cert := certFromPEMFixture(t, fixture.certificate)
		fingerprint := sha256.Sum256(cert.Raw)
		want[fixture.source] = loopbackTLSIdentity{suite: fixture.suite, certificate: hex.EncodeToString(fingerprint[:])}
		scans = append(scans, model.Nmap{Address: "127.0.0.1", LocalSourceID: fixture.source, Ports: []model.NmapPort{{
			PortNumber: 443, Protocol: "tcp", Service: model.NmapService{Name: "https"},
			Ciphers:  []model.SSLEnumCiphers{{Name: "TLSv1.3", Ciphers: []model.SSLCipher{{Name: fixture.suite}}}},
			TLSCerts: []model.CertHit{{Cert: cert, Source: "NMAP", Location: endpoint}},
		}}})
	}
	first := loopbackTLSAssociations(t, scans[0], scans[1])
	require.Len(t, first, 2)
	require.Equal(t, first, loopbackTLSAssociations(t, scans[1], scans[0]))
	require.NotEqual(t, first["host-a"].protocolRef, first["host-b"].protocolRef)
	require.NotEqual(t, first["host-a"].serviceRef, first["host-b"].serviceRef)
	for source, expected := range want {
		require.Equal(t, expected.suite, first[source].suite)
		require.Equal(t, expected.certificate, first[source].certificate)
	}
	legacy, _ := nmapTLSBOM(t, "1.6", scans...)
	require.Len(t, legacy, 1)
	for _, protocol := range legacy {
		require.Len(t, *protocol.CipherSuites, 2)
		require.Len(t, *protocol.CryptoRefArray, 2)
	}
}

func loopbackTLSAssociations(t *testing.T, scans ...model.Nmap) map[string]loopbackTLSIdentity {
	t.Helper()
	const endpoint = "tcp://127.0.0.1:443"
	_, raw := nmapTLSBOM(t, "1.7", scans...)
	var wire cdx.BOM
	require.NoError(t, json.Unmarshal([]byte(raw), &wire))
	services := make(map[string]bool)
	for _, service := range *wire.Services {
		require.Equal(t, []string{endpoint}, *service.Endpoints)
		services[service.BOMRef] = true
	}
	certs := make(map[string]string)
	for _, component := range *wire.Components {
		if cp := component.CryptoProperties; cp != nil && cp.AssetType == cdx.CryptoAssetTypeCertificate {
			hashes := *component.Hashes
			index := slices.IndexFunc(hashes, func(hash cdx.Hash) bool { return hash.Algorithm == cdx.HashAlgoSHA256 })
			require.NotEqual(t, -1, index)
			certs[component.BOMRef] = hashes[index].Value
		}
	}
	result := make(map[string]loopbackTLSIdentity)
	for _, component := range *wire.Components {
		if cp := component.CryptoProperties; cp != nil && cp.ProtocolProperties != nil {
			require.Len(t, *cp.ProtocolProperties.CipherSuites, 1)
			require.Len(t, *cp.ProtocolProperties.RelatedCryptographicAssets, 1)
			require.Len(t, *component.Evidence.Occurrences, 1)
			occurrence := (*component.Evidence.Occurrences)[0]
			require.Equal(t, endpoint, occurrence.Location)
			var details observationContext
			require.NoError(t, json.Unmarshal([]byte(occurrence.AdditionalContext), &details))
			require.True(t, services[details.ServiceRef])
			cert := (*cp.ProtocolProperties.RelatedCryptographicAssets)[0]
			require.Equal(t, "certificate", cert.Type)
			require.NotContains(t, result, details.Origin.Source)
			result[details.Origin.Source] = loopbackTLSIdentity{
				suite: (*cp.ProtocolProperties.CipherSuites)[0].Name, certificate: certs[cert.Ref],
				protocolRef: component.BOMRef, serviceRef: details.ServiceRef,
			}
		}
	}
	return result
}
