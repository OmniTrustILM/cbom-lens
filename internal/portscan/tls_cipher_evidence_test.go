package portscan

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"slices"
	"strings"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/bom"
	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/tlsprobe"
	"github.com/stretchr/testify/require"
)

func TestDirectCipherAuthenticatesGoLeafOnlyInGoEvidence(t *testing.T) {
	const suite = "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
	encoded, err := os.ReadFile("../bom/testdata/fixtures/ec-p256-cert.pem")
	require.NoError(t, err)
	block, _ := pem.Decode(encoded)
	require.NotNil(t, block)
	leaf, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	row := model.SSLEnumCiphers{
		Name: "TLSv1.2", DirectProbe: true,
		Ciphers:     []model.SSLCipher{{Name: suite, KexInfo: "x25519", Detectors: []string{model.OpenSSLCipherDetector}}},
		Certificate: &model.CertHit{Cert: leaf, Source: "TLS"}, CertificateCipherSuite: tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	}
	inventory := model.Nmap{Address: "192.0.2.1", Ports: []model.NmapPort{{
		Protocol: "tcp", PortNumber: 443, DirectTLS: true, Ciphers: []model.SSLEnumCiphers{row},
	}}}
	detections := cdxprops.NewConverter().Nmap(t.Context(), inventory)
	require.Len(t, detections, 1)
	detection := detections[0]
	protocol := slices.IndexFunc(detection.Components, func(component cdx.Component) bool {
		return component.CryptoProperties != nil && component.CryptoProperties.ProtocolProperties != nil
	})
	require.NotEqual(t, -1, protocol)
	suites := detection.Components[protocol].CryptoProperties.ProtocolProperties.CipherSuites
	require.Len(t, *suites, 1)
	refs := *(*suites)[0].Algorithms
	auth := slices.IndexFunc(detection.Components, func(component cdx.Component) bool {
		return strings.HasPrefix(component.Name, "ECDSA-") && slices.Contains(refs, cdx.BOMReference(component.BOMRef))
	})
	require.NotEqual(t, -1, auth)
	var detectors []string
	for _, observation := range detection.Observations {
		if observation.AssetRef == detection.Components[auth].BOMRef {
			detectors = append(detectors, observation.Context.Detector)
		}
	}
	require.NotEmpty(t, detectors)
	for _, detector := range detectors {
		require.Equal(t, model.GoTLSCipherDetector, detector)
	}
}

func TestCipherMergeKeepsDetectorScopedKeyExchange(t *testing.T) {
	const suite = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
	for _, test := range []struct {
		name, openSSLGroup string
		legacy             bool
	}{
		{name: "different groups", openSSLGroup: "x25519"},
		{name: "missing group"},
		{name: "legacy different groups", openSSLGroup: "x25519", legacy: true},
	} {
		for _, version := range []string{"1.6", "1.7"} {
			t.Run(test.name+"/"+version, func(t *testing.T) {
				row := model.SSLEnumCiphers{
					Name: "TLSv1.2", NmapReported: true, DirectProbe: !test.legacy, LegacyProbe: test.legacy,
					Ciphers: []model.SSLCipher{{Name: suite, KexInfo: "secp256r1", Detectors: []string{model.NmapCipherDetector}}},
				}
				if test.legacy {
					mergeObservedCipher(&row, model.SSLCipher{Name: suite, KexInfo: test.openSSLGroup}, model.OpenSSLCipherDetector)
				} else {
					merged, ok := verifiedCiphers(row.Ciphers, []tlsprobe.Suite{{Name: suite, KexInfo: test.openSSLGroup}})
					require.True(t, ok)
					row.Ciphers = merged
				}
				assertScopedKeyExchange(t, version, row, test.openSSLGroup)
			})
		}
	}
}

func assertScopedKeyExchange(t *testing.T, version string, row model.SSLEnumCiphers, openSSLGroup string) {
	t.Helper()
	converter := cdxprops.NewConverter().WithTLSCapabilities(version == "1.7")
	inventory := model.Nmap{Address: "192.0.2.1", Ports: []model.NmapPort{{
		Protocol: "tcp", PortNumber: 443, DirectTLS: true, Ciphers: []model.SSLEnumCiphers{row},
	}}}
	builder, err := bom.NewBuilder(model.CBOM{Version: version})
	require.NoError(t, err)
	builder.AppendDetections(t.Context(), converter.Nmap(t.Context(), inventory)...)
	var output bytes.Buffer
	require.NoError(t, builder.AsJSON(t.Context(), &output))
	var wire cdx.BOM
	require.NoError(t, json.Unmarshal(output.Bytes(), &wire))

	groups := make(map[string][]string)
	var groupRefs []cdx.BOMReference
	for _, component := range *wire.Components {
		if !strings.HasPrefix(component.Name, "ECDHE-") {
			continue
		}
		groupRefs = append(groupRefs, cdx.BOMReference(component.BOMRef))
		require.NotNil(t, component.Evidence)
		for _, observed := range *component.Evidence.Occurrences {
			var details model.ObservationContext
			require.NoError(t, json.Unmarshal([]byte(observed.AdditionalContext), &details))
			groups[component.Name] = append(groups[component.Name], details.Detector)
		}
	}
	want := map[string][]string{"ECDHE-secp256r1": {model.NmapCipherDetector}}
	if openSSLGroup != "" {
		want["ECDHE-"+openSSLGroup] = []string{model.OpenSSLCipherDetector}
	}
	require.Equal(t, want, groups)
	protocol := slices.IndexFunc(*wire.Components, func(component cdx.Component) bool {
		return component.CryptoProperties != nil && component.CryptoProperties.ProtocolProperties != nil
	})
	require.NotEqual(t, -1, protocol)
	suites := (*wire.Components)[protocol].CryptoProperties.ProtocolProperties.CipherSuites
	require.Len(t, *suites, 1)
	algorithms := *(*suites)[0].Algorithms
	for _, ref := range groupRefs {
		require.Contains(t, algorithms, ref)
	}
}
