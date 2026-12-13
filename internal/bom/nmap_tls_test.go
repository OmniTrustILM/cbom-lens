package bom

import (
	"bytes"
	"encoding/json"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/stretchr/testify/require"
)

func TestTLSUsesCanonicalCertificateAndSuiteAlgorithms(t *testing.T) {
	const (
		suite        = "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
		p256OID      = "1.2.840.10045.3.1.7"
		signatureOID = "1.2.840.10045.4.3.2"
		sha256OID    = "2.16.840.1.101.3.4.2.1"
		nmapTarget   = "tcp://127.0.0.1:8443"
		directTarget = "tcp://127.0.0.1:9443"
	)
	cert := certFromPEMFixture(t, "testdata/fixtures/ec-p256-cert.pem")
	nmapLeaf := model.CertHit{Cert: cert, Source: "NMAP", Location: nmapTarget}
	directLeaf := model.CertHit{Cert: cert, Source: "TLS", Location: directTarget}
	scan := model.Nmap{Address: "127.0.0.1", Ports: []model.NmapPort{
		{
			PortNumber: 8443, Protocol: "tcp", Service: model.NmapService{Name: "https"},
			TLSCerts: []model.CertHit{nmapLeaf},
			Ciphers:  []model.SSLEnumCiphers{{Name: "TLSv1.2", Ciphers: []model.SSLCipher{{Name: suite}}}},
		},
		{
			PortNumber: 9443, Protocol: "tcp", Service: model.NmapService{Name: "https"},
			Ciphers: []model.SSLEnumCiphers{{
				Name: "TLSv1.2", DirectProbe: true, Certificate: &directLeaf, CertificateCipherSuite: 0xc02b,
				Ciphers: []model.SSLCipher{{Name: suite, Detectors: []string{model.GoTLSCipherDetector}}},
			}},
		},
	}}
	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			protocols, raw := nmapTLSBOM(t, version, scan)
			var doc cdx.BOM
			require.NoError(t, json.Unmarshal([]byte(raw), &doc))
			assets := make(map[string]cdx.Component)
			var certificate *cdx.CertificateProperties
			for _, component := range *doc.Components {
				crypto := component.CryptoProperties
				if crypto == nil {
					continue
				}
				if crypto.AssetType == cdx.CryptoAssetTypeCertificate {
					certificate = crypto.CertificateProperties
				}
				if crypto.AssetType == cdx.CryptoAssetTypeAlgorithm &&
					(crypto.OID == p256OID || crypto.OID == signatureOID || crypto.OID == sha256OID) {
					require.NotContains(t, assets, crypto.OID)
					assets[crypto.OID] = component
				}
			}
			require.Len(t, assets, 3)
			require.NotNil(t, certificate)
			signatureRef := cdx.BOMReference(assets[signatureOID].BOMRef)
			if version == "1.6" {
				require.Equal(t, signatureRef, certificate.SignatureAlgorithmRef)
			} else {
				require.Contains(t, *certificate.RelatedCryptographicAssets, cdx.RelatedCryptographicAsset{Type: "algorithm", Ref: string(signatureRef)})
			}
			for _, protocol := range protocols {
				require.Len(t, *protocol.CipherSuites, 1)
				refs := *(*protocol.CipherSuites)[0].Algorithms
				require.Contains(t, refs, cdx.BOMReference(assets[p256OID].BOMRef))
				require.Contains(t, refs, cdx.BOMReference(assets[sha256OID].BOMRef))
				require.NotContains(t, refs, signatureRef)
			}
			for _, oid := range []string{p256OID, sha256OID} {
				var evidence []string
				for _, occurrence := range *assets[oid].Evidence.Occurrences {
					var context observationContext
					require.NoError(t, json.Unmarshal([]byte(occurrence.AdditionalContext), &context))
					evidence = append(evidence, occurrence.Location+" "+context.Method)
				}
				require.ElementsMatch(t, []string{
					nmapTarget + " tls-enumeration", nmapTarget + " tls-certificate-probe",
					directTarget + " tls-capability-probe", directTarget + " tls-certificate-probe",
				}, evidence)
			}
		})
	}
}

func TestNmapTLSCapabilitiesByEndpoint(t *testing.T) {
	scan := model.Nmap{
		Address: "127.0.0.1",
		Ports: []model.NmapPort{
			{
				PortNumber: 8443,
				Protocol:   "tcp",
				Service:    model.NmapService{Name: "https"},
				Ciphers: []model.SSLEnumCiphers{{Name: "TLSv1.3", Ciphers: []model.SSLCipher{
					{
						Name:                "TLS_AES_128_GCM_SHA256",
						TLSGroups:           []string{"x25519", "X25519MLKEM768", "x25519"},
						TLSSignatureSchemes: []string{"rsa_pss_rsae_sha256", "mldsa65", "mldsa65"},
					},
					{Name: "TLS_CHACHA20_POLY1305_SHA256"},
					{
						Name:      "TLS_AKE_WITH_AES_128_CCM_SHA256",
						TLSGroups: []string{"x25519"},
					},
				}}},
			},
			{
				PortNumber: 9443,
				Protocol:   "tcp",
				Service:    model.NmapService{Name: "tcpwrapped"},
				DirectTLS:  true,
				Ciphers: []model.SSLEnumCiphers{{Name: "TLSv1.3", Ciphers: []model.SSLCipher{{
					Name:                "TLS_AES_256_GCM_SHA384",
					TLSGroups:           []string{"X25519MLKEM768"},
					TLSSignatureSchemes: []string{"mldsa65"},
				}}}},
			},
		},
	}

	t.Run("1.7", func(t *testing.T) {
		out, raw := nmapTLSBOM(t, "1.7", scan)
		require.Len(t, out, 2)
		suites := make(map[string]cdx.CipherSuite)
		for _, properties := range out {
			require.Equal(t, "1.3", properties.Version)
			require.NotNil(t, properties.CipherSuites)
			for _, suite := range *properties.CipherSuites {
				suites[suite.Name] = suite
			}
		}
		require.Len(t, suites, 4)
		mixed := suites["TLS_AES_128_GCM_SHA256"]
		require.NotNil(t, mixed.TLSGroups)
		require.Equal(t, []string{"X25519MLKEM768", "x25519"}, *mixed.TLSGroups)
		require.NotNil(t, mixed.TLSSignatureSchemes)
		require.Equal(t, []string{"mldsa65", "rsa_pss_rsae_sha256"}, *mixed.TLSSignatureSchemes)
		hybrid := suites["TLS_AES_256_GCM_SHA384"]
		require.NotNil(t, hybrid.TLSGroups)
		require.Equal(t, []string{"X25519MLKEM768"}, *hybrid.TLSGroups)
		require.NotNil(t, hybrid.TLSSignatureSchemes)
		require.Equal(t, []string{"mldsa65"}, *hybrid.TLSSignatureSchemes)
		require.Nil(t, suites["TLS_CHACHA20_POLY1305_SHA256"].TLSGroups)
		require.Nil(t, suites["TLS_CHACHA20_POLY1305_SHA256"].TLSSignatureSchemes)
		ccm := suites["TLS_AES_128_CCM_SHA256"]
		require.NotNil(t, ccm.Identifiers)
		require.Equal(t, []string{"0x13", "0x4"}, *ccm.Identifiers)
		require.NotNil(t, ccm.TLSGroups)
		require.Equal(t, []string{"x25519"}, *ccm.TLSGroups)
		require.Nil(t, ccm.Algorithms)
		require.Contains(t, raw, `"tlsGroups"`)
		require.Contains(t, raw, `"tlsSignatureSchemes"`)
	})

	t.Run("1.6", func(t *testing.T) {
		out, raw := nmapTLSBOM(t, "1.6", scan)
		require.Len(t, out, 1)
		for _, properties := range out {
			require.NotNil(t, properties.CipherSuites)
			var names []string
			for _, suite := range *properties.CipherSuites {
				names = append(names, suite.Name)
			}
			require.ElementsMatch(t, []string{
				"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384",
				"TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_CCM_SHA256",
			}, names)
		}
		require.NotContains(t, raw, `"tlsGroups"`)
		require.NotContains(t, raw, `"tlsSignatureSchemes"`)
	})
}

func TestTLS16CombinesPortObservationsAcrossRenders(t *testing.T) {
	first := tlsPortObservation("tcp://127.0.0.1:443", "first", []string{"TLS_AES_128_GCM_SHA256"})
	second := tlsPortObservation("tcp://[::1]:443", "second", []string{"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"})
	builder, err := NewBuilder(model.CBOM{Version: "1.6"})
	require.NoError(t, err)
	ctx := t.Context()
	builder.AppendDetections(ctx, first)
	require.NoError(t, builder.AsJSON(ctx, &bytes.Buffer{}))
	builder.AppendDetections(ctx, second, first)

	var raw bytes.Buffer
	require.NoError(t, builder.AsJSON(ctx, &raw))
	var document cdx.BOM
	require.NoError(t, json.Unmarshal(raw.Bytes(), &document))
	components := make(map[string]cdx.Component)
	for _, component := range *document.Components {
		components[component.BOMRef] = component
	}
	protocol := components[safeRef(first.Components[0].BOMRef)]
	require.NotNil(t, protocol.CryptoProperties)
	tls := protocol.CryptoProperties.ProtocolProperties
	require.NotNil(t, tls)
	require.NotNil(t, tls.CryptoRefArray)
	require.ElementsMatch(t, []cdx.BOMReference{
		cdx.BOMReference(safeRef(first.Components[1].BOMRef)),
		cdx.BOMReference(safeRef(second.Components[1].BOMRef)),
	}, *tls.CryptoRefArray)
	require.NotNil(t, tls.CipherSuites)
	require.Len(t, *tls.CipherSuites, 2)
	for _, suite := range *tls.CipherSuites {
		if suite.Name == "TLS_AES_128_GCM_SHA256" {
			require.Equal(t, []string{"0x13", "0x1"}, *suite.Identifiers)
			require.ElementsMatch(t, []cdx.BOMReference{
				cdx.BOMReference(safeRef(first.Components[2].BOMRef)),
				cdx.BOMReference(safeRef(second.Components[2].BOMRef)),
			}, *suite.Algorithms)
		}
	}
	require.ElementsMatch(t, []cdx.EvidenceOccurrence{
		{Location: first.Location}, {Location: second.Location},
	}, *protocol.Evidence.Occurrences)
	original := first.Components[0].CryptoProperties.ProtocolProperties
	require.Equal(t, []cdx.BOMReference{cdx.BOMReference(first.Components[1].BOMRef)}, *original.CryptoRefArray)
	require.Equal(t, []cdx.BOMReference{cdx.BOMReference(first.Components[2].BOMRef)}, *(*original.CipherSuites)[0].Algorithms)
	require.Len(t, *original.CipherSuites, 1)
}

func tlsPortObservation(location, id string, names []string) model.Detection {
	certRef, algRef := "crypto/certificate/"+id, "crypto/algorithm/"+id
	var suites []cdx.CipherSuite
	for i, name := range names {
		identifiers := []string{"0x13", "0x1"}
		if i == 1 {
			identifiers[1] = "0x2"
		}
		suites = append(suites, cdx.CipherSuite{
			Name: name, Identifiers: &identifiers, Algorithms: &[]cdx.BOMReference{cdx.BOMReference(algRef)},
		})
	}
	return model.Detection{Type: model.DetectionTypePort, Location: location, Components: []cdx.Component{
		{
			BOMRef: "crypto/protocol/tls@1.2", Name: "TLSv1.2", Type: cdx.ComponentTypeCryptographicAsset,
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetTypeProtocol,
				ProtocolProperties: &cdx.CryptoProtocolProperties{
					Type: cdx.CryptoProtocolTypeTLS, Version: "1.2", CipherSuites: &suites,
					CryptoRefArray: &[]cdx.BOMReference{cdx.BOMReference(certRef)},
				},
			},
		},
		{
			BOMRef: certRef, Name: "Certificate " + id, Type: cdx.ComponentTypeCryptographicAsset,
			CryptoProperties: &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeCertificate},
		},
		{
			BOMRef: algRef, Name: "Algorithm " + id, Type: cdx.ComponentTypeCryptographicAsset,
			CryptoProperties: &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeAlgorithm},
		},
	}}
}

func TestNmapTLSProtocolReferenceDependsOnEndpointAndVersion(t *testing.T) {
	c := cdxprops.NewConverter().WithTLSCapabilities(true)
	scan := model.Nmap{Address: "::1", Ports: []model.NmapPort{{
		PortNumber: 8443,
		Protocol:   "tcp",
		Service:    model.NmapService{Name: "https"},
		Ciphers: []model.SSLEnumCiphers{{Name: "TLSv1.3", Ciphers: []model.SSLCipher{{
			Name:      "TLS_AES_128_GCM_SHA256",
			TLSGroups: []string{"x25519"},
		}}}},
	}}}
	ref := c.Nmap(t.Context(), scan)[0].Components[0].BOMRef
	scan.Ports[0].Ciphers[0].Ciphers[0].TLSGroups = []string{"X25519MLKEM768"}
	require.Equal(t, ref, c.Nmap(t.Context(), scan)[0].Components[0].BOMRef)
	scan.Address = "127.0.0.1"
	ipv4Ref := c.Nmap(t.Context(), scan)[0].Components[0].BOMRef
	require.NotEqual(t, ref, ipv4Ref)
	scan.Ports[0].Ciphers[0] = model.SSLEnumCiphers{Name: "TLSv1.2", Ciphers: []model.SSLCipher{{
		Name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
	}}}
	require.NotEqual(t, ipv4Ref, c.Nmap(t.Context(), scan)[0].Components[0].BOMRef)
}

func TestNmapDirectTLSEvidenceDistinguishesIPv4AndIPv6(t *testing.T) {
	ports := []model.NmapPort{{
		PortNumber: 443,
		Protocol:   "tcp",
		DirectTLS:  true,
		Ciphers: []model.SSLEnumCiphers{{Name: "TLSv1.3", Ciphers: []model.SSLCipher{{
			Name:      "TLS_AES_128_GCM_SHA256",
			TLSGroups: []string{"X25519MLKEM768"},
		}}}},
	}}
	protocols, raw := nmapTLSBOM(t, "1.7", model.Nmap{Address: "127.0.0.1", Ports: ports}, model.Nmap{Address: "::1", Ports: ports})
	require.Len(t, protocols, 2)
	require.Contains(t, raw, `"location": "tcp://127.0.0.1:443"`)
	require.Contains(t, raw, `"location": "tcp://[::1]:443"`)
}

func TestNmapEvidenceSurvivesWithoutListenerAddress(t *testing.T) {
	scan := model.Nmap{Ports: []model.NmapPort{{
		PortNumber: 443,
		Protocol:   "tcp",
		Service:    model.NmapService{Name: "https"},
		Ciphers: []model.SSLEnumCiphers{{Name: "TLSv1.3", Ciphers: []model.SSLCipher{{
			Name: "TLS_AES_128_GCM_SHA256",
		}}}},
	}}}
	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			builder, err := NewBuilder(model.CBOM{Version: version})
			require.NoError(t, err)
			converter := cdxprops.NewConverter().WithTLSCapabilities(version == "1.7")
			builder.AppendDetections(t.Context(), converter.Nmap(t.Context(), scan)...)

			var document cdx.BOM
			require.NoError(t, json.Unmarshal(encodedObservationBOM(t, builder), &document))
			require.Nil(t, document.Services)
			require.NotNil(t, document.Components)
			require.NotEmpty(t, *document.Components)
			for _, component := range *document.Components {
				require.NotNil(t, component.Evidence)
				require.NotNil(t, component.Evidence.Occurrences)
				require.Len(t, *component.Evidence.Occurrences, 1)
				occurrence := (*component.Evidence.Occurrences)[0]
				require.Equal(t, "tcp port 443", occurrence.Location)
				var details observationContext
				require.NoError(t, json.Unmarshal([]byte(occurrence.AdditionalContext), &details))
				require.Equal(t, model.ObservationOrigin{Kind: model.OriginNetwork}, details.Origin)
				require.Equal(t, model.ObservationTarget{Service: "tls"}, details.Target)
				require.Empty(t, details.ServiceRef)
				require.Equal(t, "TLSv1.3", details.Protocol)
				require.Equal(t, model.NmapCipherDetector, details.Detector)
				require.Equal(t, model.EvidenceSuccessfulProbe, details.Role)
			}
		})
	}
}

func nmapTLSBOM(t *testing.T, version string, scans ...model.Nmap) (map[string]cdx.CryptoProtocolProperties, string) {
	t.Helper()
	ctx := t.Context()
	converter := cdxprops.NewConverter().WithTLSCapabilities(version == "1.7")
	b, err := NewBuilder(model.CBOM{Version: version})
	require.NoError(t, err)
	for _, scan := range scans {
		b.AppendDetections(ctx, converter.Nmap(ctx, scan)...)
	}
	var output bytes.Buffer
	require.NoError(t, b.AsJSON(ctx, &output))
	var document cdx.BOM
	require.NoError(t, json.Unmarshal(output.Bytes(), &document))
	protocols := make(map[string]cdx.CryptoProtocolProperties)
	for _, component := range *document.Components {
		if cp := component.CryptoProperties; cp != nil && cp.ProtocolProperties != nil {
			protocols[component.BOMRef] = *cp.ProtocolProperties
		}
	}
	return protocols, output.String()
}
