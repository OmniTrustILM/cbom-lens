package cdxprops

import (
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"slices"
	"testing"

	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops/cdxtest"
	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops/ilm"
	"github.com/OmniTrustILM/cbom-lens/internal/model"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/stretchr/testify/require"
)

func TestNmapMailTLSUsesExistingCycloneDX16Fields(t *testing.T) {
	converter := NewConverter()
	leaf := model.CertHit{Cert: certSignedWith(t, x509.SHA256WithRSA)}
	for _, service := range []string{"smtp", "submission", "imap", "pop3"} {
		t.Run(service, func(t *testing.T) {
			port := model.NmapPort{
				PortNumber: 2993,
				State:      "open",
				Protocol:   "tcp",
				Service:    model.NmapService{Name: service},
				Ciphers: []model.SSLEnumCiphers{{Name: "TLSv1.2", Ciphers: []model.SSLCipher{{
					Name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", KexInfo: "x25519", TLSGroups: []string{"x25519"},
				}}}},
				TLSCerts: []model.CertHit{leaf},
			}
			result := converter.Nmap(t.Context(), model.Nmap{Address: "127.0.0.1", Ports: []model.NmapPort{port}})
			require.Len(t, result, 1)
			index := slices.IndexFunc(result[0].Components, func(component cdx.Component) bool {
				return component.CryptoProperties != nil && component.CryptoProperties.ProtocolProperties != nil
			})
			require.NotEqual(t, -1, index)
			component := result[0].Components[index]
			require.Empty(t, component.Description)
			require.Equal(t, "crypto/protocol/tls@1.2", component.BOMRef)
			protocol := component.CryptoProperties.ProtocolProperties
			require.Equal(t, cdx.CryptoProtocolTypeTLS, protocol.Type)
			require.NotNil(t, protocol.CryptoRefArray)
			require.NotNil(t, protocol.CipherSuites)
			require.Len(t, *protocol.CipherSuites, 1)
			require.Equal(t, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", (*protocol.CipherSuites)[0].Name)
			require.Nil(t, (*protocol.CipherSuites)[0].TLSGroups)
		})
	}
}

func TestNmapMailRequiresTLSEvidence(t *testing.T) {
	converter := NewConverter()
	mail := model.NmapPort{
		PortNumber: 1025,
		State:      "open",
		Protocol:   "tcp",
		Service:    model.NmapService{Name: "smtp"},
		Ciphers:    []model.SSLEnumCiphers{{Name: "TLSv1.2"}},
	}
	plain, _, _, err := converter.parseNmap(t.Context(), "127.0.0.1", mail, nil)
	require.NoError(t, err)
	require.Empty(t, plain)
	mail.Ciphers = nil
	mail.TLSCerts = []model.CertHit{{Cert: certSignedWith(t, x509.SHA256WithRSA)}}
	withLeaf, _, _, err := converter.parseNmap(t.Context(), "127.0.0.1", mail, nil)
	require.NoError(t, err)
	require.True(t, slices.ContainsFunc(withLeaf, func(component cdx.Component) bool {
		return component.CryptoProperties != nil && component.CryptoProperties.AssetType == cdx.CryptoAssetTypeCertificate
	}))
}

func TestLegacyProbeLinksOnlyItsOwnCertificate(t *testing.T) {
	cv := NewConverter().WithTLSCapabilities(true)
	modern := model.CertHit{Cert: certSignedWith(t, x509.SHA256WithRSA)}
	legacy := model.CertHit{Cert: certSignedWith(t, x509.ECDSAWithSHA256)}
	compos := cv.tlsToCompos(t.Context(), "127.0.0.1", model.NmapPort{
		PortNumber: 4443,
		Protocol:   "tcp",
		TLSCerts:   []model.CertHit{modern},
		Ciphers: []model.SSLEnumCiphers{
			{Name: "TLSv1.3"},
			{Name: "TLSv1.2", STARTTLS: "imap"}, // No exact-version leaf was available.
			{Name: "TLSv1.1", LegacyProbe: true, Certificate: &legacy},
			{Name: "TLSv1.0", LegacyProbe: true},
			{Name: "SSLv3"}, // nmap-only result still uses the nmap port-wide leaf.
		},
	}, nil)
	refs := make(map[string]*[]cdx.BOMReference)
	for _, component := range compos {
		if cp := component.CryptoProperties; cp != nil && cp.ProtocolProperties != nil {
			refs[component.Name] = cp.ProtocolProperties.CryptoRefArray
		}
	}
	modernRef, _ := tlsCertificateReference(cv.CertHit(t.Context(), modern).Components)
	legacyRef, _ := tlsCertificateReference(cv.CertHit(t.Context(), legacy).Components)
	require.NotEqual(t, modernRef, legacyRef)
	require.Equal(t, map[string]*[]cdx.BOMReference{
		"TLSv1.3": modernRef,
		"TLSv1.2": nil,
		"TLSv1.1": legacyRef,
		"TLSv1.0": nil,
		"SSLv3":   modernRef,
	}, refs)
}

func TestDirectProbeUsesOnlyItsOwnCertificate(t *testing.T) {
	cv := NewConverter().WithTLSCapabilities(true)
	portLeaf := model.CertHit{Cert: certSignedWith(t, x509.ECDSAWithSHA256)}
	directLeaf := model.CertHit{Cert: certSignedWith(t, x509.SHA256WithRSA)}
	portRef, _ := tlsCertificateReference(cv.CertHit(t.Context(), portLeaf).Components)
	directRef, _ := tlsCertificateReference(cv.CertHit(t.Context(), directLeaf).Components)
	require.NotEqual(t, portRef, directRef)
	for _, tc := range []struct {
		name           string
		direct         bool
		leaf           *model.CertHit
		leafCipherCode CipherSuiteCode
		want           *[]cdx.BOMReference
		wantRSAKey     bool
	}{
		{name: "direct without a leaf", direct: true},
		{name: "direct with its own leaf", direct: true, leaf: &directLeaf, leafCipherCode: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, want: directRef, wantRSAKey: true},
		{name: "nmap port-wide leaf", want: portRef},
	} {
		t.Run(tc.name, func(t *testing.T) {
			compos := cv.tlsToCompos(t.Context(), "127.0.0.1", model.NmapPort{
				PortNumber: 443,
				Protocol:   "tcp",
				TLSCerts:   []model.CertHit{portLeaf},
				Ciphers: []model.SSLEnumCiphers{{
					Name: "TLSv1.2", DirectProbe: tc.direct, Certificate: tc.leaf,
					CertificateCipherSuite: uint16(tc.leafCipherCode),
					Ciphers:                []model.SSLCipher{{Name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", KexInfo: "x25519"}},
				}},
			}, nil)
			index := slices.IndexFunc(compos, func(component cdx.Component) bool {
				return component.CryptoProperties != nil && component.CryptoProperties.ProtocolProperties != nil
			})
			require.NotEqual(t, -1, index)
			require.Equal(t, tc.want, compos[index].CryptoProperties.ProtocolProperties.CryptoRefArray)
			if tc.direct {
				algorithms := compos[index+1:]
				require.True(t, slices.ContainsFunc(algorithms, func(component cdx.Component) bool {
					return component.Name == "ECDHE-x25519"
				}))
				require.Equal(t, tc.wantRSAKey, slices.ContainsFunc(algorithms, func(component cdx.Component) bool {
					return component.CryptoProperties.AlgorithmProperties.Primitive == cdx.CryptoPrimitiveSignature
				}))
			}
		})
	}
}

func TestDirectProbeAuthUsesMatchingLeafKeyFamily(t *testing.T) {
	cv := NewConverter().WithTLSCapabilities(true)
	const (
		rsaSuite   = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
		ecdsaSuite = "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
	)
	for _, tc := range []struct {
		name           string
		leafSignature  x509.SignatureAlgorithm
		leafCipherCode CipherSuiteCode
		matchingSuite  string
		authSize       string
	}{
		{name: "RSA leaf negotiated RSA", leafSignature: x509.SHA256WithRSA, leafCipherCode: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, matchingSuite: rsaSuite, authSize: "2048"},
		{name: "ECDSA leaf negotiated ECDSA", leafSignature: x509.ECDSAWithSHA256, leafCipherCode: TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, matchingSuite: ecdsaSuite, authSize: "P-256"},
		{name: "RSA leaf mismatches negotiated ECDSA", leafSignature: x509.SHA256WithRSA, leafCipherCode: TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		{name: "ECDSA leaf mismatches negotiated RSA", leafSignature: x509.ECDSAWithSHA256, leafCipherCode: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
	} {
		t.Run(tc.name, func(t *testing.T) {
			leaf := model.CertHit{Cert: certSignedWith(t, tc.leafSignature)}
			leafRef, _ := tlsCertificateReference(cv.CertHit(t.Context(), leaf).Components)
			compos := cv.tlsToCompos(t.Context(), "127.0.0.1", model.NmapPort{
				PortNumber: 443,
				Protocol:   "tcp",
				Ciphers: []model.SSLEnumCiphers{{
					Name: "TLSv1.2", DirectProbe: true, Certificate: &leaf,
					CertificateCipherSuite: uint16(tc.leafCipherCode),
					Ciphers: []model.SSLCipher{
						{Name: rsaSuite, KexInfo: "x25519"},
						{Name: ecdsaSuite, KexInfo: "x25519"},
					},
				}},
			}, nil)
			index := slices.IndexFunc(compos, func(component cdx.Component) bool {
				return component.CryptoProperties != nil && component.CryptoProperties.ProtocolProperties != nil
			})
			require.NotEqual(t, -1, index)
			protocol := compos[index].CryptoProperties.ProtocolProperties
			require.Equal(t, leafRef, protocol.CryptoRefArray)
			require.NotNil(t, protocol.CipherSuites)
			require.Len(t, *protocol.CipherSuites, 2)
			require.Equal(t, rsaSuite, (*protocol.CipherSuites)[0].Name)
			require.Equal(t, ecdsaSuite, (*protocol.CipherSuites)[1].Name)
			algorithms := make(map[cdx.BOMReference]*cdx.CryptoAlgorithmProperties)
			for _, algorithm := range compos[index+1:] {
				algorithms[cdx.BOMReference(algorithm.BOMRef)] = algorithm.CryptoProperties.AlgorithmProperties
			}
			for _, suite := range *protocol.CipherSuites {
				require.NotNil(t, suite.Algorithms)
				var exchange, authentication []string
				for _, ref := range *suite.Algorithms {
					algorithm := algorithms[ref]
					require.NotNil(t, algorithm)
					switch algorithm.Primitive {
					case cdx.CryptoPrimitiveKeyAgree:
						exchange = append(exchange, algorithm.ParameterSetIdentifier)
					case cdx.CryptoPrimitiveSignature:
						authentication = append(authentication, algorithm.ParameterSetIdentifier)
					}
				}
				require.Equal(t, []string{"x25519"}, exchange, suite.Name)
				if suite.Name == tc.matchingSuite {
					require.Equal(t, []string{tc.authSize}, authentication, suite.Name)
				} else {
					require.Empty(t, authentication, suite.Name)
				}
			}
		})
	}
}

func TestDirectProbeDHEUsesObservedSize(t *testing.T) {
	cv := NewConverter().WithTLSCapabilities(true)
	for _, tc := range []struct {
		name   string
		direct bool
		kex    string
		want   []string
	}{
		{name: "direct without parameters", direct: true},
		{name: "direct with parameters", direct: true, kex: "3072", want: []string{"DHE-3072"}},
		{name: "nmap default", want: []string{"DHE-2048"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			compos := cv.tlsCipherToCompos(t.Context(), model.SSLEnumCiphers{
				Name: "TLSv1.2", DirectProbe: tc.direct,
				Ciphers: []model.SSLCipher{{Name: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", KexInfo: tc.kex}},
			}, nil, tlsAuthKey{}, "", nil)
			require.NotNil(t, compos[0].CryptoProperties.ProtocolProperties.CipherSuites)
			var names []string
			for _, algorithm := range compos[1:] {
				if algorithm.CryptoProperties.AlgorithmProperties.Primitive == cdx.CryptoPrimitiveKeyAgree {
					names = append(names, algorithm.Name)
				}
			}
			require.Equal(t, tc.want, names)
		})
	}
}

func TestDirectProbeRSAUsesObservedSize(t *testing.T) {
	cv := NewConverter().WithTLSCapabilities(true)
	key, err := cdxtest.GenRSAPrivateKey(3072)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	certificate, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	rsaLeaf := model.CertHit{Cert: certificate}
	ecdsaLeaf := model.CertHit{Cert: certSignedWith(t, x509.ECDSAWithSHA256)}
	const (
		aes128 = "TLS_RSA_WITH_AES_128_GCM_SHA256"
		aes256 = "TLS_RSA_WITH_AES_256_GCM_SHA384"
	)
	for _, tc := range []struct {
		name           string
		direct         bool
		leaf           *model.CertHit
		leafCipherCode CipherSuiteCode
		kex            [2]string
		want           [2]string
	}{
		{name: "direct without an exact leaf", direct: true},
		{name: "direct with an ECDSA leaf", direct: true, leaf: &ecdsaLeaf, leafCipherCode: TLS_RSA_WITH_AES_128_GCM_SHA256},
		{name: "direct with an unscoped RSA leaf", direct: true, leaf: &rsaLeaf},
		{name: "direct leaf applies to its negotiated suite", direct: true, leaf: &rsaLeaf, leafCipherCode: TLS_RSA_WITH_AES_128_GCM_SHA256, want: [2]string{"RSA-3072", ""}},
		{name: "direct with measured exchange sizes", direct: true, leaf: &rsaLeaf, leafCipherCode: TLS_RSA_WITH_AES_128_GCM_SHA256, kex: [2]string{"4096", "2048"}, want: [2]string{"RSA-4096", "RSA-2048"}},
		{name: "nmap default", want: [2]string{"RSA-2048", "RSA-2048"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			compos := cv.tlsToCompos(t.Context(), "127.0.0.1", model.NmapPort{
				PortNumber: 443,
				Protocol:   "tcp",
				TLSCerts:   []model.CertHit{rsaLeaf},
				Ciphers: []model.SSLEnumCiphers{{
					Name: "TLSv1.2", DirectProbe: tc.direct, Certificate: tc.leaf,
					CertificateCipherSuite: uint16(tc.leafCipherCode),
					Ciphers: []model.SSLCipher{
						{Name: aes128, KexInfo: tc.kex[0]},
						{Name: aes256, KexInfo: tc.kex[1]},
					},
				}},
			}, nil)
			index := slices.IndexFunc(compos, func(component cdx.Component) bool {
				return component.CryptoProperties != nil && component.CryptoProperties.ProtocolProperties != nil
			})
			require.NotEqual(t, -1, index)
			protocol := compos[index].CryptoProperties.ProtocolProperties
			if tc.leaf != nil {
				leafRef, _ := tlsCertificateReference(cv.CertHit(t.Context(), *tc.leaf).Components)
				require.Equal(t, leafRef, protocol.CryptoRefArray)
			}
			require.NotNil(t, protocol.CipherSuites)
			require.Len(t, *protocol.CipherSuites, 2)
			require.Equal(t, aes128, (*protocol.CipherSuites)[0].Name)
			require.Equal(t, aes256, (*protocol.CipherSuites)[1].Name)
			exchanges := make(map[cdx.BOMReference]string)
			for _, algorithm := range compos[index+1:] {
				if algorithm.CryptoProperties.AlgorithmProperties.Primitive == cdx.CryptoPrimitiveKeyAgree {
					exchanges[cdx.BOMReference(algorithm.BOMRef)] = algorithm.Name
				}
			}
			for i, suite := range *protocol.CipherSuites {
				require.NotNil(t, suite.Algorithms)
				var names []string
				for _, ref := range *suite.Algorithms {
					if name := exchanges[ref]; name != "" {
						names = append(names, name)
					}
				}
				if tc.want[i] == "" {
					require.Empty(t, names, suite.Name)
				} else {
					require.Equal(t, []string{tc.want[i]}, names, suite.Name)
				}
			}
		})
	}
}

func TestDirectProbeRetainsKnownCamelliaSuite(t *testing.T) {
	cv := NewConverter().WithTLSCapabilities(true)
	compos := cv.tlsCipherToCompos(t.Context(), model.SSLEnumCiphers{
		Name: "TLSv1.2", DirectProbe: true,
		Ciphers: []model.SSLCipher{{Name: "TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256"}},
	}, nil, tlsAuthKey{}, "", nil)
	protocol := compos[0].CryptoProperties.ProtocolProperties
	require.NotNil(t, protocol.CipherSuites)
	require.Equal(t, []cdx.CipherSuite{{Name: "TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256", Identifiers: &[]string{"0xC0", "0x7C"}}}, *protocol.CipherSuites)
}

func TestLegacyWireCipherIdentifiers(t *testing.T) {
	cv := NewConverter().WithTLSCapabilities(true)
	for _, row := range []struct {
		name        string
		code        uint32
		wantName    string
		identifiers []string
	}{
		{"SSLv2", 0x010080, "SSL2_RC4_128_WITH_MD5", []string{"0x01", "0x00", "0x80"}},
		{"SSLv2", 0x123456, "0x123456", []string{"0x12", "0x34", "0x56"}},
		{"SSLv3", 0x0009, "TLS_RSA_WITH_DES_CBC_SHA", []string{"0x00", "0x09"}},
		{"SSLv3", 0x002f, "TLS_RSA_WITH_AES_128_CBC_SHA", []string{"0x00", "0x2F"}},
		{"SSLv3", 0xfeff, "0xFEFF", []string{"0xFE", "0xFF"}},
	} {
		t.Run(row.wantName, func(t *testing.T) {
			compos := cv.tlsCipherToCompos(t.Context(), model.SSLEnumCiphers{
				Name: row.name, LegacyProbe: true, Ciphers: []model.SSLCipher{SSLWireCipher(row.code)},
			}, nil, tlsAuthKey{}, "", nil)
			protocol := compos[0].CryptoProperties.ProtocolProperties
			require.NotNil(t, protocol.CipherSuites)
			require.Len(t, *protocol.CipherSuites, 1)
			suite := (*protocol.CipherSuites)[0]
			require.Equal(t, row.wantName, suite.Name)
			require.Equal(t, &row.identifiers, suite.Identifiers)
			if row.code != 0x002f {
				require.Nil(t, suite.Algorithms)
			}
		})
	}
}

func TestParseTLSVersion(t *testing.T) {
	tests := []struct {
		input    string
		expected TLSInfo
	}{
		{"TLSv1.3", TLSInfo{"tls", "1.3", "1.3.6.1.5.5.7.6.2"}},
		{"TLSv1.2", TLSInfo{"tls", "1.2", "1.3.6.1.5.5.7.6.1"}},
		{"SSLv3", TLSInfo{"ssl", "3.0", "1.3.6.1.4.1.311.10.3.2"}},
		{"TLS 1.0", TLSInfo{"tls", "1.0", "1.3.6.1.4.1.311.10.3.3"}},
		{"unknown", TLSInfo{"n/a", "n/a", "n/a"}},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			result := ParseTLSInfo(tt.input)
			require.Equal(t, tt.expected, result)
		})
	}
}

func TestParseSSHHostKey(t *testing.T) {
	key := model.SSHHostKey{
		Type:        "ssh-ed25519",
		Bits:        "256",
		Key:         "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE",
		Fingerprint: "aa:bb:cc:dd",
	}

	t.Run("without ilm properties", func(t *testing.T) {
		c := NewConverter().WithIlmExtensions(false)

		compo := c.ParseSSHHostKey(key)
		require.Equal(t, "crypto/algorithm/ssh-ed25519@256", compo.BOMRef)
		require.Equal(t, "ssh-ed25519", compo.Name)
		require.Equal(t, cdx.ComponentTypeCryptographicAsset, compo.Type)
		require.NotNil(t, compo.CryptoProperties)
		require.Equal(t, cdx.CryptoAssetTypeAlgorithm, compo.CryptoProperties.AssetType)
		require.NotNil(t, compo.CryptoProperties.AlgorithmProperties)
		require.Equal(t, "ed25519@1.3.101.112", compo.CryptoProperties.AlgorithmProperties.ParameterSetIdentifier)
		require.Equal(t, "ed25519@1.3.101.112", compo.CryptoProperties.OID)
		require.Nil(t, compo.Properties)
	})

	t.Run("with ilm properties", func(t *testing.T) {
		c := NewConverter().WithIlmExtensions(true)

		compo := c.ParseSSHHostKey(key)
		require.NotNil(t, compo.Properties)
		props := *compo.Properties
		// Expect ilm added content and fingerprint properties
		foundContent := false
		foundFingerprint := false
		for _, p := range props {
			if p.Name == ilm.SSHHostKeyContent {
				require.Equal(t, key.Key, p.Value)
				foundContent = true
			}
			if p.Name == ilm.SSHHostKeyFingerprintContent {
				require.Equal(t, key.Fingerprint, p.Value)
				foundFingerprint = true
			}
		}
		require.True(t, foundContent)
		require.True(t, foundFingerprint)
	})
}

func TestParseTLSInfo(t *testing.T) {
	tests := []struct {
		input    string
		expected TLSInfo
	}{
		{"TLSv1.3", TLSInfo{Name: "tls", Version: "1.3", OID: "1.3.6.1.5.5.7.6.2"}},
		{"SSLv3", TLSInfo{Name: "ssl", Version: "3.0", OID: "1.3.6.1.4.1.311.10.3.2"}},
		{"TLS 1.2", TLSInfo{Name: "tls", Version: "1.2", OID: "1.3.6.1.5.5.7.6.1"}},
		{"unknown", TLSInfo{Name: "n/a", Version: "n/a", OID: "n/a"}},
	}
	for _, tt := range tests {
		info := ParseTLSInfo(tt.input)
		require.Equal(t, tt.expected, info)
	}
}

func TestPublicKeySizeFromPkeyRef(t *testing.T) {
	require.Equal(t, "2048", publicKeySizeFromPkeyRef("crypto/algorithm/rsa-2048@sha256:foo"))
	require.Equal(t, "secp256r1", publicKeySizeFromPkeyRef("crypto/algorithm/ecdsa-secp256r1@sha256:bar"))
	require.Equal(t, "", publicKeySizeFromPkeyRef("crypto/algorithm/unknown@sha256:baz"))
	require.Equal(t, "", publicKeySizeFromPkeyRef(""))
}

func TestParseSSHAlgorithm(t *testing.T) {
	prop := parseSSHAlgorithm("ecdsa-sha2-nistp256")
	require.Equal(t, "nistp256@1.2.840.10045.3.1.7", prop.ParameterSetIdentifier)
	require.Equal(t, cdx.CryptoPrimitiveSignature, prop.Primitive)
	require.NotNil(t, prop.CryptoFunctions)

	prop = parseSSHAlgorithm("ssh-ed25519")
	require.Equal(t, "ed25519@1.3.101.112", prop.ParameterSetIdentifier)

	prop = parseSSHAlgorithm("unknown-algo")
	require.Equal(t, "unknown", prop.ParameterSetIdentifier)
	require.Equal(t, "", prop.Curve)
}

func TestParseSSHHostKey2(t *testing.T) {
	cv := NewConverter()
	key := model.SSHHostKey{Type: "ecdsa-sha2-nistp256", Bits: "256"}
	compo := cv.ParseSSHHostKey(key)
	require.Equal(t, "crypto/algorithm/ecdsa-sha2-nistp256@256", compo.BOMRef)
	require.Equal(t, "ecdsa-sha2-nistp256", compo.Name)
	require.Equal(t, cdx.ComponentTypeCryptographicAsset, compo.Type)
	require.NotNil(t, compo.CryptoProperties)
	require.Equal(t, cdx.CryptoAssetTypeAlgorithm, compo.CryptoProperties.AssetType)
	require.Equal(t, "nistp256@1.2.840.10045.3.1.7", compo.CryptoProperties.OID)
}

func TestParseTLSCiphers(t *testing.T) {
	cv := NewConverter()
	ciphers := []model.SSLCipher{
		{Name: "TLS_AES_128_GCM_SHA256"},
		{Name: "TLS_RSA_WITH_AES_128_CBC_SHA"},
	}
	suites := cv.parseTLSCiphers(t.Context(), model.SSLEnumCiphers{Ciphers: ciphers}, tlsAuthKey{})
	require.Len(t, suites, 2)
	require.Equal(t, "TLS_AES_128_GCM_SHA256", suites[0].name)
	require.Equal(t, "TLS_RSA_WITH_AES_128_CBC_SHA", suites[1].name)
	require.NotEmpty(t, suites[0].identifiers)
	require.NotEmpty(t, suites[0].compos)
}

func TestCipherSuite_cdx(t *testing.T) {
	compos := []cdx.Component{
		{BOMRef: "ref1"},
		{BOMRef: "ref2"},
	}
	cs := cipherSuite{
		name:        "TLS_AES_128_GCM_SHA256",
		compos:      compos,
		identifiers: []string{"0x13", "0x01"},
	}
	cdxSuite := cs.cdx()
	require.Equal(t, "TLS_AES_128_GCM_SHA256", cdxSuite.Name)
	require.NotNil(t, cdxSuite.Algorithms)
	require.Len(t, *cdxSuite.Algorithms, 2)
	require.Equal(t, "ref1", string((*cdxSuite.Algorithms)[0]))
	require.Equal(t, []string{"0x13", "0x01"}, *cdxSuite.Identifiers)
}

func TestTlsCipherToCompos(t *testing.T) {
	cv := NewConverter()
	cipherEnum := model.SSLEnumCiphers{
		Name: "TLSv1.3",
		Ciphers: []model.SSLCipher{
			{Name: "TLS_AES_128_GCM_SHA256"},
			{Name: "TLS_AES_256_GCM_SHA384"},
		},
	}
	compos := cv.tlsCipherToCompos(t.Context(), cipherEnum, nil, tlsAuthKey{}, "", nil)
	require.NotEmpty(t, compos)
	require.Equal(t, "TLSv1.3", compos[0].Name)
	require.Equal(t, cdx.ComponentTypeCryptographicAsset, compos[0].Type)
	require.NotNil(t, compos[0].CryptoProperties)
	require.Equal(t, cdx.CryptoAssetTypeProtocol, compos[0].CryptoProperties.AssetType)
	require.NotNil(t, compos[0].CryptoProperties.ProtocolProperties)
	require.Equal(t, "1.3", compos[0].CryptoProperties.ProtocolProperties.Version)
	require.NotNil(t, compos[0].CryptoProperties.ProtocolProperties.CipherSuites)
	require.Len(t, *compos[0].CryptoProperties.ProtocolProperties.CipherSuites, 2)
}
