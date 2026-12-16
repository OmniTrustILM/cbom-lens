package cdxprops

import (
	"crypto/x509"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops/cdxtest"
	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops/ilm"
	"github.com/stretchr/testify/require"
)

func TestSignatureAlgorithmReference_RSASSAPSS(t *testing.T) {
	t.Parallel()

	const oid = "1.2.840.113549.1.1.10"
	refs := make(map[string]string)
	for _, tt := range []struct {
		algorithm x509.SignatureAlgorithm
		paramSet  string
	}{
		{x509.SHA256WithRSAPSS, "256"},
		{x509.SHA384WithRSAPSS, "384"},
	} {
		t.Run(tt.paramSet, func(t *testing.T) {
			cert, err := (cdxtest.CertBuilder{}).WithSignatureAlgorithm(tt.algorithm).Generate()
			require.NoError(t, err)
			baseline, _ := NewConverter().signatureAlgorithmComponents(t.Context(), cert.Cert.SignatureAlgorithm, cert.Der)
			extended, _ := NewConverter().WithIlmExtensions(true).signatureAlgorithmComponents(t.Context(), cert.Cert.SignatureAlgorithm, cert.Der)
			require.Equal(t, oid, baseline.CryptoProperties.OID)
			require.Equal(t, tt.paramSet, baseline.CryptoProperties.AlgorithmProperties.ParameterSetIdentifier)
			require.NotEmpty(t, baseline.BOMRef)
			refs[tt.paramSet] = baseline.BOMRef
			require.Equal(t, "RSASSA-PSS", cdxtest.GetProp(extended, ilm.SignatureAlgorithmFamily))
			require.Equal(t, baseline.BOMRef, extended.BOMRef)
		})
	}
	require.NotEqual(t, refs["256"], refs["384"])
}

func TestCurveInformation(t *testing.T) {
	tests := []struct {
		name   string
		sigAlg x509.SignatureAlgorithm
		want   string
	}{
		{"ECDSAWithSHA1", x509.ECDSAWithSHA1, "secp256r1"},
		{"ECDSAWithSHA256", x509.ECDSAWithSHA256, "secp256r1"},
		{"ECDSAWithSHA384", x509.ECDSAWithSHA384, "secp384r1"},
		{"ECDSAWithSHA512", x509.ECDSAWithSHA512, "secp521r1"},
		{"NonECDSA", x509.SHA256WithRSA, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := curveInformation(tt.sigAlg)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestGetAlgorithmProperties_Table(t *testing.T) {
	tests := []struct {
		name           string
		sigAlg         x509.SignatureAlgorithm
		wantHash       string
		wantParamSetID string
		wantPadding    cdx.CryptoPadding
		wantFamily     string
	}{
		{
			name:           "SHA256WithRSA",
			sigAlg:         x509.SHA256WithRSA,
			wantHash:       "SHA-256",
			wantParamSetID: "256",
			wantPadding:    cdx.CryptoPaddingPKCS1v15,
			wantFamily:     "RSASSA-PKCS1",
		},
		{
			name:           "SHA512WithRSAPSS",
			sigAlg:         x509.SHA512WithRSAPSS,
			wantHash:       "SHA-512",
			wantParamSetID: "512",
			wantPadding:    cdx.CryptoPadding(""), // no padding set for RSASSA-PSS in code
			wantFamily:     "RSASSA-PSS",
		},
		{
			name:           "PureEd25519",
			sigAlg:         x509.PureEd25519,
			wantHash:       "SHA-512",
			wantParamSetID: "256",
			wantPadding:    cdx.CryptoPadding(""),
			wantFamily:     "EdDSA",
		},
		{
			name:           "Unknown",
			sigAlg:         x509.UnknownSignatureAlgorithm,
			wantHash:       "",
			wantParamSetID: "0",
			wantPadding:    cdx.CryptoPadding(""),
			wantFamily:     "Unknown",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var c Converter
			// enable ilm-specific properties
			// set the unexported flag directly (test in same package)
			c.ilm = true

			cryptoProps, props, hash := c.getAlgorithmProperties(tt.sigAlg, "")

			// cryptoProps checks
			require.Equal(t, tt.wantParamSetID, cryptoProps.ParameterSetIdentifier)
			// Padding is an enum; compare directly
			require.Equal(t, tt.wantPadding, cryptoProps.Padding)
			require.Equal(t, cdx.CryptoPrimitiveSignature, cryptoProps.Primitive)
			require.Empty(t, cryptoProps.ExecutionEnvironment)
			require.Empty(t, cryptoProps.ImplementationPlatform)

			// hash
			require.Equal(t, tt.wantHash, hash)

			// ilm property should be present and first property when ilm==true
			require.GreaterOrEqual(t, len(props), 1)
			found := false
			for _, p := range props {
				if p.Name == ilm.SignatureAlgorithmFamily {
					require.Equal(t, tt.wantFamily, p.Value)
					found = true
				}
			}
			require.True(t, found, "expected ilm signature algorithm family property to be present")
		})
	}
}

func TestGetAlgorithmProperties_NoIlm(t *testing.T) {
	var c Converter
	c.ilm = false

	_, props, _ := c.getAlgorithmProperties(x509.SHA256WithRSA, "")
	// when ilm flag is false, no ilm-specific properties should be returned
	for _, p := range props {
		require.NotEqual(t, ilm.SignatureAlgorithmFamily, p.Name)
	}
}

func TestSigAlgRefMap(t *testing.T) {
	require.Equal(t, cdx.BOMReference("crypto/algorithm/sha-256-rsa@1.2.840.113549.1.1.11"), sigAlgRef[x509.SHA256WithRSA])
	require.Equal(t, cdx.BOMReference("crypto/algorithm/ed25519@1.3.101.112"), sigAlgRef[x509.PureEd25519])
}

func TestPqcSigOIDRefMap(t *testing.T) {
	require.Equal(t, cdx.BOMReference("crypto/algorithm/ml-dsa-44@2.16.840.1.101.3.4.3.17"), pqcSigOIDRef["2.16.840.1.101.3.4.3.17"])
	require.Equal(t, cdx.BOMReference("crypto/algorithm/xmss-hashsig@1.3.6.1.5.5.7.6.34"), pqcSigOIDRef["1.3.6.1.5.5.7.6.34"])
}

func TestRegistryHasMLKEMEntries(t *testing.T) {
	// ML-KEM is a registry entry; TestRegistryMatchesStandards covers it
	// against FIPS 203 and the NIST CSOR.
	require.Contains(t, unsupportedAlgorithms, "2.16.840.1.101.3.4.4.1")
	require.Equal(t, "ML-KEM-512", unsupportedAlgorithms["2.16.840.1.101.3.4.4.1"].name)
	require.Equal(t, "XMSS", unsupportedAlgorithms["1.3.6.1.5.5.7.6.34"].name)
}

func TestCurveInformation2(t *testing.T) {
	require.Equal(t, "secp256r1", curveInformation(x509.ECDSAWithSHA256))
	require.Equal(t, "secp384r1", curveInformation(x509.ECDSAWithSHA384))
	require.Equal(t, "secp521r1", curveInformation(x509.ECDSAWithSHA512))
	require.Equal(t, "", curveInformation(x509.SHA256WithRSA))
}

func TestGetAlgorithmProperties(t *testing.T) {
	cv := Converter{}
	props, extra, hash := cv.getAlgorithmProperties(x509.SHA256WithRSA, "")
	require.Equal(t, cdx.CryptoPrimitiveSignature, props.Primitive)
	require.Equal(t, "256", props.ParameterSetIdentifier)
	require.Equal(t, cdx.CryptoPaddingPKCS1v15, props.Padding)
	require.Equal(t, "SHA-256", hash)
	require.NotNil(t, props.ClassicalSecurityLevel)
	require.Equal(t, 112, *props.ClassicalSecurityLevel)
	require.Empty(t, props.Curve)
	require.Empty(t, extra)

	props, _, hash = cv.getAlgorithmProperties(x509.ECDSAWithSHA384, "")
	require.Equal(t, "secp384r1", props.Curve)
	require.Equal(t, "SHA-384", hash)
	require.NotNil(t, props.ClassicalSecurityLevel)
	require.Equal(t, 192, *props.ClassicalSecurityLevel)

	props, _, hash = cv.getAlgorithmProperties(x509.PureEd25519, "")
	require.Equal(t, "256", props.ParameterSetIdentifier)
	require.Equal(t, "SHA-512", hash)
	require.Equal(t, 128, *props.ClassicalSecurityLevel)
}

func TestGetAlgorithmProperties_oidfallback(t *testing.T) {
	cv := Converter{}
	props, extra, hash := cv.getAlgorithmProperties(-1, "2.16.840.1.101.3.4.3.31")
	require.Equal(t, cdx.CryptoPrimitiveSignature, props.Primitive)
	require.Equal(t, "256F", props.ParameterSetIdentifier)
	require.EqualValues(t, "", props.Padding)
	require.Equal(t, "SHAKE-256", hash)
	require.NotNil(t, props.ClassicalSecurityLevel)
	require.Equal(t, 256, *props.ClassicalSecurityLevel)
	require.Empty(t, props.Curve)
	require.Empty(t, extra)
}

func TestGetAlgorithmProperties_oidfallback_nope(t *testing.T) {
	cv := Converter{}
	_, _, hash := cv.getAlgorithmProperties(-1, "0.0.0.0")
	require.Equal(t, "", hash)
}

func TestConverter_getAlgorithmProperties(t *testing.T) {
	tests := []struct {
		name           string
		ilm            bool
		sigAlg         x509.SignatureAlgorithm
		wantFamily     string
		wantParamSetID string
		wantHash       string
		wantPadding    cdx.CryptoPadding
		// nil means the field must be omitted: an unrecognised algorithm has no
		// established classical level, which 0 would wrongly assert.
		wantClassical *int
	}{
		{"MD2WithRSA", false, x509.MD2WithRSA, "RSASSA-PKCS1", "128", "MD2", "", ptr(0)},
		{"MD5WithRSA", false, x509.MD5WithRSA, "RSASSA-PKCS1", "128", "MD5", "", ptr(0)},
		{"SHA1WithRSA", false, x509.SHA1WithRSA, "RSASSA-PKCS1", "160", "SHA-1", "", ptr(0)},
		{"SHA256WithRSA", false, x509.SHA256WithRSA, "RSASSA-PKCS1", "256", "SHA-256", cdx.CryptoPaddingPKCS1v15, ptr(112)},
		{"SHA384WithRSA", false, x509.SHA384WithRSA, "RSASSA-PKCS1", "384", "SHA-384", cdx.CryptoPaddingPKCS1v15, ptr(128)},
		{"SHA512WithRSA", false, x509.SHA512WithRSA, "RSASSA-PKCS1", "512", "SHA-512", cdx.CryptoPaddingPKCS1v15, ptr(256)},
		{"SHA256WithRSAPSS", false, x509.SHA256WithRSAPSS, "RSASSA-PSS", "256", "SHA-256", "", ptr(112)},
		{"SHA384WithRSAPSS", false, x509.SHA384WithRSAPSS, "RSASSA-PSS", "384", "SHA-384", "", ptr(128)},
		{"SHA512WithRSAPSS", false, x509.SHA512WithRSAPSS, "RSASSA-PSS", "512", "SHA-512", "", ptr(256)},
		{"ECDSAWithSHA1", false, x509.ECDSAWithSHA1, "ECDSA", "160", "SHA-1", "", ptr(0)},
		{"ECDSAWithSHA256", false, x509.ECDSAWithSHA256, "ECDSA", "256", "SHA-256", "", ptr(128)},
		{"ECDSAWithSHA384", false, x509.ECDSAWithSHA384, "ECDSA", "384", "SHA-384", "", ptr(192)},
		{"ECDSAWithSHA512", false, x509.ECDSAWithSHA512, "ECDSA", "512", "SHA-512", "", ptr(256)},
		{"DSAWithSHA1", false, x509.DSAWithSHA1, "DSA", "160", "SHA-1", "", ptr(0)},
		{"DSAWithSHA256", false, x509.DSAWithSHA256, "DSA", "256", "SHA-256", "", ptr(112)},
		{"PureEd25519", false, x509.PureEd25519, "EdDSA", "256", "SHA-512", "", ptr(128)},
		{"Unknown", false, x509.SignatureAlgorithm(999), "Unknown", "0", "", "", nil},
		{"SHA256WithRSA ilm", true, x509.SHA256WithRSA, "RSASSA-PKCS1", "256", "SHA-256", cdx.CryptoPaddingPKCS1v15, ptr(112)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := Converter{ilm: tt.ilm}
			got, props, hash := c.getAlgorithmProperties(tt.sigAlg, "")

			if got.ParameterSetIdentifier != tt.wantParamSetID {
				t.Errorf("ParameterSetIdentifier = %v, want %v", got.ParameterSetIdentifier, tt.wantParamSetID)
			}
			if hash != tt.wantHash {
				t.Errorf("hash = %v, want %v", hash, tt.wantHash)
			}
			if got.Padding != tt.wantPadding {
				t.Errorf("Padding = %v, want %v", got.Padding, tt.wantPadding)
			}
			switch {
			case tt.wantClassical == nil:
				if got.ClassicalSecurityLevel != nil {
					t.Errorf("ClassicalSecurityLevel = %v, want it omitted", *got.ClassicalSecurityLevel)
				}
			case got.ClassicalSecurityLevel == nil:
				t.Errorf("ClassicalSecurityLevel omitted, want %v", *tt.wantClassical)
			case *got.ClassicalSecurityLevel != *tt.wantClassical:
				t.Errorf("ClassicalSecurityLevel = %v, want %v", *got.ClassicalSecurityLevel, *tt.wantClassical)
			}
			if tt.ilm {
				if len(props) == 0 || props[0].Value != tt.wantFamily {
					t.Errorf("ilm prop Value = %v, want %v", props, tt.wantFamily)
				}
			}
		})
	}
}
