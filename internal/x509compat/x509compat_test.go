package x509compat_test

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops/cdxtest"
	"github.com/OmniTrustILM/cbom-lens/internal/x509compat"
	"github.com/stretchr/testify/require"
)

var (
	oidMLDSA65         = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	oidSHA256WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	goUnknownPKIXError = "x509: unknown public key algorithm"
	goUnknownPKCS8     = "x509: PKCS#8 wrapping contained private key with unknown algorithm: 2.16.840.1.101.3.4.3.18"
)

func mldsaKey(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	return key
}

func mldsaCA(t *testing.T, key *mldsa.PrivateKey) ([]byte, *x509.Certificate) {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ml-dsa.example"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return der, cert
}

func garbageMLDSASPKI(t *testing.T) []byte {
	t.Helper()
	der, err := asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: oidMLDSA65},
		PublicKey: asn1.BitString{Bytes: []byte{1, 2, 3, 4}, BitLength: 32},
	})
	require.NoError(t, err)
	return der
}

func csrWithSPKI(t *testing.T, spki []byte) []byte {
	t.Helper()
	name, err := asn1.Marshal(pkix.Name{CommonName: "csr.example"}.ToRDNSequence())
	require.NoError(t, err)
	type info struct {
		Version    int
		Subject    asn1.RawValue
		PublicKey  asn1.RawValue
		Attributes []asn1.RawValue `asn1:"tag:0"`
	}
	der, err := asn1.Marshal(struct {
		Info      info
		SigAlg    pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}{
		Info: info{
			Subject:    asn1.RawValue{FullBytes: name},
			PublicKey:  asn1.RawValue{FullBytes: spki},
			Attributes: []asn1.RawValue{},
		},
		SigAlg:    pkix.AlgorithmIdentifier{Algorithm: oidSHA256WithRSA},
		Signature: asn1.BitString{Bytes: []byte{0}, BitLength: 8},
	})
	require.NoError(t, err)
	return der
}

func TestParseCertificate_MLDSAIsUnknown(t *testing.T) {
	t.Parallel()
	der, _ := mldsaCA(t, mldsaKey(t))

	cert, err := x509compat.ParseCertificate(der)
	require.NoError(t, err)
	require.Equal(t, x509.UnknownPublicKeyAlgorithm, cert.PublicKeyAlgorithm)
	require.Nil(t, cert.PublicKey)
	require.Equal(t, x509.UnknownSignatureAlgorithm, cert.SignatureAlgorithm)
	require.Equal(t, der, cert.Raw)
}

func TestParseCertificate_MalformedMLDSAKeyStillParses(t *testing.T) {
	t.Parallel()
	spki := garbageMLDSASPKI(t)
	der, err := cdxtest.CertWithSPKI(spki)
	require.NoError(t, err)

	_, goErr := x509.ParseCertificate(der)
	require.Error(t, goErr, "crypto/x509 refuses a malformed ML-DSA key")

	cert, err := x509compat.ParseCertificate(der)
	require.NoError(t, err)
	require.Equal(t, x509.UnknownPublicKeyAlgorithm, cert.PublicKeyAlgorithm)
	require.Nil(t, cert.PublicKey)
	require.Equal(t, der, cert.Raw, "the raw certificate is the original DER")
	require.Equal(t, spki, cert.RawSubjectPublicKeyInfo, "the key OID byte is restored")
	require.Equal(t, x509.SHA256WithRSA, cert.SignatureAlgorithm)
}

func TestParseCertificate_InputIsNotModified(t *testing.T) {
	t.Parallel()
	der, err := cdxtest.CertWithSPKI(garbageMLDSASPKI(t))
	require.NoError(t, err)
	orig := append([]byte(nil), der...)

	_, err = x509compat.ParseCertificate(der)
	require.NoError(t, err)
	require.Equal(t, orig, der)
}

func TestParseCertificate_OtherErrorsAreGos(t *testing.T) {
	t.Parallel()
	garbage := []byte{0x30, 0x03, 0x02, 0x01, 0x01}
	_, goErr := x509.ParseCertificate(garbage)
	require.Error(t, goErr)

	_, err := x509compat.ParseCertificate(garbage)
	require.EqualError(t, err, goErr.Error())
}

func TestParseCertificate_ClassicalUnchanged(t *testing.T) {
	t.Parallel()
	ss, err := cdxtest.GenSelfSignedCert()
	require.NoError(t, err)

	cert, err := x509compat.ParseCertificate(ss.Der)
	require.NoError(t, err)
	require.Equal(t, ss.Cert.PublicKeyAlgorithm, cert.PublicKeyAlgorithm)
	require.Equal(t, ss.Cert.SignatureAlgorithm, cert.SignatureAlgorithm)
	require.NotNil(t, cert.PublicKey)
}

func TestParseCertificates(t *testing.T) {
	t.Parallel()
	ss, err := cdxtest.GenSelfSignedCert()
	require.NoError(t, err)
	malformed, err := cdxtest.CertWithSPKI(garbageMLDSASPKI(t))
	require.NoError(t, err)
	valid, _ := mldsaCA(t, mldsaKey(t))

	t.Run("all parse", func(t *testing.T) {
		t.Parallel()
		certs, err := x509compat.ParseCertificates(append(append([]byte(nil), ss.Der...), valid...))
		require.NoError(t, err)
		require.Len(t, certs, 2)
		require.Equal(t, x509.UnknownPublicKeyAlgorithm, certs[1].PublicKeyAlgorithm)
	})
	t.Run("malformed ML-DSA key among them", func(t *testing.T) {
		t.Parallel()
		certs, err := x509compat.ParseCertificates(append(append([]byte(nil), ss.Der...), malformed...))
		require.NoError(t, err)
		require.Len(t, certs, 2)
		require.Equal(t, malformed, certs[1].Raw)
	})
	t.Run("trailing garbage gives Go 1.26's error", func(t *testing.T) {
		t.Parallel()
		der := append(append([]byte(nil), malformed...), 0x01)
		_, err := x509compat.ParseCertificates(der)
		require.EqualError(t, err, "x509: malformed certificate")
	})
	t.Run("an unparseable certificate gives Go 1.26's error", func(t *testing.T) {
		t.Parallel()
		der := append(append([]byte(nil), malformed...), 0x30, 0x03, 0x02, 0x01, 0x01)
		_, err := x509compat.ParseCertificates(der)
		require.EqualError(t, err, "x509: malformed tbs certificate")
	})
	t.Run("a leading non-certificate element is an error", func(t *testing.T) {
		t.Parallel()
		der := append([]byte{0x02, 0x01, 0x01}, malformed...)
		certs, err := x509compat.ParseCertificates(der)
		require.Nil(t, certs)
		require.EqualError(t, err, "x509: malformed certificate")
	})
}

func TestParseCertificateRequest(t *testing.T) {
	t.Parallel()

	t.Run("ML-DSA is unknown", func(t *testing.T) {
		t.Parallel()
		der, err := x509.CreateCertificateRequest(rand.Reader,
			&x509.CertificateRequest{Subject: pkix.Name{CommonName: "csr.example"}}, mldsaKey(t))
		require.NoError(t, err)

		csr, err := x509compat.ParseCertificateRequest(der)
		require.NoError(t, err)
		require.Equal(t, x509.UnknownPublicKeyAlgorithm, csr.PublicKeyAlgorithm)
		require.Nil(t, csr.PublicKey)
		require.Equal(t, x509.UnknownSignatureAlgorithm, csr.SignatureAlgorithm)
	})
	t.Run("malformed ML-DSA key still parses", func(t *testing.T) {
		t.Parallel()
		spki := garbageMLDSASPKI(t)
		der := csrWithSPKI(t, spki)
		_, goErr := x509.ParseCertificateRequest(der)
		require.Error(t, goErr)

		csr, err := x509compat.ParseCertificateRequest(der)
		require.NoError(t, err)
		require.Equal(t, x509.UnknownPublicKeyAlgorithm, csr.PublicKeyAlgorithm)
		require.Equal(t, der, csr.Raw)
		require.Equal(t, spki, csr.RawSubjectPublicKeyInfo)
	})
	t.Run("other errors are Go's", func(t *testing.T) {
		t.Parallel()
		_, goErr := x509.ParseCertificateRequest([]byte{0x01})
		_, err := x509compat.ParseCertificateRequest([]byte{0x01})
		require.EqualError(t, err, goErr.Error())
	})
}

func TestParseRevocationList(t *testing.T) {
	t.Parallel()
	key := mldsaKey(t)
	_, ca := mldsaCA(t, key)
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: time.Now(),
		NextUpdate: time.Now().Add(time.Hour),
	}, ca, key)
	require.NoError(t, err)

	crl, err := x509compat.ParseRevocationList(der)
	require.NoError(t, err)
	require.Equal(t, x509.UnknownSignatureAlgorithm, crl.SignatureAlgorithm)

	_, goErr := x509.ParseRevocationList([]byte{0x01})
	_, err = x509compat.ParseRevocationList([]byte{0x01})
	require.EqualError(t, err, goErr.Error())
}

func TestParsePKIXPublicKey(t *testing.T) {
	t.Parallel()

	t.Run("ML-DSA is unknown", func(t *testing.T) {
		t.Parallel()
		der, err := x509.MarshalPKIXPublicKey(mldsaKey(t).Public())
		require.NoError(t, err)
		key, err := x509compat.ParsePKIXPublicKey(der)
		require.Nil(t, key)
		require.EqualError(t, err, goUnknownPKIXError)
	})
	t.Run("malformed ML-DSA is unknown", func(t *testing.T) {
		t.Parallel()
		key, err := x509compat.ParsePKIXPublicKey(garbageMLDSASPKI(t))
		require.Nil(t, key)
		require.EqualError(t, err, goUnknownPKIXError)
	})
	t.Run("trailing data keeps Go's error", func(t *testing.T) {
		t.Parallel()
		key, err := x509compat.ParsePKIXPublicKey(append(garbageMLDSASPKI(t), 0x00))
		require.Nil(t, key)
		require.EqualError(t, err, "x509: trailing data after ASN.1 of public-key")
	})
	t.Run("classical unchanged", func(t *testing.T) {
		t.Parallel()
		ss, err := cdxtest.GenSelfSignedCert()
		require.NoError(t, err)
		key, err := x509compat.ParsePKIXPublicKey(ss.Cert.RawSubjectPublicKeyInfo)
		require.NoError(t, err)
		require.NotNil(t, key)
	})
	t.Run("other errors are Go's", func(t *testing.T) {
		t.Parallel()
		_, goErr := x509.ParsePKIXPublicKey([]byte{0x01})
		_, err := x509compat.ParsePKIXPublicKey([]byte{0x01})
		require.EqualError(t, err, goErr.Error())
	})
}

func TestParsePKCS8PrivateKey(t *testing.T) {
	t.Parallel()

	t.Run("seed-only ML-DSA is unknown", func(t *testing.T) {
		t.Parallel()
		der, err := x509.MarshalPKCS8PrivateKey(mldsaKey(t))
		require.NoError(t, err)
		key, err := x509compat.ParsePKCS8PrivateKey(der)
		require.Nil(t, key)
		require.EqualError(t, err, goUnknownPKCS8)
	})
	t.Run("seed and expanded ML-DSA is unknown", func(t *testing.T) {
		t.Parallel()
		data, err := cdxtest.TestData(cdxtest.MLDSA65PrivateKey)
		require.NoError(t, err)
		block, _ := pem.Decode(data)
		require.NotNil(t, block)
		key, err := x509compat.ParsePKCS8PrivateKey(block.Bytes)
		require.Nil(t, key)
		require.EqualError(t, err, goUnknownPKCS8)
	})
	t.Run("a malformed wrapper keeps Go's error", func(t *testing.T) {
		t.Parallel()
		der, err := asn1.Marshal(struct {
			Version int
			Algo    pkix.AlgorithmIdentifier
			Key     asn1.RawValue
		}{Algo: pkix.AlgorithmIdentifier{Algorithm: oidMLDSA65}, Key: asn1.NullRawValue})
		require.NoError(t, err)
		_, goErr := x509.ParsePKCS8PrivateKey(der)
		require.Error(t, goErr)
		key, err := x509compat.ParsePKCS8PrivateKey(der)
		require.Nil(t, key)
		require.EqualError(t, err, goErr.Error())
	})
	t.Run("classical unchanged", func(t *testing.T) {
		t.Parallel()
		rsaKey, err := cdxtest.GenRSAPrivateKey(2048)
		require.NoError(t, err)
		der, err := x509.MarshalPKCS8PrivateKey(rsaKey)
		require.NoError(t, err)
		key, err := x509compat.ParsePKCS8PrivateKey(der)
		require.NoError(t, err)
		require.NotNil(t, key)
	})
	t.Run("other errors are Go's", func(t *testing.T) {
		t.Parallel()
		_, goErr := x509.ParsePKCS8PrivateKey([]byte{0x01})
		_, err := x509compat.ParsePKCS8PrivateKey([]byte{0x01})
		require.EqualError(t, err, goErr.Error())
	})
}

func TestNormalizeCertificate(t *testing.T) {
	t.Parallel()
	_, cert := mldsaCA(t, mldsaKey(t))
	require.Equal(t, x509.MLDSA, cert.PublicKeyAlgorithm)

	x509compat.NormalizeCertificate(cert)
	require.Equal(t, x509.UnknownPublicKeyAlgorithm, cert.PublicKeyAlgorithm)
	require.Nil(t, cert.PublicKey)
	require.Equal(t, x509.UnknownSignatureAlgorithm, cert.SignatureAlgorithm)

	require.NotPanics(t, func() { x509compat.NormalizeCertificate(nil) })
}
