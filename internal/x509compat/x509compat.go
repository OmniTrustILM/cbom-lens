// Package x509compat wraps the crypto/x509 parsers cbom-lens uses so that
// ML-DSA material comes back the way Go 1.26 returned it: an unknown key and
// signature algorithm, no parsed key, and the same errors. Since Go 1.27,
// crypto/x509 parses ML-DSA itself and refuses a certificate or request whose
// ML-DSA key is malformed. cbom-lens identifies post-quantum algorithms from the
// raw DER through its own registry, and still reports a certificate whose key it
// cannot accept.
package x509compat

import (
	"crypto/mldsa"
	"crypto/x509"
	"crypto/x509/pkix"
	encasn1 "encoding/asn1"
	"errors"
	"fmt"

	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"
)

// maskedOIDByte replaces the last byte of an ML-DSA OID
// (2.16.840.1.101.3.4.3.17-19), giving 2.16.840.1.101.3.4.3.127, which
// crypto/x509 does not know. The encoding keeps its length, so no DER length
// changes.
const maskedOIDByte = 0x7f

var mldsaOIDs = []encasn1.ObjectIdentifier{
	{2, 16, 840, 1, 101, 3, 4, 3, 17},
	{2, 16, 840, 1, 101, 3, 4, 3, 18},
	{2, 16, 840, 1, 101, 3, 4, 3, 19},
}

var errUnknownPublicKeyAlgorithm = errors.New("x509: unknown public key algorithm")

// ParseCertificate is x509.ParseCertificate with Go 1.26 ML-DSA behaviour.
func ParseCertificate(der []byte) (*x509.Certificate, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		cert, err = reparse(der, err, certificateSPKI, x509.ParseCertificate)
		if err != nil {
			return nil, err
		}
	}
	normalizeCertificate(cert)
	return cert, nil
}

// ParseCertificates is x509.ParseCertificates with Go 1.26 ML-DSA behaviour.
func ParseCertificates(der []byte) ([]*x509.Certificate, error) {
	certs, err := x509.ParseCertificates(der)
	if err == nil {
		for _, cert := range certs {
			normalizeCertificate(cert)
		}
		return certs, nil
	}
	var out []*x509.Certificate
	rest := cryptobyte.String(der)
	for !rest.Empty() {
		var elem cryptobyte.String
		// ReadASN1Element consumes an element of another type before it
		// fails, so the error comes from the input as it was before the read.
		before := rest
		if !rest.ReadASN1Element(&elem, asn1.SEQUENCE) {
			_, err = x509.ParseCertificate(before)
			return nil, err
		}
		cert, err := ParseCertificate(elem)
		if err != nil {
			return nil, err
		}
		out = append(out, cert)
	}
	return out, nil
}

// ParseCertificateRequest is x509.ParseCertificateRequest with Go 1.26 ML-DSA
// behaviour.
func ParseCertificateRequest(der []byte) (*x509.CertificateRequest, error) {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		csr, err = reparse(der, err, requestSPKI, x509.ParseCertificateRequest)
		if err != nil {
			return nil, err
		}
	}
	if csr.PublicKeyAlgorithm == x509.MLDSA {
		csr.PublicKeyAlgorithm = x509.UnknownPublicKeyAlgorithm
		csr.PublicKey = nil
	}
	csr.SignatureAlgorithm = signatureAlgorithm(csr.SignatureAlgorithm)
	return csr, nil
}

// ParseRevocationList is x509.ParseRevocationList with Go 1.26 ML-DSA
// behaviour.
func ParseRevocationList(der []byte) (*x509.RevocationList, error) {
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		return nil, err
	}
	crl.SignatureAlgorithm = signatureAlgorithm(crl.SignatureAlgorithm)
	return crl, nil
}

// ParsePKIXPublicKey is x509.ParsePKIXPublicKey with Go 1.26 ML-DSA behaviour.
func ParsePKIXPublicKey(der []byte) (any, error) {
	key, err := x509.ParsePKIXPublicKey(der)
	if _, ok := key.(*mldsa.PublicKey); ok {
		return nil, errUnknownPublicKeyAlgorithm
	}
	if err != nil {
		if oid, ok := pkixAlgorithm(der); ok && isMLDSA(oid) {
			return nil, errUnknownPublicKeyAlgorithm
		}
	}
	return key, err
}

// ParsePKCS8PrivateKey is x509.ParsePKCS8PrivateKey with Go 1.26 ML-DSA
// behaviour.
func ParsePKCS8PrivateKey(der []byte) (any, error) {
	key, err := x509.ParsePKCS8PrivateKey(der)
	_, parsedMLDSA := key.(*mldsa.PrivateKey)
	if parsedMLDSA || err != nil {
		if oid, ok := pkcs8Algorithm(der); ok && isMLDSA(oid) {
			return nil, fmt.Errorf("x509: PKCS#8 wrapping contained private key with unknown algorithm: %v", oid)
		}
	}
	return key, err
}

// NormalizeCertificate applies Go 1.26 ML-DSA behaviour to a certificate parsed
// elsewhere, such as inside a PKCS#7 or PKCS#12 library.
func NormalizeCertificate(cert *x509.Certificate) {
	if cert != nil {
		normalizeCertificate(cert)
	}
}

func normalizeCertificate(cert *x509.Certificate) {
	if cert.PublicKeyAlgorithm == x509.MLDSA {
		cert.PublicKeyAlgorithm = x509.UnknownPublicKeyAlgorithm
		cert.PublicKey = nil
	}
	cert.SignatureAlgorithm = signatureAlgorithm(cert.SignatureAlgorithm)
}

func signatureAlgorithm(alg x509.SignatureAlgorithm) x509.SignatureAlgorithm {
	switch alg {
	case x509.MLDSA44, x509.MLDSA65, x509.MLDSA87:
		return x509.UnknownSignatureAlgorithm
	default:
		return alg
	}
}

// reparse handles a parse that failed: when the subjectPublicKeyInfo names
// ML-DSA, it parses a copy whose key OID is masked, so crypto/x509 leaves the
// key unparsed as Go 1.26 did, then restores the byte. The result's raw fields
// slice that copy and so hold the original DER. When the subjectPublicKeyInfo
// is not ML-DSA, the original error is returned.
func reparse[T any](der []byte, origErr error, findSPKI func(*cryptobyte.String) bool, parse func([]byte) (T, error)) (T, error) {
	var zero T
	buf := make([]byte, len(der))
	copy(buf, der)
	idx, ok := mldsaOIDLastByte(buf, findSPKI)
	if !ok {
		return zero, origErr
	}
	orig := buf[idx]
	buf[idx] = maskedOIDByte
	out, err := parse(buf)
	buf[idx] = orig
	if err != nil {
		return zero, err
	}
	return out, nil
}

// mldsaOIDLastByte returns the index in buf of the last byte of the SPKI
// algorithm OID when that OID is ML-DSA. buf must have len(buf) == cap(buf):
// cryptobyte reads keep the capacity of the buffer they slice, so a slice's
// offset in buf is len(buf) - cap(slice).
func mldsaOIDLastByte(buf []byte, findSPKI func(*cryptobyte.String) bool) (int, bool) {
	s := cryptobyte.String(buf)
	var spki, algID cryptobyte.String
	var oid encasn1.ObjectIdentifier
	if !findSPKI(&s) ||
		!s.ReadASN1(&spki, asn1.SEQUENCE) ||
		!spki.ReadASN1(&algID, asn1.SEQUENCE) ||
		!algID.ReadASN1ObjectIdentifier(&oid) ||
		!isMLDSA(oid) {
		return 0, false
	}
	return len(buf) - cap(algID) - 1, true
}

// certificateSPKI advances s from a Certificate to its subjectPublicKeyInfo.
func certificateSPKI(s *cryptobyte.String) bool {
	var cert, tbs cryptobyte.String
	if !s.ReadASN1(&cert, asn1.SEQUENCE) || !cert.ReadASN1(&tbs, asn1.SEQUENCE) {
		return false
	}
	ok := tbs.SkipOptionalASN1(asn1.Tag(0).Constructed().ContextSpecific()) &&
		tbs.SkipASN1(asn1.INTEGER) && // serialNumber
		tbs.SkipASN1(asn1.SEQUENCE) && // signature
		tbs.SkipASN1(asn1.SEQUENCE) && // issuer
		tbs.SkipASN1(asn1.SEQUENCE) && // validity
		tbs.SkipASN1(asn1.SEQUENCE) // subject
	*s = tbs
	return ok
}

// requestSPKI advances s from a CertificationRequest to its
// subjectPublicKeyInfo.
func requestSPKI(s *cryptobyte.String) bool {
	var req, info cryptobyte.String
	if !s.ReadASN1(&req, asn1.SEQUENCE) || !req.ReadASN1(&info, asn1.SEQUENCE) {
		return false
	}
	ok := info.SkipASN1(asn1.INTEGER) && // version
		info.SkipASN1(asn1.SEQUENCE) // subject
	*s = info
	return ok
}

// pkixAlgorithm decodes the structure crypto/x509 decodes before it looks at
// the algorithm, so a structural error keeps crypto/x509's own message.
func pkixAlgorithm(der []byte) (encasn1.ObjectIdentifier, bool) {
	var info struct {
		Raw       encasn1.RawContent
		Algorithm pkix.AlgorithmIdentifier
		PublicKey encasn1.BitString
	}
	rest, err := encasn1.Unmarshal(der, &info)
	return info.Algorithm.Algorithm, err == nil && len(rest) == 0
}

// pkcs8Algorithm decodes the structure crypto/x509 decodes before it looks at
// the algorithm, so a structural error keeps crypto/x509's own message.
func pkcs8Algorithm(der []byte) (encasn1.ObjectIdentifier, bool) {
	var key struct {
		Version    int
		Algo       pkix.AlgorithmIdentifier
		PrivateKey []byte
	}
	_, err := encasn1.Unmarshal(der, &key)
	return key.Algo.Algorithm, err == nil
}

func isMLDSA(oid encasn1.ObjectIdentifier) bool {
	for _, known := range mldsaOIDs {
		if oid.Equal(known) {
			return true
		}
	}
	return false
}
