package x509

import (
	"bytes"
	"crypto/sha1" //nolint:staticcheck // Java keystore format requires this digest.
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/x509compat"
	keystore "github.com/pavlo-v-chernykh/keystore-go/v4"
)

const (
	jksMagic   uint32 = 0xFEEDFEED
	jceksMagic uint32 = 0xCECECECE

	javaStoreDefault = "changeit"
)

var errUnreadableJavaKeystore = fmt.Errorf("cannot read Java keystore: %w", model.ErrIncompleteInspection)

func javaKeystoreKind(b []byte) string {
	if len(b) < 4 {
		return ""
	}
	switch binary.BigEndian.Uint32(b[:4]) {
	case jksMagic:
		return "JKS"
	case jceksMagic:
		return "JCEKS"
	default:
		return ""
	}
}

func jksAll(b []byte, kind string) ([]certHit, error) {
	if len(b) < 8 {
		return nil, errUnreadableJavaKeystore
	}
	switch binary.BigEndian.Uint32(b[4:8]) {
	case 1, 2:
	default:
		return nil, fmt.Errorf("unsupported Java keystore version: %w", errors.ErrUnsupported)
	}

	for _, useDefault := range []bool{true, false} {
		if ks, ok := loadJavaKeystore(b, kind, useDefault); ok {
			return javaKeystoreCertificates(ks, kind)
		}
	}
	return nil, errUnreadableJavaKeystore
}

func loadJavaKeystore(b []byte, kind string, useDefault bool) (keystore.KeyStore, bool) {
	ks := keystore.New(keystore.WithCaseExactAliases())
	var reader io.Reader = bytes.NewReader(b)
	if kind == "JCEKS" {
		reader = jceksReader(b, useDefault)
		if reader == nil {
			return ks, false
		}
	}

	var password []byte
	if useDefault {
		password = []byte(javaStoreDefault)
	}
	if err := ks.Load(reader, password); err != nil {
		return ks, false
	}
	if kind != "JCEKS" {
		return ks, true
	}
	var trailing [1]byte
	_, err := reader.Read(trailing[:])
	return ks, err == io.EOF
}

// JCEKS shares the JKS encoding for trusted certificates and private-key
// certificate chains. Verify the original integrity digest before adapting
// the framing for the JKS decoder. The decoder rejects secret-key entries
// without deserializing their Java objects.
func jceksReader(b []byte, useDefault bool) io.Reader {
	const headerSize = 12 // magic, version and entry count
	if len(b) < headerSize+sha1.Size {
		return nil
	}
	body := b[4 : len(b)-sha1.Size]
	digest := javaKeystoreDigest(b[:4], body, useDefault)
	if subtle.ConstantTimeCompare(digest, b[len(b)-sha1.Size:]) != 1 {
		return nil
	}

	magic := binary.BigEndian.AppendUint32(nil, jksMagic)
	digest = javaKeystoreDigest(magic, body, useDefault)
	return io.MultiReader(bytes.NewReader(magic), bytes.NewReader(body), bytes.NewReader(digest))
}

func javaKeystoreDigest(magic, body []byte, useDefault bool) []byte {
	// The format prefixes the digest input with the UTF-16BE candidate.
	// Lens only uses the public Java default and the empty candidate.
	var prefix []byte
	if useDefault {
		prefix = make([]byte, len(javaStoreDefault)*2)
		for i := range len(javaStoreDefault) {
			prefix[2*i+1] = javaStoreDefault[i]
		}
	}

	digest := sha1.New()
	for _, part := range [][]byte{prefix, []byte("Mighty Aphrodite"), magic, body} {
		if _, err := digest.Write(part); err != nil {
			return nil
		}
	}
	return digest.Sum(nil)
}

func javaKeystoreCertificates(ks keystore.KeyStore, kind string) ([]certHit, error) {
	var out []certHit
	var inspectionErr error
	for _, alias := range ks.Aliases() {
		certificates, err := javaKeystoreEntryCertificates(ks, alias)
		if err != nil {
			inspectionErr = errUnreadableJavaKeystore
			continue
		}
		member := javaKeystoreAlias(alias)
		for _, certificate := range certificates {
			cert, err := x509compat.ParseCertificate(certificate.Content)
			if err != nil {
				inspectionErr = errUnreadableJavaKeystore
				continue
			}
			out = append(out, certHit{Cert: cert, Source: kind, Member: member})
		}
	}
	return out, inspectionErr
}

func javaKeystoreEntryCertificates(ks keystore.KeyStore, alias string) ([]keystore.Certificate, error) {
	if trusted, err := ks.GetTrustedCertificateEntry(alias); err == nil {
		return []keystore.Certificate{trusted.Certificate}, nil
	}
	return ks.GetPrivateKeyEntryCertificateChain(alias)
}

// Java encodes NUL and UTF-16 surrogate code units in modified UTF-8.
// Keep standard UTF-8 aliases intact for stores written by other producers.
func javaKeystoreAlias(alias string) string {
	if utf8.ValidString(alias) {
		return alias
	}
	units := make([]uint16, 0, len(alias))
	for len(alias) > 0 {
		switch {
		case strings.HasPrefix(alias, "\xc0\x80"):
			units = append(units, 0)
			alias = alias[2:]
		case len(alias) >= 3 && alias[0] == 0xed && alias[1] >= 0xa0 && alias[1] <= 0xbf && alias[2]&0xc0 == 0x80:
			unit := uint16(alias[0]&0x0f)<<12 | uint16(alias[1]&0x3f)<<6 | uint16(alias[2]&0x3f)
			units = append(units, unit)
			alias = alias[3:]
		default:
			r, size := utf8.DecodeRuneInString(alias)
			units = utf16.AppendRune(units, r)
			alias = alias[size:]
		}
	}
	return string(utf16.Decode(units))
}
