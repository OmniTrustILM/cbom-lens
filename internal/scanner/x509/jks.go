package x509

import (
	"bytes"
	"context"
	"encoding/binary"
	"log/slog"

	"github.com/OmniTrustILM/cbom-lens/internal/x509compat"
	keystore "github.com/pavlo-v-chernykh/keystore-go/v4"
)

// jksScanner handles JKS/JCEKS keystore detection
type jksScanner struct{}

// scan finds certificates in JKS/JCEKS keystores
func (d jksScanner) scan(ctx context.Context, b []byte) []certHit {
	slog.DebugContext(ctx, "Detecting JKS / JCEKS (Java keystores)")

	out := jksAll(b)

	slog.DebugContext(ctx, "Result of JKS / JCEKS (Java keystores) detection", "hits", len(out))
	return out
}

// --- JKS/JCEKS support ---

const (
	jksMagic   uint32 = 0xFEEDFEED
	jceksMagic uint32 = 0xCECECECE
)

// sniffJKS returns (true, "JKS"|"JCEKS") if bytes look like a JKS/JCEKS keystore.
// It also validates the version (1 or 2) to reduce false positives.
func sniffJKS(b []byte) (bool, string) {
	if len(b) < 8 {
		return false, ""
	}
	magic := binary.BigEndian.Uint32(b[0:4])
	if magic != jksMagic && magic != jceksMagic {
		return false, ""
	}
	version := binary.BigEndian.Uint32(b[4:8])
	if version != 1 && version != 2 {
		return false, ""
	}
	if magic == jksMagic {
		return true, "JKS"
	}
	return true, "JCEKS"
}

var jksPasswords = []string{"changeit", ""} // typical defaults; adjust as needed

func jksAll(b []byte) []certHit {
	ok, kind := sniffJKS(b)
	if !ok {
		return nil
	}

	var out []certHit
	for _, pw := range jksPasswords {
		ks := keystore.New()
		if err := ks.Load(bytes.NewReader(b), []byte(pw)); err != nil {
			continue
		}

		for _, alias := range ks.Aliases() {
			out = appendJKSEntryCertificates(out, ks, alias, kind, []byte(pw))
		}

		if len(out) > 0 {
			break
		}
	}
	return out
}

func appendJKSEntryCertificates(out []certHit, ks keystore.KeyStore, alias, kind string, password []byte) []certHit {
	if trusted, err := ks.GetTrustedCertificateEntry(alias); err == nil {
		if cert, err := x509compat.ParseCertificate(trusted.Certificate.Content); err == nil {
			out = append(out, certHit{Cert: cert, Source: kind, Member: alias})
		}
	}
	entry, err := ks.GetPrivateKeyEntry(alias, password)
	if err != nil {
		return out
	}
	for _, certificate := range entry.CertificateChain {
		if cert, err := x509compat.ParseCertificate(certificate.Content); err == nil {
			out = append(out, certHit{Cert: cert, Source: kind, Member: alias})
		}
	}
	return out
}
