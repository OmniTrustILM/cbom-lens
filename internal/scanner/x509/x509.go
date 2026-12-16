package x509

import (
	"context"
	"crypto/sha256"
	"log/slog"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

type certHit = model.CertHit

// Scanner tries to parse the X509 certificate(s) and return a proper hit objects
type Scanner struct{}

func (s Scanner) Scan(ctx context.Context, b []byte, path string) ([]model.CertHit, error) {
	hits, err := findAllCerts(ctx, b)

	for idx := range hits {
		hits[idx].Location = path
	}

	return hits, err
}

// -------- Certificate extraction (multi-source) --------

// scanner interface for certificate detection
type scanner interface {
	scan(ctx context.Context, b []byte) []model.CertHit
}

func findAllCerts(ctx context.Context, b []byte) ([]model.CertHit, error) {
	type occurrence struct {
		fingerprint [32]byte
		source      string
		member      string
		offset      int
	}
	seen := make(map[occurrence]struct{})
	add := func(hits []certHit, out *[]certHit) {
		for _, h := range hits {
			if h.Cert == nil {
				continue
			}
			key := occurrence{fingerprint: sha256.Sum256(h.Cert.Raw), source: h.Source, member: h.Member, offset: -1}
			if h.Offset != nil {
				key.offset = *h.Offset
			}
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			*out = append(*out, h)
		}
	}

	out := make([]certHit, 0, 4)

	if kind := javaKeystoreKind(b); kind != "" {
		hits, err := jksAll(b, kind)
		add(hits, &out)
		slog.DebugContext(ctx, "Java keystore certificate detection", "format", kind, "hits", len(out))
		return out, err
	}

	scanners := []scanner{pkcs12Scanner{}, derScanner{}}
	for _, d := range scanners {
		hits := d.scan(ctx, b)
		add(hits, &out)
	}

	return out, nil
}
