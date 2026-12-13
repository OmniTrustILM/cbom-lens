package x509

import (
	"context"
	"log/slog"

	"github.com/OmniTrustILM/cbom-lens/internal/x509compat"
)

// derScanner handles raw DER certificate detection
type derScanner struct{}

// scan finds certificates in raw DER format (single or concatenated)
func (d derScanner) scan(ctx context.Context, b []byte) []certHit {
	slog.DebugContext(ctx, "Detecting Raw DER: single/concatenated certs, or DER-encoded PKCS#7")

	var out []certHit

	// Try to parse as raw DER certificates first
	if cs, err := x509compat.ParseCertificates(b); err == nil {
		offset := 0
		for _, c := range cs {
			if c != nil {
				out = append(out, certHit{Cert: c, Source: "DER", Offset: new(offset)})
				offset += len(c.Raw)
			}
		}
		slog.DebugContext(ctx, "Result of Raw DER detection", "hits", len(out))
		return out
	}

	// If that fails, check if it's DER PKCS#7
	if sniffPKCS7DER(b) {
		if cs := ParsePKCS7Safe(ctx, b, false /*strict*/); len(cs) > 0 {
			for _, c := range cs {
				if c != nil {
					out = append(out, certHit{Cert: c, Source: "PKCS7-DER"})
				}
			}
		}
	}
	slog.DebugContext(ctx, "Result of DER PKCS#7 detection", "hits", len(out))
	return out
}
