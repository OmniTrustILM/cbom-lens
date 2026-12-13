package pem

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log/slog"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	czx509 "github.com/OmniTrustILM/cbom-lens/internal/scanner/x509"
	"github.com/OmniTrustILM/cbom-lens/internal/x509compat"
)

// Scanner handles PEM block detection for all possible data
type Scanner struct{}

// Scan parses all PEM blocks and returns a comprehensive bundle containing certificates, keys, and other cryptographic materials
func (d Scanner) Scan(ctx context.Context, b []byte, path string) (model.PEMBundle, error) {
	slog.DebugContext(ctx, "Detecting ALL PEM blocks anywhere in the blob (handles leading text)")

	hits := func(certs []*x509.Certificate, source string, line, offset int) []model.CertHit {
		ret := make([]model.CertHit, len(certs))
		for idx, c := range certs {
			ret[idx] = model.CertHit{
				Cert:     c,
				Source:   source,
				Location: path,
				Line:     new(line),
				Offset:   new(offset),
			}
		}
		return ret
	}

	bundle := model.PEMBundle{
		ParseErrors: make(map[int]error),
	}

	order := 0
	rest := b
	line := 1

	for {
		block, r := pem.Decode(rest)
		if block == nil {
			break
		}
		consumed := rest[:len(rest)-len(r)]
		start := bytes.LastIndex(consumed, []byte("\n-----BEGIN "+block.Type+"-----")) + 1
		blockLine := line + bytes.Count(consumed[:start], []byte("\n"))
		blockOffset := len(b) - len(rest) + start
		line += bytes.Count(consumed, []byte("\n"))

		bundle.RawBlocks = append(bundle.RawBlocks, rawPEMBlock(block, order))

		switch block.Type {
		/*********** CERTIFICATES ***********/
		case "CERTIFICATE", "TRUSTED CERTIFICATE":
			if cs, err := x509compat.ParseCertificates(block.Bytes); err != nil {
				bundle.ParseErrors[order] =
					fmt.Errorf("failed to parse certificate at position %d: %w", order, err)
			} else {
				bundle.Certificates = append(bundle.Certificates, hits(cs, "PEM", blockLine, blockOffset)...)
			}
		case "PKCS7", "CMS":
			if cs := czx509.ParsePKCS7Safe(ctx, block.Bytes, true /*permissive for PEM*/); len(cs) > 0 {
				bundle.Certificates = append(bundle.Certificates, hits(cs, "PKCS7-PEM", blockLine, blockOffset)...)
			}
		case "PKCS12":
			if cs := czx509.ParsePKCS12(ctx, block.Bytes); len(cs) > 0 {
				bundle.Certificates = append(bundle.Certificates, hits(cs, "PKCS12-PEM", blockLine, blockOffset)...)
			}

		/*********** PRIVATE KEYS ***********/
		case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY":
			if key, err := parsePrivateKeyBlock(block, order); err != nil {
				bundle.ParseErrors[order] = err
			} else {
				bundle.PrivateKeys = append(bundle.PrivateKeys, key)
			}

		case "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST":
			if csr, err := x509compat.ParseCertificateRequest(block.Bytes); err != nil {
				bundle.ParseErrors[order] =
					fmt.Errorf("failed to parse certificate request at position %d: %w", order, err)
			} else {
				bundle.CertificateRequests = append(bundle.CertificateRequests, csr)
			}

		case "PUBLIC KEY":
			if pubKey, err := x509compat.ParsePKIXPublicKey(block.Bytes); err != nil {
				bundle.ParseErrors[order] =
					fmt.Errorf("failed to parse public key at position %d: %w", order, err)
			} else {
				bundle.PublicKeys = append(bundle.PublicKeys, pubKey)
			}

		case "RSA PUBLIC KEY":
			if pubKey, err := x509.ParsePKCS1PublicKey(block.Bytes); err != nil {
				bundle.ParseErrors[order] =
					fmt.Errorf("failed to parse RSA public key at position %d: %w", order, err)
			} else {
				bundle.PublicKeys = append(bundle.PublicKeys, pubKey)
			}

		case "X509 CRL":
			if crl, err := x509compat.ParseRevocationList(block.Bytes); err != nil {
				bundle.ParseErrors[order] =
					fmt.Errorf("failed to parse CRL at position %d: %w", order, err)
			} else {
				bundle.CRLs = append(bundle.CRLs, crl)
			}

		default:
			// Unknown block type - already stored in RawBlocks
			bundle.ParseErrors[order] =
				fmt.Errorf("unknown PEM block type at position %d: %s", order, block.Type)
		}

		rest = r
		order++
	}

	if order == 0 {
		return bundle, model.ErrNoMatch
	}

	bundle.Location = path
	if len(bundle.ParseErrors) == 0 {
		bundle.ParseErrors = nil
	}
	slog.DebugContext(
		ctx,
		"Result of PEM detection",
		"certificates", len(bundle.Certificates),
		"privateKeys", len(bundle.PrivateKeys),
		"certificateRequests", len(bundle.CertificateRequests),
		"publicKeys", len(bundle.PublicKeys),
		"crls", len(bundle.CRLs),
		"rawBlocks", len(bundle.RawBlocks),
		"parseErrors", len(bundle.ParseErrors),
		"location", bundle.Location,
	)
	return bundle, nil
}
