package artifact

import (
	"bytes"
	"context"
	"crypto/x509"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/scanner/pem"
	"github.com/OmniTrustILM/cbom-lens/internal/x509compat"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"
)

const (
	maxCertificateBytes = 32 << 10
	invalidCertificate  = "invalid-certificate"
	pemBegin            = "-----BEGIN CERTIFICATE-----"
	pemEnd              = "-----END CERTIFICATE-----"
)

func (inv *inventory) inspectCertificateMember(ctx context.Context, file *artifactFile, data []byte) {
	if len(data) <= maxCertificateBytes && len(derCandidate(data)) == len(data) && len(data) > 0 {
		file.format = "der"
		if inv.reserveCandidate(ctx, file) {
			if cert, err := x509compat.ParseCertificate(data); err == nil {
				inv.addCertificate(ctx, *file, cert, "DER", "", 0)
				return
			}
			file.incomplete(partial, invalidCertificate)
		}
		return
	}
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte(pemBegin)) {
		file.format = "pem"
		before := len(inv.detections)
		inv.inspectCertificates(ctx, file, data, 0, "")
		if len(inv.detections) == before {
			file.incomplete(partial, invalidCertificate)
		}
		return
	}
	file.incomplete(unsupported, "unsupported-member-format")
}

func (inv *inventory) reserveCandidate(ctx context.Context, file *artifactFile) bool {
	switch {
	case ctx.Err() != nil:
		file.incomplete(partial, "time-limit")
	case inv.candidates == 0:
		file.incomplete(partial, "certificate-candidate-limit")
	default:
		inv.candidates--
		return true
	}
	return false
}

func (inv *inventory) inspectCertificates(ctx context.Context, file *artifactFile, data []byte, base int, section string) {
	nextContextCheck := 0
	for offset := 0; offset < len(data); offset++ {
		if offset >= nextContextCheck {
			if ctx.Err() != nil {
				file.incomplete(partial, "time-limit")
				return
			}
			nextContextCheck = offset + 4096
		}
		candidate := certificateCandidate(file, data[offset:])
		if len(candidate) == 0 {
			continue
		}
		if !inv.reserveCandidate(ctx, file) {
			return
		}
		if inv.inspectCertificateCandidate(ctx, file, candidate, section, base+offset) {
			offset += len(candidate) - 1
		}
	}
}

func certificateCandidate(file *artifactFile, data []byte) []byte {
	switch data[0] {
	case '-':
		return pemCandidate(file, data)
	case 0x30:
		return derCandidate(data)
	default:
		return nil
	}
}

func (inv *inventory) inspectCertificateCandidate(ctx context.Context, file *artifactFile, candidate []byte, section string, offset int) bool {
	if candidate[0] == 0x30 {
		cert, err := x509compat.ParseCertificate(candidate)
		if err != nil {
			return false
		}
		inv.addCertificate(ctx, *file, cert, "DER", section, offset)
		return true
	}
	bundle, _ := (pem.Scanner{}).Scan(ctx, candidate, "")
	switch len(bundle.Certificates) {
	case 0:
		if file.format == "pem" {
			file.incomplete(partial, invalidCertificate)
		}
		return false
	case 1:
		hit := bundle.Certificates[0]
		inv.addCertificate(ctx, *file, hit.Cert, hit.Source, section, offset)
	default:
		file.incomplete(partial, "multiple-certificates-in-pem-block")
	}
	return true
}

func pemCandidate(file *artifactFile, data []byte) []byte {
	if !bytes.HasPrefix(data, []byte(pemBegin)) {
		return nil
	}
	body := data[len(pemBegin):min(len(data), maxCertificateBytes)]
	end := bytes.Index(body, []byte("-----"))
	if end < 0 || !bytes.HasPrefix(body[end:], []byte(pemEnd)) {
		if file.format == "pem" {
			file.incomplete(partial, invalidCertificate)
		}
		return nil
	}
	return data[:len(pemBegin)+end+len(pemEnd)]
}

func derCandidate(data []byte) []byte {
	// Require the framing of Certificate before spending a parser attempt.
	outer := cryptobyte.String(data[:min(len(data), maxCertificateBytes)])
	var certificate, ignored cryptobyte.String
	if !outer.ReadASN1(&certificate, asn1.SEQUENCE) ||
		!certificate.ReadASN1(&ignored, asn1.SEQUENCE) ||
		!certificate.ReadASN1(&ignored, asn1.SEQUENCE) ||
		!certificate.ReadASN1(&ignored, asn1.BIT_STRING) || !certificate.Empty() {
		return nil
	}
	return data[:min(len(data), maxCertificateBytes)-len(outer)]
}

func (inv *inventory) addCertificate(ctx context.Context, file artifactFile, cert *x509.Certificate, source, section string, offset int) {
	hit := model.CertHit{Cert: cert, Source: source}
	detection := inv.converter.CertHit(ctx, hit)
	if detection == nil {
		return
	}
	observation := file.observation(model.EvidenceStoredArtifact, "x509-"+source, section, new(offset))
	for _, component := range detection.Components {
		if component.CryptoProperties != nil && component.CryptoProperties.AssetType == cdx.CryptoAssetTypeCertificate {
			observation.AssetRef = component.BOMRef
			detection.Observations = []model.Observation{observation}
			break
		}
	}
	inv.detections = append(inv.detections, *detection)
}
