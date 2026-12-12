package portscan

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/netendpoint"
	"github.com/OmniTrustILM/cbom-lens/internal/tlsprobe"
)

const goLegacyTLSBudget = time.Second

func scanLegacyTLS(ctx context.Context, endpoint netip.AddrPort, port *model.NmapPort, probe prober) {
	for _, protocol := range []struct {
		version uint16
		name    string
	}{
		{tls.VersionTLS11, "TLSv1.1"},
		{tls.VersionTLS10, "TLSv1.0"},
	} {
		suites, err := probe.Scan(ctx, endpoint, protocol.version, nil)
		if err != nil {
			slog.DebugContext(ctx, "TLS capabilities could not be verified", "endpoint", endpoint.String(), "version", protocol.name, "error", err)
			continue
		}
		if len(suites) == 0 {
			continue
		}
		row := legacyRow(port, protocol.name)
		for _, suite := range suites {
			mergeObservedCipher(row, model.SSLCipher{Name: suite.Name, KexInfo: suite.KexInfo}, model.OpenSSLCipherDetector)
		}
		if config := verifiedCertificateConfig(protocol.version, suites); config != nil {
			row.Certificate, _ = collectCertificate(ctx, endpoint, config)
		}
	}
}

func verifiedCertificateConfig(version uint16, verified []tlsprobe.Suite) *tls.Config {
	var ids []uint16
	for _, suite := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		if !slices.Contains(suite.SupportedVersions, version) {
			continue
		}
		if slices.ContainsFunc(verified, func(result tlsprobe.Suite) bool { return result.Name == suite.Name }) {
			ids = append(ids, suite.ID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	return &tls.Config{
		MinVersion:         version,
		MaxVersion:         version,
		CipherSuites:       ids,
		InsecureSkipVerify: true, // Inventory includes self-signed and untrusted certificates.
	}
}

// scanGoLegacyTLS verifies suites available to Go and absent from the bundled catalog.
func scanGoLegacyTLS(ctx context.Context, endpoint netip.AddrPort, port *model.NmapPort) {
	if !netendpoint.Valid(endpoint) {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, goLegacyTLSBudget)
	defer cancel()
	for _, protocol := range []struct {
		version uint16
		name    string
	}{
		{tls.VersionTLS12, "TLSv1.2"},
		{tls.VersionTLS11, "TLSv1.1"},
		{tls.VersionTLS10, "TLSv1.0"},
	} {
		for _, suite := range []uint16{tls.TLS_RSA_WITH_RC4_128_SHA, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA} {
			if ctx.Err() != nil {
				return
			}
			if hit := probeGoLegacyCipher(ctx, endpoint, protocol.version, suite); hit != nil {
				port.DirectTLS = true
				addGoLegacyCipher(cipherRow(port, protocol.name), suite, hit)
			}
		}
	}
}

func probeGoLegacyCipher(ctx context.Context, endpoint netip.AddrPort, version, suite uint16) *model.CertHit {
	dialer := tls.Dialer{Config: &tls.Config{
		MinVersion:             version,
		MaxVersion:             version,
		CipherSuites:           []uint16{suite},
		SessionTicketsDisabled: true,
		InsecureSkipVerify:     true, // Inventory includes self-signed and untrusted certificates.
	}}
	conn, err := dialer.DialContext(ctx, "tcp", endpoint.String())
	if err != nil {
		return nil
	}
	defer func() { _ = conn.Close() }()
	state := conn.(*tls.Conn).ConnectionState()
	if state.Version != version || state.CipherSuite != suite || len(state.PeerCertificates) == 0 {
		return nil
	}
	return &model.CertHit{Cert: state.PeerCertificates[0], Source: "TLS", Location: endpoint.String()}
}

func addGoLegacyCipher(row *model.SSLEnumCiphers, suite uint16, hit *model.CertHit) {
	if len(row.Ciphers) == 0 {
		row.LegacyProbe = true
	}
	if row.Certificate == nil {
		row.Certificate = hit
	}
	mergeObservedCipher(row, cdxprops.SSLWireCipher(uint32(suite)), model.GoTLSCipherDetector)
}

func scanLegacySSL(ctx context.Context, endpoint netip.AddrPort, port *model.NmapPort) {
	for _, version := range tlsprobe.ScanSSL(ctx, endpoint) {
		row := legacyRow(port, version.Name)
		for _, id := range version.CipherIDs {
			mergeObservedCipher(row, cdxprops.SSLWireCipher(id), model.SSLHelloCipherDetector)
		}
		if version.Certificate != nil {
			row.Certificate = &model.CertHit{Cert: version.Certificate, Source: "SSL", Location: endpoint.String()}
		}
	}
}

func legacyRow(port *model.NmapPort, name string) *model.SSLEnumCiphers {
	port.DirectTLS = true
	row := cipherRow(port, name)
	row.LegacyProbe = true
	return row
}

func cipherRow(port *model.NmapPort, name string) *model.SSLEnumCiphers {
	info := cdxprops.ParseTLSInfo(name)
	index := slices.IndexFunc(port.Ciphers, func(row model.SSLEnumCiphers) bool {
		return cdxprops.ParseTLSInfo(row.Name) == info
	})
	if index == -1 {
		port.Ciphers = append(port.Ciphers, model.SSLEnumCiphers{Name: name})
		index = len(port.Ciphers) - 1
	}
	return &port.Ciphers[index]
}

func mergeObservedCipher(row *model.SSLEnumCiphers, observed model.SSLCipher, detector string) {
	index := slices.IndexFunc(row.Ciphers, func(known model.SSLCipher) bool {
		return cdxprops.CanonicalCipherSuiteName(known.Name) == observed.Name
	})
	if index == -1 {
		observed.Detectors = []string{detector}
		row.Ciphers = append(row.Ciphers, observed)
		return
	}
	if len(observed.Identifiers) != 0 {
		row.Ciphers[index].Identifiers = observed.Identifiers
	}
	mergeCipherObservation(&row.Ciphers[index], observed.KexInfo, detector)
}

func mergeCipherObservation(cipher *model.SSLCipher, kexInfo, detector string) {
	observations := slices.Clone(cipher.Observations)
	if len(observations) == 0 {
		for _, existing := range cipher.Detectors {
			observations = append(observations, model.TLSCipherObservation{Detector: existing, KexInfo: cipher.KexInfo})
		}
		if len(observations) == 0 {
			observations = append(observations, model.TLSCipherObservation{KexInfo: cipher.KexInfo})
		}
	}
	incoming := model.TLSCipherObservation{Detector: detector, KexInfo: kexInfo}
	if !slices.Contains(observations, incoming) {
		observations = append(observations, incoming)
	}
	cipher.Observations = observations
	if !slices.Contains(cipher.Detectors, detector) {
		cipher.Detectors = append(slices.Clone(cipher.Detectors), detector)
	}
}
