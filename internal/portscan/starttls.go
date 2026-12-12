package portscan

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net/netip"
	"slices"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/starttls"
	"github.com/OmniTrustILM/cbom-lens/internal/tlsprobe"
)

func scanSTARTTLS(ctx context.Context, endpoint netip.AddrPort, port *model.NmapPort, probe prober, expected starttls.Protocol) bool {
	mode, conn, err := starttls.Dial(ctx, endpoint, expected)
	if err != nil {
		return false
	}
	_ = conn.Close()

	var found bool
	for _, protocol := range []struct {
		version uint16
		name    string
	}{
		{tls.VersionTLS13, "TLSv1.3"},
		{tls.VersionTLS12, "TLSv1.2"},
		{tls.VersionTLS11, "TLSv1.1"},
		{tls.VersionTLS10, "TLSv1.0"},
	} {
		suites, err := probe.ScanSTARTTLS(ctx, endpoint, mode, protocol.version, nil)
		if err != nil {
			slog.DebugContext(ctx, "STARTTLS capabilities could not be verified", "endpoint", endpoint.String(), "version", protocol.name, "error", err)
			continue
		}
		if len(suites) == 0 {
			continue
		}
		found = true
		row := cipherRow(port, protocol.name)
		row.STARTTLS = string(mode)
		for _, suite := range suites {
			mergeObservedCipher(row, model.SSLCipher{Name: suite.Name, KexInfo: suite.KexInfo}, model.OpenSSLCipherDetector)
		}
		row.Certificate = collectSTARTTLSCertificate(ctx, endpoint, mode, protocol.version, suites)
	}
	return found
}

func collectSTARTTLSCertificate(ctx context.Context, endpoint netip.AddrPort, mode starttls.Protocol, version uint16, suites []tlsprobe.Suite) *model.CertHit {
	config := verifiedCertificateConfig(version, suites)
	if config == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, certTimeout)
	defer cancel()
	_, conn, err := starttls.Dial(ctx, endpoint, mode)
	if err != nil {
		return nil
	}
	defer func() { _ = conn.Close() }()
	secured := tls.Client(conn, config)
	if secured.HandshakeContext(ctx) != nil {
		return nil
	}
	state := secured.ConnectionState()
	negotiated := tls.CipherSuiteName(state.CipherSuite)
	// Go uses its own TLS 1.3 cipher suite preference. Check what it selected.
	if state.Version != version || len(state.PeerCertificates) == 0 || !slices.ContainsFunc(suites, func(suite tlsprobe.Suite) bool {
		return suite.Name == negotiated
	}) {
		return nil
	}
	return &model.CertHit{Cert: state.PeerCertificates[0], Source: "TLS", Location: endpoint.String()}
}
