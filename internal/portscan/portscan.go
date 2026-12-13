// Package portscan inventories TLS and SSH on TCP endpoints.
package portscan

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/netendpoint"
	"github.com/OmniTrustILM/cbom-lens/internal/parallel"
	"github.com/OmniTrustILM/cbom-lens/internal/sshprobe"
	"github.com/OmniTrustILM/cbom-lens/internal/starttls"
	"github.com/OmniTrustILM/cbom-lens/internal/tlsprobe"
)

const (
	connectTimeout         = 250 * time.Millisecond
	endpointTimeout        = 45 * time.Second
	windowsEndpointTimeout = 90 * time.Second
	certTimeout            = 3 * time.Second
	concurrentHosts        = 2
	concurrentPorts        = 16
)

type prober interface {
	Scan(context.Context, netip.AddrPort, uint16, []string) ([]tlsprobe.Suite, error)
	ScanSTARTTLS(context.Context, netip.AddrPort, starttls.Protocol, uint16, []string) ([]tlsprobe.Suite, error)
}

// Scan uses TCP connects to find local listeners without invoking nmap.
func Scan(ctx context.Context, address netip.Addr, selection string, probe prober) (model.Nmap, error) {
	address = address.Unmap()
	if !address.IsLoopback() {
		return model.Nmap{}, fmt.Errorf("port discovery requires a loopback address")
	}
	ports, err := configuredPorts(selection)
	if err != nil {
		return model.Nmap{}, err
	}
	return scanAddress(ctx, address, ports, probe)
}

// ScanTargets inventories explicit addresses with bounded host and port work.
// Results are returned in completion order.
func ScanTargets(ctx context.Context, addresses iter.Seq[netip.Addr], selection string, probe prober) iter.Seq2[model.Nmap, error] {
	return func(yield func(model.Nmap, error) bool) {
		if err := ctx.Err(); err != nil {
			yield(model.Nmap{}, err)
			return
		}
		ports, err := configuredPorts(selection)
		if err != nil {
			yield(model.Nmap{}, err)
			return
		}
		if probe == nil {
			yield(model.Nmap{}, fmt.Errorf("port discovery requires a TLS probe"))
			return
		}
		scanTargetResults(ctx, addresses, func(ctx context.Context, address netip.Addr) (model.Nmap, error) {
			return scanTarget(ctx, address, ports, probe)
		}, yield)
	}
}

func scanTargetResults(ctx context.Context, addresses iter.Seq[netip.Addr], scan func(context.Context, netip.Addr) (model.Nmap, error), yield func(model.Nmap, error) bool) {
	scanCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Drain host results after interruption while keeping target work cancelable.
	workers := parallel.NewMap(context.WithoutCancel(scanCtx), concurrentHosts, func(_ context.Context, address netip.Addr) (model.Nmap, error) {
		if err := scanCtx.Err(); err != nil {
			return model.Nmap{}, err
		}
		return scan(scanCtx, address)
	})
	reportedInterruption := false
	for result, err := range workers.Iter(targetScanInputs(scanCtx, addresses)) {
		if scopeErr := ctx.Err(); scopeErr != nil && errors.Is(err, scopeErr) {
			if len(result.Ports) == 0 {
				continue
			}
			reportedInterruption = true
		}
		if !yield(result, err) {
			return
		}
	}
	if err := ctx.Err(); err != nil && !reportedInterruption {
		yield(model.Nmap{}, err)
	}
}

func targetScanInputs(ctx context.Context, addresses iter.Seq[netip.Addr]) iter.Seq2[netip.Addr, error] {
	return func(yield func(netip.Addr, error) bool) {
		for address := range addresses {
			if ctx.Err() != nil || !yield(address, nil) {
				return
			}
		}
	}
}

func scanTarget(ctx context.Context, address netip.Addr, ports []uint16, probe prober) (model.Nmap, error) {
	address = address.Unmap()
	if !netendpoint.ValidAddress(address) {
		return model.Nmap{}, fmt.Errorf("port discovery requires a unicast address")
	}
	return scanAddress(ctx, address, ports, probe)
}

func scanAddress(ctx context.Context, address netip.Addr, ports []uint16, probe prober) (model.Nmap, error) {
	result := model.Nmap{Address: address.String(), Status: "up", Source: model.NativeTCPScanSource}
	dialer := net.Dialer{Timeout: connectTimeout}
	workers := parallel.NewMap(ctx, concurrentPorts, func(ctx context.Context, portNumber uint16) (model.NmapPort, error) {
		endpoint := netip.AddrPortFrom(address, portNumber)
		return scanOpenPort(ctx, &dialer, endpoint, probe), nil
	})
	for port, err := range workers.Iter(func(yield func(uint16, error) bool) {
		for _, port := range ports {
			if ctx.Err() != nil || !yield(port, nil) {
				return
			}
		}
	}) {
		if err != nil {
			return model.Nmap{}, err
		}
		if hasCryptoEvidence(port) {
			result.Ports = append(result.Ports, port)
		}
	}
	slices.SortFunc(result.Ports, func(left, right model.NmapPort) int {
		return cmp.Compare(left.PortNumber, right.PortNumber)
	})
	return result, ctx.Err()
}

func hasCryptoEvidence(port model.NmapPort) bool {
	return port.HasTLSProbeEvidence() || len(port.SSHHostKeys) != 0
}

func scanOpenPort(ctx context.Context, dialer *net.Dialer, endpoint netip.AddrPort, probe prober) (port model.NmapPort) {
	conn, err := dialer.DialContext(ctx, "tcp", endpoint.String())
	if err != nil {
		return model.NmapPort{}
	}
	_ = conn.Close()
	ctx, cancel := endpointContext(ctx)
	defer cancel()
	port = model.NmapPort{PortNumber: int(endpoint.Port()), State: "open", Protocol: "tcp", ProbeStartedAt: time.Now()}
	defer func() {
		port.ProbeEndedAt = time.Now()
	}()
	if scanSTARTTLS(ctx, endpoint, &port, probe, "") || ctx.Err() != nil {
		return port
	}
	enrichPort(ctx, endpoint, &port, probe)
	if port.DirectTLS || ctx.Err() != nil {
		return port
	}

	keys, err := sshprobe.Scan(ctx, endpoint)
	if err != nil {
		slog.DebugContext(ctx, "SSH host-key scan did not complete", "endpoint", endpoint.String(), "error", err)
	}
	if len(keys) != 0 {
		port.Service.Name = "ssh"
		port.SSHHostKeys = keys
	}
	return port
}

func endpointContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if runtime.GOOS == "windows" {
		return context.WithTimeout(ctx, windowsEndpointTimeout)
	}
	return context.WithTimeout(ctx, endpointTimeout)
}

func configuredPorts(selection string) ([]uint16, error) {
	selection = cmp.Or(strings.TrimSpace(selection), "1-65535")
	var selected [65536]bool
	for item := range strings.SplitSeq(selection, ",") {
		first, last, isRange := strings.Cut(item, "-")
		first, last = strings.TrimSpace(first), strings.TrimSpace(last)
		if isRange {
			first, last = cmp.Or(first, "1"), cmp.Or(last, "65535")
		} else {
			last = first
		}
		low, lowErr := strconv.ParseUint(first, 10, 16)
		high, highErr := strconv.ParseUint(last, 10, 16)
		if lowErr != nil || highErr != nil || low == 0 || high < low {
			return nil, fmt.Errorf("invalid TCP port or range %q", item)
		}
		for port := low; port <= high; port++ {
			selected[port] = true
		}
	}
	var ports []uint16
	for port, include := range selected {
		if include {
			ports = append(ports, uint16(port))
		}
	}
	return ports, nil
}

// Enrich retains nmap inventory and verifies TLS capabilities on discovered ports.
func Enrich(ctx context.Context, address netip.Addr, result *model.Nmap, probe prober) {
	for i := range result.Ports {
		if ctx.Err() != nil {
			return
		}
		port := &result.Ports[i]
		if port.State != "open" || port.Protocol != "tcp" || port.PortNumber < 1 || port.PortNumber > 65535 {
			continue
		}
		enrichDiscoveredPort(ctx, netip.AddrPortFrom(address.Unmap(), uint16(port.PortNumber)), port, probe)
	}
}

func enrichDiscoveredPort(ctx context.Context, endpoint netip.AddrPort, port *model.NmapPort, probe prober) {
	ctx, cancel := endpointContext(ctx)
	defer cancel()
	port.ProbeStartedAt = time.Now()
	defer func() {
		port.ProbeEndedAt = time.Now()
	}()
	if mode := port.Service.STARTTLSProtocol(); mode != "" {
		scanSTARTTLS(ctx, endpoint, port, probe, starttls.Protocol(mode))
		return
	}
	switch cmp.Or(port.Service.Tunnel, port.Service.Name) {
	case "ssl", "http", "https", "https-alt":
		enrichPort(ctx, endpoint, port, probe)
	case "tcpwrapped", "unknown", "":
		if !scanSTARTTLS(ctx, endpoint, port, probe, "") && ctx.Err() == nil {
			enrichPort(ctx, endpoint, port, probe)
		}
	}
}

func enrichPort(ctx context.Context, endpoint netip.AddrPort, port *model.NmapPort, probe prober) {
	for _, protocol := range []struct {
		version uint16
		name    string
	}{
		{tls.VersionTLS13, "TLSv1.3"},
		{tls.VersionTLS12, "TLSv1.2"},
	} {
		suites, err := probe.Scan(ctx, endpoint, protocol.version, nil)
		if err != nil {
			slog.DebugContext(ctx, "TLS capabilities could not be verified", "endpoint", endpoint.String(), "version", protocol.name, "error", err)
			continue
		}
		if len(suites) == 0 {
			continue
		}
		port.DirectTLS = true
		row := cipherRow(port, protocol.name)
		row.DirectProbe = true
		if combined, ok := verifiedCiphers(row.Ciphers, suites); ok {
			row.Ciphers = combined
		} else {
			slog.DebugContext(ctx, "TLS capabilities omitted because a known cipher suite could not be verified", "endpoint", endpoint.String(), "version", protocol.name)
		}
		var config *tls.Config
		if protocol.version == tls.VersionTLS13 {
			// Go does not support configuring TLS 1.3 cipher suites.
			config = &tls.Config{
				MinVersion:         protocol.version,
				MaxVersion:         protocol.version,
				InsecureSkipVerify: true, // Inventory includes self-signed and untrusted certificates.
			}
		} else {
			config = verifiedCertificateConfig(protocol.version, suites)
		}
		if config != nil {
			row.Certificate, row.CertificateCipherSuite = collectCertificate(ctx, endpoint, config)
		}
	}
	scanLegacyTLS(ctx, endpoint, port, probe)
	scanGoLegacyTLS(ctx, endpoint, port)
	scanLegacySSL(ctx, endpoint, port)
}

func verifiedCiphers(known []model.SSLCipher, verified []tlsprobe.Suite) ([]model.SSLCipher, bool) {
	for _, suite := range known {
		name := cdxprops.CanonicalCipherSuiteName(suite.Name)
		if !slices.ContainsFunc(verified, func(result tlsprobe.Suite) bool {
			return result.Name == name
		}) {
			return nil, false
		}
	}
	combined := slices.Clone(known)
	for _, suite := range verified {
		observed := model.SSLCipher{
			Name: suite.Name, KexInfo: suite.KexInfo,
			TLSGroups: suite.TLSGroups, TLSSignatureSchemes: suite.TLSSignatureSchemes,
		}
		index := slices.IndexFunc(combined, func(c model.SSLCipher) bool {
			return cdxprops.CanonicalCipherSuiteName(c.Name) == suite.Name
		})
		if index == -1 {
			observed.Detectors = []string{model.OpenSSLCipherDetector}
			combined = append(combined, observed)
			continue
		}
		combined[index].TLSGroups = observed.TLSGroups
		combined[index].TLSSignatureSchemes = observed.TLSSignatureSchemes
		mergeCipherObservation(&combined[index], observed.KexInfo, model.OpenSSLCipherDetector)
	}
	return combined, true
}

func collectCertificate(ctx context.Context, endpoint netip.AddrPort, config *tls.Config) (*model.CertHit, uint16) {
	ctx, cancel := context.WithTimeout(ctx, certTimeout)
	defer cancel()
	dialer := tls.Dialer{Config: config}
	conn, err := dialer.DialContext(ctx, "tcp", endpoint.String())
	if err != nil {
		return nil, 0
	}
	defer func() { _ = conn.Close() }()
	state := conn.(*tls.Conn).ConnectionState()
	if len(state.PeerCertificates) != 0 {
		return &model.CertHit{Cert: state.PeerCertificates[0], Source: "TLS", Location: endpoint.String()}, state.CipherSuite
	}
	return nil, 0
}
