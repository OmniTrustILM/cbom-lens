package nmap

import (
	"context"
	"errors"
	"fmt"
	"html"
	"iter"
	"log/slog"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/log"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/netendpoint"
	"github.com/OmniTrustILM/cbom-lens/internal/scanner/pem"

	"github.com/Ullaakut/nmap/v4"
)

// ScanErrorCause maps scanner-specific failures to standard errors for reporting.
func ScanErrorCause(err error) error {
	switch {
	case errors.Is(err, nmap.ErrScanTimeout):
		return context.DeadlineExceeded
	case errors.Is(err, nmap.ErrScanInterrupt):
		return context.Canceled
	case errors.Is(err, nmap.ErrNmapNotInstalled):
		return exec.ErrNotFound
	default:
		return err
	}
}

// Scanner is a wrapper on top of "github.com/Ullaakut/nmap/v4" Scanner
type Scanner struct {
	nmap    string
	ports   []string
	options []nmap.Option
	rawPath string
}

// NewTLS creates a nmap scanner with -sV and --script ssl-enum-ciphers,ssl-cert
// for TLS/SSL (if available) detection
func New() Scanner {
	return Scanner{
		options: []nmap.Option{
			nmap.WithTimingTemplate(nmap.TimingAggressive),
			nmap.WithServiceInfo(),
			nmap.WithScripts("ssl-enum-ciphers", "ssl-cert", "ssh-hostkey"),
		},
	}
}

func (s Scanner) WithNmapBinary(nmap string) Scanner {
	s.nmap = nmap
	return s
}

func (s Scanner) WithPorts(defs ...string) Scanner {
	ret := s
	ret.ports = append(append([]string(nil), ret.ports...), defs...)
	return ret
}

func (s Scanner) WithRawPath(path string) Scanner {
	s.rawPath = path
	return s
}

func (s Scanner) Scan(ctx context.Context, addr netip.Addr) (model.Nmap, error) {
	options := []nmap.Option{nmap.WithTargets(addr.String())}
	if addr.Is6() {
		options = append(options, nmap.WithIPv6Scanning())
	}
	ctx = log.ContextAttrs(ctx, slog.String("target", addr.String()))
	run, err := s.run(ctx, options...)
	if err != nil {
		return model.Nmap{}, err
	}
	if run == nil {
		slog.WarnContext(ctx, "nmap scan: no hosts results")
		return model.Nmap{}, nil
	}
	return HostToModel(ctx, run.Hosts[0]), nil
}

// ScanTargets inventories explicitly configured numeric targets in one run per address family.
func (s Scanner) ScanTargets(ctx context.Context, targets []netip.Prefix) iter.Seq2[model.Nmap, error] {
	return func(yield func(model.Nmap, error) bool) {
		for _, ipv6 := range []bool{false, true} {
			var family []netip.Prefix
			for _, target := range targets {
				if target.Addr().Is6() == ipv6 {
					family = append(family, target)
				}
			}
			if len(family) != 0 && !s.scanFamily(ctx, family, ipv6, yield) {
				return
			}
		}
	}
}

func (s Scanner) scanFamily(ctx context.Context, targets []netip.Prefix, ipv6 bool, yield func(model.Nmap, error) bool) bool {
	if err := ctx.Err(); err != nil {
		yield(model.Nmap{}, err)
		return false
	}
	family := "IPv4"
	options := []nmap.Option{nmap.WithSkipHostDiscovery(), nmap.WithDisabledDNSResolution()}
	if ipv6 {
		family = "IPv6"
		options = append(options, nmap.WithIPv6Scanning())
	}
	args := make([]string, 0, len(targets))
	for _, target := range targets {
		if target.IsSingleIP() {
			args = append(args, target.Addr().String())
		} else {
			args = append(args, target.String())
		}
	}
	options = append(options, nmap.WithTargets(args...))
	run, err := s.run(log.ContextAttrs(ctx, slog.String("family", family)), options...)
	if err != nil {
		return yield(model.Nmap{}, fmt.Errorf("%s targets: %w", family, err)) && ctx.Err() == nil
	}
	if run == nil {
		return true
	}
	for _, host := range run.Hosts {
		if err := ctx.Err(); err != nil {
			yield(model.Nmap{}, err)
			return false
		}
		address := scannedAddress(host, targets)
		if !address.IsValid() {
			continue
		}
		if !yield(hostInventory(ctx, host, address.String(), true), nil) {
			return false
		}
	}
	return true
}

func scannedAddress(host nmap.Host, targets []netip.Prefix) netip.Addr {
	for _, candidate := range host.Addresses {
		address, _ := netip.ParseAddr(candidate.Addr)
		address = address.Unmap()
		if netendpoint.ValidAddress(address) && slices.ContainsFunc(targets, func(target netip.Prefix) bool {
			return target.Contains(address)
		}) {
			return address
		}
	}
	return netip.Addr{}
}

func (s Scanner) run(ctx context.Context, targetOptions ...nmap.Option) (*nmap.Run, error) {
	options := slices.Clone(s.options)
	if s.nmap != "" {
		options = append(options, nmap.WithBinaryPath(s.nmap))
	}
	options = append(options, targetOptions...)

	ports := s.ports
	if ports == nil {
		ports = []string{"1-65535"}
	}
	options = append(options, nmap.WithPorts(ports...))

	logCtx := log.ContextAttrs(
		ctx,
		slog.String("scanner", "nmap"),
		slog.GroupAttrs(
			"options",
			slog.String("nmap", s.nmap),
			slog.Any("ports", ports),
		),
	)
	run, err := scan(logCtx, options)
	if err != nil {
		return nil, fmt.Errorf("nmap scan services: %w", err)
	}
	return run, nil
}

func scan(ctx context.Context, options []nmap.Option) (*nmap.Run, error) {
	scanner, err := nmap.NewScanner(options...)
	if err != nil {
		return nil, fmt.Errorf("creating nmap scanner: %w", err)
	}

	now := time.Now()
	slog.InfoContext(ctx, "scan started")
	scan, err := scanner.Run(ctx)
	if err != nil {
		slog.DebugContext(ctx, "scan failed", "error", err)
		return nil, fmt.Errorf("nmap scan: %w", err)
	}

	if scan != nil {
		slog.InfoContext(ctx, "scan finished",
			slog.Group("stats",
				"args", scan.Args,
				"start", scan.StartStr,
				"finished", scan.Stats.Finished.TimeStr,
				"elapsed", scan.Stats.Finished.Elapsed,
				"summary", scan.Stats.Finished.Summary,
			),
		)
	}

	if scan == nil || len(scan.Hosts) == 0 {
		slog.DebugContext(ctx, "scan found nothing")
		return nil, nil
	}

	slog.DebugContext(ctx, "scan finished", "elapsed", time.Since(now).String())

	for _, warn := range scan.Warnings() {
		slog.WarnContext(ctx, "scan", "warning", warn)
	}

	return scan, nil
}

func HostToModel(ctx context.Context, host nmap.Host) model.Nmap {
	var address = "unknown"
	if len(host.Addresses) > 0 {
		address = host.Addresses[0].Addr
	}
	return hostInventory(ctx, host, address, false)
}

func hostInventory(ctx context.Context, host nmap.Host, address string, explicitTarget bool) model.Nmap {
	ports := make([]model.NmapPort, len(host.Ports))
	for i, port := range host.Ports {
		m := portToModel(ctx, port)
		for ii := range m.TLSCerts {
			portNumber := strconv.Itoa(m.PortNumber)
			location := address + ":" + portNumber
			if explicitTarget {
				location = net.JoinHostPort(address, portNumber)
			}
			m.TLSCerts[ii].Location = location
			m.TLSCerts[ii].Source = "NMAP"
		}
		ports[i] = m
	}

	return model.Nmap{
		Address:        address,
		Status:         host.Status.State,
		Ports:          ports,
		ExplicitTarget: explicitTarget,
		ScanStartedAt:  time.Time(host.StartTime),
		ScanEndedAt:    time.Time(host.EndTime),
	}
}

func portToModel(ctx context.Context, port nmap.Port) model.NmapPort {
	ret := model.NmapPort{
		PortNumber: int(port.ID),
		State:      port.State.State,
		Protocol:   port.Protocol,
		Service: model.NmapService{
			Name:    port.Service.Name,
			Product: port.Service.Product,
			Tunnel:  port.Service.Tunnel,
			Version: port.Service.Version,
		},
	}
	parseScripts(ctx, port.Scripts, &ret)
	return ret
}

func parseScripts(ctx context.Context, scripts []nmap.Script, out *model.NmapPort) {
	for _, s := range scripts {
		switch s.ID {
		case "ssl-enum-ciphers":
			out.Ciphers = append(out.Ciphers, sslEnumCiphers(ctx, s)...)
		case "ssl-cert":
			out.TLSCerts = append(out.TLSCerts, sslCerts(ctx, s)...)
		case "ssh-hostkey":
			out.SSHHostKeys = append(out.SSHHostKeys, sshHostKey(ctx, s)...)
		default:
			out.Scripts = append(out.Scripts, model.NmapScript{
				ID:    s.ID,
				Value: s.Output,
			})
		}
	}
}

func sslEnumCiphers(ctx context.Context, s nmap.Script) []model.SSLEnumCiphers {
	ciphers := make([]model.SSLEnumCiphers, len(s.Tables))

	for idx, row := range s.Tables {
		ciphers[idx] = model.SSLEnumCiphers{
			Name:         row.Key,
			Ciphers:      cipherSuites(ctx, row.Tables),
			NmapReported: true,
		}
		for i := range ciphers[idx].Ciphers {
			ciphers[idx].Ciphers[i].Detectors = []string{model.NmapCipherDetector}
		}
	}

	return ciphers
}

func cipherSuites(_ context.Context, tables []nmap.Table) []model.SSLCipher {
	var ret []model.SSLCipher
	for _, row := range tables {
		if row.Key != "ciphers" {
			continue
		}
		for _, cipher := range row.Tables {
			var item model.SSLCipher
			for _, element := range cipher.Elements {
				if element.Key == "name" {
					item.Name = element.Value
				}
				if element.Key == "kex_info" {
					item.KexInfo = element.Value
				}
			}
			ret = append(ret, item)
		}
	}
	return ret
}

func sslCerts(ctx context.Context, s nmap.Script) []model.CertHit {
	certs := make([]model.CertHit, 0, len(s.Elements))

	for _, row := range s.Elements {
		if row.Key == "pem" {
			val := html.UnescapeString(row.Value)
			// empty path is fine, this will be added in a upper layer
			bundle, err := pem.Scanner{}.Scan(ctx, []byte(val), "")
			if err != nil {
				slog.WarnContext(ctx, "failed to scan PEM data: ignoring", "error", err)
				continue
			}
			certs = append(certs, bundle.Certificates...)
		}
	}
	return certs
}

func sshHostKey(_ context.Context, s nmap.Script) []model.SSHHostKey {
	hostKeys := make([]model.SSHHostKey, len(s.Tables))

	for idx, table := range s.Tables {
		var key, typ, bits, fingerprint string
		for _, row := range table.Elements {
			switch row.Key {
			case "key":
				key = row.Value
			case "type":
				typ = row.Value
			case "bits":
				bits = row.Value
			case "fingerprint":
				fingerprint = row.Value
			}
		}
		hostKeys[idx] = model.SSHHostKey{
			Key:         key,
			Type:        typ,
			Bits:        bits,
			Fingerprint: fingerprint,
		}
	}

	return hostKeys
}
