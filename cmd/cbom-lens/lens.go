package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"iter"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"strings"

	"github.com/OmniTrustILM/cbom-lens/internal/bom"
	"github.com/OmniTrustILM/cbom-lens/internal/bundledopenssl"
	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/netendpoint"
	"github.com/OmniTrustILM/cbom-lens/internal/nmap"
	"github.com/OmniTrustILM/cbom-lens/internal/portscan"
	"github.com/OmniTrustILM/cbom-lens/internal/scanner/gitleaks"
	"github.com/OmniTrustILM/cbom-lens/internal/scanner/pem"
	"github.com/OmniTrustILM/cbom-lens/internal/scanner/tlsconfig"
	"github.com/OmniTrustILM/cbom-lens/internal/scanner/x509"
	"github.com/OmniTrustILM/cbom-lens/internal/service"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/OmniTrustILM/cbom-lens/internal/tlsprobe"
	"github.com/OmniTrustILM/cbom-lens/internal/walk"
	"github.com/OmniTrustILM/cbom-lens/internal/walk/registry"

	"golang.org/x/sync/errgroup"
)

// Lens is a component, which encapsulates the scan functionality and executes it.
type Lens struct {
	config      model.Scan
	detectors   []service.Detector
	filesystems iter.Seq2[model.Entry, error]
	nmaps       []nmap.Scanner
	ips         []netip.Addr
	targets     []netip.Prefix
	converter   cdxprops.Converter
	counter     *stats.Stats
	sourceID    string
}

func NewLens(ctx context.Context, counter *stats.Stats, config model.Scan) (Lens, error) {
	if config.Version != 0 {
		return Lens{}, fmt.Errorf("config version %d is not supported, expected 0", config.Version)
	}
	targets, err := config.Ports.TargetPrefixes()
	if err != nil {
		return Lens{}, err
	}

	// initialize inputs (filesystem, containers)
	filesystems, err := filesystems(ctx, counter, config.Filesystem)
	if err != nil {
		slog.WarnContext(ctx, "initializing filesytem scan failed", "error", err)
		filesystems = nil
	}

	var scanners []nmap.Scanner
	var ips []netip.Addr
	if len(targets) == 0 {
		scanners, ips = nmaps(ctx, config.Ports)
	}

	// initialize scanners
	x509Scanner := x509.Scanner{}
	pemScanner := pem.Scanner{}
	leaksScanner, err := gitleaks.NewScanner()
	if err != nil {
		return Lens{}, fmt.Errorf("can't create gitleaks scanner: %w", err)
	}

	// scan result to cyclonedx-go converter
	converter := cdxprops.NewConverter().WithTLSCapabilities(config.CBOM.Version == "1.7")
	// enable ILM extensions
	for _, ext := range config.CBOM.Extensions {
		if strings.EqualFold(ext, "ilm") {
			converter = converter.WithIlmExtensions(true)
		}
	}

	detectors := []service.Detector{
		x509Detector{
			s:       x509Scanner,
			convert: converter.CertHit,
		},
		detector[model.PEMBundle]{
			name:    "pem",
			scanner: pemScanner,
			convert: converter.PEMBundle,
		},
	}

	if leaksScanner != nil {
		detectors = append(detectors,
			detector[model.Leaks]{
				name:    "leaks",
				scanner: leaksScanner,
				convert: converter.Leak,
			})
	}

	return Lens{
		config:      config,
		detectors:   detectors,
		filesystems: filesystems,
		nmaps:       scanners,
		ips:         ips,
		targets:     targets,
		converter:   converter,
		counter:     counter,
	}, nil
}

func (s Lens) Do(ctx context.Context, out io.Writer) error {
	g, ctx := errgroup.WithContext(ctx)
	s.sourceID = localSourceID(s.config.CBOM.SourceID)

	b, err := bom.NewBuilder(s.config.CBOM)
	if err != nil {
		return fmt.Errorf("creating CBOM builder: %w", err)
	}
	b.WithImageSubject(s.config.CanInferImageSubject())
	b.WithSourceMetadata(s.metadataSourceIDs())
	probe, cleanup := s.initPortProbe(ctx)
	if cleanup != nil {
		defer cleanup()
	}
	detections := make(chan model.Detection)
	processed := make(chan struct{})
	go func() {
		defer close(processed)
		for d := range detections { // will be closed after g.Wait()
			b.AppendDetections(ctx, d)
		}
	}()

	// TODO: configure a parallelism
	// filesystem scanners
	if s.filesystems != nil {
		scanner := service.New(4, s.counter, s.detectors).WithSourceID(s.sourceID)
		if s.config.Filesystem.TLSConfig {
			scanner.WithEntryDetector(tlsconfig.EntryDetector(s.sourceID))
		}
		g.Go(func() error {
			goScan(ctx, scanner, s.filesystems, detections)
			return nil
		})
	}

	// containers scanners
	if s.config.Containers.Enabled {
		scanner := service.New(2, s.counter, s.detectors)
		containers := walk.ImagesWithObserver(ctx, s.counter, s.config.Containers.Config, s.sourceID, func(identity model.ImageIdentity) {
			detections <- model.Detection{Image: identity}
		})
		g.Go(func() error {
			goScan(ctx, scanner, containers, detections)
			return nil
		})
	}

	// registry scanners
	if s.config.Registry.Enabled {
		scanner := service.New(2, s.counter, s.detectors).WithSourceID(s.sourceID)
		registries := registry.Walk(ctx, s.counter, s.config.Registry)
		g.Go(func() error {
			goScan(ctx, scanner, registries, detections)
			return nil
		})
	}

	// Local port scans
	for _, ip := range s.ips {
		g.Go(func() error {
			for _, n := range s.nmaps {
				s.portScan(ctx, n, ip, probe, detections)
			}
			return nil
		})
	}
	if len(s.targets) != 0 {
		g.Go(func() error {
			s.scanTargets(ctx, probe, detections)
			return nil
		})
	}

	_ = g.Wait()
	close(detections)

	<-processed
	b = b.WithCounter(s.counter).WithGeneratorVersion(version)
	err = b.AsJSON(ctx, out)
	if err != nil {
		return fmt.Errorf("formatting BOM as JSON: %w", err)
	}
	return nil
}

func (s Lens) initPortProbe(ctx context.Context) (*tlsprobe.Prober, func()) {
	if len(s.ips) == 0 && !s.nativeTargets() {
		return nil, nil
	}
	if !bundledopenssl.Available() {
		slog.WarnContext(ctx, "TLS capability detection requires a build with bundled OpenSSL")
		return nil, nil
	}
	path, cleanup, err := bundledopenssl.Extract()
	var probe *tlsprobe.Prober
	if err == nil {
		probe, err = tlsprobe.New(ctx, path)
	}
	if err != nil {
		slog.WarnContext(ctx, "bundled TLS probe is unavailable", "error", err)
	}
	return probe, cleanup
}

func (s Lens) nativeTargets() bool {
	return len(s.targets) != 0 && s.config.Ports.Binary == "" && bundledopenssl.Available()
}

func (s Lens) scanTargets(ctx context.Context, probe *tlsprobe.Prober, detections chan<- model.Detection) {
	s.counter.IncSources()
	var inventories iter.Seq2[model.Nmap, error]
	if s.nativeTargets() {
		if probe == nil {
			s.counter.IncErrSources()
			return
		}
		inventories = portscan.ScanTargets(ctx, targetAddresses(ctx, s.targets), s.config.Ports.Ports, probe)
	} else {
		scanner := newNmapScanner(s.config.Ports)
		inventories = scanner.ScanTargets(ctx, s.targets)
	}

	failed := false
	for inventory, err := range inventories {
		if err != nil {
			failed = true
			slog.ErrorContext(ctx, "port scan failed", "error", err)
			continue
		}
		s.emitPortInventory(ctx, inventory, detections)
	}
	if failed {
		s.counter.IncErrSources()
	}
}

func targetAddresses(ctx context.Context, targets []netip.Prefix) iter.Seq[netip.Addr] {
	return func(yield func(netip.Addr) bool) {
		for _, prefix := range targets {
			if !yieldPrefixAddresses(ctx, prefix, yield) {
				return
			}
		}
	}
}

func yieldPrefixAddresses(ctx context.Context, prefix netip.Prefix, yield func(netip.Addr) bool) bool {
	for addr := prefix.Addr(); prefix.Contains(addr); addr = addr.Next() {
		if ctx.Err() != nil {
			return false
		}
		if netendpoint.ValidAddress(addr) && !yield(addr) {
			return false
		}
	}
	return true
}

func goScan(ctx context.Context, scanner *service.Scan, seq iter.Seq2[model.Entry, error], detections chan<- model.Detection) {
	for results, err := range scanner.Do(ctx, seq) {
		if err != nil {
			// goScan drives every source (filesystem, containers,
			// registry), and both walker and scan errors are logged and
			// counted where they occur — a source failure at warn level
			// plus cbom_lens_sources_errors. Debug here avoids reporting
			// the same failure twice.
			slog.DebugContext(ctx, "scan error", "error", err)
		}
		for _, detection := range results {
			detections <- detection
		}
	}
}

func (s Lens) portScan(ctx context.Context, scanner nmap.Scanner, ip netip.Addr, probe *tlsprobe.Prober, detections chan<- model.Detection) {
	s.counter.IncSources()
	inventory, err := s.portInventory(ctx, scanner, ip, probe)
	if err != nil {
		s.counter.IncErrSources()
		slog.ErrorContext(ctx, "port scan failed", "error", err)
		return
	}
	s.emitPortInventory(ctx, inventory, detections)
}

func (s Lens) emitPortInventory(ctx context.Context, inventory model.Nmap, detections chan<- model.Detection) {
	inventory.LocalSourceID = s.sourceID
	inventory.NetworkID = string(s.config.Ports.NetworkID)
	for _, detection := range s.converter.Nmap(ctx, inventory) {
		detections <- detection
	}
}

func localSourceID(configured model.SourceID) string {
	if configured == "" {
		host, _ := os.Hostname()
		configured = model.SourceID(host)
	}
	if configured.Valid() {
		return string(configured)
	}
	return ""
}

func (s Lens) portInventory(ctx context.Context, scanner nmap.Scanner, ip netip.Addr, probe *tlsprobe.Prober) (model.Nmap, error) {
	if probe == nil {
		return scanner.Scan(ctx, ip)
	}

	binary := s.config.Ports.Binary
	if binary == "" {
		return portscan.Scan(ctx, ip, s.config.Ports.Ports, probe)
	}
	if _, err := exec.LookPath(binary); errors.Is(err, fs.ErrNotExist) || errors.Is(err, exec.ErrNotFound) {
		slog.WarnContext(ctx, "configured nmap executable not found, using native port scan", "target", ip.String())
		return portscan.Scan(ctx, ip, s.config.Ports.Ports, probe)
	}

	inventory, err := scanner.Scan(ctx, ip)
	if err == nil {
		portscan.Enrich(ctx, ip, &inventory, probe)
	}
	return inventory, err
}

func filesystems(ctx context.Context, counter *stats.Stats, cfg model.Filesystem) (iter.Seq2[model.Entry, error], error) {
	var filesystems iter.Seq2[model.Entry, error]
	if !cfg.Enabled {
		return filesystems, nil
	}

	paths := cfg.Paths
	if len(paths) == 0 {
		cwd, err := os.Getwd()
		if err != nil {
			return filesystems, fmt.Errorf("getting working directory: %w", err)
		}
		paths = []string{cwd}
	}

	roots := make([]*os.Root, 0, len(paths))
	for _, path := range paths {
		counter.IncSources()
		root, err := os.OpenRoot(path)
		if err != nil {
			slog.WarnContext(ctx, "can't open dir, skipping", "dir", path, "error", err)
			counter.IncErrSources()
			continue
		}
		roots = append(roots, root)
	}
	ret := walk.Roots(ctx, counter, roots...)
	return ret, nil
}

func nmaps(_ context.Context, cfg model.Ports) ([]nmap.Scanner, []netip.Addr) {
	if !cfg.Enabled {
		return nil, nil
	}

	if !cfg.IPv4 && !cfg.IPv6 {
		return nil, nil
	}

	var ips []netip.Addr
	if cfg.IPv4 {
		ips = append(ips, netip.MustParseAddr("127.0.0.1"))
	}
	if cfg.IPv6 {
		ips = append(ips, netip.IPv6Loopback())
	}

	return []nmap.Scanner{newNmapScanner(cfg)}, ips
}

func newNmapScanner(cfg model.Ports) nmap.Scanner {
	scanner := nmap.New()
	if cfg.Binary != "" {
		scanner = scanner.WithNmapBinary(cfg.Binary)
	}
	if cfg.Ports != "" {
		scanner = scanner.WithPorts(cfg.Ports)
	}

	return scanner
}

type scanner[T any] interface {
	Scan(context.Context, []byte, string) (T, error)
}

// detector joins the scanner with converter which produces
// the model.Detection
type detector[T any] struct {
	name    string
	scanner scanner[T]
	convert func(context.Context, T) *model.Detection
}

type x509Detector struct {
	s       x509.Scanner
	convert func(context.Context, model.CertHit) *model.Detection
}

func (x x509Detector) LogAttrs() []slog.Attr {
	return []slog.Attr{
		slog.String("detector", "x509"),
	}
}

func (w x509Detector) Detect(ctx context.Context, b []byte, s string) ([]model.Detection, error) {
	hits, err := w.s.Scan(ctx, b, s)
	if err != nil {
		return nil, err
	}

	var ret = make([]model.Detection, 0, len(hits))
	for _, hit := range hits {
		dp := w.convert(ctx, hit)
		if dp == nil {
			continue
		}
		ret = append(ret, *dp)
	}
	return ret, nil
}

func (d detector[T]) LogAttrs() []slog.Attr {
	return []slog.Attr{
		slog.String("detector", d.name),
	}
}

func (d detector[T]) Detect(ctx context.Context, b []byte, path string) ([]model.Detection, error) {
	results, err := d.scanner.Scan(ctx, b, path)
	if err != nil {
		return nil, err
	}

	dp := d.convert(ctx, results)
	if dp == nil {
		return nil, nil
	}

	return []model.Detection{*dp}, nil
}
