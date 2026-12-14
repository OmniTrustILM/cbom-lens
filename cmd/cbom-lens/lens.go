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
	"github.com/OmniTrustILM/cbom-lens/internal/scanner/jvmpolicy"
	"github.com/OmniTrustILM/cbom-lens/internal/scanner/x509"
	"github.com/OmniTrustILM/cbom-lens/internal/service"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/OmniTrustILM/cbom-lens/internal/tlsprobe"
	"github.com/OmniTrustILM/cbom-lens/internal/walk"

	"golang.org/x/sync/errgroup"
)

// Lens is a component, which encapsulates the scan functionality and executes it.
type Lens struct {
	config      model.Scan
	detectors   []service.Detector
	filesystems []filesystemScanSource
	containers  []containerScanSource
	registry    service.DetectorPolicy
	observe     func(service.DetectorExecution)
	nmaps       []nmap.Scanner
	ips         []netip.Addr
	targets     []netip.Prefix
	ikeTargets  []netip.AddrPort
	converter   cdxprops.Converter
	counter     *stats.Stats
	coverage    *stats.Coverage
	jvmPolicy   *jvmpolicy.Inventory
	sourceID    string
}

func NewLens(ctx context.Context, counter *stats.Stats, config model.Scan) (Lens, error) {
	return newLens(ctx, counter, config, gitleaks.NewScanner)
}

func newLens(ctx context.Context, counter *stats.Stats, config model.Scan, newLeaks func() (*gitleaks.Scanner, error)) (Lens, error) {
	if config.Version != 0 {
		return Lens{}, fmt.Errorf("config version %d is not supported, expected 0", config.Version)
	}
	if err := config.Containers.ValidateImageInputs(); err != nil {
		return Lens{}, err
	}
	if err := config.ValidateDetectorSelections(); err != nil {
		return Lens{}, err
	}
	if err := config.TLSRecords.Validate(); err != nil {
		return Lens{}, err
	}
	if err := config.ApplianceTLS.Validate(); err != nil {
		return Lens{}, err
	}
	if err := config.ExternalObservations.Validate(); err != nil {
		return Lens{}, err
	}
	ikeTargets, err := config.IKEv2.Endpoints()
	if err != nil {
		return Lens{}, err
	}
	targets, err := config.Ports.TargetPrefixes()
	if err != nil {
		return Lens{}, err
	}

	filesystems, err := filesystemSources(config.Filesystem)
	if err != nil {
		slog.WarnContext(ctx, "initializing filesystem scan failed", "error", err)
	}
	containers := containerSources(config.Containers)
	var registry service.DetectorPolicy
	if config.Registry.Enabled {
		registry = contentPolicy("registry", config.Registry.Detectors)
	}

	var scanners []nmap.Scanner
	var ips []netip.Addr
	if len(targets) == 0 {
		scanners, ips = nmaps(ctx, config.Ports)
	}

	// scan result to cyclonedx-go converter
	converter := cdxprops.NewConverter().WithTLSCapabilities(config.CBOM.Version == "1.7")
	// enable ILM extensions
	for _, ext := range config.CBOM.Extensions {
		if strings.EqualFold(ext, "ilm") {
			converter = converter.WithIlmExtensions(true)
		}
	}

	requested := make(map[model.DetectorName]bool)
	request := func(policy service.DetectorPolicy) {
		for _, name := range policy.Requested {
			requested[name] = true
		}
	}
	for _, source := range filesystems {
		request(source.policy)
	}
	for _, source := range containers {
		request(source.policy)
	}
	request(registry)
	detectors, err := contentDetectors(requested, converter, newLeaks)
	if err != nil {
		return Lens{}, err
	}

	return Lens{
		config:      config,
		detectors:   detectors,
		filesystems: filesystems,
		containers:  containers,
		registry:    registry,
		nmaps:       scanners,
		ips:         ips,
		targets:     targets,
		ikeTargets:  ikeTargets,
		converter:   converter,
		counter:     counter,
	}, nil
}

// WithDetectorObserver returns a scanner that reports detector outcomes as
// each source delivers them. The observer may receive concurrent calls.
func (s Lens) WithDetectorObserver(observe func(service.DetectorExecution)) Lens {
	s.observe = observe
	return s
}

func (s Lens) Do(ctx context.Context, out io.Writer) error {
	g, ctx := errgroup.WithContext(ctx)
	s.sourceID = localSourceID(s.config.CBOM.SourceID)
	s.coverage = new(stats.Coverage)
	s.initJVMPolicy()

	b, err := s.prepareBuilder(ctx)
	if err != nil {
		return err
	}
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

	if s.filesystems != nil {
		g.Go(func() error {
			s.scanFilesystems(ctx, detections)
			return nil
		})
	}

	if len(s.containers) != 0 {
		g.Go(func() error { return s.scanContainers(ctx, detections) })
	}

	if s.config.Registry.Enabled {
		g.Go(func() error {
			s.scanRegistry(ctx, detections)
			return nil
		})
	}
	if s.config.TLSRecords != nil {
		finish := s.coverage.Reserve(stats.SourceObservation, stats.ScopeObservationWindow)
		g.Go(func() error {
			coverage, err := s.scanTLSRecords(ctx, detections)
			finish(coverage)
			return err
		})
	}

	s.scheduleNetworkScans(ctx, g, probe, detections)

	err = g.Wait()
	close(detections)
	<-processed
	if err != nil {
		return err
	}
	b = b.WithCounter(s.counter).WithCoverage(s.coverage).WithGeneratorVersion(version)
	if s.jvmPolicy != nil {
		b.WithJVMPolicy(s.jvmPolicy.Properties())
	}
	err = b.AsJSON(ctx, out)
	if err != nil {
		return fmt.Errorf("formatting BOM as JSON: %w", err)
	}
	return nil
}

func (s Lens) scheduleNetworkScans(ctx context.Context, g *errgroup.Group, probe *tlsprobe.Prober, detections chan<- model.Detection) {
	if len(s.ikeTargets) != 0 {
		finish := s.coverage.Reserve(stats.SourceIKEv2, stats.ScopeNetworkTarget)
		g.Go(func() error {
			finish(s.scanIKEv2(ctx, detections))
			return nil
		})
	}

	// Local port scans
	for _, ip := range s.ips {
		finish := make([]func(stats.CoverageEvent), len(s.nmaps))
		for i := range finish {
			finish[i] = s.coverage.Reserve(stats.SourceNetwork, stats.ScopeLoopback)
		}
		g.Go(func() error {
			for i, n := range s.nmaps {
				finish[i](s.portScan(ctx, n, ip, probe, detections))
			}
			return nil
		})
	}
	if len(s.targets) != 0 {
		finish := s.coverage.Reserve(stats.SourceNetwork, stats.ScopeNetworkTarget)
		g.Go(func() error {
			finish(s.scanTargets(ctx, probe, detections))
			return nil
		})
	}
}

func (s Lens) prepareBuilder(ctx context.Context) (*bom.Builder, error) {
	b, err := bom.NewBuilder(s.config.CBOM)
	if err != nil {
		return nil, fmt.Errorf("creating CBOM builder: %w", err)
	}
	b.WithImageSubject(s.config.CanInferImageSubject())
	b.WithSourceMetadata(s.metadataSourceIDs())
	if err := s.addApplianceTLS(ctx, b); err != nil {
		return nil, err
	}
	if err := s.addExternalObservations(ctx, b); err != nil {
		return nil, err
	}

	return b, nil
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

func (s Lens) scanTargets(ctx context.Context, probe *tlsprobe.Prober, detections chan<- model.Detection) stats.CoverageEvent {
	if s.nativeTargets() {
		if probe == nil {
			s.counter.IncSources()
			s.counter.IncErrSources()
			coverage := networkCoverage{reasons: []stats.CoverageReason{stats.ReasonCapabilityUnavailable}}
			return coverage.finish(ctx)
		}
		inventories := portscan.ScanTargets(ctx, targetAddresses(ctx, s.targets), s.config.Ports.Ports, probe)
		return s.scanPortInventories(ctx, inventories, detections)
	}
	scanner := newNmapScanner(s.config.Ports)
	return s.scanPortInventories(ctx, scanner.ScanTargets(ctx, s.targets), detections)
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

func goScan(ctx context.Context, scanner *service.Scan, seq iter.Seq2[model.Entry, error], detections chan<- model.Detection) error {
	for results, err := range scanner.Do(ctx, seq) {
		if errors.Is(err, walk.ErrLocalImageInput) || errors.Is(err, walk.ErrRegistryImageInput) {
			return err
		}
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
	return nil
}

func (s Lens) portScan(ctx context.Context, scanner nmap.Scanner, ip netip.Addr, probe *tlsprobe.Prober, detections chan<- model.Detection) stats.CoverageEvent {
	return s.scanPortInventories(ctx, func(yield func(model.Nmap, error) bool) {
		yield(s.portInventory(ctx, scanner, ip, probe))
	}, detections)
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
	name    model.DetectorName
	scanner scanner[T]
	convert func(context.Context, T) *model.Detection
}

type x509Detector struct {
	s       x509.Scanner
	convert func(context.Context, model.CertHit) *model.Detection
}

func (x509Detector) Name() model.DetectorName { return model.DetectorX509 }

func (x x509Detector) LogAttrs() []slog.Attr {
	return []slog.Attr{
		slog.String("detector", string(x.Name())),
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

func (d detector[T]) Name() model.DetectorName { return d.name }

func (d detector[T]) LogAttrs() []slog.Attr {
	return []slog.Attr{
		slog.String("detector", string(d.Name())),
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
