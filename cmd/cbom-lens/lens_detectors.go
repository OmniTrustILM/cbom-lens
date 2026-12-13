package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"

	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/scanner/gitleaks"
	"github.com/OmniTrustILM/cbom-lens/internal/scanner/pem"
	"github.com/OmniTrustILM/cbom-lens/internal/scanner/tlsconfig"
	"github.com/OmniTrustILM/cbom-lens/internal/scanner/x509"
	"github.com/OmniTrustILM/cbom-lens/internal/service"
	"github.com/OmniTrustILM/cbom-lens/internal/walk"
	"github.com/OmniTrustILM/cbom-lens/internal/walk/registry"
)

type filesystemScanSource struct {
	path   string
	policy service.DetectorPolicy
}

type containerScanSource struct {
	config model.ContainerConfig
	policy service.DetectorPolicy
}

func contentPolicy(label string, selection *model.DetectorSelection) service.DetectorPolicy {
	return service.DetectorPolicy{
		Source: label, Explicit: selection != nil, Requested: selection.Effective(),
	}
}

func filesystemSources(cfg model.Filesystem) ([]filesystemScanSource, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	roots := cfg.Roots
	if roots == nil {
		paths := cfg.Paths
		if len(paths) == 0 {
			cwd, err := os.Getwd()
			if err != nil {
				return nil, fmt.Errorf("getting working directory: %w", err)
			}
			paths = []string{cwd}
		}
		roots = make([]model.FilesystemRoot, len(paths))
		for i, path := range paths {
			roots[i].Path = path
		}
	}

	sources := make([]filesystemScanSource, 0, len(roots))
	for i, root := range roots {
		policy := contentPolicy(fmt.Sprintf("filesystem[%d]", i), root.Detectors.Or(cfg.Detectors))
		policy.TrackTLSConfig = true
		sources = append(sources, filesystemScanSource{path: root.Path, policy: policy})
	}
	return sources, nil
}

func containerSources(cfg model.Containers) []containerScanSource {
	if !cfg.Enabled {
		return nil
	}
	sources := make([]containerScanSource, 0, len(cfg.Config))
	for i, config := range cfg.Config {
		policy := contentPolicy(fmt.Sprintf("containers[%d]", i), config.Detectors.Or(cfg.Detectors))
		sources = append(sources, containerScanSource{config: config, policy: policy})
	}
	return sources
}

func contentDetectors(requested map[model.DetectorName]bool, converter cdxprops.Converter, newLeaks func() (*gitleaks.Scanner, error)) ([]service.Detector, error) {
	var detectors []service.Detector
	if requested[model.DetectorX509] {
		detectors = append(detectors, x509Detector{s: x509.Scanner{}, convert: converter.CertHit})
	}
	if requested[model.DetectorPEM] {
		detectors = append(detectors, detector[model.PEMBundle]{
			name: model.DetectorPEM, scanner: pem.Scanner{}, convert: converter.PEMBundle,
		})
	}
	if requested[model.DetectorLeaks] {
		scanner, err := newLeaks()
		if err != nil {
			return nil, fmt.Errorf("initializing leaks detector: %w", err)
		}
		if scanner != nil {
			detectors = append(detectors, detector[model.Leaks]{
				name: model.DetectorLeaks, scanner: scanner, convert: converter.Leak,
			})
		}
	}
	return detectors, nil
}

func (s Lens) scanFilesystems(ctx context.Context, out chan<- model.Detection) {
	var detectEntry func(context.Context, model.Entry) []model.Detection
	if s.config.Filesystem.TLSConfig {
		detectEntry = tlsconfig.EntryDetector(s.sourceID)
	}
	for _, source := range s.filesystems {
		if ctx.Err() != nil {
			return
		}
		s.scanFilesystem(ctx, source, detectEntry, out)
	}
}

func (s Lens) scanFilesystem(ctx context.Context, source filesystemScanSource, detectEntry func(context.Context, model.Entry) []model.Detection, out chan<- model.Detection) {
	scanner, report := s.sourceScanner(ctx, 4, source.policy, s.sourceID)
	defer report()
	scanner.WithEntryDetector(detectEntry)
	s.counter.IncSources()
	root, err := os.OpenRoot(source.path)
	if err != nil {
		slog.WarnContext(ctx, "can't open dir, skipping", "dir", source.path, "error", err)
		s.counter.IncErrSources()
		return
	}
	defer func() { _ = root.Close() }()

	goScan(ctx, scanner, walk.Roots(ctx, s.counter, root), out)
}

func (s Lens) scanContainers(ctx context.Context, out chan<- model.Detection) {
	observeImage := func(identity model.ImageIdentity) { out <- model.Detection{Image: identity} }
	for _, source := range s.containers {
		if ctx.Err() != nil {
			return
		}
		scanner, report := s.sourceScanner(ctx, 2, source.policy, "")
		entries := walk.ImagesWithObserver(ctx, s.counter, model.ContainersConfig{source.config}, s.sourceID, observeImage)
		goScan(ctx, scanner, entries, out)
		report()
	}
}

func (s Lens) scanRegistry(ctx context.Context, out chan<- model.Detection) {
	scanner, report := s.sourceScanner(ctx, 2, s.registry, s.sourceID)
	defer report()
	goScan(ctx, scanner, registry.Walk(ctx, s.counter, s.config.Registry), out)
}

func (s Lens) sourceScanner(ctx context.Context, limit int, policy service.DetectorPolicy, sourceID string) (*service.Scan, func()) {
	observe, report := s.detectorObserver(ctx, policy)
	policy.Observe = observe
	return service.New(limit, s.counter, s.detectors).WithSourceID(sourceID).WithDetectorPolicy(policy), report
}

type detectorRunStats struct {
	executed       int
	findings       int
	unknownResults int
	skipped        map[service.DetectorSkipReason]int
}

func (total *detectorRunStats) record(event service.DetectorExecution) {
	if !event.Executed {
		if total.skipped == nil {
			total.skipped = make(map[service.DetectorSkipReason]int)
		}
		total.skipped[event.SkipReason]++
		return
	}
	total.executed++
	if event.Findings == nil {
		total.unknownResults++
		return
	}
	total.findings += *event.Findings
}

func (s Lens) detectorObserver(ctx context.Context, policy service.DetectorPolicy) (func(service.DetectorExecution), func()) {
	if !slog.Default().Enabled(ctx, slog.LevelDebug) {
		return s.observe, func() {
			// With debug logging disabled, there are no execution totals to report.
		}
	}
	slog.DebugContext(ctx, "detector selection",
		"scan_source", policy.Source, "explicit", policy.Explicit, "detectors", policy.Requested,
		"tls_config", policy.TrackTLSConfig && s.config.Filesystem.TLSConfig)

	totals := make(map[model.DetectorName]detectorRunStats)
	observe := func(event service.DetectorExecution) {
		total := totals[event.Detector]
		total.record(event)
		totals[event.Detector] = total
		if s.observe != nil {
			s.observe(event)
		}
	}
	report := func() {
		for name, total := range totals {
			var findings any
			if total.executed > total.unknownResults {
				findings = total.findings
			}
			slog.DebugContext(ctx, "detector execution",
				"scan_source", policy.Source, "detector", name, "executed", total.executed,
				"findings", findings, "unknown_results", total.unknownResults, "skipped", total.skipped)
		}
	}
	return observe, report
}
