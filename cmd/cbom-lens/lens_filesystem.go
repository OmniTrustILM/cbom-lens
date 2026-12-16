package main

import (
	"context"
	"fmt"
	"iter"
	"log/slog"
	"os"
	"strings"

	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/scanner/pem"
	"github.com/OmniTrustILM/cbom-lens/internal/scanner/x509"
	"github.com/OmniTrustILM/cbom-lens/internal/service"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/OmniTrustILM/cbom-lens/internal/walk"
)

type filesystemScanSource struct {
	path   string
	policy service.DetectorPolicy
}

func contentPolicy(label string, selection *model.DetectorSelection) service.DetectorPolicy {
	return service.DetectorPolicy{
		Source: label, Explicit: selection != nil, Requested: selection.Effective(),
	}
}

func filesystemSources(cfg model.Filesystem, defaults []model.DetectorName) ([]filesystemScanSource, error) {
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
		if !policy.Explicit {
			policy.Requested = defaults
		}
		policy.TrackTLSConfig = true
		sources = append(sources, filesystemScanSource{path: root.Path, policy: policy})
	}
	return sources, nil
}

func (s Lens) scanFilesystem(ctx context.Context, source filesystemScanSource, detectEntry func(context.Context, model.Entry) ([]model.Detection, error), workers int, consume func(model.Detection) error, options ...walk.Option) error {
	coverage := newSourceCoverage(stats.SourceFilesystem, stats.ScopeFilesystemRoot, source.policy, detectEntry != nil)
	defer func() { s.coverage.Add(coverage.finish(ctx)) }()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	scanner, report := s.sourceScanner(ctx, workers, source.policy, s.sourceID, func() *sourceCoverage { return coverage })
	defer report()
	scanner.WithReportingEntryDetector(detectEntry)
	s.counter.IncSources()
	root, err := os.OpenRoot(source.path)
	if err != nil {
		slog.WarnContext(ctx, "can't open dir, skipping", "dir", source.path, "error", err)
		s.counter.IncErrSources()
		coverage.recordError(err)
		coverage.recordUnreadableRoot()
		return nil
	}
	defer func() { _ = root.Close() }()

	options = append(options, walk.WithArchiveCoverage(coverage.recordArchive))
	entries := walk.Root(ctx, s.counter, root, options...)
	return scanEntries(ctx, scanner, trackFilesystemRootErrors(entries, coverage), consume)
}

func trackFilesystemRootErrors(entries iter.Seq2[model.Entry, error], coverage *sourceCoverage) iter.Seq2[model.Entry, error] {
	return func(yield func(model.Entry, error) bool) {
		entries(func(entry model.Entry, err error) bool {
			if err != nil {
				if source, ok := entry.(interface{ FilesystemSource() (*os.Root, string) }); ok {
					if _, name := source.FilesystemSource(); name == "." {
						coverage.recordUnreadableRoot()
					}
				}
			}
			return yield(entry, err)
		})
	}
}

func scanEntries(ctx context.Context, scanner *service.Scan, seq iter.Seq2[model.Entry, error], consume func(model.Detection) error) error {
	for results, err := range scanner.Do(ctx, seq) {
		if fatalSourceError(err) {
			return err
		}
		if err != nil {
			// scanEntries drives every source (filesystem, containers,
			// registry), and both walker and scan errors are logged and
			// counted where they occur — a source failure at warn level
			// plus cbom_lens_sources_errors. Debug here avoids reporting
			// the same failure twice.
			slog.DebugContext(ctx, "scan error", "error", err)
		}
		for _, detection := range results {
			if err := consume(detection); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s Lens) sourceScanner(ctx context.Context, limit int, policy service.DetectorPolicy, sourceID string, coverage func() *sourceCoverage) (*service.Scan, func()) {
	observe, report := s.detectorObserver(ctx, policy)
	policy.Observe = observe
	scanner := service.New(limit, s.counter, s.detectors).WithSourceID(sourceID)
	if coverage != nil {
		policy.Observe = func(event service.DetectorExecution) {
			coverage().recordAnalysis(event)
			if observe != nil {
				observe(event)
			}
		}
		scanner.WithEntryObserver(func(event service.EntryExecution) { coverage().recordEntry(event) })
	}
	s.addJVMPolicyAnalysis(scanner, policy, sourceID)
	return scanner.WithDetectorPolicy(policy), report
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

	var ret = make([]model.Detection, 0, len(hits))
	for _, hit := range hits {
		dp := w.convert(ctx, hit)
		if dp == nil {
			continue
		}
		ret = append(ret, *dp)
	}
	return ret, err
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

func cryptoDetectors(requested map[model.DetectorName]bool, converter cdxprops.Converter) []service.Detector {
	var detectors []service.Detector
	if requested[model.DetectorX509] {
		detectors = append(detectors, x509Detector{s: x509.Scanner{}, convert: converter.CertHit})
	}
	if requested[model.DetectorPEM] {
		detectors = append(detectors, detector[model.PEMBundle]{
			name: model.DetectorPEM, scanner: pem.Scanner{}, convert: converter.PEMBundle,
		})
	}
	return detectors
}

func scanConverter(config model.CBOM) cdxprops.Converter {
	converter := cdxprops.NewConverter().WithTLSCapabilities(config.Version == "1.7")
	for _, ext := range config.Extensions {
		if strings.EqualFold(ext, "ilm") {
			converter = converter.WithIlmExtensions(true)
		}
	}
	return converter
}
