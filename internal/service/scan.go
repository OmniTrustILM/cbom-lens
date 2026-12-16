package service

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"iter"
	"log/slog"
	"sync"
	"sync/atomic"

	"github.com/OmniTrustILM/cbom-lens/internal/log"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/parallel"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
)

// Detector provides content analysis for a single file.
// Detect receives the file content (b) and its path, returning any detections found.
// ctx may be used to cancel long-running work.
// It returns a slice of model.Detection (possibly empty) or an error.
// Implementations should avoid modifying b and be concurrency-safe if used in parallel.
type Detector interface {
	// Detect analyzes the provided file content.
	//
	// Parameters:
	//   ctx  - cancellation / deadline context; implementations must honor ctx.Done().
	//   b    - complete file contents (immutable; do not modify).
	//   path - logical or filesystem path to the content; treat only as a string
	//          for allow/ignore pattern evaluation (avoid parsing or resolving).
	//
	// Returns:
	//   []model.Detection - zero or more findings (empty slice if none; may be nil if implementations choose).
	//   error             - non-nil if the analysis failed; return partial results only if clearly documented.
	//
	// Concurrency:
	//   Implementations should be safe for concurrent use (no shared mutable state without synchronization).
	//
	// Side effects:
	//   Must not mutate input b, and should avoid I/O other than what is required for analysis.
	Detect(ctx context.Context, b []byte, path string) ([]model.Detection, error)
}

type Scan struct {
	limit             int
	skipIfBigger      int64
	detectors         []Detector
	detectorSteps     []detectorStep
	policy            *DetectorPolicy
	readBytes         bool
	entryDetector     func(context.Context, model.Entry) ([]model.Detection, error)
	entryAnalysis     *entryAnalysis
	observeEntry      func(EntryExecution)
	sourceID          string
	counter           *stats.Stats
	pool              sync.Pool
	poolNewCounter    atomic.Int32
	poolPutCounter    atomic.Int32
	poolPutErrCounter atomic.Int32
}

type Stats struct {
	PoolNewCounter    int
	PoolPutCounter    int
	PoolPutErrCounter int
}

func New(limit int, counter *stats.Stats, detectors []Detector) *Scan {
	s := &Scan{
		counter:      counter,
		limit:        limit,
		skipIfBigger: model.MaxScanFileSize,
		detectors:    detectors,
		readBytes:    true,
	}
	for _, detector := range detectors {
		s.detectorSteps = append(s.detectorSteps, detectorStep{detector: detector, requested: true})
	}
	s.pool = sync.Pool{
		New: func() any {
			s.poolNewCounter.Add(1)
			b := make([]byte, model.MaxScanFileSize)
			return &b
		},
	}
	return s
}

// WithEntryDetector adds source-aware analysis alongside the byte detectors.
// The detector must be safe to run concurrently. Configure it before Do.
func (s *Scan) WithEntryDetector(detect func(context.Context, model.Entry) []model.Detection) *Scan {
	if detect == nil {
		return s.WithReportingEntryDetector(nil)
	}
	return s.WithReportingEntryDetector(func(ctx context.Context, entry model.Entry) ([]model.Detection, error) {
		return detect(ctx, entry), nil
	})
}

// WithReportingEntryDetector reports inspection failures to observers while preserving the detections.
func (s *Scan) WithReportingEntryDetector(detect func(context.Context, model.Entry) ([]model.Detection, error)) *Scan {
	s.entryDetector = detect
	return s
}

// WithSourceID qualifies evidence collected from the configured namespace.
func (s *Scan) WithSourceID(sourceID string) *Scan {
	s.sourceID = sourceID
	return s
}

// EntryExecution describes the completed processing of an input. A forwarded
// iterator error has Mapped false and may cover a whole part of a source.
type EntryExecution struct {
	Mapped            bool
	Inspected         bool
	MissingCapability bool
	Err               error
}

// WithEntryObserver receives entry outcomes on the scan iterator goroutine.
func (s *Scan) WithEntryObserver(observe func(EntryExecution)) *Scan {
	s.observeEntry = observe
	return s
}

// Do scans entries in parallel. It forwards input errors and skips entries
// with stat errors. Byte detectors only read files within the scan size limit.
// Detections can be returned with an error from content scanning.
func (s *Scan) Do(parentCtx context.Context, seq iter.Seq2[model.Entry, error]) iter.Seq2[[]model.Detection, error] {
	var mapped iter.Seq2[scanResult, error]
	if s.limit == 1 {
		mapped = s.scanSerial(parentCtx, seq)
	} else {
		mapped = parallel.NewMap(parentCtx, s.limit, s.scan).Iter(seq)
	}
	return func(yield func([]model.Detection, error) bool) {
		for result, err := range mapped {
			s.observeResult(result, err)
			if !yield(result.detections, err) {
				return
			}
		}
	}
}

func (s *Scan) observeResult(result scanResult, err error) {
	if s.observeEntry != nil {
		if err != nil {
			result.entry.Err = errors.Join(result.entry.Err, err)
		}
		s.observeEntry(result.entry)
	}
	for _, execution := range result.executions {
		s.policy.Observe(execution)
	}
}

func (s *Scan) scanSerial(ctx context.Context, seq iter.Seq2[model.Entry, error]) iter.Seq2[scanResult, error] {
	return func(yield func(scanResult, error) bool) {
		for entry, err := range seq {
			if ctx.Err() != nil {
				if r, ok := entry.(model.Releaser); ok {
					r.Release()
				}
				return
			}
			var result scanResult
			if err == nil {
				result, err = s.scan(ctx, entry)
			}
			if !yield(result, err) {
				return
			}
		}
	}
}

type scanResult struct {
	detections []model.Detection
	executions []DetectorExecution
	entry      EntryExecution
}

func (s *Scan) scan(ctx context.Context, entry model.Entry) (scanResult, error) {
	result := scanResult{entry: EntryExecution{Mapped: true}}
	if r, ok := entry.(model.Releaser); ok {
		defer r.Release()
	}
	ctx = log.ContextAttrs(ctx, slog.String("location", entry.Location()))
	slog.DebugContext(ctx, "scanning")
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	info, err := entry.Stat()
	if err != nil {
		s.counter.IncErrFiles()
		s.recordTLSSkip(&result, DetectorSkipInputUnavailable)
		if s.entryAnalysis != nil {
			s.recordExecution(&result, s.entryAnalysis.name, true, false, nil, DetectorSkipInputUnavailable)
		}
		s.recordByteSkips(&result, DetectorSkipInputUnavailable)
		return result, fmt.Errorf("scan Stat: %w", err)
	}
	entryDetections := s.detectTLSConfig(ctx, entry, &result)
	err = s.scanContents(ctx, entry, info, &result)
	result.detections = append(result.detections, entryDetections...)
	if s.sourceID != "" {
		for i := range result.detections {
			for j := range result.detections[i].Observations {
				origin := &result.detections[i].Observations[j].Context.Origin
				origin.Source = cmp.Or(origin.Source, s.sourceID)
			}
		}
	}
	if s.entryAnalysis != nil && ctx.Err() == nil {
		s.runEntryAnalysis(ctx, entry, info, &result)
	}
	return result, err
}

func (s *Scan) detectTLSConfig(ctx context.Context, entry model.Entry, result *scanResult) []model.Detection {
	if s.entryDetector == nil {
		s.recordTLSSkip(result, DetectorSkipDisabled)
		return nil
	}
	detections, err := s.entryDetector(ctx, entry)
	var findings *int
	if err == nil || len(detections) != 0 {
		findings = new(len(detections))
	}
	s.recordExecution(result, model.DetectorTLSConfig, true, true, findings, "")
	result.entry.Err = err
	return detections
}

func (s *Scan) scanContents(ctx context.Context, entry model.Entry, info fs.FileInfo, result *scanResult) error {
	if !s.readBytes {
		s.recordByteSkips(result, DetectorSkipUnavailable)
		return nil
	}
	buf, err := s.readContents(ctx, entry, info)
	if err != nil {
		s.recordByteSkips(result, DetectorSkipInputUnavailable)
		return err
	}
	return s.detectContents(ctx, entry, buf, result)
}

func (s *Scan) readContents(ctx context.Context, entry model.Entry, info fs.FileInfo) ([]byte, error) {
	if info.Size() > s.skipIfBigger {
		slog.DebugContext(ctx, "excluded too big", "location", entry.Location(), "size", info.Size())
		s.counter.IncExcludedFiles()
		return nil, fmt.Errorf("entry too big (%d bytes): %w", info.Size(), model.ErrTooBig)
	}

	f, err := entry.Open()
	if err != nil {
		s.counter.IncErrFiles()
		return nil, fmt.Errorf("scan Open: %w", err)
	}
	defer func() {
		_ = f.Close() // ignoring close error for CLI tool
	}()

	bp := s.pool.Get().(*[]byte)
	buf := *bp
	clear(buf)
	// FIXME: memory from the pool is no longer used
	// fix it or remove the pool in the future
	buf, err = io.ReadAll(io.LimitReader(f, s.skipIfBigger+1))
	if err != nil {
		s.counter.IncErrFiles()
		s.poolPutErrCounter.Add(1)
		s.pool.Put(bp)
		return nil, fmt.Errorf("scan ReadAll: %w", err)
	}
	s.poolPutCounter.Add(1)
	s.pool.Put(bp)
	if int64(len(buf)) > s.skipIfBigger {
		s.counter.IncExcludedFiles()
		return nil, fmt.Errorf("entry grew beyond file limit (%d bytes): %w", s.skipIfBigger, model.ErrTooBig)
	}
	return buf, nil
}

func (s *Scan) detectContents(ctx context.Context, entry model.Entry, buf []byte, result *scanResult) error {
	explicit := s.policy != nil && s.policy.Explicit
	var detectionErrors []error
	var discardDetections bool
	for _, step := range s.detectorSteps {
		if err := ctx.Err(); err != nil {
			return err
		}
		var skip DetectorSkipReason
		if !explicit && len(result.detections) != 0 {
			skip = DetectorSkipEarlierMatch
		}
		if skip = step.skipReason(skip); skip != "" {
			s.recordExecution(result, step.name, step.requested, false, nil, skip)
			continue
		}
		if err := s.detectStep(ctx, step, entry, buf, result); err != nil {
			detectionErrors = append(detectionErrors, err)
			discardDetections = discardDetections || !errors.Is(err, model.ErrIncompleteInspection)
		}
	}

	if !explicit && len(result.detections) == 0 {
		return nil
	}
	if !explicit && discardDetections {
		result.detections = nil
	}
	return errors.Join(detectionErrors...)
}

func (s *Scan) detectStep(ctx context.Context, step detectorStep, entry model.Entry, buf []byte, result *scanResult) error {
	if ld, ok := step.detector.(interface{ LogAttrs() []slog.Attr }); ok {
		ctx = log.ContextAttrs(ctx, ld.LogAttrs()...)
	}
	detections, err := step.detector.Detect(ctx, buf, entry.Location())
	var findings *int
	switch {
	case err == nil:
		findings = new(len(detections))
	case errors.Is(err, model.ErrNoMatch):
		s.recordExecution(result, step.name, true, true, new(0), "")
		return nil
	default:
		if s.observeEntry != nil {
			result.entry.Err = errors.Join(result.entry.Err, err)
		}
		if !errors.Is(err, model.ErrIncompleteInspection) {
			detections = nil
		}
	}
	s.recordExecution(result, step.name, true, true, findings, "")
	if len(detections) != 0 {
		addEntryEvidence(entry, detections)
		result.detections = append(result.detections, detections...)
		result.entry.Inspected = true
	}
	return err
}

func (s *Scan) Stats() Stats {
	return Stats{
		PoolNewCounter:    int(s.poolNewCounter.Load()),
		PoolPutCounter:    int(s.poolPutCounter.Load()),
		PoolPutErrCounter: int(s.poolPutErrCounter.Load()),
	}
}
