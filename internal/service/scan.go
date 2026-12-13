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
	entryDetector     func(context.Context, model.Entry) []model.Detection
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
	s.entryDetector = detect
	return s
}

// WithSourceID qualifies evidence collected from the configured namespace.
func (s *Scan) WithSourceID(sourceID string) *Scan {
	s.sourceID = sourceID
	return s
}

// Do scans entries in parallel. It forwards input errors and skips entries
// with stat errors. Byte detectors only read files within the scan size limit.
// Entry detections can be returned with an error from content scanning.
func (s *Scan) Do(parentCtx context.Context, seq iter.Seq2[model.Entry, error]) iter.Seq2[[]model.Detection, error] {
	return parallel.NewMap(parentCtx, s.limit, s.scan).Iter(seq)
}

func (s *Scan) scan(ctx context.Context, entry model.Entry) ([]model.Detection, error) {
	if r, ok := entry.(model.Releaser); ok {
		defer r.Release()
	}
	ctx = log.ContextAttrs(ctx, slog.String("location", entry.Location()))
	slog.DebugContext(ctx, "scanning")
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	info, err := entry.Stat()
	if err != nil {
		s.counter.IncErrFiles()
		return nil, fmt.Errorf("scan Stat: %w", err)
	}
	var entryDetections []model.Detection
	if s.entryDetector != nil {
		entryDetections = s.entryDetector(ctx, entry)
	}
	detections, err := s.scanContents(ctx, entry, info)
	detections = append(detections, entryDetections...)
	if s.sourceID != "" {
		for i := range detections {
			for j := range detections[i].Observations {
				origin := &detections[i].Observations[j].Context.Origin
				origin.Source = cmp.Or(origin.Source, s.sourceID)
			}
		}
	}
	return detections, err
}

func (s *Scan) scanContents(ctx context.Context, entry model.Entry, info fs.FileInfo) ([]model.Detection, error) {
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
	buf, err = io.ReadAll(f)
	if err != nil {
		s.counter.IncErrFiles()
		s.poolPutErrCounter.Add(1)
		s.pool.Put(bp)
		return nil, fmt.Errorf("scan ReadAll: %w", err)
	}
	defer func() {
		s.poolPutCounter.Add(1)
		s.pool.Put(bp)
	}()

	var detectionErrors []error
	res := make([]model.Detection, 0, 10)
	for _, detector := range s.detectors {
		var detectCtx = ctx
		if ld, ok := detector.(interface{ LogAttrs() []slog.Attr }); ok {
			detectCtx = log.ContextAttrs(ctx, ld.LogAttrs()...)
		}
		d, err := detector.Detect(detectCtx, buf, entry.Location())

		switch {
		case err == nil:
			if len(d) == 0 {
				continue
			}
			addEntryEvidence(entry, d)
			res = append(res, d...)
			// file was detected, so no point in trying other detectors
			goto detectionEnd
		case errors.Is(err, model.ErrNoMatch):
			// ignore ErrNoMatch
		default:
			detectionErrors = append(detectionErrors, err)
		}
	}

detectionEnd:

	if len(res) == 0 {
		return nil, nil
	} else if len(detectionErrors) > 0 {
		return nil, errors.Join(detectionErrors...)
	}

	return res, nil
}

func (s *Scan) Stats() Stats {
	return Stats{
		PoolNewCounter:    int(s.poolNewCounter.Load()),
		PoolPutCounter:    int(s.poolPutCounter.Load()),
		PoolPutErrCounter: int(s.poolPutErrCounter.Load()),
	}
}
