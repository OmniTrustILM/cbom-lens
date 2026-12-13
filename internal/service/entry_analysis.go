package service

import (
	"context"
	"errors"
	"io/fs"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

type entryAnalysis struct {
	name    model.DetectorName
	inspect func(context.Context, model.Entry, fs.FileInfo, []model.Detection) (int, error)
}

// WithEntryAnalysis adds a named analysis that can inspect a statted entry and
// its independent detections. It runs concurrently and must treat detections as read-only.
func (s *Scan) WithEntryAnalysis(name model.DetectorName, inspect func(context.Context, model.Entry, fs.FileInfo, []model.Detection) (int, error)) {
	s.entryAnalysis = &entryAnalysis{name: name, inspect: inspect}
}

func (s *Scan) runEntryAnalysis(ctx context.Context, entry model.Entry, info fs.FileInfo, result *scanResult) {
	analysis := s.entryAnalysis
	count, err := analysis.inspect(ctx, entry, info, result.detections)
	var findings *int
	if err == nil || count != 0 {
		findings = &count
	}
	s.recordExecution(result, analysis.name, true, true, findings, "")
	result.entry.Err = errors.Join(result.entry.Err, err)
}
