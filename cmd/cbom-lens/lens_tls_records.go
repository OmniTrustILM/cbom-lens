//go:build !sensor_minimal

package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"slices"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/OmniTrustILM/cbom-lens/internal/tlsrecords"
)

func (s Lens) scanTLSRecords(ctx context.Context, out chan<- model.Detection) (stats.CoverageEvent, error) {
	s.counter.IncSources()
	cfg := *s.config.TLSRecords
	file, reason := openRegularScanInput(cfg.Path)
	if reason != "" {
		s.counter.IncErrSources()
		slog.WarnContext(ctx, "TLS connection records source skipped", "reason", string(reason))
		event := stats.CoverageEvent{Outcome: stats.OutcomeFailed, Reasons: []stats.CoverageReason{reason}}
		if ctx.Err() == nil {
			switch reason {
			case stats.ReasonUnavailable, stats.ReasonPermissionDenied, stats.ReasonReadError:
				event.Reasons = append(event.Reasons, stats.ReasonInputUnreadable)
			}
		}
		return event, nil
	}
	defer func() { _ = file.Close() }()
	observed, report, err := importTLSRecords(ctx, file, cfg)
	if err != nil {
		return stats.CoverageEvent{Outcome: stats.OutcomeFailed}, err
	}
	if report.Incomplete {
		s.counter.IncErrSources()
	}
	const issueMessage = "TLS connection records issue"
	for _, issue := range report.Issues {
		switch {
		case issue.Line == 0:
			slog.WarnContext(ctx, issueMessage, "code", string(issue.Code))
		case report.Capture:
			slog.WarnContext(ctx, issueMessage, "packet", issue.Line, "code", string(issue.Code))
		default:
			slog.WarnContext(ctx, issueMessage, "line", issue.Line, "code", string(issue.Code))
		}
	}
	slog.InfoContext(ctx, "TLS connection records import",
		"observations", len(observed), "connections", report.Connections,
		"duplicate_observations", report.DuplicateObservations, "matched_requests", report.MatchedRequests,
		"unmatched_requests", report.UnmatchedRequests, "incomplete", report.Incomplete)
	for _, detection := range observed {
		out <- detection
	}
	return tlsRecordsCoverage(report, len(observed)), nil
}

func tlsRecordsCoverage(report tlsrecords.Report, observed int) stats.CoverageEvent {
	event := stats.CoverageEvent{Outcome: stats.OutcomeUnknown}
	if !report.Capture {
		event = tlsRecordsRowCoverage(report)
	}
	if len(report.Issues) != 0 {
		switch {
		case report.RecordsInspected != 0 || observed != 0:
			event.Outcome = stats.OutcomePartial
		case report.Incomplete || !report.Capture:
			event.Outcome = stats.OutcomeFailed
		}
	}
	for _, issue := range report.Issues {
		reason := stats.ReasonUnknown
		switch issue.Code {
		case tlsrecords.InvalidRecord, tlsrecords.InvalidConnection, tlsrecords.InvalidRequest, tlsrecords.ReadFailure, tlsrecords.InvalidCapture:
			reason = stats.ReasonReadError
		case tlsrecords.InputLimit:
			reason = stats.ReasonSizeLimit
		case tlsrecords.UnsupportedCapture:
			reason = stats.ReasonUnsupported
		case tlsrecords.CaptureCancelled:
			reason = stats.ReasonCancelled
		}
		if !slices.Contains(event.Reasons, reason) {
			event.Reasons = append(event.Reasons, reason)
		}
	}
	return event
}

func tlsRecordsRowCoverage(report tlsrecords.Report) stats.CoverageEvent {
	event := stats.CoverageEvent{Outcome: stats.OutcomeComplete}
	event.Counts.Inspected, event.Counts.Excluded = new(report.RecordsInspected), new(report.RecordsExcluded)
	if !report.Incomplete {
		event.Counts.Considered = new(report.RecordsRead)
		event.Counts.Failed = new(report.RecordsRead - report.RecordsInspected - report.RecordsExcluded)
	}
	if report.RecordsExcluded != 0 {
		event.Reasons = []stats.CoverageReason{stats.ReasonFilter}
		if report.RecordsInspected == 0 {
			event.Outcome = stats.OutcomeExcluded
		}
	}
	return event
}

func openRegularScanInput(path string) (*os.File, stats.CoverageReason) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, coverageReason(err)
	}
	if !info.Mode().IsRegular() {
		return nil, stats.ReasonUnsupported
	}
	file, err := os.OpenFile(path, regularScanOpenFlags, 0)
	if err != nil {
		return nil, coverageReason(err)
	}
	info, err = file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, coverageReason(err)
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, stats.ReasonUnsupported
	}
	return file, ""
}

type tlsRecordsInput interface {
	io.Reader
	io.ReaderAt
}

func importTLSRecords(ctx context.Context, file tlsRecordsInput, cfg model.TLSRecords) ([]model.Detection, tlsrecords.Report, error) {
	format, probeErr := tlsrecords.InputFormat(file, cfg.Path, cfg.Format)
	if probeErr != nil && !errors.Is(probeErr, tlsrecords.ErrInputProbe) {
		return nil, tlsrecords.Report{}, probeErr
	}
	if format == "" {
		report := tlsrecords.Report{Capture: cfg.Format == model.TLSRecordsCapture}
		return nil, withTLSRecordsReadFailure(report), nil
	}
	observed, report, err := importTLSRecordsFormat(ctx, file, cfg, format)
	if err != nil && !errors.Is(err, tlsrecords.ErrInputProbe) {
		return nil, tlsrecords.Report{}, err
	}
	if probeErr != nil || err != nil {
		report = withTLSRecordsReadFailure(report)
	}
	return observed, report, nil
}

func importTLSRecordsFormat(ctx context.Context, file tlsRecordsInput, cfg model.TLSRecords, format model.TLSRecordsFormat) ([]model.Detection, tlsrecords.Report, error) {
	if format == model.TLSRecordsJSONL {
		if cfg.HasNativeSettings() {
			return nil, tlsrecords.Report{}, errors.New("TLS records input has no recognized Zeek rows or capture header; check the input or set tls_records.format")
		}
		observed, report := tlsrecords.Import(file)
		return observed, report, nil
	}
	listener, side, err := cfg.NativeAttribution()
	if err != nil {
		return nil, tlsrecords.Report{}, err
	}
	source, scope := cfg.Source, cfg.Scope
	if source == "" {
		source = model.SourceID(format)
	}
	if scope == "" {
		scope, err = tlsrecords.DefaultScope(file, format)
		if scope == "" {
			return nil, tlsrecords.Report{Capture: format == model.TLSRecordsCapture}, err
		}
	}
	attribution := tlsrecords.ImportScope{Source: source, Scope: scope, Listener: listener, Side: side}
	if format == model.TLSRecordsCapture {
		observed, report := tlsrecords.ImportCapture(ctx, file, attribution)
		return observed, report, err
	}
	observed, report := tlsrecords.ImportZeek(file, attribution)
	return observed, report, err
}

func withTLSRecordsReadFailure(report tlsrecords.Report) tlsrecords.Report {
	report.Incomplete = true
	report.Connections = nil
	if !slices.ContainsFunc(report.Issues, func(issue tlsrecords.Issue) bool { return issue.Code == tlsrecords.ReadFailure }) {
		report.Issues = append(report.Issues, tlsrecords.Issue{Code: tlsrecords.ReadFailure})
	}
	return report
}
