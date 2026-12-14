//go:build !sensor_minimal

package main

import (
	"context"
	"errors"
	"io/fs"
	"iter"
	"log/slog"
	"os/exec"
	"slices"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/nmap"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
)

func (s Lens) scanPortInventories(ctx context.Context, inventories iter.Seq2[model.Nmap, error], detections chan<- model.Detection) stats.CoverageEvent {
	s.counter.IncSources()
	var coverage networkCoverage
	for inventory, err := range inventories {
		coverage.record(inventory)
		if err != nil {
			coverage.addReason(networkCoverageReason(err))
			slog.ErrorContext(ctx, "port scan failed", "error", err)
			// An interrupted native result contains only confirmed port evidence.
			interrupted := errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
			if inventory.Source != model.NativeTCPScanSource || len(inventory.Ports) == 0 || !interrupted {
				continue
			}
		}
		s.emitPortInventory(ctx, inventory, detections)
	}
	if len(coverage.reasons) != 0 {
		s.counter.IncErrSources()
	}
	return coverage.finish(ctx)
}

type networkCoverage struct {
	observed bool
	bounds   stats.CoverageInterval
	reasons  []stats.CoverageReason
}

func (c *networkCoverage) record(inventory model.Nmap) {
	c.recordBounds(inventory.ScanStartedAt, inventory.ScanEndedAt)
	for _, port := range inventory.Ports {
		if port.Protocol != "tcp" || port.PortNumber < 1 || port.PortNumber > 65535 {
			continue
		}
		c.observed = c.observed || port.State == "open" || port.State == "closed"
		c.recordBounds(port.ProbeStartedAt, port.ProbeEndedAt)
	}
}

func (c *networkCoverage) recordBounds(start, end time.Time) {
	if !start.IsZero() && !end.IsZero() && end.Before(start) {
		return
	}
	if !start.IsZero() && (c.bounds.Start == nil || start.Before(*c.bounds.Start)) {
		c.bounds.Start = &start
	}
	if !end.IsZero() && (c.bounds.End == nil || end.After(*c.bounds.End)) {
		c.bounds.End = &end
	}
}

func (c *networkCoverage) addReason(reason stats.CoverageReason) {
	if !slices.Contains(c.reasons, reason) {
		c.reasons = append(c.reasons, reason)
	}
}

func (c *networkCoverage) finish(ctx context.Context) stats.CoverageEvent {
	if err := ctx.Err(); err != nil {
		c.addReason(coverageReason(err))
	}
	// An inventory may omit endpoints. Even when some results are usable,
	// it cannot establish complete inspection or an exact count for the scope.
	outcome := stats.OutcomeUnknown
	if len(c.reasons) != 0 {
		outcome = stats.OutcomeFailed
		if c.observed {
			outcome = stats.OutcomePartial
		}
	}
	event := stats.CoverageEvent{Outcome: outcome, Reasons: slices.Sorted(slices.Values(c.reasons))}
	if c.bounds.Start != nil || c.bounds.End != nil {
		event.Observation = &stats.CoverageObservation{Available: c.bounds}
	}
	return event
}

func networkCoverageReason(err error) stats.CoverageReason {
	err = nmap.ScanErrorCause(err)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, exec.ErrNotFound) {
		return stats.ReasonCapabilityUnavailable
	}
	return coverageReason(err)
}
