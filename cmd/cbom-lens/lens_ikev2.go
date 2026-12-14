//go:build !sensor_minimal

package main

import (
	"context"
	"log/slog"
	"slices"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/ikeprobe"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
)

const ikev2ProbeTimeout = 3 * time.Second

func (s Lens) scanIKEv2(ctx context.Context, detections chan<- model.Detection) stats.CoverageEvent {
	s.counter.IncSources()
	var inspected, failed uint64
	var reasons []stats.CoverageReason
	for _, target := range s.ikeTargets {
		if ctx.Err() != nil {
			reasons = append(reasons, coverageReason(ctx.Err()))
			break
		}
		probeCtx, cancel := context.WithTimeout(ctx, ikev2ProbeTimeout)
		started := time.Now().UTC()
		result, err := ikeprobe.Probe(probeCtx, target.String())
		cancel()
		if err != nil {
			failed++
			reasons = append(reasons, coverageReason(err))
			continue
		}
		inspected++
		origin := model.ObservationOrigin{Kind: model.OriginNetwork, Scope: target.Addr().String()}
		if target.Addr().IsLoopback() {
			origin.Source = s.sourceID
		} else {
			origin.NetworkID = string(s.config.IKEv2.NetworkID)
			if target.Addr().IsLinkLocalUnicast() {
				origin.Source = s.sourceID
			}
		}
		detections <- s.converter.IKEv2Proposal(result, model.ObservationContext{
			Origin:        origin,
			Target:        model.ObservationTarget{Endpoint: "udp://" + target.String(), Service: "ikev2"},
			Method:        "ikev2-sa-init",
			Detector:      "native-ikev2",
			Role:          model.EvidenceSuccessfulProbe,
			Protocol:      "2.0",
			ObservedAt:    started,
			ObservedUntil: time.Now().UTC(),
		})
	}

	considered := uint64(len(s.ikeTargets))
	outcome := stats.OutcomeComplete
	if inspected != considered {
		s.counter.IncErrSources()
		outcome = stats.OutcomeUnknown
		if inspected != 0 {
			outcome = stats.OutcomePartial
		}
		slices.Sort(reasons)
		reasons = slices.Compact(reasons)
		slog.WarnContext(ctx, "IKEv2 proposal discovery incomplete", "inspected", inspected, "configured", considered, "reasons", reasons)
	}
	return stats.CoverageEvent{
		Kind:      stats.SourceIKEv2,
		Scope:     stats.ScopeNetworkTarget,
		Selection: stats.SelectionExplicit,
		Outcome:   outcome,
		Counts:    stats.CoverageCounts{Considered: &considered, Inspected: &inspected, Failed: &failed},
		Reasons:   reasons,
	}
}
