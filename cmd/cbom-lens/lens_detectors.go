//go:build !sensor_minimal

package main

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"slices"

	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/scanner/gitleaks"
	"github.com/OmniTrustILM/cbom-lens/internal/scanner/tlsconfig"
	"github.com/OmniTrustILM/cbom-lens/internal/service"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/OmniTrustILM/cbom-lens/internal/walk"
	"github.com/OmniTrustILM/cbom-lens/internal/walk/registry"
)

type containerScanSource struct {
	config model.ContainerConfig
	policy service.DetectorPolicy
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
	detectors := cryptoDetectors(requested, converter)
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
	var detectEntry func(context.Context, model.Entry) ([]model.Detection, error)
	if s.config.Filesystem.TLSConfig {
		detectEntry = tlsconfig.EntryDetectorWithError(s.sourceID)
	}
	for _, source := range s.filesystems {
		_ = s.scanFilesystem(ctx, source, detectEntry, 4, func(detection model.Detection) error {
			out <- detection
			return nil
		})
	}
}

func (s Lens) scanContainers(ctx context.Context, out chan<- model.Detection) error {
	observeImage := func(identity model.ImageIdentity) { out <- model.Detection{Image: identity} }
	for _, source := range s.containers {
		if source.config.Type == model.ContainerTypeLocal || source.config.Type == model.ContainerTypeRegistry {
			if err := s.scanImageSnapshot(ctx, source, observeImage, out); err != nil {
				return fmt.Errorf("%s: %w", source.policy.Source, err)
			}
			continue
		}
		s.scanContainerEngine(ctx, source, observeImage, out)
	}
	return nil
}

func (s Lens) scanImageSnapshot(ctx context.Context, source containerScanSource, observeImage func(model.ImageIdentity), out chan<- model.Detection) error {
	coverage := newSourceCoverage(stats.SourceContainerImage, stats.ScopeImage, source.policy, false)
	defer func() { s.coverage.Add(coverage.finish(ctx)) }()
	registry := source.config.Type == model.ContainerTypeRegistry
	if ctx.Err() != nil && !registry {
		return nil
	}
	scanner, report := s.sourceScanner(ctx, 2, source.policy, "", func() *sourceCoverage { return coverage })
	defer report()
	archive := walk.WithArchiveCoverage(coverage.recordArchive)
	if registry {
		entries := walk.RegistryImageWithCoverage(ctx, s.counter, source.config.Reference, source.config.Platform, observeImage, coverage.recordExcluded, archive)
		err := goScan(ctx, scanner, entries, out)
		// The parallel iterator can stop before it forwards a caller context error.
		if contextErr := ctx.Err(); err == nil && contextErr != nil {
			return fmt.Errorf("%w: %w", walk.ErrRegistryImageInput, contextErr)
		}
		return err
	}
	entries := walk.LocalImageWithCoverage(ctx, s.counter, source.config.LocalImageConfig, observeImage, coverage.recordExcluded, archive)
	return goScan(ctx, scanner, entries, out)
}

func (s Lens) scanContainerEngine(ctx context.Context, source containerScanSource, observeImage func(model.ImageIdentity), out chan<- model.Detection) {
	scope := stats.ScopeDiscoveredImages
	if len(source.config.Images) != 0 {
		scope = stats.ScopeExplicitImages
	}
	finishEngine := s.coverage.Reserve(stats.SourceContainerEngine, scope)
	var coverage *sourceCoverage
	scanner, report := s.sourceScanner(ctx, 2, source.policy, "", func() *sourceCoverage { return coverage })
	defer report()

	var selected, loaded uint64
	var selectionError error
	var reasons []stats.CoverageReason
	addReason := func(reason stats.CoverageReason) {
		if !slices.Contains(reasons, reason) {
			reasons = append(reasons, reason)
		}
	}
	recordUnavailableImage := func(reason stats.CoverageReason) {
		coverage := newSourceCoverage(stats.SourceContainerImage, stats.ScopeImage, source.policy, false)
		coverage.recordSourceFailure(reason)
		s.coverage.Add(coverage.finish(ctx))
	}

	for image, err := range s.containerImageScopes(ctx, source, observeImage) {
		if err != nil {
			selectionError = err
			break
		}
		selected++
		if err := ctx.Err(); err != nil {
			reason := imageUnavailableReason(err)
			addReason(reason)
			recordUnavailableImage(reason)
			continue
		}
		coverage = newSourceCoverage(stats.SourceContainerImage, stats.ScopeImage, source.policy, false)
		available, err := image(func(entries iter.Seq2[model.Entry, error]) {
			_ = goScan(ctx, scanner, entries, out)
		}, coverage.recordError, walk.WithArchiveCoverage(coverage.recordArchive))
		if available {
			loaded++
		} else {
			reason := imageUnavailableReason(err)
			addReason(reason)
			recordImageLoadFailure(ctx, coverage, scope, reason)
		}
		s.coverage.Add(coverage.finish(ctx))
	}

	if selectionError != nil {
		reason := imageUnavailableReason(selectionError)
		addReason(reason)
		for range source.config.Images {
			selected++
			recordUnavailableImage(reason)
		}
	}
	finishEngine(containerEngineCoverage(scope, selected, loaded, selectionError, reasons))
}

func (s Lens) containerImageScopes(ctx context.Context, source containerScanSource, observeImage func(model.ImageIdentity)) iter.Seq2[walk.ImageScope, error] {
	if err := ctx.Err(); err != nil {
		return func(yield func(walk.ImageScope, error) bool) { yield(nil, err) }
	}
	return walk.ImageScopes(ctx, s.counter, source.config, s.sourceID, observeImage)
}

func containerEngineCoverage(scope stats.CoverageScope, selected, loaded uint64, selectionError error, reasons []stats.CoverageReason) stats.CoverageEvent {
	outcome := stats.OutcomeComplete
	if selected != loaded || selectionError != nil {
		outcome = stats.OutcomeFailed
		if loaded > 0 {
			outcome = stats.OutcomePartial
		}
	}
	counts := stats.CoverageCounts{Considered: new(selected), Inspected: new(loaded), Excluded: new(uint64(0)), Failed: new(selected - loaded)}
	if selectionError != nil && scope == stats.ScopeDiscoveredImages {
		counts.Considered, counts.Failed = nil, nil
	}
	slices.Sort(reasons)
	return stats.CoverageEvent{Outcome: outcome, Counts: counts, Reasons: reasons}
}

func recordImageLoadFailure(ctx context.Context, coverage *sourceCoverage, scope stats.CoverageScope, reason stats.CoverageReason) {
	coverage.recordSourceFailure(reason)
	if scope == stats.ScopeExplicitImages && ctx.Err() == nil && reason != stats.ReasonCancelled {
		coverage.recordSourceFailure(stats.ReasonImageUnreadable)
	}
}

func imageUnavailableReason(err error) stats.CoverageReason {
	reason := coverageReason(err)
	if reason == stats.ReasonReadError {
		return stats.ReasonUnavailable
	}
	return reason
}

func (s Lens) scanRegistry(ctx context.Context, out chan<- model.Detection) {
	var coverage *sourceCoverage
	scanner, report := s.sourceScanner(ctx, 2, s.registry, s.sourceID, func() *sourceCoverage { return coverage })
	defer report()
	for scope, err := range registry.Scopes(ctx, s.counter, s.config.Registry) {
		if err != nil && len(s.config.Registry.Paths) == 0 {
			slog.WarnContext(ctx, "cannot configure Registry scan")
			return
		}
		coverage = newSourceCoverage(stats.SourceRegistry, stats.ScopeRegistrySubtree, s.registry, false)
		switch {
		case errors.Is(err, registry.ErrUnavailable):
			coverage.recordSourceFailure(stats.ReasonCapabilityUnavailable)
		case err != nil:
			coverage.recordError(err)
		case ctx.Err() == nil:
			_ = goScan(ctx, scanner, scope(func(reason stats.CoverageReason) {
				if reason == stats.ReasonSizeLimit {
					coverage.recordExcluded(reason)
				} else {
					coverage.recordSourceFailure(reason)
				}
			}), out)
		}
		s.coverage.Add(coverage.finish(ctx))
	}
}

func entryAnalysisSizeLimit(err error) bool {
	return errors.Is(err, tlsconfig.ErrLimit)
}
