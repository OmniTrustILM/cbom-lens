//go:build !sensor_minimal

package dscvrv2

import (
	"slices"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
)

type imageTarget struct {
	host      string
	reference string
}

type imageCoverageEvidence struct {
	unresolved int
	readable   bool
}

func (c *completion) addContainerReports(sources []stats.CoverageRecord, config model.Containers) {
	engines, targets := configuredImageTargets(config)
	for len(sources) != 0 {
		source := sources[0]
		sources = sources[1:]
		if source.Kind == stats.SourceContainerEngine && len(engines) != 0 {
			engine := engines[0]
			engines = engines[1:]
			if matchesExplicitImages(source, engine) {
				sources = c.addExplicitImageReports(sources, source, engine, targets)
				continue
			}
		}
		c.CoverageIncomplete = c.CoverageIncomplete || incomplete(source.Outcome)
	}
	for _, evidence := range targets {
		if evidence.unresolved == 0 && !evidence.readable {
			c.TargetsFailed++
		}
	}
}

func configuredImageTargets(config model.Containers) ([]model.ContainerConfig, map[imageTarget]*imageCoverageEvidence) {
	if !config.Enabled {
		return nil, nil
	}
	var engines []model.ContainerConfig
	targets := make(map[imageTarget]*imageCoverageEvidence)
	for _, engine := range config.Config {
		if engine.Type == model.ContainerTypeLocal || engine.Type == model.ContainerTypeRegistry {
			continue
		}
		engines = append(engines, engine)
		for _, reference := range engine.Images {
			target := imageTarget{engine.Host, reference}
			if targets[target] == nil {
				targets[target] = new(imageCoverageEvidence)
			}
			targets[target].unresolved++
		}
	}
	return engines, targets
}

func matchesExplicitImages(source stats.CoverageRecord, engine model.ContainerConfig) bool {
	return source.Scope == stats.ScopeExplicitImages && len(engine.Images) != 0 &&
		source.Counts.Considered != nil && *source.Counts.Considered == uint64(len(engine.Images))
}

// Engine summaries precede their children, which follow the configured reference order.
// Keep an unresolved selection when coverage is truncated or cannot prove an image was loaded.
func (c *completion) addExplicitImageReports(sources []stats.CoverageRecord, summary stats.CoverageRecord,
	engine model.ContainerConfig, targets map[imageTarget]*imageCoverageEvidence) []stats.CoverageRecord {
	var failed uint64
	for _, reference := range engine.Images {
		if len(sources) == 0 || sources[0].Kind != stats.SourceContainerImage || sources[0].Scope != stats.ScopeImage {
			c.CoverageIncomplete = true
			return sources
		}
		source := sources[0]
		sources = sources[1:]
		evidence := targets[imageTarget{engine.Host, reference}]
		switch source.Outcome {
		case stats.OutcomeComplete, stats.OutcomeExcluded, stats.OutcomePartial:
			evidence.unresolved--
			evidence.readable = true
			c.CoverageIncomplete = c.CoverageIncomplete || incomplete(source.Outcome)
		case stats.OutcomeFailed:
			if slices.Contains(source.Reasons, stats.ReasonImageUnreadable) {
				evidence.unresolved--
				failed++
			} else {
				c.CoverageIncomplete = true
			}
		default:
			c.CoverageIncomplete = true
		}
	}
	c.CoverageIncomplete = c.CoverageIncomplete || summary.Counts.Failed == nil || *summary.Counts.Failed != failed
	return sources
}
