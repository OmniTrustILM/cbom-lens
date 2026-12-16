//go:build !sensor_minimal

package dscvrv2

import (
	"encoding/json"
	"path/filepath"
	"slices"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
)

const coverageIncompleteProperty = "coverageIncomplete"

type completion struct {
	Outcome            Outcome `json:"outcome,omitempty"`
	TargetsFailed      int64   `json:"targetsFailed,omitempty"`
	CoverageIncomplete bool    `json:"coverageIncomplete,omitempty"`
}

func publishedCompletion(outcome Outcome, document []byte, scan model.Scan) completion {
	result := completion{Outcome: outcome}
	if outcome != OutcomePartial {
		return result
	}
	var inventory struct {
		Metadata struct {
			Properties []documentProperty `json:"properties"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(document, &inventory); err != nil {
		return result
	}
	for _, property := range inventory.Metadata.Properties {
		switch property.Name {
		case "cbom-lens:scan:coverage:v1":
			var report stats.CoverageReport
			if err := json.Unmarshal([]byte(property.Value), &report); err == nil {
				result.addReport(report, scan)
			} else {
				result.CoverageIncomplete = true
			}
		case model.ExternalObservationCoverageProperty:
			var claim struct {
				Coverage struct {
					Outcome stats.CoverageOutcome `json:"outcome"`
				} `json:"coverage"`
			}
			if err := json.Unmarshal([]byte(property.Value), &claim); err != nil || incomplete(claim.Coverage.Outcome) {
				result.CoverageIncomplete = true
			}
		}
	}
	return result
}

func (c *completion) addReport(report stats.CoverageReport, scan model.Scan) {
	c.CoverageIncomplete = c.CoverageIncomplete || report.Truncated
	paths := configuredFilesystemPaths(scan.Filesystem)
	// Filesystem coverage is emitted in configuration order. Its counts
	// describe entries within a root. Only a wholly unreadable root counts
	// as a failed configured target, even if selected more than once.
	failedRoots := make(map[string]struct{})
	for _, source := range report.Sources {
		if source.Kind == stats.SourceFilesystem && source.Scope == stats.ScopeFilesystemRoot && len(paths) != 0 {
			path := filepath.Clean(paths[0])
			paths = paths[1:]
			if source.Outcome == stats.OutcomeFailed && slices.Contains(source.Reasons, stats.ReasonRootUnreadable) {
				failedRoots[path] = struct{}{}
				continue
			}
		}
		if failed := knownIKEv2Failures(source, scan.IKEv2); failed > 0 {
			c.TargetsFailed += failed
			continue
		}
		c.CoverageIncomplete = c.CoverageIncomplete || incomplete(source.Outcome)
	}
	c.TargetsFailed += int64(len(failedRoots))
}

func configuredFilesystemPaths(fs model.Filesystem) []string {
	if !fs.Enabled {
		return nil
	}
	if fs.Roots == nil {
		return fs.Paths
	}
	paths := make([]string, len(fs.Roots))
	for i, root := range fs.Roots {
		paths[i] = root.Path
	}
	return paths
}

func knownIKEv2Failures(source stats.CoverageRecord, config *model.IKEv2) int64 {
	if source.Kind != stats.SourceIKEv2 || config == nil {
		return 0
	}
	counts := source.Counts
	if counts.Considered == nil || counts.Inspected == nil || counts.Failed == nil ||
		*counts.Failed > uint64(len(config.Targets)) || *counts.Failed > *counts.Considered ||
		*counts.Considered-*counts.Failed != *counts.Inspected {
		return 0
	}
	// The IKEv2 scanner counts normalized configured endpoints once each.
	return int64(*counts.Failed)
}

func incomplete(outcome stats.CoverageOutcome) bool {
	return outcome != stats.OutcomeComplete && outcome != stats.OutcomeExcluded
}
