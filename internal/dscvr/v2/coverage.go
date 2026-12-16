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
	failedRoots := make(map[string]struct{})
	tlsRecordsUnreadable := false
	var containerSources []stats.CoverageRecord
	for _, source := range report.Sources {
		switch source.Kind {
		case stats.SourceContainerEngine, stats.SourceContainerImage:
			containerSources = append(containerSources, source)
			continue
		}
		var failedRoot string
		paths, failedRoot = matchFilesystemRoot(source, paths)
		if failedRoot != "" {
			failedRoots[failedRoot] = struct{}{}
			continue
		}
		if unreadableTLSRecords(source, scan.TLSRecords) {
			tlsRecordsUnreadable = true
			continue
		}
		if failed := knownIKEv2Failures(source, scan.IKEv2); failed > 0 {
			c.TargetsFailed += failed
			continue
		}
		c.CoverageIncomplete = c.CoverageIncomplete || incomplete(source.Outcome)
	}
	c.TargetsFailed += int64(len(failedRoots))
	if tlsRecordsUnreadable {
		c.TargetsFailed++
	}
	c.addContainerReports(containerSources, scan.Containers)
}

// Filesystem coverage is emitted in configuration order and counts entries
// within each root. Only confirmed root failures count as failed targets.
func matchFilesystemRoot(source stats.CoverageRecord, paths []string) ([]string, string) {
	if source.Kind != stats.SourceFilesystem || source.Scope != stats.ScopeFilesystemRoot || len(paths) == 0 {
		return paths, ""
	}
	if source.Outcome == stats.OutcomeFailed && slices.Contains(source.Reasons, stats.ReasonRootUnreadable) {
		return paths[1:], absoluteFilesystemPath(paths[0])
	}
	return paths[1:], ""
}

func absoluteFilesystemPath(path string) string {
	if absolute, err := filepath.Abs(path); err == nil {
		return absolute
	}
	return filepath.Clean(path)
}

func unreadableTLSRecords(source stats.CoverageRecord, config *model.TLSRecords) bool {
	return config != nil && source.Kind == stats.SourceObservation && source.Scope == stats.ScopeObservationWindow &&
		source.Outcome == stats.OutcomeFailed && slices.Contains(source.Reasons, stats.ReasonInputUnreadable)
}

func configuredFilesystemPaths(fs model.Filesystem) []string {
	if !fs.Enabled {
		return nil
	}
	if fs.Roots == nil {
		if len(fs.Paths) == 0 {
			return []string{"."}
		}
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
