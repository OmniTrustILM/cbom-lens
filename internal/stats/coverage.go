package stats

import (
	"slices"
	"strconv"
	"sync"
	"time"
)

const (
	MaxCoverageSources = 64
	MaxCoverageGaps    = 8
)

type CoverageSourceKind string

const (
	SourceUnknown         CoverageSourceKind = "unknown"
	SourceFilesystem      CoverageSourceKind = "filesystem"
	SourceContainerEngine CoverageSourceKind = "container_engine"
	SourceContainerImage  CoverageSourceKind = "container_image"
	SourceNetwork         CoverageSourceKind = "network"
	SourceIKEv2           CoverageSourceKind = "ikev2"
	SourceRegistry        CoverageSourceKind = "registry"
	SourceObservation     CoverageSourceKind = "observation"
)

// CoverageScope describes selected inputs without identifying individual paths,
// addresses, images, or configuration.
type CoverageScope string

const (
	ScopeUnknown           CoverageScope = "unknown"
	ScopeFilesystemRoot    CoverageScope = "filesystem_root"
	ScopeExplicitImages    CoverageScope = "explicit_images"
	ScopeDiscoveredImages  CoverageScope = "discovered_images"
	ScopeImage             CoverageScope = "image"
	ScopeNetworkTarget     CoverageScope = "network_target"
	ScopeLocalInterface    CoverageScope = "local_interface"
	ScopeLoopback          CoverageScope = "loopback"
	ScopeRegistrySubtree   CoverageScope = "registry_subtree"
	ScopeObservationWindow CoverageScope = "observation_window"
)

type CoverageOutcome string

const (
	// A fully inspected scope can be empty or yield no findings.
	OutcomeComplete CoverageOutcome = "complete"
	// Part of the selected scope was inspected and some in-scope work was missed.
	OutcomePartial CoverageOutcome = "partial"
	// A failure prevented inspection across the selected scope.
	OutcomeFailed CoverageOutcome = "failed"
	// An intentional policy skipped the entire selected scope.
	OutcomeExcluded CoverageOutcome = "excluded"
	// There was insufficient evidence to assess coverage.
	OutcomeUnknown CoverageOutcome = "unknown"
)

type CoverageReason string

const (
	ReasonUnknown               CoverageReason = "unknown"
	ReasonFilter                CoverageReason = "filter"
	ReasonDisabled              CoverageReason = "disabled"
	ReasonPermissionDenied      CoverageReason = "permission_denied"
	ReasonSizeLimit             CoverageReason = "size_limit"
	ReasonUnavailable           CoverageReason = "unavailable"
	ReasonTimeout               CoverageReason = "timeout"
	ReasonEarlierMatch          CoverageReason = "earlier_match"
	ReasonCapabilityUnavailable CoverageReason = "capability_unavailable"
	ReasonCancelled             CoverageReason = "cancelled"
	ReasonReadError             CoverageReason = "read_error"
	ReasonRootUnreadable        CoverageReason = "root_unreadable"
	ReasonInputUnreadable       CoverageReason = "input_unreadable"
	ReasonImageUnreadable       CoverageReason = "image_unreadable"
	ReasonDepthLimit            CoverageReason = "depth_limit"
	ReasonUnsupported           CoverageReason = "unsupported"
	ReasonSampling              CoverageReason = "sampling"
	ReasonRetention             CoverageReason = "retention"
)

// CoverageSelection describes how the effective detector policy was selected.
type CoverageSelection string

const (
	SelectionUnknown  CoverageSelection = "unknown"
	SelectionExplicit CoverageSelection = "explicit"
	SelectionLegacy   CoverageSelection = "legacy"
)

type CoverageState string

const (
	StateUnknown CoverageState = "unknown"
	StateNo      CoverageState = "no"
	StateYes     CoverageState = "yes"
	// Both yes and no were observed across units of the source.
	StateMixed CoverageState = "mixed"
)

type CoverageAnalysis string

const (
	AnalysisUnknown   CoverageAnalysis = "unknown"
	AnalysisX509      CoverageAnalysis = "x509"
	AnalysisPEM       CoverageAnalysis = "pem"
	AnalysisLeaks     CoverageAnalysis = "leaks"
	AnalysisTLSConfig CoverageAnalysis = "tls_config"
	AnalysisJVMPolicy CoverageAnalysis = "jvm_policy"
	AnalysisTLS       CoverageAnalysis = "tls"
	AnalysisSSH       CoverageAnalysis = "ssh"
)

// AnalysisEvidence summarizes one analysis within a source. Requested means
// part of the effective policy (including defaults), enabled means permitted
// for the source, and executed means invoked even if no findings resulted.
// Findings counts only results from executed work. Nil represents unknown or
// inapplicable counts, including for an analysis that never ran.
type AnalysisEvidence struct {
	Name        CoverageAnalysis `json:"name"`
	Requested   CoverageState    `json:"requested"`
	Enabled     CoverageState    `json:"enabled"`
	Executed    CoverageState    `json:"executed"`
	Findings    *uint64          `json:"findings"`
	SkipReasons []CoverageReason `json:"skipReasons,omitempty"`
}

// CoverageCounts uses the unit associated with the source kind. Considered
// counts identified units, inspected counts processed units, excluded counts
// deliberately skipped units, and failed counts units that could not be
// processed. Nil represents unknown or inapplicable, and zero is a measured
// value. No sum is implied when an error prevented enumeration or affected
// several units at once.
type CoverageCounts struct {
	Considered *uint64 `json:"considered"`
	Inspected  *uint64 `json:"inspected"`
	Excluded   *uint64 `json:"excluded"`
	Failed     *uint64 `json:"failed"`
}

// CoverageInterval describes supplied bounds. Nil bounds are unknown. Times
// in a report are UTC.
type CoverageInterval struct {
	Start *time.Time `json:"start"`
	End   *time.Time `json:"end"`
}

// CoverageObservation describes evidence for a time-bounded source. Nil
// collections and loss counts are unknown. Empty collections and zero counts
// are known values. The first MaxCoverageGaps intervals are retained.
type CoverageObservation struct {
	Available        CoverageInterval   `json:"available"`
	Gaps             []CoverageInterval `json:"gaps"`
	Discarded        *uint64            `json:"discarded"`
	VisibilityLimits []CoverageReason   `json:"visibilityLimits"`
}

// CoverageEvent is the final evidence for one selected source in a scan.
// Intentional filters define the scope within which completeness is assessed.
// A size limit or unavailable capability that prevents in-scope work can make
// the outcome partial, failed or unknown, even when other work found assets.
// Submit one summary per analysis and leave any unobserved values unknown.
type CoverageEvent struct {
	Kind        CoverageSourceKind   `json:"kind"`
	Scope       CoverageScope        `json:"scope"`
	Outcome     CoverageOutcome      `json:"outcome"`
	Counts      CoverageCounts       `json:"counts"`
	Reasons     []CoverageReason     `json:"reasons,omitempty"`
	Selection   CoverageSelection    `json:"selection"`
	Analyses    []AnalysisEvidence   `json:"analyses,omitempty"`
	Observation *CoverageObservation `json:"observation,omitempty"`
}

// CoverageRecord is sanitized evidence. ID is an ordinal local to one report.
// Truncated indicates detail was omitted from the report for this source.
type CoverageRecord struct {
	CoverageEvent
	ID        string `json:"id"`
	Unit      string `json:"unit"`
	Truncated bool   `json:"truncated"`
}

// CoverageReport is an independent snapshot. Truncated describes omitted
// report data and is independent of inspection outcomes.
type CoverageReport struct {
	Sources        []CoverageRecord `json:"sources"`
	OmittedSources uint64           `json:"omittedSources"`
	Truncated      bool             `json:"truncated"`
}

// Coverage collects summaries for one scan. Its zero value is ready to use.
// Add, Reserve and Report may run concurrently. Coverage is separate from the expvar
// counters, which retain their existing units and process lifetime. Source
// counts use different units and scopes, may be unknown, and can represent
// nested selections such as images within an engine.
type Coverage struct {
	mu     sync.Mutex
	report CoverageReport
}

// Add records one source. The first MaxCoverageSources are retained, and
// omitted sources' details are never stored. Duplicate analysis summaries
// are omitted after the first summary for each known or unknown analysis.
func (c *Coverage) Add(event CoverageEvent) {
	c.AddRecord(CoverageRecord{CoverageEvent: event})
}

// AddRecord adds previously bounded evidence and preserves any earlier
// truncation. Source IDs, units, and bounds are evaluated for this report.
func (c *Coverage) AddRecord(source CoverageRecord) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.add(source)
}

// Reserve allocates a source's report position before its child scopes are
// submitted. Call the returned function with the final event for that source.
func (c *Coverage) Reserve(kind CoverageSourceKind, scope CoverageScope) func(CoverageEvent) {
	c.mu.Lock()
	defer c.mu.Unlock()
	index := len(c.report.Sources)
	if !c.add(CoverageRecord{CoverageEvent: CoverageEvent{Kind: kind, Scope: scope}}) {
		return func(CoverageEvent) {
			// add already counted the omission, so callers can always finalize.
		}
	}
	return func(event CoverageEvent) {
		c.mu.Lock()
		defer c.mu.Unlock()
		event.Kind, event.Scope = kind, scope
		record := sanitizeCoverage(event)
		record.ID = c.report.Sources[index].ID
		c.report.Sources[index] = record
		c.report.Truncated = c.report.Truncated || record.Truncated
	}
}

func (c *Coverage) add(source CoverageRecord) bool {
	if len(c.report.Sources) == MaxCoverageSources {
		c.report.OmittedSources++
		c.report.Truncated = true
		return false
	}

	record := sanitizeCoverage(source.CoverageEvent)
	record.Truncated = record.Truncated || source.Truncated
	record.ID = "source-" + strconv.Itoa(len(c.report.Sources)+1)
	c.report.Sources = append(c.report.Sources, record)
	c.report.Truncated = c.report.Truncated || record.Truncated
	return true
}

func (c *Coverage) Report() CoverageReport {
	c.mu.Lock()
	defer c.mu.Unlock()

	report := c.report
	report.Sources = make([]CoverageRecord, len(c.report.Sources))
	for i, source := range c.report.Sources {
		record := sanitizeCoverage(source.CoverageEvent)
		record.ID, record.Truncated = source.ID, source.Truncated
		report.Sources[i] = record
	}
	return report
}

// Each unit is local to the selected scope. Filesystem entries are regular files
// and eligible archive members. An engine counts selected images and an
// image counts entries in its merged filesystem and eligible archive members.
// Network and IKEv2 sources count TCP and UDP address-port pairs respectively.
// Registry subtrees count values and observation sources count input records.
var coverageSources = map[CoverageSourceKind]struct {
	unit   string
	scopes []CoverageScope
}{
	SourceFilesystem:      {"filesystem_entries", []CoverageScope{ScopeFilesystemRoot}},
	SourceContainerEngine: {"images", []CoverageScope{ScopeExplicitImages, ScopeDiscoveredImages}},
	SourceContainerImage:  {"image_entries", []CoverageScope{ScopeImage}},
	SourceNetwork:         {"tcp_endpoints", []CoverageScope{ScopeNetworkTarget, ScopeLocalInterface, ScopeLoopback}},
	SourceIKEv2:           {"udp_endpoints", []CoverageScope{ScopeNetworkTarget}},
	SourceRegistry:        {"registry_values", []CoverageScope{ScopeRegistrySubtree}},
	SourceObservation:     {"observation_records", []CoverageScope{ScopeObservationWindow}},
}

func sanitizeCoverage(event CoverageEvent) CoverageRecord {
	kind := coverageSources[event.Kind]
	unit := kind.unit
	if unit == "" {
		event.Kind, unit = SourceUnknown, "unknown"
	}
	event.Scope = coverageValue(event.Scope, ScopeUnknown, kind.scopes...)
	event.Outcome = coverageValue(event.Outcome, OutcomeUnknown,
		OutcomeComplete, OutcomePartial, OutcomeFailed, OutcomeExcluded)
	event.Selection = coverageValue(event.Selection, SelectionUnknown, SelectionExplicit, SelectionLegacy)
	event.Counts = CoverageCounts{
		Considered: copyCoverageCount(event.Counts.Considered),
		Inspected:  copyCoverageCount(event.Counts.Inspected),
		Excluded:   copyCoverageCount(event.Counts.Excluded),
		Failed:     copyCoverageCount(event.Counts.Failed),
	}
	event.Reasons = coverageReasons(event.Reasons)
	analyses, analysesTruncated := coverageAnalyses(event.Analyses)
	observation, observationTruncated := coverageObservation(event.Observation)
	event.Analyses, event.Observation = analyses, observation

	return CoverageRecord{
		CoverageEvent: event,
		Unit:          unit,
		Truncated:     analysesTruncated || observationTruncated,
	}
}

func coverageAnalyses(input []AnalysisEvidence) ([]AnalysisEvidence, bool) {
	var analyses []AnalysisEvidence
	seen := make(map[CoverageAnalysis]bool)
	truncated := false
	for _, analysis := range input {
		analysis.Name = coverageValue(analysis.Name, AnalysisUnknown,
			AnalysisX509, AnalysisPEM, AnalysisLeaks, AnalysisTLSConfig, AnalysisJVMPolicy, AnalysisTLS, AnalysisSSH)
		if seen[analysis.Name] {
			truncated = true
			continue
		}
		seen[analysis.Name] = true
		analysis.Requested = coverageState(analysis.Requested)
		analysis.Enabled = coverageState(analysis.Enabled)
		analysis.Executed = coverageState(analysis.Executed)
		if analysis.Executed == StateYes || analysis.Executed == StateMixed {
			analysis.Findings = copyCoverageCount(analysis.Findings)
		} else {
			analysis.Findings = nil
		}
		analysis.SkipReasons = coverageReasons(analysis.SkipReasons)
		analyses = append(analyses, analysis)
	}
	return analyses, truncated
}

func coverageObservation(input *CoverageObservation) (*CoverageObservation, bool) {
	if input == nil {
		return nil, false
	}
	observation := &CoverageObservation{
		Available:        coverageInterval(input.Available),
		Discarded:        copyCoverageCount(input.Discarded),
		VisibilityLimits: coverageReasons(input.VisibilityLimits),
	}
	if input.Gaps != nil {
		observation.Gaps = make([]CoverageInterval, min(len(input.Gaps), MaxCoverageGaps))
		for i := range observation.Gaps {
			observation.Gaps[i] = coverageInterval(input.Gaps[i])
		}
	}
	return observation, len(input.Gaps) > MaxCoverageGaps
}

func coverageInterval(input CoverageInterval) CoverageInterval {
	start, end := coverageTime(input.Start), coverageTime(input.End)
	if start != nil && end != nil && end.Before(*start) {
		return CoverageInterval{}
	}
	return CoverageInterval{Start: start, End: end}
}

func coverageTime(input *time.Time) *time.Time {
	if input == nil {
		return nil
	}
	value := input.UTC()
	if value.Year() < 0 || value.Year() > 9999 {
		return nil
	}
	return &value
}

func coverageReasons(input []CoverageReason) []CoverageReason {
	if input == nil {
		return nil
	}
	reasons := []CoverageReason{}
	for _, reason := range input {
		reason = coverageValue(reason, ReasonUnknown, ReasonFilter, ReasonDisabled, ReasonPermissionDenied,
			ReasonSizeLimit, ReasonUnavailable, ReasonTimeout, ReasonEarlierMatch, ReasonCapabilityUnavailable,
			ReasonCancelled, ReasonReadError, ReasonRootUnreadable, ReasonInputUnreadable, ReasonImageUnreadable, ReasonDepthLimit,
			ReasonUnsupported, ReasonSampling, ReasonRetention)
		if !slices.Contains(reasons, reason) {
			reasons = append(reasons, reason)
		}
	}
	return reasons
}

func coverageState(value CoverageState) CoverageState {
	return coverageValue(value, StateUnknown, StateNo, StateYes, StateMixed)
}

func coverageValue[T ~string](value, fallback T, allowed ...T) T {
	if slices.Contains(allowed, value) {
		return value
	}
	return fallback
}

func copyCoverageCount(count *uint64) *uint64 {
	if count == nil {
		return nil
	}
	value := *count
	return &value
}
