package service

import (
	"slices"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

// DetectorPolicy identifies the effective analyses for one scan source.
type DetectorPolicy struct {
	// Source is a scan-local label suitable for logs and execution evidence.
	Source string
	// Explicit selects independent byte analyses. Requested includes inherited
	// and legacy defaults.
	Explicit  bool
	Requested []model.DetectorName
	// TrackTLSConfig reports the filesystem entry detector configured with WithEntryDetector.
	TrackTLSConfig bool
	// Observe receives completed entry events on the scan iterator's goroutine.
	// Observers shared by source scans must tolerate concurrent calls.
	Observe func(DetectorExecution)
}

// DetectorExecution records the outcome of one detector decision for an entry.
// Findings counts returned detections. A nil count means no result was obtained.
type DetectorExecution struct {
	Source     string
	Detector   model.DetectorName
	Explicit   bool
	Requested  bool
	Enabled    bool
	Executed   bool
	Findings   *int
	SkipReason DetectorSkipReason
}

// DetectorSkipReason describes why the detector was not invoked for an entry.
type DetectorSkipReason string

const (
	DetectorSkipDisabled         DetectorSkipReason = "disabled"
	DetectorSkipEarlierMatch     DetectorSkipReason = "earlier_match"
	DetectorSkipInputUnavailable DetectorSkipReason = "input_unavailable"
	DetectorSkipUnavailable      DetectorSkipReason = "detector_unavailable"
)

type detectorStep struct {
	name      model.DetectorName
	detector  Detector
	requested bool
}

func (s detectorStep) skipReason(reason DetectorSkipReason) DetectorSkipReason {
	switch {
	case !s.requested:
		return DetectorSkipDisabled
	case s.detector == nil:
		return DetectorSkipUnavailable
	default:
		return reason
	}
}

// WithDetectorPolicy configures selection and optional execution evidence.
// Built-in byte detectors supplied to New must identify themselves through Name.
// Configure the scan before calling Do.
func (s *Scan) WithDetectorPolicy(policy DetectorPolicy) *Scan {
	available := make(map[model.DetectorName]Detector, len(s.detectors))
	for _, detector := range s.detectors {
		if named, ok := detector.(interface{ Name() model.DetectorName }); ok {
			available[named.Name()] = detector
		}
	}
	s.detectorSteps = nil
	s.readBytes = false
	for _, name := range model.ContentDetectorNames() {
		requested := slices.Contains(policy.Requested, name)
		detector := available[name]
		s.detectorSteps = append(s.detectorSteps, detectorStep{name: name, detector: detector, requested: requested})
		s.readBytes = s.readBytes || (requested && detector != nil)
	}
	s.policy = &policy
	return s
}

func (s *Scan) recordExecution(result *scanResult, name model.DetectorName, requested, executed bool, findings *int, skip DetectorSkipReason) {
	if s.observeEntry != nil {
		result.entry.Inspected = result.entry.Inspected || (executed && findings != nil)
		result.entry.MissingCapability = result.entry.MissingCapability || skip == DetectorSkipUnavailable
	}
	if s.policy == nil || s.policy.Observe == nil || (name == model.DetectorTLSConfig && !s.policy.TrackTLSConfig) {
		return
	}
	result.executions = append(result.executions, DetectorExecution{
		Source: s.policy.Source, Detector: name, Explicit: s.policy.Explicit,
		Requested: requested, Enabled: requested, Executed: executed, Findings: findings, SkipReason: skip,
	})
}

func (s *Scan) recordByteSkips(result *scanResult, reason DetectorSkipReason) {
	for _, step := range s.detectorSteps {
		s.recordExecution(result, step.name, step.requested, false, nil, step.skipReason(reason))
	}
}

func (s *Scan) recordTLSSkip(result *scanResult, reason DetectorSkipReason) {
	requested := s.entryDetector != nil
	if !requested {
		reason = DetectorSkipDisabled
	}
	s.recordExecution(result, model.DetectorTLSConfig, requested, false, nil, reason)
}
