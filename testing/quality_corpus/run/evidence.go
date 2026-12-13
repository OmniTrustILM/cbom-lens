package main

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

const (
	outOfProfile    = "out-of-profile"
	unsupported     = "unsupported"
	environmentSkip = "environment-skipped"
	incomplete      = "incomplete"
	executedFailed  = "executed-and-failed"
	executedPassed  = "executed-and-passed"
)

type counters struct {
	SourcesTotal  int `json:"sourcesTotal"`
	SourcesErrors int `json:"sourcesErrors"`
	FilesTotal    int `json:"filesTotal"`
	FilesExcluded int `json:"filesExcluded"`
	FilesErrors   int `json:"filesErrors"`
}

type sentinel struct {
	Location  string `json:"location"`
	SHA256    string `json:"certificateSha256,omitempty"`
	FixtureID string `json:"fixtureId,omitempty"`
	Found     bool   `json:"found"`
}

type sourceResult struct {
	Source            string     `json:"source"`
	Required          bool       `json:"required"`
	Outcome           string     `json:"outcome"`
	Reason            string     `json:"reason,omitempty"`
	Scope             string     `json:"scope,omitempty"`
	Prepared          bool       `json:"prepared"`
	DeliberatelyEmpty bool       `json:"deliberatelyEmpty,omitempty"`
	Sentinels         []sentinel `json:"sentinels,omitempty"`
	ExpectedCounters  *counters  `json:"expectedScopedCounters,omitempty"`
	ScopedCounters    *counters  `json:"scopedCounters,omitempty"`
}

func (s *sourceResult) assess(scan processResult, global *counters, expectedAttempts int, semantic string) {
	switch {
	case s.Outcome != "":
		return
	case !s.Prepared:
		s.Outcome, s.Reason = incomplete, "source fixture preparation failed"
	case !scan.succeeded():
		s.Outcome, s.Reason = incomplete, "scanner did not complete successfully"
	case global == nil || global.SourcesTotal != expectedAttempts || global.SourcesErrors != 0 || global.FilesErrors != 0:
		s.Outcome, s.Reason = incomplete, "global attempt or error counters disagree with the run scope"
	case (s.DeliberatelyEmpty || s.ExpectedCounters != nil) &&
		(s.ScopedCounters == nil || s.ExpectedCounters == nil || *s.ScopedCounters != *s.ExpectedCounters):
		s.Outcome, s.Reason = incomplete, "source-scoped counters do not establish complete execution"
	case !s.DeliberatelyEmpty && !s.sentinelsFound():
		s.Outcome, s.Reason = incomplete, "expected source-specific sentinel evidence is missing"
	case semantic == "fail":
		s.Outcome, s.Reason = executedFailed, "schema or semantic checks failed"
	case semantic == "pass":
		s.Outcome = executedPassed
	default:
		s.Outcome, s.Reason = incomplete, "schema or semantic checks did not complete"
	}
}

func ascribeSourceEvidence(doc ascribedBOM, sources []*sourceResult, global *counters) {
	// Only an invocation with a single enabled source and scope can
	// attribute scanner-wide counters to that source.
	if len(sources) == 1 {
		sources[0].ScopedCounters = global
	}
	for _, source := range sources {
		for i := range source.Sentinels {
			source.Sentinels[i].Found = doc.hasSentinel(source.Sentinels[i])
		}
	}
}

func (s sourceResult) sentinelsFound() bool {
	if len(s.Sentinels) == 0 {
		return false
	}
	for _, entry := range s.Sentinels {
		if !entry.Found {
			return false
		}
	}
	return true
}

func statusCode(sources []sourceResult) int {
	code := 0
	for _, source := range sources {
		switch source.Outcome {
		case executedFailed:
			code = max(code, 1)
		case executedPassed:
		default:
			if source.Required {
				code = 2
			}
		}
	}
	return code
}

type ascribedBOM struct {
	Version    string         `json:"specVersion"`
	Components []bomComponent `json:"components"`
	Metadata   struct {
		Component  *bomComponent `json:"component"`
		Properties []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"properties"`
	} `json:"metadata"`
}

type bomComponent struct {
	Type       string         `json:"type"`
	Components []bomComponent `json:"components"`
	Hashes     []struct {
		Algorithm string `json:"alg"`
		Digest    string `json:"content"`
	} `json:"hashes"`
	Evidence struct {
		Occurrences []struct {
			Location string `json:"location"`
			Line     *int   `json:"line"`
			Offset   *int   `json:"offset"`
		} `json:"occurrences"`
	} `json:"evidence"`
	Crypto struct {
		Kind     string `json:"assetType"`
		Material struct {
			Type string `json:"type"`
		} `json:"relatedCryptoMaterialProperties"`
	} `json:"cryptoProperties"`
}

func readBOM(raw []byte, version string) (ascribedBOM, error) {
	var doc ascribedBOM
	if err := json.Unmarshal(raw, &doc); err != nil {
		return doc, fmt.Errorf("scanner output could not be decoded")
	}
	if doc.Version != version {
		return doc, fmt.Errorf("scanner output version differs from the requested version")
	}
	return doc, nil
}

func (doc ascribedBOM) counters() (*counters, error) {
	var result counters
	pending := map[string]*int{
		"cbom_lens_sources_total":  &result.SourcesTotal,
		"cbom_lens_sources_errors": &result.SourcesErrors,
		"cbom_lens_files_total":    &result.FilesTotal,
		"cbom_lens_files_excluded": &result.FilesExcluded,
		"cbom_lens_files_errors":   &result.FilesErrors,
	}
	seen := make(map[string]bool, len(pending))
	for _, property := range doc.Metadata.Properties {
		pointer, ok := pending[property.Name]
		if !ok {
			continue
		}
		count, err := strconv.Atoi(property.Value)
		if err != nil || count < 0 || seen[property.Name] {
			return nil, fmt.Errorf("scanner counter %s is invalid or duplicated", property.Name)
		}
		*pointer = count
		seen[property.Name] = true
	}
	if len(seen) != len(pending) {
		return nil, fmt.Errorf("one or more required scanner counters are missing")
	}
	return &result, nil
}

func (doc ascribedBOM) hasSentinel(want sentinel) bool {
	if doc.Metadata.Component != nil && doc.Metadata.Component.hasSentinel(want) {
		return true
	}
	for _, component := range doc.Components {
		if component.hasSentinel(want) {
			return true
		}
	}
	return false
}

func (component bomComponent) hasSentinel(want sentinel) bool {
	var matched bool
	if component.Type == "cryptographic-asset" && component.Crypto.Kind == "certificate" {
		var conflict bool
		matched, conflict = component.matchFingerprint(want.SHA256)
		if conflict {
			return false
		}
	}
	if matched {
		for _, occurrence := range component.Evidence.Occurrences {
			if occurrence.Location == want.Location {
				return true
			}
		}
	}
	for _, child := range component.Components {
		if child.hasSentinel(want) {
			return true
		}
	}
	return false
}

func (component bomComponent) matchFingerprint(want string) (matched, conflict bool) {
	for _, hash := range component.Hashes {
		if hash.Algorithm != "SHA-256" {
			continue
		}
		if !strings.EqualFold(hash.Digest, want) {
			return false, true
		}
		matched = true
	}
	return matched, false
}
