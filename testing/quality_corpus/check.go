package main

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/OmniTrustILM/cbom-lens/internal/bom"
)

type checkOptions struct {
	Profile        string
	FilesystemRoot string
}

type report struct {
	Status        string         `json:"status"`
	SpecVersion   string         `json:"specVersion,omitempty"`
	Profile       string         `json:"profile"`
	Fixtures      []fixture      `json:"fixtures"`
	Sources       []sourceStatus `json:"sources"`
	Skips         []skip         `json:"skips"`
	Identities    *score         `json:"identities,omitempty"`
	Occurrences   *score         `json:"occurrences,omitempty"`
	Relationships *score         `json:"relationships,omitempty"`
	Issues        []issue        `json:"issues"`
}

type sourceStatus struct {
	Source        string               `json:"source"`
	Status        string               `json:"status"`
	ProxyEvidence *proxyEvidenceReport `json:"proxyEvidence,omitempty"`
}

type issue struct {
	Code    string `json:"code"`
	Subject string `json:"subject"`
	Detail  string `json:"detail"`
}

func (r *report) addIssue(code, subject, detail string) {
	r.Issues = append(r.Issues, issue{Code: code, Subject: subject, Detail: detail})
}

type score struct {
	TruePositives  int      `json:"truePositives"`
	FalsePositives int      `json:"falsePositives"`
	FalseNegatives int      `json:"falseNegatives"`
	Precision      *float64 `json:"precision"`
	Recall         *float64 `json:"recall"`
	Missing        []string `json:"missing"`
	Unexpected     []string `json:"unexpected"`
}

func compare[T comparable](expected, actual map[T]int, describe func(T) string) *score {
	s := &score{Missing: []string{}, Unexpected: []string{}}
	for key, count := range expected {
		s.TruePositives += min(count, actual[key])
		for range count - actual[key] {
			s.Missing = append(s.Missing, describe(key))
		}
	}
	for key, count := range actual {
		for range count - expected[key] {
			s.Unexpected = append(s.Unexpected, describe(key))
		}
	}
	slices.Sort(s.Missing)
	slices.Sort(s.Unexpected)
	s.FalseNegatives = len(s.Missing)
	s.FalsePositives = len(s.Unexpected)
	if denominator := s.TruePositives + s.FalsePositives; denominator != 0 {
		precision := float64(s.TruePositives) / float64(denominator)
		s.Precision = &precision
	}
	if denominator := s.TruePositives + s.FalseNegatives; denominator != 0 {
		recall := float64(s.TruePositives) / float64(denominator)
		s.Recall = &recall
	}
	return s
}

func (s *score) hasDifference() bool {
	return s.FalsePositives+s.FalseNegatives != 0
}

type coordinate struct {
	value   int
	present bool
}

func position(value *int) coordinate {
	if value == nil {
		return coordinate{}
	}
	return coordinate{value: *value, present: true}
}

type occurrenceFact struct {
	asset, location string
	line, offset    coordinate
}

type relationshipFact struct {
	kind, from, to, target, suite string
}

func (r expectedRelation) fact() relationshipFact {
	return relationshipFact{kind: r.Type, from: r.From, to: r.To, target: r.Target, suite: r.Suite}
}

type facts struct {
	identities    map[string]int
	occurrences   map[occurrenceFact]int
	relationships map[relationshipFact]int
}

func newFacts() facts {
	return facts{make(map[string]int), make(map[occurrenceFact]int), make(map[relationshipFact]int)}
}

type projection struct {
	components []node
	refs       map[string]bool
	nodes      map[string]node
	selectors  map[assetKey]string
	roots      []string
	facts      facts
	result     *report
}

type node struct {
	asset     string
	index     string
	component component
}

func checkDocument(validator bom.Validator, truth manifest, options checkOptions, raw []byte) (report, error) {
	sources := truth.Profiles[options.Profile]
	if len(sources) == 0 {
		return report{}, fmt.Errorf("unknown or empty profile %q", options.Profile)
	}
	if slices.Contains(sources, syntheticProxySource) &&
		(truth.proxyEvents == nil || truth.proxyEvents.Scenario != options.Profile) {
		return report{}, fmt.Errorf("synthetic proxy profile requires checksummed evidence for the selected scenario")
	}
	roots, err := filesystemRoots(options.FilesystemRoot)
	if err != nil {
		return report{}, err
	}
	result := newReport(truth, options.Profile, sources)
	if err := validator.ValidateBytes(raw); err != nil {
		// Validator details can include arbitrary input field values.
		result.addIssue("schema-validation", "document", "document failed offline CycloneDX 1.6 or 1.7 validation")
		return result, nil
	}
	var doc document
	if err := json.Unmarshal(raw, &doc); err != nil {
		result.addIssue("document-projection", "document", "document could not be decoded into corpus fields")
		return result, nil
	}
	result.SpecVersion = doc.SpecVersion
	if truth.SpecVersion != "" && doc.SpecVersion != truth.SpecVersion {
		result.addIssue("unexpected-spec-version", "specVersion", "document version differs from the selected truth manifest")
	}

	expected := selectExpectedFacts(truth, sources)
	p := projection{
		refs: make(map[string]bool), nodes: make(map[string]node),
		selectors: expected.selectors, roots: roots, facts: newFacts(), result: &result,
	}
	describeLink := func(fact relationshipFact) string {
		return fact.describe(expected.locations, expected.suites)
	}
	var rawTree any
	if err := json.Unmarshal(raw, &rawTree); err != nil {
		result.addIssue("document-projection", "document", "document reference index could not be decoded")
		return result, nil
	}
	collectRefs(rawTree, "", p.refs, &result)
	p.scan(doc)
	for _, rule := range truth.Prohibited {
		if slices.Contains(sources, rule.Source) {
			p.checkProhibition(rule, describeLink)
		}
	}

	result.finishSources(truth, doc)
	result.Identities = compare(expected.identities, p.facts.identities, func(asset string) string { return asset })
	result.Occurrences = compare(expected.occurrences, p.facts.occurrences, func(fact occurrenceFact) string {
		return fact.describe(expected.locations)
	})
	result.Relationships = compare(expected.relationships, p.facts.relationships, describeLink)
	if len(result.Issues) == 0 && !result.Identities.hasDifference() &&
		!result.Occurrences.hasDifference() && !result.Relationships.hasDifference() {
		result.Status = "pass"
	}
	return result, nil
}

func newReport(truth manifest, profile string, sources []string) report {
	result := report{
		Status: "fail", Profile: profile, Fixtures: truth.Fixtures,
		Sources: []sourceStatus{}, Skips: slices.Clone(truth.Skips), Issues: []issue{},
	}
	listed := make(map[string]bool)
	for _, source := range sources {
		result.Sources = append(result.Sources, sourceStatus{Source: source, Status: "not-checked"})
		listed[source] = true
	}
	for _, entry := range truth.Skips {
		if !listed[entry.Source] {
			result.Sources = append(result.Sources, sourceStatus{Source: entry.Source, Status: "skipped"})
			listed[entry.Source] = true
		}
	}
	return result
}

type expectedFacts struct {
	facts
	selectors map[assetKey]string
	locations map[string]bool
	suites    map[string]bool
}

func selectExpectedFacts(truth manifest, sources []string) expectedFacts {
	selected := func(source string) bool { return slices.Contains(sources, source) }
	expected := expectedFacts{
		facts: newFacts(), selectors: make(map[assetKey]string),
		locations: make(map[string]bool), suites: make(map[string]bool),
	}
	for _, asset := range truth.Assets {
		if slices.ContainsFunc(asset.Sources, selected) {
			expected.identities[asset.ID] = 1
			expected.selectors[asset.key()] = asset.ID
		}
	}
	for _, occurrence := range truth.Occurrences {
		expected.locations[occurrence.Location] = true
		if selected(occurrence.Source) {
			fact := occurrenceFact{occurrence.Asset, occurrence.Location, position(occurrence.Line), position(occurrence.Offset)}
			expected.occurrences[fact] = 1
		}
	}
	for _, link := range truth.Relationships {
		if link.Suite != "" {
			expected.suites[link.Suite] = true
		}
		if selected(link.Source) {
			expected.relationships[link.fact()] = 1
		}
	}
	for _, rule := range truth.Prohibited {
		if rule.Suite != "" {
			expected.suites[rule.Suite] = true
		}
	}
	return expected
}

func (result *report) finishSources(truth manifest, doc document) {
	for i := range result.Sources {
		source := &result.Sources[i]
		if source.Status == "skipped" {
			continue
		}
		source.Status = "checked"
		if source.Source == syntheticProxySource {
			source.ProxyEvidence = checkProxyEvidence(truth, result)
		}
	}
	if result.Profile != "filesystem" || checkFilesystemCounters(doc, result) {
		return
	}
	for i := range result.Sources {
		if result.Sources[i].Source == "filesystem" {
			result.Sources[i].Status = "incomplete"
			break
		}
	}
}

func checkFilesystemCounters(doc document, result *report) bool {
	ok := true
	for _, expected := range []struct{ name, value string }{
		{"cbom_lens_sources_total", "1"},
		{"cbom_lens_sources_errors", "0"},
	} {
		var values []string
		for _, property := range doc.Metadata.Properties {
			if property.Name == expected.name {
				values = append(values, property.Value)
			}
		}
		if len(values) != 1 || values[0] != expected.value {
			result.addIssue("incomplete-source", expected.name, "expected exactly one counter with value "+expected.value)
			ok = false
		}
	}
	return ok
}

func filesystemRoots(root string) ([]string, error) {
	if root == "" {
		return nil, nil
	}
	absolute, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve filesystem root: %w", err)
	}
	roots := []string{absolute}
	if resolved, err := filepath.EvalSymlinks(absolute); err == nil && resolved != absolute {
		roots = append(roots, resolved)
	}
	return roots, nil
}

func normalizeLocation(location string, roots []string) string {
	path, ok := strings.CutPrefix(location, "filesystem://")
	if !ok {
		return location
	}
	archive, member, nested := strings.Cut(path, "!/")
	for _, root := range roots {
		relative, err := filepath.Rel(root, archive)
		if err == nil && filepath.IsLocal(relative) {
			canonical := filepath.ToSlash(relative)
			if nested {
				canonical += "!/" + member
			}
			return canonical
		}
	}
	return location
}

func (f occurrenceFact) describe(locations map[string]bool) string {
	description := f.asset + " at " + knownText(f.location, locations, "<unlisted location>")
	if f.line.present {
		description += fmt.Sprintf(" line=%d", f.line.value)
	}
	if f.offset.present {
		description += fmt.Sprintf(" offset=%d", f.offset.value)
	}
	return description
}

func (f relationshipFact) describe(locations, suites map[string]bool) string {
	description := f.kind + " from " + f.from
	if f.to != "" {
		description += " to " + f.to
	}
	if f.suite != "" {
		description += " " + knownText(f.suite, suites, "<unlisted suite>")
	}
	if f.target != "" {
		description += " at " + knownText(f.target, locations, "<unlisted target>")
	}
	return description
}

func knownText(value string, known map[string]bool, fallback string) string {
	if known[value] {
		return value
	}
	return fallback
}
