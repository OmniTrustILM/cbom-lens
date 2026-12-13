package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/bom"
	"github.com/OmniTrustILM/cbom-lens/testing/quality_corpus/internal/disclosure"
	"github.com/zricethezav/gitleaks/v8/detect"
	"github.com/zricethezav/gitleaks/v8/logging"
	"github.com/zricethezav/gitleaks/v8/report"
)

const (
	disclosureProfile = "passive-disclosure"
	disclosureSpecSHA = "f97f03160ab67ae68ea9274a8d609f9823bc4f9db8866d91d34e29ca7fea7afb"
)

type disclosureEvidence struct {
	FixtureID    string `json:"fixtureId"`
	Rule         string `json:"independentDetectorRule"`
	Material     string `json:"expectedMaterial"`
	Line         int    `json:"inputLine"`
	Offset       int    `json:"inputOffset"`
	DetectorLine int    `json:"independentDetectorStartLine"`
	file         string
}

type disclosureArtifact struct {
	Path     string               `json:"path"`
	Status   string               `json:"status"`
	Findings []disclosure.Finding `json:"findings,omitempty"`
}

type disclosureResult struct {
	Status    string               `json:"status"`
	Reason    string               `json:"reason,omitempty"`
	Artifacts []disclosureArtifact `json:"artifacts,omitempty"`
}

func (r *disclosureResult) exitCode() int {
	if r == nil || r.Status == "passed" {
		return 0
	}
	if r.Status == "failed" {
		return 1
	}
	return 2
}

func runDisclosureProfile(repo, out string, r *runResult, opts options) (runErr error) {
	for i := range r.Runs {
		r.Runs[i].Disclosure = &disclosureResult{Status: incomplete, Reason: "disclosure setup did not complete"}
	}
	scratch, err := os.MkdirTemp(filepath.Dir(out), ".cbom-disclosure-")
	if err != nil {
		return fmt.Errorf("create private disclosure scratch")
	}
	defer func() {
		if err := os.RemoveAll(scratch); err != nil {
			runErr = fmt.Errorf("remove private disclosure scratch")
			for i := range r.Runs {
				r.Runs[i].Disclosure.Status = incomplete
				r.Runs[i].Disclosure.Reason = runErr.Error()
			}
		}
	}()
	root := filepath.Join(scratch, "fixtures")
	if err := os.Mkdir(root, 0700); err != nil {
		return fmt.Errorf("create isolated disclosure fixture root")
	}
	r.FilesystemRoot = root
	fixturePath := filepath.Join(repo, corpusDir, "testdata", "disclosure", "scenario.json")
	fixtures, err := plantDisclosureFixtures(root, fixturePath, r)
	if err != nil {
		return err
	}
	r.disclosureProbe = disclosure.NewProbe(fixtures)
	validator, err := bom.NewValidator(cdx.SpecVersion1_6, cdx.SpecVersion1_7)
	if err != nil {
		return fmt.Errorf("load offline CycloneDX schemas for disclosure check")
	}
	configureOffline(r, out, "")
	return buildAndScanVersions(repo, out, r, opts, "", func(result *versionResult, coverDir, scanner, _ string) {
		runDisclosureVersion(result, r.DisclosureFixtures, r.disclosureProbe, validator, root, out, coverDir, scanner)
	})
}

func plantDisclosureFixtures(root, path string, r *runResult) ([]disclosure.Fixture, error) {
	raw, err := os.ReadFile(path)
	if err != nil || digest(raw) != disclosureSpecSHA {
		return nil, fmt.Errorf("verify synthetic disclosure specification checksum")
	}
	r.FixtureManifestSum = disclosureSpecSHA
	var spec struct {
		Version  int
		Fixtures []disclosure.Spec
	}
	if err := json.Unmarshal(raw, &spec); err != nil || spec.Version != 1 || len(spec.Fixtures) != 2 {
		return nil, fmt.Errorf("decode synthetic disclosure specification")
	}
	savedLogger := logging.Logger
	logging.Logger = savedLogger.Output(io.Discard)
	defer func() { logging.Logger = savedLogger }()
	detector, err := detect.NewDetectorDefaultConfig()
	if err != nil {
		return nil, fmt.Errorf("initialize independent gitleaks detector")
	}
	var fixtures []disclosure.Fixture
	for _, input := range spec.Fixtures {
		f, err := disclosure.NewFixture(input)
		if err != nil {
			return nil, err
		}
		path := filepath.Join(root, f.File)
		if err := os.WriteFile(path, f.Input, 0600); err != nil {
			return nil, fmt.Errorf("plant %s", f.ID)
		}
		planted, err := os.ReadFile(path)
		checksum := digest(f.Input)
		if err != nil || digest(planted) != checksum {
			return nil, fmt.Errorf("verify planted bytes for %s", f.ID)
		}
		offset := bytes.Index(planted, f.Copy)
		if offset < 0 || bytes.Count(planted[:offset], []byte{'\n'})+1 != f.Line {
			return nil, fmt.Errorf("verify the planted position for %s", f.ID)
		}
		matches := detector.DetectString(string(planted))
		found := slices.IndexFunc(matches, func(finding report.Finding) bool {
			return finding.RuleID == f.Rule && f.MatchesFinding(finding.Secret)
		})
		if found < 0 || matches[found].StartLine <= 0 {
			return nil, fmt.Errorf("independent gitleaks finding or start line missing for %s", f.ID)
		}
		if f.Material == "private-key" && !disclosure.ValidPrivateKey(planted) {
			return nil, fmt.Errorf("independent PKCS#8 inspection failed for %s", f.ID)
		}
		r.Fixtures = append(r.Fixtures, fixture{Path: f.File, SHA256: checksum})
		r.DisclosureFixtures = append(r.DisclosureFixtures, disclosureEvidence{
			FixtureID: f.ID, Rule: f.Rule, Material: f.Material, file: f.File,
			Line: f.Line, Offset: offset, DetectorLine: matches[found].StartLine,
		})
		fixtures = append(fixtures, f)
	}
	if err := verifyFixtures(root, r.Fixtures); err != nil {
		return nil, err
	}
	return fixtures, nil
}

func runDisclosureVersion(result *versionResult, fixtures []disclosureEvidence, probe disclosure.Probe, validator bom.Validator, root, out, coverDir, scanner string) {
	gate := result.Disclosure
	gate.Reason = "scanner artifacts could not be checked"
	source := &result.Sources[0]
	source.Outcome, source.Reason, source.Scope = "", "", root
	source.Prepared = true
	source.ExpectedCounters = &counters{SourcesTotal: 1, FilesTotal: len(fixtures)}
	for _, fixture := range fixtures {
		source.Sentinels = append(source.Sentinels, sentinel{
			Location: "filesystem://" + filepath.Join(root, fixture.file), FixtureID: fixture.FixtureID,
		})
	}
	defer func() { source.assess(result.Scanner, result.Counters, 1, result.SemanticStatus) }()
	conf := fmt.Sprintf(config, result.Version)
	var capture scannerCapture
	if !launchScanner(result, root, out, coverDir, scanner, conf, 30*time.Second, &capture) {
		return
	}
	if !exportDisclosureOutputs(capture, out, result.Version, probe, gate) {
		return
	}
	if !result.Scanner.succeeded() {
		return
	}
	gate.Status, gate.Reason = "passed", ""
	result.Checker.State = "in-process"
	if validator.ValidateBytes(capture.stdout.Bytes()) != nil {
		result.SemanticStatus = "fail"
		result.Problems = append(result.Problems, "disclosure CBOM failed offline schema validation")
		return
	}
	doc, err := readBOM(capture.stdout.Bytes(), result.Version)
	if err != nil {
		result.Problems = append(result.Problems, "read disclosure CBOM")
		return
	}
	result.Counters, err = doc.counters()
	if err != nil {
		result.Problems = append(result.Problems, err.Error())
		return
	}
	source.ScopedCounters = result.Counters
	for i, fixture := range fixtures {
		entry := &source.Sentinels[i]
		entry.Found = doc.materialOccurrences(fixture.Material, entry.Location, fixture.DetectorLine, fixture.Offset) == 1
	}
	result.SemanticStatus = "pass"
	if !source.sentinelsFound() {
		result.SemanticStatus = "fail"
	}
}

func exportDisclosureOutputs(capture scannerCapture, out, version string, probe disclosure.Probe, gate *disclosureResult) bool {
	outputs := []struct {
		name string
		data []byte
	}{
		{version + ".cbom.json", capture.stdout.Bytes()},
		{version + ".scanner.log", capture.stderr.Bytes()},
	}
	for _, output := range outputs {
		entry := disclosureArtifact{Path: output.name, Status: "passed", Findings: probe.Inspect(output.data)}
		if len(entry.Findings) != 0 {
			entry.Status = "failed"
			gate.Status, gate.Reason = "failed", "synthetic material disclosed in scanner output"
		}
		gate.Artifacts = append(gate.Artifacts, entry)
	}
	if gate.Status == "failed" {
		return false
	}
	for _, output := range outputs {
		if err := os.WriteFile(filepath.Join(out, output.name), output.data, 0600); err != nil {
			gate.Reason = "checked scanner artifact could not be exported"
			return false
		}
	}
	return true
}

func (doc ascribedBOM) materialOccurrences(material, location string, line, offset int) int {
	var matching int
	var wrongPosition bool
	var visit func(bomComponent)
	visit = func(component bomComponent) {
		if component.Type == "cryptographic-asset" && component.Crypto.Kind == "related-crypto-material" && component.Crypto.Material.Type == material {
			for _, occurrence := range component.Evidence.Occurrences {
				if occurrence.Location == location {
					matching++
					wrongPosition = wrongPosition || (occurrence.Line != nil && *occurrence.Line != line) ||
						(occurrence.Offset != nil && *occurrence.Offset != offset)
				}
			}
		}
		for _, child := range component.Components {
			visit(child)
		}
	}
	if doc.Metadata.Component != nil {
		visit(*doc.Metadata.Component)
	}
	for _, component := range doc.Components {
		visit(component)
	}
	if wrongPosition {
		return 0
	}
	return matching
}
