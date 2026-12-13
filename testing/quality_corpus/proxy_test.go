package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

const proxyData = "testdata/proxy"

func TestProxyReferences(t *testing.T) {
	complete := proxyEvidenceReport{
		Visibility: "complete", RawEvents: 3, DistinctHandshakes: 2, DuplicateReplays: 1, MissingHandshakeLegs: []proxyLeg{},
	}
	partial := proxyEvidenceReport{
		Visibility: "partial", RawEvents: 2, DistinctHandshakes: 1, ConfigurationRecords: 1,
		MissingHandshakeLegs: []proxyLeg{{Side: "backend", Target: "tcp://192.0.2.20:25443"}},
	}
	for _, version := range []string{"1.6", "1.7"} {
		for _, scenario := range []struct {
			document, scope string
			code            int
			facts           [3][3]int
			issueCodes      []string
			evidence        proxyEvidenceReport
		}{
			{"complete-reference", "complete", 0, [3][3]int{{3, 0, 0}, {4, 0, 0}, {4, 0, 0}}, nil, complete},
			{"partial-reference", "partial", 0, [3][3]int{{2, 0, 0}, {2, 0, 0}, {2, 0, 0}}, nil, partial},
			{"swapped-links", "complete", 1, [3][3]int{{3, 0, 0}, {4, 0, 0}, {2, 2, 2}},
				[]string{"prohibited-relationship", "prohibited-relationship"}, complete},
			{"fabricated-backend", "partial", 1, [3][3]int{{2, 0, 0}, {2, 1, 0}, {2, 0, 0}}, nil, partial},
		} {
			t.Run(version+"/"+scenario.document, func(t *testing.T) {
				got := checkProxyReference(t, filepath.Join(proxyData, scenario.scope+"-truth.json"),
					scenario.scope, scenario.document, version, scenario.code)
				for i, score := range []*score{got.Identities, got.Occurrences, got.Relationships} {
					facts := scenario.facts[i]
					assertScore(t, score, facts[0], facts[1], facts[2])
				}
				assertProxyIssues(t, got, scenario.issueCodes...)
				if len(got.Sources) != 2 || got.Sources[0].Source != syntheticProxySource ||
					got.Sources[0].Status != "checked" || got.Sources[0].ProxyEvidence == nil ||
					!reflect.DeepEqual(*got.Sources[0].ProxyEvidence, scenario.evidence) {
					t.Fatalf("unexpected source report: %+v", got.Sources)
				}
				if got.Sources[1].Source != "live-proxy" || got.Sources[1].Status != "skipped" ||
					len(got.Skips) != 1 || got.Skips[0].Status != "unsupported" {
					t.Fatalf("unexpected live support: %+v", got.Skips)
				}
			})
		}
	}
}

func TestProxyNegotiationRequiresHandshake(t *testing.T) {
	complete, err := loadManifest(filepath.Join(proxyData, "complete-truth.json"))
	if err != nil {
		t.Fatal(err)
	}
	partial, err := loadManifest(filepath.Join(proxyData, "partial-truth.json"))
	if err != nil {
		t.Fatal(err)
	}
	// Keep every complete CBOM fact and claim. Supply the partial source file
	// whose backend settings match the claimed handshake values.
	complete.Profiles = partial.Profiles
	complete.Fixtures = partial.Fixtures
	complete.ProxyEventsPath = partial.ProxyEventsPath
	dir := t.TempDir()
	for _, fixture := range partial.Fixtures {
		raw, err := os.ReadFile(filepath.Join(proxyData, fixture.Path))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, fixture.Path), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := json.Marshal(complete)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "truth.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			got := checkProxyReference(t, path, "partial", "complete-reference", version, 1)
			assertScore(t, got.Identities, 3, 0, 0)
			assertScore(t, got.Occurrences, 4, 0, 0)
			assertScore(t, got.Relationships, 4, 0, 0)
			assertProxyIssues(t, got, "unsubstantiated-proxy-observation", "unsubstantiated-proxy-negotiation")
			evidence := got.Sources[0].ProxyEvidence
			if evidence == nil || evidence.DistinctHandshakes != 1 || evidence.ConfigurationRecords != 1 ||
				len(evidence.MissingHandshakeLegs) != 1 || evidence.MissingHandshakeLegs[0].Side != "backend" {
				t.Fatalf("backend configuration affected observation coverage: %+v", evidence)
			}
		})
	}
}

func TestProxyRetainsDistinctEventCoordinates(t *testing.T) {
	truth, err := loadManifest(filepath.Join(proxyData, "complete-truth.json"))
	if err != nil {
		t.Fatal(err)
	}
	other := truth.proxyEvents.Events[0]
	other.ObservedAt = "2026-01-15T12:00:00.300Z"
	truth.proxyEvents.Events = append(truth.proxyEvents.Events, other)
	var got report
	evidence := checkProxyEvidence(truth, &got)
	if evidence.RawEvents != 4 || evidence.DistinctHandshakes != 3 || evidence.DuplicateReplays != 1 {
		t.Fatalf("different timestamp counted as a replay: %+v", evidence)
	}
	assertProxyIssues(t, got, "unaccounted-proxy-handshake")
	for _, occurrence := range truth.Occurrences {
		if occurrence.Side == other.Side {
			occurrence.ObservedAt = other.ObservedAt
			truth.Occurrences = append(truth.Occurrences, occurrence)
		}
	}
	got = report{}
	checkProxyEvidence(truth, &got)
	assertProxyIssues(t, got)
}

func checkProxyReference(t *testing.T, path, scope, document, version string, wantCode int) report {
	t.Helper()
	var output, stderr bytes.Buffer
	args := []string{"-manifest", path, "-profile", "proxy-" + scope,
		"-bom", filepath.Join(proxyData, document+"-"+version+".json")}
	if code := run(args, &output, &stderr); code != wantCode {
		t.Fatalf("checker exit %d, want %d: %s %s", code, wantCode, stderr.String(), output.String())
	}
	var got report
	if err := json.Unmarshal(output.Bytes(), &got); err != nil || got.SpecVersion != version || got.Profile != "proxy-"+scope {
		t.Fatalf("invalid checker result: %s (%v)", output.String(), err)
	}
	return got
}

func assertProxyIssues(t *testing.T, got report, want ...string) {
	t.Helper()
	if len(got.Issues) != len(want) {
		t.Fatalf("wanted issue codes %v, got %+v", want, got.Issues)
	}
	for i, problem := range got.Issues {
		if problem.Code != want[i] {
			t.Fatalf("wanted issue codes %v, got %+v", want, got.Issues)
		}
	}
}
