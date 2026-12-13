package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestMixedSourceEvidence(t *testing.T) {
	const (
		file   = "filesystem:///fixture/shared.der"
		first  = "tcp://127.0.0.1:18443"
		second = "tcp://127.0.0.1:28443"
	)
	for _, version := range versions {
		for _, test := range []struct {
			name  string
			found []string
			file  string
			ports string
			exit  int
		}{
			{"both sources", []string{file, first, second}, executedPassed, executedPassed, 0},
			{"omit filesystem", []string{first, second}, incomplete, executedPassed, 2},
			{"omit ports", []string{file}, executedPassed, incomplete, 2},
			{"omit one port", []string{file, first}, executedPassed, incomplete, 2},
		} {
			t.Run(version+"/"+test.name, func(t *testing.T) {
				raw := testBOMWithSources(version, test.found, 1, 2)
				doc, err := readBOM(raw, version)
				if err != nil {
					t.Fatal(err)
				}
				global, err := doc.counters()
				if err != nil {
					t.Fatal(err)
				}
				result := newResult(options{profile: mixedProfile})
				sources := result.Runs[0].Sources
				for i, scope := range [][]string{{file}, {first, second}} {
					if !sources[i].Required {
						t.Fatalf("mixed source %s is optional", sources[i].Source)
					}
					sources[i].Outcome, sources[i].Prepared = "", true
					for _, location := range scope {
						sources[i].Sentinels = append(sources[i].Sentinels, sentinel{Location: location, SHA256: fixtureDigest})
					}
				}
				ascribeSourceEvidence(doc, []*sourceResult{&sources[0], &sources[1]}, global)
				ok := 0
				for i := range sources[:2] {
					sources[i].assess(processResult{"exited", &ok}, global, 2, "pass")
					if sources[i].ScopedCounters != nil || (sources[i].Outcome == incomplete &&
						!strings.Contains(sources[i].Reason, "source-specific sentinel")) {
						t.Fatalf("unexpected mixed source evidence: %+v", sources[i])
					}
				}
				if got := statusCode(sources); got != test.exit || sources[0].Outcome != test.file || sources[1].Outcome != test.ports {
					t.Fatalf("exit %d, filesystem %s, ports %s", got, sources[0].Outcome, sources[1].Outcome)
				}
			})
		}
	}
}

func TestMixedFilesystemTruth(t *testing.T) {
	out := t.TempDir()
	cert, err := newListenerCertificate()
	if err != nil {
		t.Fatal(err)
	}
	der := cert.Leaf.Raw
	fingerprint := digest(der)
	if err := os.WriteFile(filepath.Join(out, mixedCertificate), der, 0600); err != nil {
		t.Fatal(err)
	}
	r := newResult(options{profile: mixedProfile})
	fixtureDir := filepath.Join("..", "testdata", "listeners")
	if _, err := prepareMixedFilesystem(&r, fixtureDir, out, digest(nil)); err == nil {
		t.Fatal("planting a certificate with the wrong fingerprint succeeded")
	}
	filesystemTruth, err := prepareMixedFilesystem(&r, fixtureDir, out, fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Fixtures) != 1 || r.Fixtures[0].SHA256 != fingerprint {
		t.Fatalf("missing public fixture evidence: %+v", r.Fixtures)
	}
	live := liveListeners{evidence: listenerEvidence{
		CertificateSHA256: fingerprint, PublicKeySHA256: digest(cert.Leaf.RawSubjectPublicKeyInfo),
		ScenarioSHA256: scenarioSHA256,
		Listeners:      [2]listenerObservation{{Target: "tcp://127.0.0.1:18443"}, {Target: "tcp://127.0.0.1:28443"}},
	}}
	for index, version := range versions {
		t.Run(version, func(t *testing.T) {
			filename, checksum, err := live.writeTruth(version, fixtureDir, out, filesystemTruth)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(filepath.Join(out, filename))
			if err != nil || digest(raw) != checksum {
				t.Fatalf("bound truth file checksum mismatch: %v", err)
			}
			var bound struct {
				SpecVersion string
				Profiles    map[string][]string
				Assets      []struct {
					ID      string
					Sources []string
				}
				Occurrences []struct {
					Asset, Source, Location string
					Offset                  *int
				}
				Relationships []json.RawMessage
			}
			if err := json.Unmarshal(raw, &bound); err != nil {
				t.Fatal(err)
			}
			if bound.SpecVersion != version || !slices.Equal(bound.Profiles[mixedProfile], []string{"filesystem", "ports"}) ||
				len(bound.Assets) != 10+index || len(bound.Occurrences) != 22 || len(bound.Relationships) != 16+index {
				t.Fatalf("bound truth %s has %d assets, %d occurrences and %d relationships",
					bound.SpecVersion, len(bound.Assets), len(bound.Occurrences), len(bound.Relationships))
			}
			var shared int
			for _, asset := range bound.Assets {
				if asset.ID == "shared-certificate" && slices.Equal(asset.Sources, []string{"filesystem", "ports"}) {
					shared++
				}
			}
			if shared != 1 {
				t.Fatalf("wanted one certificate selector shared across sources, got %d", shared)
			}
			locations := make(map[string]bool)
			for _, fact := range bound.Occurrences {
				if fact.Asset != "shared-certificate" {
					continue
				}
				locations[fact.Source+" "+fact.Location] = true
				if fact.Source == "filesystem" && (fact.Offset == nil || *fact.Offset != 0) {
					t.Fatal("bound filesystem truth lost its measured offset zero")
				}
			}
			if len(locations) != 3 || !locations["filesystem "+mixedCertificate] ||
				!locations["ports "+live.evidence.Listeners[0].Target] || !locations["ports "+live.evidence.Listeners[1].Target] {
				t.Fatalf("incorrect shared certificate locations: %v", locations)
			}
		})
	}
}

func TestMixedRunnerRequiresExplicitBackend(t *testing.T) {
	for _, path := range []string{"", "nmap"} {
		var stderr strings.Builder
		args := []string{"-profile", mixedProfile, "-nmap", path, "-out", "unused"}
		if _, err := parseOptions(args, &stderr); err == nil || !strings.Contains(err.Error(), "ABSOLUTE_PATH") {
			t.Fatalf("backend %q did not require an absolute path: %v", path, err)
		}
	}
	path, _, _ := listenerInputs(t)
	out := t.TempDir()
	opts := options{profile: mixedProfile, nmap: filepath.Join(out, "missing-nmap")}
	r := newResult(opts)
	skip, err := prepareLiveProfile(opts, &r, &liveListeners{}, path, out)
	if err != nil || !skip {
		t.Fatalf("unavailable mixed backend skip = %t, %v", skip, err)
	}
	for i, result := range r.Runs {
		if result.Sources[0].Outcome != incomplete || result.Sources[1].Outcome != environmentSkip || statusCode(result.Sources) != 2 {
			t.Fatalf("version %s did not record both required coverage gaps", versions[i])
		}
	}
}
