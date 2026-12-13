package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

const registryTestKey = `Software\CBOMLensCorpus-fixture-test`

func TestRegistryUnsupportedHost(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unsupported host case runs outside Windows")
	}
	truthPath := filepath.Join("..", "testdata", "registry", "truth.json")
	r := newResult(options{profile: registryProfile})
	err := withRegistryFixture(&r, truthPath, t.TempDir(), func(_ *registryEvidence, _, _ string) error {
		t.Fatal("an unsupported host reached the scanner")
		return nil
	})
	if err != nil || r.BackendPreflight == nil || r.BackendPreflight.Status != unsupported ||
		!strings.Contains(r.BackendPreflight.Reason, runtime.GOOS) || r.Registry != nil || len(r.Fixtures) != 1 || r.FixtureManifestSum == "" {
		t.Fatalf("unsupported preflight = %+v, %v", r, err)
	}
	for _, result := range r.Runs {
		source := result.Sources[registrySource]
		if !source.Required || source.Prepared || source.Outcome != unsupported || result.Scanner.State != "not-started" || statusCode(result.Sources) != 2 {
			t.Fatalf("required Registry coverage gap lost: %+v", result)
		}
	}
}

func TestRegistryTruthUsesExactSampledValueCoordinate(t *testing.T) {
	root := filepath.Join("..", "testdata", "registry")
	inputPath := filepath.Join(root, "truth.json")
	read := func(path string) []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	decode := func(raw []byte) map[string]any {
		t.Helper()
		var value map[string]any
		if err := json.Unmarshal(raw, &value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	before := decode(read(inputPath))
	fixture := read(filepath.Join(root, registryFixtureFile))
	sampled := strings.Replace(registryReferenceLocation, "-reference/", "-fixture-test/", 1)
	out := t.TempDir()
	path, sum, err := writeRegistryTruth(out, sampled, read(inputPath), fixture)
	if err != nil {
		t.Fatal(err)
	}
	materialized := read(path)
	for _, occurrence := range before["occurrences"].([]any) {
		occurrence.(map[string]any)["location"] = sampled
	}
	if !reflect.DeepEqual(before, decode(materialized)) || digest(materialized) != sum ||
		digest(read(filepath.Join(out, registryFixtureFile))) != digest(fixture) {
		t.Fatal("the sampled truth did not preserve the checked facts and fixture")
	}

	wrongView := strings.ReplaceAll(string(read(inputPath)), "registry://HKCU:64/", "registry://HKCU:32/")
	if _, _, err := writeRegistryTruth(out, sampled, []byte(wrongView), fixture); err == nil {
		t.Fatal("a wrong Registry view in the template was replaced by the sampled view")
	}
}

func TestRegistryMissingSeededOccurrenceFails(t *testing.T) {
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, result := range newResult(options{profile: registryProfile}).Runs {
		t.Run(result.Version, func(t *testing.T) {
			out := t.TempDir()
			location := strings.Replace(registryReferenceLocation, "-reference/", "-fixture-test/", 1)
			result.Truth = "registry.truth.json"
			run := scanRun{out: out, scanner: binary, checker: binary}
			run.registryVersion(&result, &registryEvidence{Key: registryTestKey, Location: location}, fixtureDigest)
			source := result.Sources[registrySource]
			if !result.Scanner.succeeded() || result.Counters == nil || *result.Counters != (counters{SourcesTotal: 1, FilesTotal: 1}) ||
				!source.Required || !source.Prepared || source.Sentinels[0].Found || source.Outcome != incomplete ||
				!strings.Contains(source.Reason, "source-specific sentinel") || statusCode(result.Sources) != 2 {
				t.Fatalf("successful process without the planted occurrence passed: %+v", result)
			}
		})
	}
}
