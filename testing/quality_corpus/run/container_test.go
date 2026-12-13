package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/moby/moby/api/types/image"
	"github.com/moby/moby/client"
)

const containerTestHost = "unix:///phase-6-test.socket"

func TestContainerPreflightSkip(t *testing.T) {
	truthPath := filepath.Join("..", "testdata", "container", "truth.json")
	for _, tc := range []struct{ name, host, status string }{
		{"unset", "", environmentSkip},
		{"unavailable", "unix://" + filepath.Join(t.TempDir(), "missing.sock"), environmentSkip},
		{"remote", "tcp://192.0.2.1:2375", "failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newResult(options{profile: containerProfile})
			spec, fingerprint, skipped, err := prepareContainerProfile(&r, truthPath, t.TempDir(), tc.host)
			if skipped != (tc.status == environmentSkip) || (err != nil) != (tc.status == "failed") {
				t.Fatalf("preflight skip = %t, %v", skipped, err)
			}
			if spec.Reference == "" || fingerprint == "" || r.FixtureManifestSum == "" || len(r.Fixtures) != 3 ||
				r.BackendPreflight == nil || r.BackendPreflight.Status != tc.status {
				t.Fatalf("preflight evidence = %+v", r)
			}
			for _, run := range r.Runs {
				source := run.Sources[containerSource]
				if !source.Required || statusCode(run.Sources) != 2 || run.Scanner.State != "not-started" ||
					(source.Outcome == environmentSkip) != skipped {
					t.Fatalf("required coverage gap lost: %+v", run)
				}
			}
		})
	}
}

func TestContainerLocalHost(t *testing.T) {
	socket := filepath.ToSlash(filepath.Join(t.TempDir(), "engine.sock"))
	for _, tc := range []struct {
		host, platform string
		want           bool
	}{
		{"unix://" + socket, runtime.GOOS, true},
		{"unix://relative.sock", runtime.GOOS, false},
		{"npipe:////./pipe/dockerDesktopLinuxEngine", "windows", true},
		{"npipe:////./pipe/dockerDesktopLinuxEngine", "linux", false},
		{"npipe:////remote/pipe/docker_engine", "windows", false},
		{"npipe:////./pipe/", "windows", false},
		{"npipe:////./pipe/../docker_engine", "windows", false},
		{"tcp://127.0.0.1:2375", runtime.GOOS, false},
	} {
		if _, got := localContainerHost(tc.host, tc.platform); got != tc.want {
			t.Errorf("localContainerHost(%q, %q) = %t, want %t", tc.host, tc.platform, got, tc.want)
		}
	}
}

func TestContainerPinnedImage(t *testing.T) {
	spec, _, err := readContainerSpec(filepath.Join("..", "testdata", "container", "truth.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, diagnostic string
		mutate           func(*image.InspectResponse)
	}{
		{name: "exact fixture"},
		{"wrong config ID", "pinned configuration", func(got *image.InspectResponse) { got.ID = "other" }},
		{"wrong layer", "pinned layer", func(got *image.InspectResponse) { got.RootFS.Layers = nil }},
		{"wrong repository", "one exact expected tag", func(got *image.InspectResponse) { got.RepoTags = []string{"localhost/elsewhere:phase6-v1"} }},
		{"wrong tag", "one exact expected tag", func(got *image.InspectResponse) { got.RepoTags = []string{"localhost/cbom-quality-corpus:other"} }},
		{"extra tag", "one exact expected tag", func(got *image.InspectResponse) { got.RepoTags = append(got.RepoTags, "other:latest") }},
		{"wrong mode", "pinned Linux image", func(got *image.InspectResponse) { got.Os = "windows" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inspect := image.InspectResponse{
				ID: spec.ImageID, Os: "linux", Architecture: spec.Architecture,
				RepoTags: []string{spec.Reference}, RootFS: image.RootFS{Layers: []string{spec.LayerDiffID}},
			}
			if tc.mutate != nil {
				tc.mutate(&inspect)
			}
			got := spec.verifyImage(client.ImageInspectResult{InspectResponse: inspect})
			if (got != nil) != (tc.diagnostic != "") || !strings.Contains(fmt.Sprint(got), tc.diagnostic) {
				t.Fatalf("image verification = %v, want %q", got, tc.diagnostic)
			}
		})
	}
}

func TestContainerLiveTruth(t *testing.T) {
	truthPath := filepath.Join("..", "testdata", "container", "truth.json")
	spec, fixtures, err := readContainerSpec(truthPath)
	if err != nil {
		t.Fatal(err)
	}
	const location = "container://corpus-image/localhost/cbom-quality-corpus:phase6-v1/certificate.p7b"
	if got := spec.occurrenceLocation(); got != location {
		t.Fatalf("live coordinate = %q, want %q", got, location)
	}
	path, checksum, err := writeContainerTruth(t.TempDir(), truthPath, spec.occurrenceLocation(), fixtures)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || digest(raw) != checksum {
		t.Fatalf("bound truth does not match the recorded hash: %v", err)
	}
	var truth struct {
		Occurrences []struct{ Location string }
	}
	if err := json.Unmarshal(raw, &truth); err != nil || len(truth.Occurrences) != 5 {
		t.Fatalf("bound truth must retain five occurrences: %v", err)
	}
	for _, occurrence := range truth.Occurrences {
		if occurrence.Location != location {
			t.Errorf("bound occurrence = %q, want %q", occurrence.Location, location)
		}
	}
	for _, fixture := range fixtures.checksums {
		data, err := os.ReadFile(filepath.Join(filepath.Dir(path), fixture.Path))
		if err != nil || digest(data) != fixture.SHA256 {
			t.Errorf("bound truth fixture %s does not match the pinned hash: %v", fixture.Path, err)
		}
	}
}

func TestContainerPreflightDoesNotProveSourceExecution(t *testing.T) {
	truthPath := filepath.Join("..", "testdata", "container", "truth.json")
	spec, fixtures, err := readContainerSpec(truthPath)
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, result := range newResult(options{profile: containerProfile}).Runs {
		t.Run(result.Version, func(t *testing.T) {
			out := t.TempDir()
			result.Truth = truthPath
			run := scanRun{out: out, scanner: binary, checker: binary}
			run.containerVersion(&result, spec, fixtures.sentinelDigest, containerTestHost)
			source := result.Sources[containerSource]
			if !source.Prepared || !result.Scanner.succeeded() || result.Counters == nil || result.Counters.SourcesTotal != 1 ||
				result.Counters.FilesTotal != 1 || source.Sentinels[0].Found || source.Outcome != incomplete ||
				!strings.Contains(source.Reason, "source-specific sentinel") || statusCode(result.Sources) != 2 {
				t.Fatalf("configured engine without fixture evidence passed: %+v", result)
			}
		})
	}
}
