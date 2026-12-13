package main

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestBenchmarkTrialPlan(t *testing.T) {
	r := newResult(options{profile: benchmarkProfile})
	if len(r.Runs) != 8 {
		t.Fatalf("got %d benchmark trials, want 8", len(r.Runs))
	}
	for i, run := range r.Runs {
		iteration := i % 4
		if run.Version != versions[i/4] || run.Benchmark.Iteration != iteration ||
			(run.Benchmark.Measurement == nil) != (iteration == 0) {
			t.Fatalf("unexpected benchmark trial: %+v %+v", run, run.Benchmark)
		}
	}
	r.Runs[0].Sources[0].Outcome = executedPassed
	if r.Runs[1].Sources[0].Outcome == executedPassed {
		t.Fatal("benchmark trial source evidence was shared")
	}
	if _, err := parseOptions([]string{"-profile", benchmarkProfile, "-cover", "-out", "output"}, io.Discard); err == nil {
		t.Fatal("benchmark accepted an instrumented scanner")
	}
}

func TestBenchmarkPinnedWorkload(t *testing.T) {
	testdata := filepath.Join("..", "testdata")
	manifest := filepath.Join(testdata, expandedFilesystem.manifest)
	fixtures, err := loadFixtures(manifest, expandedFilesystem.root)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := os.ReadFile(filepath.Join(testdata, expandedFilesystem.certificateEvidence))
	if err != nil {
		t.Fatal(err)
	}
	fixtures.certificateEvidence = &fixture{Path: expandedFilesystem.certificateEvidence, SHA256: digest(evidence)}
	recipe, _, err := loadBenchmarkWorkload(filepath.Join(testdata, benchmarkRecipe), fixtures)
	if err != nil {
		t.Fatal(err)
	}
	if recipe.FileCount != 9 || recipe.TotalBytes != 13233 {
		t.Fatalf("benchmark workload = %d files and %d bytes", recipe.FileCount, recipe.TotalBytes)
	}
	root := t.TempDir()
	for _, file := range recipe.Files {
		raw, err := os.ReadFile(filepath.Join(testdata, expandedFilesystem.root, file.Path))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, file.Path), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	out := t.TempDir()
	if err := os.WriteFile(filepath.Join(out, fixtures.certificateEvidence.Path), evidence, 0600); err != nil {
		t.Fatal(err)
	}
	if err := prepareBenchmarkAttempt(out, filepath.Join(out, "exact"), root, manifest, fixtures, recipe); err != nil {
		t.Fatal(err)
	}
	changed := []byte(strings.Repeat("x", int(recipe.Files[0].Bytes)))
	if err := os.WriteFile(filepath.Join(root, recipe.Files[0].Path), changed, 0600); err != nil {
		t.Fatal(err)
	}
	run := newResult(options{profile: benchmarkProfile}).Runs[0]
	scan := scanRun{out: filepath.Join(out, "exact"), scanner: "unused", checker: "unused"}
	scan.filesystemVersion(&run, expandedFilesystem, fixtures, root, manifest)
	if run.Scanner.State != "not-started" || len(run.Problems) != 1 || !strings.Contains(run.Problems[0], "has changed") {
		t.Fatalf("same-size changed fixture reached the scanner: %+v", run)
	}
	if err := os.WriteFile(filepath.Join(root, recipe.Files[0].Path), changed[:1], 0600); err != nil {
		t.Fatal(err)
	}
	if err := prepareBenchmarkAttempt(out, filepath.Join(out, "changed-size"), root, manifest, fixtures, recipe); err == nil {
		t.Fatal("benchmark accepted a changed fixture size")
	}
}

func TestBenchmarkEligibilityRequiresCorrectnessAndMeasurements(t *testing.T) {
	for _, tc := range []struct {
		name     string
		change   func(*versionResult)
		eligible bool
		exit     int
	}{
		{name: "passed", eligible: true},
		{name: "checker failure", change: func(run *versionResult) { run.Checker.Exit = new(1); run.SemanticStatus = "fail" }},
		{name: "source incomplete", change: func(run *versionResult) { run.Sources[0].Outcome = incomplete }},
		{name: "collector unavailable", change: func(run *versionResult) { run.Benchmark.Measurement.PeakRSSBytes = nil }, exit: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := newResult(options{profile: benchmarkProfile}).Runs[1]
			run.Scanner, run.Checker = processResult{"exited", new(0)}, processResult{"exited", new(0)}
			run.SemanticStatus, run.Sources[0].Outcome = "pass", executedPassed
			m := run.Benchmark.Measurement
			m.WallNanoseconds, m.PeakRSSBytes, m.BOMBytes = new(int64(1)), new(int64(2)), new(int64(3))
			if tc.change != nil {
				tc.change(&run)
			}
			if exit := run.Benchmark.assess(run); exit != tc.exit || run.Benchmark.Eligible != tc.eligible ||
				(run.Benchmark.EligibilityReason == "") != tc.eligible {
				t.Fatalf("benchmark eligibility = %+v, exit %d", run.Benchmark, exit)
			}
		})
	}
}

func TestBenchmarkMeasuresDirectChildOutput(t *testing.T) {
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	cmd := exec.CommandContext(ctx, binary, "run")
	cmd.Env = scannerEnv("")
	cmd.Dir = t.TempDir()
	path := filepath.Join(t.TempDir(), "child-output.json")
	measurement := &benchmarkMeasurement{}
	if got := executeMeasured(cmd, ctx, path, "", measurement); !got.succeeded() {
		t.Fatalf("measurement child failed: %+v", got)
	}
	raw, err := os.ReadFile(path)
	if err != nil || measurement.BOMBytes == nil || *measurement.BOMBytes != int64(len(raw)) || len(raw) == 0 ||
		measurement.WallNanoseconds == nil || *measurement.WallNanoseconds <= 0 {
		t.Fatalf("invalid child output or measurements: %+v, %v", measurement, err)
	}
	if runtime.GOOS == "darwin" && (measurement.PeakRSSBytes == nil || *measurement.PeakRSSBytes <= 0) {
		t.Fatalf("Darwin child did not report peak RSS: %+v", measurement)
	}
}
