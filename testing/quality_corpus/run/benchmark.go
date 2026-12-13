package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
)

const (
	benchmarkProfile  = "benchmark"
	benchmarkRecipe   = "benchmark/workload.json"
	benchmarkMeasured = 3
)

type benchmarkFile struct {
	fixture
	Bytes int64 `json:"bytes"`
}

type benchmarkWorkload struct {
	Version                   int             `json:"version"`
	FileCount                 int             `json:"fileCount"`
	TotalBytes                int64           `json:"totalBytes"`
	TruthSHA256               string          `json:"truthSha256"`
	CertificateEvidenceSHA256 string          `json:"certificateEvidenceSha256"`
	Files                     []benchmarkFile `json:"files"`
}

type benchmarkRun struct {
	Host               string             `json:"host,omitempty"`
	OS                 string             `json:"os"`
	Architecture       string             `json:"architecture"`
	LogicalCPUs        int                `json:"logicalCpus"`
	CacheConvention    string             `json:"cacheConvention"`
	WarmupsPerVersion  int                `json:"warmupsPerVersion"`
	MeasuredPerVersion int                `json:"measuredPerVersion"`
	Recipe             *fixture           `json:"recipe,omitempty"`
	Workload           *benchmarkWorkload `json:"workload,omitempty"`
}

type benchmarkSample struct {
	Kind              string                `json:"kind"`
	Iteration         int                   `json:"iteration"`
	Directory         string                `json:"directory"`
	BOMFile           string                `json:"bomFile"`
	Measurement       *benchmarkMeasurement `json:"measurement,omitempty"`
	Eligible          bool                  `json:"eligible"`
	EligibilityReason string                `json:"eligibilityReason,omitempty"`
}

type benchmarkMeasurement struct {
	Status          string `json:"status"`
	WallNanoseconds *int64 `json:"wallNanoseconds,omitempty"`
	PeakRSSBytes    *int64 `json:"peakRssBytes,omitempty"`
	BOMBytes        *int64 `json:"bomBytes,omitempty"`
	Reason          string `json:"reason,omitempty"`
}

func initializeBenchmark(r *runResult) {
	host, _ := os.Hostname()
	r.Benchmark = &benchmarkRun{
		Host: host, OS: runtime.GOOS, Architecture: runtime.GOARCH, LogicalCPUs: runtime.NumCPU(),
		CacheConvention:    "retain filesystem caches and read fixture bytes for verification before every scan",
		WarmupsPerVersion:  1,
		MeasuredPerVersion: benchmarkMeasured,
	}
	base := r.Runs
	r.Runs = make([]versionResult, 0, len(base)*(1+benchmarkMeasured))
	for _, version := range base {
		for iteration := 0; iteration <= benchmarkMeasured; iteration++ {
			attempt := version
			attempt.Sources = slices.Clone(version.Sources)
			sample := &benchmarkSample{Kind: "warmup", Directory: version.Version + "-warmup", BOMFile: version.Version + ".cbom.json"}
			if iteration > 0 {
				sample.Kind, sample.Iteration = "measured", iteration
				sample.Directory = version.Version + "-measured-" + strconv.Itoa(iteration)
				sample.Measurement = &benchmarkMeasurement{Status: incomplete}
			}
			attempt.Benchmark = sample
			r.Runs = append(r.Runs, attempt)
		}
	}
}

func loadBenchmarkWorkload(path string, fixtures fixtureSet) (benchmarkWorkload, []byte, error) {
	var recipe benchmarkWorkload
	raw, err := os.ReadFile(path)
	if err != nil {
		return recipe, nil, fmt.Errorf("read benchmark workload recipe: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&recipe) != nil || decoder.Decode(new(any)) != io.EOF || recipe.Version != 1 ||
		recipe.FileCount != len(fixtures.checksums) || recipe.FileCount != len(recipe.Files) || recipe.FileCount == 0 {
		return recipe, nil, fmt.Errorf("invalid benchmark workload recipe or file count")
	}
	if recipe.TruthSHA256 != fixtures.manifestHash || fixtures.certificateEvidence == nil ||
		recipe.CertificateEvidenceSHA256 != fixtures.certificateEvidence.SHA256 {
		return recipe, nil, fmt.Errorf("benchmark truth or certificate evidence differs from the pinned recipe")
	}
	pending := make(map[string]string, len(fixtures.checksums))
	for _, file := range fixtures.checksums {
		pending[file.Path] = file.SHA256
	}
	var total int64
	for _, file := range recipe.Files {
		wanted, ok := pending[file.Path]
		if !ok || wanted != file.SHA256 || file.Bytes <= 0 || file.Bytes > recipe.TotalBytes-total {
			return recipe, nil, fmt.Errorf("benchmark fixture %q disagrees with the pinned workload", file.Path)
		}
		delete(pending, file.Path)
		total += file.Bytes
	}
	if total != recipe.TotalBytes {
		return recipe, nil, fmt.Errorf("benchmark fixture sizes do not sum to the pinned byte total")
	}
	return recipe, raw, nil
}

func (s *benchmarkSample) hasOutput() bool {
	return s != nil && s.Measurement != nil && s.Measurement.BOMBytes != nil && *s.Measurement.BOMBytes != 0
}

func runBenchmark(repo, out string, r *runResult, opts options, selected profile, fixtures fixtureSet, manifest string) error {
	recipe, raw, err := loadBenchmarkWorkload(filepath.Join(filepath.Dir(manifest), benchmarkRecipe), fixtures)
	if err != nil {
		return err
	}
	const savedRecipe = "benchmark-workload.json"
	if err := os.WriteFile(filepath.Join(out, savedRecipe), raw, 0600); err != nil {
		return fmt.Errorf("save benchmark workload recipe: %w", err)
	}
	r.Benchmark.Recipe = &fixture{Path: savedRecipe, SHA256: digest(raw)}
	r.Benchmark.Workload = &recipe
	return buildAndScanVersions(repo, out, r, opts, manifest, func(result *versionResult, run scanRun) {
		result.Truth, result.TruthSHA256 = manifest, fixtures.manifestHash
		result.Sources[0].Scope = r.FilesystemRoot
		dir := filepath.Join(out, result.Benchmark.Directory)
		if err := prepareBenchmarkAttempt(out, dir, r.FilesystemRoot, manifest, fixtures, recipe); err != nil {
			result.Problems = append(result.Problems, err.Error())
			return
		}
		run.out = dir
		run.filesystemVersion(result, selected, fixtures, r.FilesystemRoot, manifest)
	})
}

func prepareBenchmarkAttempt(out, dir, root, manifest string, fixtures fixtureSet, recipe benchmarkWorkload) error {
	if err := os.Mkdir(dir, 0700); err != nil {
		return fmt.Errorf("create benchmark attempt directory: %w", err)
	}
	for _, file := range recipe.Files {
		info, err := os.Lstat(filepath.Join(root, filepath.FromSlash(file.Path)))
		if err != nil || !info.Mode().IsRegular() || info.Size() != file.Bytes {
			return fmt.Errorf("benchmark fixture %q size or type disagrees with the pinned workload", file.Path)
		}
	}
	// runVersion verifies every physical file's checksum and the exact file set.
	rawTruth, err := os.ReadFile(manifest)
	if err != nil || digest(rawTruth) != recipe.TruthSHA256 {
		return fmt.Errorf("benchmark truth changed before the scan")
	}
	evidence := fixtures.certificateEvidence.Path
	rawEvidence, err := os.ReadFile(filepath.Join(out, evidence))
	if err != nil || digest(rawEvidence) != recipe.CertificateEvidenceSHA256 {
		return fmt.Errorf("benchmark certificate evidence changed before the scan")
	}
	if err := os.WriteFile(filepath.Join(dir, evidence), rawEvidence, 0600); err != nil {
		return fmt.Errorf("save benchmark certificate evidence: %w", err)
	}
	return nil
}

func (s *benchmarkSample) assess(result versionResult) int {
	if s.Measurement == nil {
		s.EligibilityReason = "warm-up is excluded from comparisons"
		return 0
	}
	var exit int
	m := s.Measurement
	if m.WallNanoseconds == nil || m.PeakRSSBytes == nil || m.BOMBytes == nil {
		exit = 2
		if m.Reason == "" {
			m.Reason = "scanner process time, peak RSS or output size could not be collected"
		}
	} else {
		m.Status = "complete"
	}
	switch {
	case !result.Scanner.succeeded() && len(result.Problems) != 0:
		s.EligibilityReason = result.Problems[0]
	case !result.Scanner.succeeded():
		s.EligibilityReason = "scanner did not exit successfully"
	case !result.Checker.succeeded() || result.SemanticStatus != "pass":
		s.EligibilityReason = "strict CBOM checker did not pass"
	case len(result.Sources) == 0 || !result.Sources[0].Required || result.Sources[0].Outcome != executedPassed:
		s.EligibilityReason = "required filesystem source did not pass"
	case exit != 0:
		s.EligibilityReason = m.Reason
	default:
		s.Eligible = true
	}
	return exit
}
