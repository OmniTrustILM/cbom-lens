//go:build !sensor_minimal

package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops/cdxtest"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/service"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/stretchr/testify/require"
)

const scanCoverageProperty = "cbom-lens:scan:coverage:v1"

func TestLensFilesystemCoverage(t *testing.T) {
	cert, err := cdxtest.GenSelfSignedCert()
	require.NoError(t, err)
	empty, mixed, disabled, archives := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
	missing := filepath.Join(t.TempDir(), "missing-private-root")
	require.NoError(t, os.WriteFile(filepath.Join(mixed, "cert.der"), cert.Der, 0o600))
	huge := filepath.Join(mixed, "huge")
	require.NoError(t, os.WriteFile(huge, nil, 0o600))
	require.NoError(t, os.Truncate(huge, model.MaxScanFileSize+1))
	require.NoError(t, os.WriteFile(filepath.Join(disabled, "cert.der"), cert.Der, 0o600))

	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	for _, member := range []struct {
		name string
		data []byte
	}{
		{"cert.RSA", cert.Der},
		{"oversized.RSA", make([]byte, model.MaxScanFileSize+1)},
		{"filtered.txt", cert.Der},
	} {
		writer, err := zw.Create(member.name)
		require.NoError(t, err)
		_, err = writer.Write(member.data)
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	require.NoError(t, os.WriteFile(filepath.Join(archives, "signed.jar"), archive.Bytes(), 0o600))

	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			cfg := model.Scan{
				Filesystem: model.Filesystem{Enabled: true, Detectors: &model.DetectorSelection{model.DetectorX509}, Roots: []model.FilesystemRoot{
					{Path: empty}, {Path: missing}, {Path: mixed}, {Path: disabled, Detectors: &model.DetectorSelection{}}, {Path: archives},
				}},
				CBOM: model.CBOM{Version: version, Extensions: []string{}},
			}
			lens, err := NewLens(t.Context(), stats.New(t.Name()), cfg)
			require.NoError(t, err)
			doc := doCoverageScan(t, t.Context(), lens)
			require.Equal(t, version, doc.SpecVersion.String())
			require.Len(t, detectorCertificates(doc), 1)
			report, property := sourceCoverageProperty(t, doc)
			for _, path := range []string{empty, missing, mixed, disabled, archives} {
				require.NotContains(t, property, path)
			}
			require.False(t, report.Truncated)
			require.Len(t, report.Sources, 5)
			complete, unavailable, partial, excluded, archive := report.Sources[0], report.Sources[1], report.Sources[2], report.Sources[3], report.Sources[4]

			zero, one, two, three := new(uint64(0)), new(uint64(1)), new(uint64(2)), new(uint64(3))
			require.Equal(t, stats.OutcomeComplete, complete.Outcome)
			require.Equal(t, stats.CoverageCounts{Considered: zero, Inspected: zero, Excluded: zero, Failed: zero}, complete.Counts)
			require.Equal(t, stats.AnalysisEvidence{
				Name: stats.AnalysisX509, Requested: stats.StateYes, Enabled: stats.StateYes, Executed: stats.StateNo,
			}, complete.Analyses[0])

			require.Equal(t, stats.OutcomeFailed, unavailable.Outcome)
			require.Equal(t, []stats.CoverageReason{stats.ReasonRootUnreadable, stats.ReasonUnavailable}, unavailable.Reasons)
			require.Equal(t, stats.CoverageCounts{Inspected: zero, Excluded: zero}, unavailable.Counts)

			require.Equal(t, stats.OutcomePartial, partial.Outcome)
			require.Equal(t, []stats.CoverageReason{stats.ReasonSizeLimit}, partial.Reasons)
			require.Equal(t, stats.CoverageCounts{Considered: two, Inspected: one, Excluded: one, Failed: zero}, partial.Counts)
			require.Equal(t, stats.AnalysisEvidence{
				Name: stats.AnalysisX509, Requested: stats.StateYes, Enabled: stats.StateYes, Executed: stats.StateMixed,
				Findings: one, SkipReasons: []stats.CoverageReason{stats.ReasonUnavailable},
			}, partial.Analyses[0])

			require.Equal(t, stats.OutcomeExcluded, excluded.Outcome)
			require.Equal(t, []stats.CoverageReason{stats.ReasonDisabled}, excluded.Reasons)
			require.Equal(t, stats.CoverageCounts{Considered: one, Inspected: zero, Excluded: one, Failed: zero}, excluded.Counts)

			require.Equal(t, stats.OutcomePartial, archive.Outcome)
			require.Equal(t, []stats.CoverageReason{stats.ReasonSizeLimit}, archive.Reasons)
			require.Equal(t, stats.CoverageCounts{Considered: three, Inspected: two, Excluded: one, Failed: zero}, archive.Counts)
		})
	}
}

func TestTrackFilesystemRootErrors(t *testing.T) {
	for _, path := range []string{".", "unreadable-child"} {
		t.Run(path, func(t *testing.T) {
			entry := filesystemCoverageEntry{path: path}
			entries := func(yield func(model.Entry, error) bool) {
				yield(entry, fs.ErrPermission)
			}
			coverage := newSourceCoverage(stats.SourceFilesystem, stats.ScopeFilesystemRoot, service.DetectorPolicy{}, false)
			for observedEntry, err := range trackFilesystemRootErrors(entries, coverage) {
				require.Equal(t, entry, observedEntry)
				require.ErrorIs(t, err, fs.ErrPermission)
				coverage.recordError(err)
			}
			source := coverage.finish(t.Context())
			require.Equal(t, stats.OutcomeFailed, source.Outcome)
			require.Equal(t, stats.CoverageCounts{Inspected: new(uint64(0)), Excluded: new(uint64(0))}, source.Counts)
			expected := []stats.CoverageReason{stats.ReasonPermissionDenied}
			if path == "." {
				expected = append(expected, stats.ReasonRootUnreadable)
			}
			require.Equal(t, expected, source.Reasons)
		})
	}
}

type filesystemCoverageEntry struct {
	model.Entry
	path string
}

func (e filesystemCoverageEntry) FilesystemSource() (*os.Root, string) {
	return nil, e.path
}

func TestLensFilesystemCoverageWithOnlySymlink(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(t.TempDir(), "outside-root")
	require.NoError(t, os.WriteFile(target, nil, 0o600))
	err := os.Symlink(target, filepath.Join(root, "link"))
	if err != nil && runtime.GOOS == "windows" {
		t.Skipf("symbolic links unavailable: %v", err)
	}
	require.NoError(t, err)

	lens, err := NewLens(t.Context(), stats.New(t.Name()), model.Scan{
		Filesystem: model.Filesystem{Enabled: true, Paths: []string{root}},
		CBOM:       model.CBOM{Version: "1.7"},
	})
	require.NoError(t, err)
	doc := doCoverageScan(t, t.Context(), lens)
	report, _ := sourceCoverageProperty(t, doc)
	require.Len(t, report.Sources, 1)
	source := report.Sources[0]
	zero := new(uint64(0))
	require.Equal(t, stats.OutcomeComplete, source.Outcome)
	require.Equal(t, stats.CoverageCounts{Considered: zero, Inspected: zero, Excluded: zero, Failed: zero}, source.Counts)
	require.Contains(t, *doc.Metadata.Properties, cdx.Property{Name: t.Name() + "_files_total", Value: "1"})
	require.Contains(t, *doc.Metadata.Properties, cdx.Property{Name: t.Name() + "_files_excluded", Value: "1"})
}

func TestLensFilesystemCoverageUnknownAnalysisResults(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "first"), []byte("readable"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(root, "second"), []byte("denied"), 0o600))
	cfg := model.Scan{
		Filesystem: model.Filesystem{Enabled: true, Paths: []string{root}, Detectors: &model.DetectorSelection{model.DetectorX509, model.DetectorLeaks}},
		CBOM:       model.CBOM{Version: "1.7"},
	}
	lens, err := NewLens(t.Context(), stats.New(t.Name()), cfg)
	require.NoError(t, err)
	lens.detectors = []service.Detector{coverageTestDetector{model.DetectorX509}}

	doc := doCoverageScan(t, t.Context(), lens)
	report, property := sourceCoverageProperty(t, doc)
	require.NotContains(t, property, root)
	require.Len(t, report.Sources, 1)
	source := report.Sources[0]
	require.Equal(t, stats.OutcomePartial, source.Outcome)
	require.Equal(t, []stats.CoverageReason{stats.ReasonCapabilityUnavailable, stats.ReasonPermissionDenied}, source.Reasons)
	require.Equal(t, stats.CoverageCounts{
		Considered: new(uint64(2)), Inspected: new(uint64(1)), Excluded: new(uint64(0)), Failed: new(uint64(2)),
	}, source.Counts)
	require.Subset(t, source.Analyses, []stats.AnalysisEvidence{
		{Name: stats.AnalysisX509, Requested: stats.StateYes, Enabled: stats.StateYes, Executed: stats.StateYes},
		{Name: stats.AnalysisLeaks, Requested: stats.StateYes, Enabled: stats.StateYes, Executed: stats.StateNo, SkipReasons: []stats.CoverageReason{stats.ReasonCapabilityUnavailable}},
	})

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	cancelled, _ := sourceCoverageProperty(t, doCoverageScan(t, ctx, lens))
	require.Len(t, cancelled.Sources, 1)
	require.Equal(t, stats.OutcomeFailed, cancelled.Sources[0].Outcome)
	require.Equal(t, []stats.CoverageReason{stats.ReasonCancelled}, cancelled.Sources[0].Reasons)
	require.Equal(t, stats.CoverageCounts{}, cancelled.Sources[0].Counts)
	require.Equal(t, stats.StateUnknown, cancelled.Sources[0].Analyses[0].Executed)
}

func TestLensLegacyDetectorFailureKeepsUnknownFindings(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "first"), []byte("readable"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(root, "second"), []byte("denied"), 0o600))
	counter := stats.New(t.Name())
	lens, err := NewLens(t.Context(), counter, model.Scan{
		Filesystem: model.Filesystem{Enabled: true, Paths: []string{root}},
		CBOM:       model.CBOM{Version: "1.7"},
	})
	require.NoError(t, err)
	lens.detectors = []service.Detector{
		coverageTestDetector{model.DetectorX509}, coverageTestDetector{model.DetectorPEM}, coverageTestDetector{model.DetectorLeaks},
	}
	doc := doCoverageScan(t, t.Context(), lens)
	require.Empty(t, detectorCertificates(doc))
	report, property := sourceCoverageProperty(t, doc)
	require.NotContains(t, property, root)
	require.Len(t, report.Sources, 1)
	source := report.Sources[0]
	require.Equal(t, stats.SelectionLegacy, source.Selection)
	require.Equal(t, stats.OutcomePartial, source.Outcome)
	require.Equal(t, []stats.CoverageReason{stats.ReasonPermissionDenied}, source.Reasons)
	require.Equal(t, stats.CoverageCounts{
		Considered: new(uint64(2)), Inspected: new(uint64(2)), Excluded: new(uint64(0)), Failed: new(uint64(1)),
	}, source.Counts)
	require.Equal(t, stats.AnalysisEvidence{
		Name: stats.AnalysisX509, Requested: stats.StateYes, Enabled: stats.StateYes, Executed: stats.StateYes,
	}, source.Analyses[0])
	require.Equal(t, stats.AnalysisEvidence{
		Name: stats.AnalysisPEM, Requested: stats.StateYes, Enabled: stats.StateYes, Executed: stats.StateYes, Findings: new(uint64(0)),
	}, source.Analyses[1])
	require.Contains(t, *doc.Metadata.Properties, cdx.Property{Name: t.Name() + "_files_total", Value: "2"})
	require.Contains(t, *doc.Metadata.Properties, cdx.Property{Name: t.Name() + "_files_errors", Value: "0"})
}

func TestLensTLSConfigCoverageReportsInspectionFailures(t *testing.T) {
	oversized, incomplete, unrecognized := t.TempDir(), t.TempDir(), t.TempDir()
	longRecognized, longUnresolved := t.TempDir(), t.TempDir()
	entry := filepath.Join(oversized, "tls.cnf")
	require.NoError(t, os.WriteFile(entry, nil, 0o600))
	require.NoError(t, os.Truncate(entry, 1<<20))
	const config = "openssl_conf=init\n[init]\nssl_conf=profiles\n[profiles]\nsite=selected\n[selected]\n.include missing.part\nMinProtocol=TLSv1.2\n"
	require.NoError(t, os.WriteFile(filepath.Join(incomplete, "tls.cnf"), []byte(config), 0o600))
	const unresolvedSelector = "openssl_conf=init\n.include missing.part\n"
	require.NoError(t, os.WriteFile(filepath.Join(unrecognized, "tls.cnf"), []byte(unresolvedSelector), 0o600))
	// Fill the diagnostic buffer before the overlong line is reached.
	lateLimit := append(bytes.Repeat([]byte("invalid\n"), 64), bytes.Repeat([]byte{'x'}, 32<<10)...)
	require.NoError(t, os.WriteFile(filepath.Join(longRecognized, "tls.cnf"), append([]byte(config), lateLimit...), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(longUnresolved, "tls.cnf"), append([]byte("openssl_conf=init\n"), lateLimit...), 0o600))

	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			counter := stats.New(t.Name())
			lens, err := NewLens(t.Context(), counter, model.Scan{
				Filesystem: model.Filesystem{Enabled: true, TLSConfig: true, Paths: []string{oversized, incomplete, unrecognized, longRecognized, longUnresolved}, Detectors: &model.DetectorSelection{}},
				CBOM:       model.CBOM{Version: version, Extensions: []string{}},
			})
			require.NoError(t, err)
			doc := doCoverageScan(t, t.Context(), lens)
			report, _ := sourceCoverageProperty(t, doc)
			require.Len(t, report.Sources, 5)

			limited, partial, unresolved := report.Sources[0], report.Sources[1], report.Sources[2]
			zero, one := new(uint64(0)), new(uint64(1))
			require.Equal(t, stats.OutcomeExcluded, limited.Outcome)
			require.Equal(t, []stats.CoverageReason{stats.ReasonSizeLimit}, limited.Reasons)
			require.Equal(t, stats.CoverageCounts{Considered: one, Inspected: zero, Excluded: one, Failed: zero}, limited.Counts)
			require.Contains(t, limited.Analyses, stats.AnalysisEvidence{
				Name: stats.AnalysisTLSConfig, Requested: stats.StateYes, Enabled: stats.StateYes, Executed: stats.StateYes,
			})

			require.Equal(t, stats.OutcomePartial, partial.Outcome)
			require.Equal(t, []stats.CoverageReason{stats.ReasonReadError}, partial.Reasons)
			require.Equal(t, stats.CoverageCounts{Considered: one, Inspected: one, Excluded: zero, Failed: one}, partial.Counts)
			require.Contains(t, partial.Analyses, stats.AnalysisEvidence{
				Name: stats.AnalysisTLSConfig, Requested: stats.StateYes, Enabled: stats.StateYes, Executed: stats.StateYes, Findings: one,
			})

			require.Equal(t, stats.OutcomeFailed, unresolved.Outcome)
			require.Equal(t, []stats.CoverageReason{stats.ReasonReadError}, unresolved.Reasons)
			require.Equal(t, stats.CoverageCounts{Considered: one, Inspected: zero, Excluded: zero, Failed: one}, unresolved.Counts)
			require.Contains(t, unresolved.Analyses, stats.AnalysisEvidence{
				Name: stats.AnalysisTLSConfig, Requested: stats.StateYes, Enabled: stats.StateYes, Executed: stats.StateYes,
			})

			sizeLimited, unresolvedLimit := report.Sources[3], report.Sources[4]
			require.Equal(t, stats.OutcomePartial, sizeLimited.Outcome)
			require.Equal(t, []stats.CoverageReason{stats.ReasonSizeLimit}, sizeLimited.Reasons)
			require.Equal(t, stats.CoverageCounts{Considered: one, Inspected: one, Excluded: one, Failed: zero}, sizeLimited.Counts)
			require.Contains(t, sizeLimited.Analyses, stats.AnalysisEvidence{
				Name: stats.AnalysisTLSConfig, Requested: stats.StateYes, Enabled: stats.StateYes, Executed: stats.StateYes, Findings: one,
			})

			require.Equal(t, stats.OutcomeExcluded, unresolvedLimit.Outcome)
			require.Equal(t, []stats.CoverageReason{stats.ReasonSizeLimit}, unresolvedLimit.Reasons)
			require.Equal(t, stats.CoverageCounts{Considered: one, Inspected: zero, Excluded: one, Failed: zero}, unresolvedLimit.Counts)
			require.Contains(t, unresolvedLimit.Analyses, stats.AnalysisEvidence{
				Name: stats.AnalysisTLSConfig, Requested: stats.StateYes, Enabled: stats.StateYes, Executed: stats.StateYes,
			})
			require.NotNil(t, doc.Components)
			require.NotEmpty(t, *doc.Components)
			require.Contains(t, *doc.Metadata.Properties, cdx.Property{Name: t.Name() + "_files_total", Value: "5"})
			require.Contains(t, *doc.Metadata.Properties, cdx.Property{Name: t.Name() + "_files_errors", Value: "0"})
			require.Contains(t, *doc.Metadata.Properties, cdx.Property{Name: t.Name() + "_files_excluded", Value: "0"})
		})
	}
}

type coverageTestDetector struct{ name model.DetectorName }

func (d coverageTestDetector) Name() model.DetectorName { return d.name }

func (d coverageTestDetector) Detect(_ context.Context, data []byte, input string) ([]model.Detection, error) {
	if d.name == model.DetectorX509 && string(data) == "denied" {
		return nil, fmt.Errorf("test detector: %s: %w", input, fs.ErrPermission)
	}
	return nil, model.ErrNoMatch
}

func doCoverageScan(t *testing.T, ctx context.Context, lens Lens) cdx.BOM {
	t.Helper()
	var output bytes.Buffer
	require.NoError(t, lens.Do(ctx, &output))
	var doc cdx.BOM
	require.NoError(t, json.Unmarshal(output.Bytes(), &doc))
	return doc
}

func sourceCoverageProperty(t *testing.T, doc cdx.BOM) (stats.CoverageReport, string) {
	t.Helper()
	require.NotNil(t, doc.Metadata)
	require.NotNil(t, doc.Metadata.Properties)
	for _, property := range *doc.Metadata.Properties {
		if property.Name == scanCoverageProperty {
			var report stats.CoverageReport
			require.NoError(t, json.Unmarshal([]byte(property.Value), &report))
			return report, property.Value
		}
	}
	t.Fatal("CBOM has no scan coverage property")
	return stats.CoverageReport{}, ""
}
