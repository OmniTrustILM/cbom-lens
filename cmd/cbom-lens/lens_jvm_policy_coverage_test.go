//go:build !sensor_minimal

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/scanner/jvmpolicy"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/stretchr/testify/require"
)

func TestLensJVMPolicyCoverage(t *testing.T) {
	root := t.TempDir()
	writePolicy := func(home string, contents string) string {
		t.Helper()
		file := filepath.Join(root, home, "conf", "security", "java.security")
		require.NoError(t, os.MkdirAll(filepath.Dir(file), 0o700))
		require.NoError(t, os.WriteFile(file, []byte(contents), 0o600))
		return file
	}
	writePolicy("complete", "jdk.tls.disabledAlgorithms=TLSv1")
	large := writePolicy("large", "")
	require.NoError(t, os.Truncate(large, jvmpolicy.MaxFileSize+1))

	cfg := model.Scan{
		Filesystem: model.Filesystem{Enabled: true, Paths: []string{root}, Detectors: &model.DetectorSelection{model.DetectorJVMPolicy}},
		CBOM:       model.CBOM{Version: "1.7"},
	}
	lens, err := NewLens(t.Context(), stats.New(t.Name()), cfg)
	require.NoError(t, err)
	cbom := doCoverageScan(t, t.Context(), lens)
	coverage, _ := sourceCoverageProperty(t, cbom)
	require.Len(t, coverage.Sources, 1)
	scope := coverage.Sources[0]
	require.Equal(t, stats.OutcomePartial, scope.Outcome)
	require.Equal(t, []stats.CoverageReason{stats.ReasonSizeLimit}, scope.Reasons)
	require.Equal(t, stats.CoverageCounts{
		Considered: new(uint64(2)), Inspected: new(uint64(1)), Excluded: new(uint64(1)), Failed: new(uint64(0)),
	}, scope.Counts)
	require.Contains(t, scope.Analyses, stats.AnalysisEvidence{
		Name: stats.AnalysisJVMPolicy, Requested: stats.StateYes, Enabled: stats.StateYes, Executed: stats.StateYes,
	})
}
