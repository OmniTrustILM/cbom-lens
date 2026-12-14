//go:build !sensor_minimal

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops/cdxtest"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/scanner/gitleaks"
	"github.com/OmniTrustILM/cbom-lens/internal/service"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/stretchr/testify/require"
)

func TestLensDetectorExecutionAndCertificateProvenance(t *testing.T) {
	cert, err := cdxtest.GenSelfSignedCert()
	require.NoError(t, err)
	pem, err := cert.CertPEM()
	require.NoError(t, err)
	rootA, rootB := t.TempDir(), t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(rootA, "cert.pem"), bytes.Repeat(pem, 2), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(rootB, "cert.der"), cert.Der, 0o600))

	for _, spec := range []cdx.SpecVersion{cdx.SpecVersion1_6, cdx.SpecVersion1_7} {
		t.Run(spec.String(), func(t *testing.T) {
			cfg := fmt.Sprintf(`
filesystem:
  enabled: true
  roots:
    - path: %q
      detectors: [x509, pem]
    - path: %q
cbom:
  version: %q
  source_id: synthetic-source
  extensions: []
`, rootA, rootB, spec.String())
			doc, events := scanDetectorSelection(t, cfg)
			require.Equal(t, spec, doc.SpecVersion)
			require.Subset(t, events, []service.DetectorExecution{
				{Source: "filesystem[0]", Detector: "x509", Explicit: true, Requested: true, Enabled: true, Executed: true, Findings: new(0)},
				{Source: "filesystem[0]", Detector: "pem", Explicit: true, Requested: true, Enabled: true, Executed: true, Findings: new(1)},
				{Source: "filesystem[0]", Detector: "leaks", Explicit: true, SkipReason: "disabled"},
				{Source: "filesystem[1]", Detector: "x509", Requested: true, Enabled: true, Executed: true, Findings: new(1)},
				{Source: "filesystem[1]", Detector: "pem", Requested: true, Enabled: true, SkipReason: "earlier_match"},
			})

			coverage, property := sourceCoverageProperty(t, doc)
			require.NotContains(t, property, rootA)
			require.NotContains(t, property, rootB)
			require.Len(t, coverage.Sources, 2)
			explicit, legacy := coverage.Sources[0], coverage.Sources[1]
			require.Equal(t, "source-1", explicit.ID)
			require.Equal(t, "source-2", legacy.ID)
			require.Equal(t, stats.SelectionExplicit, explicit.Selection)
			require.Equal(t, stats.SelectionLegacy, legacy.Selection)
			for _, source := range coverage.Sources {
				require.Equal(t, stats.SourceFilesystem, source.Kind)
				require.Equal(t, stats.ScopeFilesystemRoot, source.Scope)
				require.Equal(t, stats.OutcomeComplete, source.Outcome)
				require.Equal(t, stats.CoverageCounts{
					Considered: new(uint64(1)), Inspected: new(uint64(1)),
					Excluded: new(uint64(0)), Failed: new(uint64(0)),
				}, source.Counts)
			}
			require.Subset(t, explicit.Analyses, []stats.AnalysisEvidence{
				{Name: stats.AnalysisX509, Requested: stats.StateYes, Enabled: stats.StateYes, Executed: stats.StateYes, Findings: new(uint64(0))},
				{Name: stats.AnalysisPEM, Requested: stats.StateYes, Enabled: stats.StateYes, Executed: stats.StateYes, Findings: new(uint64(1))},
				{Name: stats.AnalysisLeaks, Requested: stats.StateNo, Enabled: stats.StateNo, Executed: stats.StateNo, SkipReasons: []stats.CoverageReason{stats.ReasonDisabled}},
			})
			require.Subset(t, legacy.Analyses, []stats.AnalysisEvidence{
				{Name: stats.AnalysisX509, Requested: stats.StateYes, Enabled: stats.StateYes, Executed: stats.StateYes, Findings: new(uint64(1))},
				{Name: stats.AnalysisPEM, Requested: stats.StateYes, Enabled: stats.StateYes, Executed: stats.StateNo, SkipReasons: []stats.CoverageReason{stats.ReasonEarlierMatch}},
			})

			certs := detectorCertificates(doc)
			require.Len(t, certs, 1)
			require.NotNil(t, certs[0].Evidence)
			require.NotNil(t, certs[0].Evidence.Occurrences)
			occurrences := *certs[0].Evidence.Occurrences
			require.Len(t, occurrences, 3)
			positions := make(map[string][]cdx.EvidenceOccurrence)
			for _, occurrence := range occurrences {
				var details model.ObservationContext
				require.NoError(t, json.Unmarshal([]byte(occurrence.AdditionalContext), &details))
				require.Equal(t, model.OriginFile, details.Origin.Kind)
				require.Equal(t, "synthetic-source", details.Origin.Source)
				require.NotEmpty(t, occurrence.Location)
				positions[details.Origin.Scope] = append(positions[details.Origin.Scope], cdx.EvidenceOccurrence{
					Line: occurrence.Line, Offset: occurrence.Offset,
				})
			}
			require.ElementsMatch(t, []cdx.EvidenceOccurrence{
				{Line: new(1), Offset: new(0)},
				{Line: new(1 + bytes.Count(pem, []byte{'\n'})), Offset: new(len(pem))},
			}, positions[filepath.ToSlash(rootA)])
			require.Equal(t, []cdx.EvidenceOccurrence{{Offset: new(0)}}, positions[filepath.ToSlash(rootB)])
		})
	}
}

func TestLensDetectorOverlapAndRunIsolation(t *testing.T) {
	cert, err := cdxtest.GenSelfSignedCert()
	require.NoError(t, err)
	certPEM, err := cert.CertPEM()
	require.NoError(t, err)
	keyPEM, err := cert.PrivKeyPEM()
	require.NoError(t, err)
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "bundle.pem"), append(certPEM, keyPEM...), 0o600))

	legacy := fmt.Sprintf("filesystem:\n  enabled: true\n  paths: [%q]\n", root)
	for _, tt := range []struct {
		name        string
		config      string
		wantCert    int
		wantKey     int
		wantLeakRun bool
	}{
		{"legacy", legacy, 1, 1, false},
		{"both", legacy + "  detectors: [pem, leaks]\n", 1, 1, true},
		{"leaks only", legacy + "  detectors: [leaks]\n", 0, 1, true},
		{"explicit empty", legacy + "  detectors: []\n", 0, 0, false},
		{"legacy again", legacy, 1, 1, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			doc, events := scanDetectorSelection(t, tt.config)
			require.Len(t, detectorCertificates(doc), tt.wantCert)
			keys := detectorPrivateKeys(doc)
			require.Len(t, keys, tt.wantKey)
			if tt.name == "both" {
				requirePrivateKeyDetectors(t, keys[0], []string{"pem", "gitleaks"})
			}
			var leaks []service.DetectorExecution
			for _, event := range events {
				if event.Detector == "leaks" {
					leaks = append(leaks, event)
				}
			}
			require.Len(t, leaks, 1)
			require.Equal(t, tt.wantLeakRun, leaks[0].Executed)
			if tt.wantLeakRun {
				require.NotNil(t, leaks[0].Findings)
				require.Positive(t, *leaks[0].Findings)
			}
		})
	}
}

func TestLensLogsDetectorSelectionForEmptySource(t *testing.T) {
	root := t.TempDir()
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	cfg := fmt.Sprintf("filesystem:\n  enabled: true\n  paths: [%q]\n  detectors: [pem]\n", root)
	_, events := scanDetectorSelection(t, cfg)
	require.Empty(t, events)
	require.Contains(t, logs.String(), `"msg":"detector selection"`)
	require.Contains(t, logs.String(), `"scan_source":"filesystem[0]"`)
	require.Contains(t, logs.String(), `"detectors":["pem"]`)
	require.NotContains(t, logs.String(), root)
	require.NotContains(t, logs.String(), `"msg":"detector execution"`)
}

func TestLensDoesNotInitializeDisabledDetector(t *testing.T) {
	root := t.TempDir()
	factoryErr := errors.New("synthetic detector initialization failure")
	newLeaks := func() (*gitleaks.Scanner, error) { return nil, factoryErr }
	for _, tt := range []struct {
		name, selection string
		wantErr         bool
	}{
		{"legacy", "", true},
		{"disable", "  detectors: [pem]\n", false},
		{"empty", "  detectors: []\n", false},
		{"enable", "  detectors: [leaks]\n", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			input := fmt.Sprintf("filesystem:\n  enabled: true\n  paths: [%q]\n%s", root, tt.selection)
			cfg, err := model.LoadScanConfig(strings.NewReader(input))
			require.NoError(t, err)
			_, err = newLens(t.Context(), stats.New(t.Name()), cfg, newLeaks)
			if tt.wantErr {
				require.ErrorIs(t, err, factoryErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestLensTLSEntryDetectorWithEmptyByteSelection(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, "scan"), 0o700))
	const config = "openssl_conf=init\n[init]\nssl_conf=profiles\n[profiles]\nsite=selected\n[selected]\nMinProtocol=TLSv1.2\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "scan", "tls.cnf"), []byte(config), 0o600))
	t.Run("opt in", func(t *testing.T) {
		output := scanTLSConfigYAML(t, dir, "1.7", "  detectors: []\n  tls_config: true\n", true)
		require.Contains(t, string(output), tlsConfigPrefix+"evidence")
	})
	t.Run("default", func(t *testing.T) {
		output := scanTLSConfigYAML(t, dir, "1.7", "  detectors: []\n", true)
		require.NotContains(t, string(output), tlsConfigPrefix+"evidence")
	})
}

func scanDetectorSelection(t *testing.T, input string) (cdx.BOM, []service.DetectorExecution) {
	t.Helper()
	cfg, err := model.LoadScanConfig(strings.NewReader(input))
	require.NoError(t, err)
	lens, err := NewLens(t.Context(), stats.New(t.Name()), cfg)
	require.NoError(t, err)
	var mu sync.Mutex
	var events []service.DetectorExecution
	lens = lens.WithDetectorObserver(func(event service.DetectorExecution) {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, event)
	})
	var output bytes.Buffer
	require.NoError(t, lens.Do(t.Context(), &output))
	var doc cdx.BOM
	require.NoError(t, json.Unmarshal(output.Bytes(), &doc))
	return doc, events
}

func detectorCertificates(doc cdx.BOM) []cdx.Component {
	var certificates []cdx.Component
	if doc.Components == nil {
		return certificates
	}
	for _, component := range *doc.Components {
		if cp := component.CryptoProperties; cp != nil && cp.CertificateProperties != nil {
			certificates = append(certificates, component)
		}
	}
	return certificates
}

func detectorPrivateKeys(doc cdx.BOM) []cdx.Component {
	var keys []cdx.Component
	if doc.Components == nil {
		return keys
	}
	for _, component := range *doc.Components {
		if cp := component.CryptoProperties; cp != nil && cp.RelatedCryptoMaterialProperties != nil &&
			cp.RelatedCryptoMaterialProperties.Type == cdx.RelatedCryptoMaterialTypePrivateKey {
			keys = append(keys, component)
		}
	}
	return keys
}

func requirePrivateKeyDetectors(t *testing.T, key cdx.Component, want []string) {
	t.Helper()
	require.NotNil(t, key.Evidence)
	require.NotNil(t, key.Evidence.Occurrences)
	var origins []string
	for _, occurrence := range *key.Evidence.Occurrences {
		var details model.ObservationContext
		require.NoError(t, json.Unmarshal([]byte(occurrence.AdditionalContext), &details))
		origins = append(origins, details.Detector)
	}
	require.ElementsMatch(t, want, origins)
}
