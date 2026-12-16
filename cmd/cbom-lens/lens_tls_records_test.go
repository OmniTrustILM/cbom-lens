//go:build !sensor_minimal

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

type importedTLSRecord struct {
	Outcome           string `json:"outcome"`
	Cipher            string `json:"cipher"`
	Group             string `json:"group"`
	ServerCertificate string `json:"serverCertificate"`
	ClientCertificate string `json:"clientCertificate"`
}

func TestLensTLSRecords(t *testing.T) {
	fixtureRoot := filepath.Join("..", "..", "internal", "tlsrecords", "testdata")
	paired, err := os.ReadFile(filepath.Join(fixtureRoot, "paired.jsonl"))
	require.NoError(t, err)
	joined, err := os.ReadFile(filepath.Join(fixtureRoot, "joined.jsonl"))
	require.NoError(t, err)
	const partial = `{"version":1,"kind":"paired","source":"edge","scope":"capture-01","clientFacing":{"listener":"tcp://192.0.2.30:443","id":"partial","outcome":"unknown","group":"x25519"}}`
	input := string(paired) + "{CANARY-malformed\n" + string(joined) + partial + "\n" + strings.Repeat("x", 33<<10)
	const filename = "CANARY-private-export.jsonl"
	const front = "tcp://192.0.2.10:24443"
	const back = "tcp://192.0.2.20:25443"
	const partialFront = "tcp://192.0.2.30:443"
	want := map[string]map[importedTLSRecord]model.ConnectionSide{
		front: {
			{Outcome: "success", Cipher: "TLS_AES_128_GCM_SHA256", Group: "X25519MLKEM768", ServerCertificate: "alias-edge-server", ClientCertificate: "alias-edge-client"}: model.ConnectionClientFacing,
			{Outcome: "failed", Cipher: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", ClientCertificate: "alias-client"}:                                                       model.ConnectionClientFacing,
		},
		back: {
			{Outcome: "success", Cipher: "TLS_AES_256_GCM_SHA384", Group: "x25519", ServerCertificate: "alias-back-server", ClientCertificate: "alias-back-client"}: model.ConnectionServerFacing,
			{Outcome: "resumed", Cipher: "TLS_AES_128_GCM_SHA256", ServerCertificate: "alias-session"}:                                                              model.ConnectionServerFacing,
		},
		partialFront: {{Outcome: "unknown", Group: "x25519"}: model.ConnectionClientFacing},
	}
	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			root := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(root, filename), []byte(input), 0o600))
			configPath := filepath.Join(root, "config.yaml")
			config := fmt.Sprintf("tls_records: {path: %s}\ncbom: {version: %q}\n", filename, version)
			require.NoError(t, os.WriteFile(configPath, []byte(config), 0o600))
			cfg, err := model.LoadScanConfigFromPath(configPath)
			require.NoError(t, err)
			logs := captureTLSRecordsLogs(t)
			lens, err := NewLens(t.Context(), stats.New(t.Name()), cfg)
			require.NoError(t, err)
			require.Empty(t, lens.detectors)
			require.Empty(t, lens.ips)
			require.Empty(t, lens.targets)
			var output bytes.Buffer
			require.NoError(t, lens.Do(t.Context(), &output))
			var document cdx.BOM
			require.NoError(t, json.Unmarshal(output.Bytes(), &document))
			require.Equal(t, version, document.SpecVersion.String())
			require.Nil(t, document.Metadata.Component)
			coverage, _ := sourceCoverageProperty(t, document)
			require.Len(t, coverage.Sources, 1)
			source := coverage.Sources[0]
			require.Equal(t, stats.SourceObservation, source.Kind)
			require.Equal(t, stats.ScopeObservationWindow, source.Scope)
			require.Equal(t, "observation_records", source.Unit)
			require.Equal(t, stats.OutcomePartial, source.Outcome)
			require.Equal(t, stats.CoverageCounts{Inspected: new(uint64(7)), Excluded: new(uint64(0))}, source.Counts)
			require.ElementsMatch(t, []stats.CoverageReason{stats.ReasonReadError, stats.ReasonUnknown, stats.ReasonSizeLimit}, source.Reasons)
			require.Nil(t, source.Observation)
			require.Empty(t, *document.Dependencies)
			require.Len(t, *document.Components, 5)
			require.Len(t, *document.Services, 3)
			services := make(map[string][]string)
			for _, service := range *document.Services {
				services[service.BOMRef] = *service.Endpoints
			}
			got := make(map[string]map[importedTLSRecord]model.ConnectionSide)
			for _, component := range *document.Components {
				require.Len(t, *component.Evidence.Occurrences, 1)
				occurrence := (*component.Evidence.Occurrences)[0]
				var evidence struct {
					model.ObservationContext
					ServiceRef string `json:"serviceRef"`
				}
				require.NoError(t, json.Unmarshal([]byte(occurrence.AdditionalContext), &evidence))
				require.Equal(t, "edge", evidence.Origin.Source)
				require.Equal(t, "capture-01", evidence.Origin.Scope)
				require.Equal(t, occurrence.Location, evidence.Target.Endpoint)
				require.Equal(t, []string{occurrence.Location}, services[evidence.ServiceRef])
				require.Nil(t, component.Hashes)
				protocol := component.CryptoProperties.ProtocolProperties
				require.Nil(t, protocol.CryptoRefArray)
				require.Nil(t, protocol.RelatedCryptographicAssets)
				require.Len(t, *component.Properties, 1)
				property := (*component.Properties)[0]
				require.Equal(t, "cbom-lens:tls-connection:record", property.Name)
				var record importedTLSRecord
				require.NoError(t, json.Unmarshal([]byte(property.Value), &record))
				if record.Outcome == "success" {
					require.Len(t, *protocol.CipherSuites, 1)
					require.Equal(t, record.Cipher, (*protocol.CipherSuites)[0].Name)
				} else {
					require.Nil(t, protocol.CipherSuites)
					require.Empty(t, evidence.Role)
				}
				if got[occurrence.Location] == nil {
					got[occurrence.Location] = make(map[importedTLSRecord]model.ConnectionSide)
				}
				got[occurrence.Location][record] = evidence.Side
			}
			require.Equal(t, want, got)
			for _, diagnostic := range []string{`"connections":null`, `"duplicate_observations":1`, `"matched_requests":2`,
				`"code":"invalid-record"`, `"code":"missing-side"`, `"code":"input-limit"`} {
				require.Contains(t, logs.String(), diagnostic)
			}
			for _, secret := range []string{"CANARY-", "198.51.100.55", "reused-backend"} {
				require.NotContains(t, output.String(), secret)
				require.NotContains(t, logs.String(), secret)
			}
		})
	}
}

func TestLensTLSRecordsSkipsUnavailableSource(t *testing.T) {
	for _, test := range []struct {
		name, path string
		reasons    []stats.CoverageReason
	}{
		{"missing", filepath.Join(t.TempDir(), "CANARY-missing"), []stats.CoverageReason{stats.ReasonUnavailable, stats.ReasonInputUnreadable}},
		{"directory", t.TempDir(), []stats.CoverageReason{stats.ReasonUnsupported}},
	} {
		t.Run(test.name, func(t *testing.T) {
			logs := captureTLSRecordsLogs(t)
			cfg := model.Scan{TLSRecords: &model.TLSRecords{Path: test.path}, CBOM: model.CBOM{Version: "1.7"}}
			lens, err := NewLens(t.Context(), stats.New(t.Name()), cfg)
			require.NoError(t, err)
			document := doCoverageScan(t, t.Context(), lens)
			if document.Components != nil {
				require.Empty(t, *document.Components)
			}
			require.Contains(t, logs.String(), "TLS connection records source skipped")
			require.NotContains(t, logs.String(), test.path)
			coverage, coverageJSON := sourceCoverageProperty(t, document)
			require.Len(t, coverage.Sources, 1)
			source := coverage.Sources[0]
			require.Equal(t, stats.SourceObservation, source.Kind)
			require.Equal(t, stats.OutcomeFailed, source.Outcome)
			require.Equal(t, stats.CoverageCounts{}, source.Counts)
			require.Equal(t, test.reasons, source.Reasons)
			require.NotContains(t, coverageJSON, test.path)
		})
	}
}

func TestLensTLSRecordsCoverageCountsRows(t *testing.T) {
	joined, err := os.ReadFile(filepath.Join("..", "..", "internal", "tlsrecords", "testdata", "joined.jsonl"))
	require.NoError(t, err)
	const side = `"clientFacing":{"listener":"tcp://192.0.2.10:443","id":"front"}`
	const pair = `{"version":1,"kind":"paired","source":"edge","scope":"capture",`
	for _, test := range []struct {
		name, input                   string
		considered, inspected, failed uint64
		observations                  int
		outcome                       stats.CoverageOutcome
		issue                         string
	}{
		{"empty", "\n", 0, 0, 0, 0, stats.OutcomeComplete, ""},
		{"joined", "\n" + string(joined), 5, 5, 0, 2, stats.OutcomeComplete, ""},
		{"invalid rows", "malformed\n" + string(joined), 6, 5, 1, 2, stats.OutcomePartial, "invalid-record"},
		{"unusable", "malformed\n", 1, 0, 1, 0, stats.OutcomeFailed, "invalid-record"},
		{"omitted side", pair + side + `}`, 1, 1, 0, 1, stats.OutcomePartial, "missing-side"},
		{"malformed side", pair + side + `,"backend":{"listener":"invalid"}}`, 1, 0, 1, 1, stats.OutcomePartial, "invalid-connection"},
		{"two malformed sides", pair + `"clientFacing":{},"backend":{}}`, 1, 0, 1, 0, stats.OutcomeFailed, "invalid-connection"},
	} {
		t.Run(test.name, func(t *testing.T) {
			logs := captureTLSRecordsLogs(t)
			path := filepath.Join(t.TempDir(), "records.jsonl")
			require.NoError(t, os.WriteFile(path, []byte(test.input), 0o600))
			cfg := model.Scan{TLSRecords: &model.TLSRecords{Path: path}, CBOM: model.CBOM{Version: "1.7"}}
			lens, err := NewLens(t.Context(), stats.New(t.Name()), cfg)
			require.NoError(t, err)
			document := doCoverageScan(t, t.Context(), lens)
			var components []cdx.Component
			if document.Components != nil {
				components = *document.Components
			}
			require.Len(t, components, test.observations)
			if test.issue != "" {
				require.Contains(t, logs.String(), `"line":1,"code":"`+test.issue+`"`)
			}
			coverage, _ := sourceCoverageProperty(t, document)
			require.Len(t, coverage.Sources, 1)
			source := coverage.Sources[0]
			require.Equal(t, test.outcome, source.Outcome)
			require.Equal(t, stats.CoverageCounts{
				Considered: new(test.considered), Inspected: new(test.inspected), Failed: new(test.failed), Excluded: new(uint64(0)),
			}, source.Counts)
		})
	}
}

func TestTLSRecordsScanRejectsInvalidStdin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "invalid.yaml")
	require.NoError(t, os.WriteFile(path, []byte("tls_records: {path: 10}\n"), 0o600))
	input, err := os.Open(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = input.Close() })
	previousStdin, previousFlag, previousConfig := os.Stdin, flagConfigFilePath, configPath
	os.Stdin, flagConfigFilePath = input, "-"
	t.Cleanup(func() { os.Stdin, flagConfigFilePath, configPath = previousStdin, previousFlag, previousConfig })
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	require.ErrorContains(t, doScan(cmd, nil), "tls_records.path")
}

func captureTLSRecordsLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &logs
}
