//go:build sensor_minimal

package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/stretchr/testify/require"
)

func TestMinimalCapabilities(t *testing.T) {
	out, err := executeSensor(t, "capabilities")
	require.NoError(t, err)
	var capabilities compiledCapabilities
	require.NoError(t, json.Unmarshal(out, &capabilities))
	require.Equal(t, "minimal", capabilities.Profile)
	require.Equal(t, []string{"filesystem"}, capabilities.Sources)
	require.Equal(t, minimalDetectorNames(), capabilities.Detectors)
	require.Equal(t, []string{"1.6", "1.7"}, capabilities.CycloneDXVersions)
	require.Equal(t, minimalLimits(), *capabilities.Limits)
}

func TestMinimalValidateConfigFailure(t *testing.T) {
	out, err := executeSensor(t, "run", "--config", filepath.Join(t.TempDir(), "missing.yaml"))
	require.ErrorContains(t, err, "loading config")
	require.Empty(t, out)
}

func TestMinimalRejectsPassiveObservationCommand(t *testing.T) {
	out, err := executeSensor(t, "observe-tls")
	require.ErrorContains(t, err, `unknown command "observe-tls"`)
	require.Empty(t, out)
}

func TestMinimalVerboseAndInheritedDetectorSelection(t *testing.T) {
	dir := createSensorFixture(t)
	path := writeSensorFixtureConfig(t, dir, "  mode: manual\n", "filesystem:\n  enabled: true\n  detectors: [x509]\n  roots: [{path: fixture}]\ncbom: {extensions: [ilm]}\n")
	out, err := executeSensor(t, "run", "--verbose", "--config", path)
	require.NoError(t, err)
	require.Contains(t, string(out), "sample.der")
	require.NotContains(t, string(out), "sample.pem")
}

func TestMinimalRejectsUnsupportedSelectionsBeforeOutput(t *testing.T) {
	cases := []struct {
		name    string
		service string
		scan    string
		want    string
	}{
		{name: "missing filesystem", scan: "filesystem: {enabled: false}\n", want: "filesystem.enabled"},
		{name: "timer", service: "  mode: timer\n  schedule: {duration: PT10M}\n", want: "service.mode"},
		{name: "discovery", service: "  mode: discovery\n  server: {addr: 'discovery.example.invalid:8443', base_url: 'https://example.invalid'}\n  core: {base_url: 'https://example.invalid'}\n", want: "service.mode"},
		{name: "repository", service: "  repository: {base_url: 'https://example.invalid'}\n", want: "service.repository"},
		{name: "log", service: "  log: stdout\n", want: "service.log"},
		{name: "extension", scan: "cbom: {extensions: [unavailable]}\n", want: "cbom.extensions"},
		{name: "schedule", service: "  schedule: {duration: PT10M}\n", want: "service.schedule"},
		{name: "server", service: "  server: {addr: 'discovery.example.invalid:8443', base_url: 'https://example.invalid'}\n", want: "service.server"},
		{name: "core", service: "  core: {base_url: 'https://example.invalid'}\n", want: "service.core"},
		{name: "ports", scan: "ports: {enabled: true, binary: external-scan-helper}\n", want: "ports"},
		{name: "containers", scan: "containers: {enabled: true, config: []}\n", want: "containers"},
		{name: "registry", scan: "registry: {enabled: true}\n", want: "registry"},
		{name: "IKEv2", scan: "ikev2: {targets: [192.0.2.10]}\n", want: "ikev2"},
		{name: "external observations", scan: "external_observations: {paths: [missing.json]}\n", want: "external_observations"},
		{name: "records", scan: "tls_records: {path: missing.jsonl}\n", want: "tls_records"},
		{name: "appliance", scan: "appliance_tls: {path: missing.json}\n", want: "appliance_tls"},
		{name: "TLS config", scan: "filesystem: {enabled: true, tls_config: true}\n", want: "filesystem.tls_config"},
		{name: "source detector", scan: "filesystem: {enabled: true, detectors: [leaks]}\n", want: "detector \"leaks\" in filesystem.detectors"},
		{name: "root detector", scan: "filesystem: {enabled: true, roots: [{path: nonexistent, detectors: [jvm_policy]}]}\n", want: "detector \"jvm_policy\" in filesystem.roots[0].detectors"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			scan := tc.scan
			if !strings.HasPrefix(scan, "filesystem:") {
				scan += "filesystem: {enabled: true, paths: [nonexistent]}\n"
			}
			path := writeSensorFixtureConfig(t, t.TempDir(), "  dir: nonexistent-output\n"+tc.service, scan)
			out, err := executeSensor(t, "run", "--config", path)
			require.ErrorContains(t, err, tc.want)
			require.ErrorContains(t, err, "minimal profile")
			require.Empty(t, out)
		})
	}
	out, err := executeSensor(t, "run")
	require.ErrorContains(t, err, "requires --config")
	require.Empty(t, out)
}

func TestMinimalRunsWithDefaultAndExplicitDetectors(t *testing.T) {
	for _, selection := range []struct {
		yaml   string
		hasDER bool
		hasPEM bool
	}{
		{hasDER: true, hasPEM: true},
		{yaml: ", detectors: [x509]", hasDER: true},
		{yaml: ", detectors: [pem]", hasPEM: true},
		{yaml: ", detectors: []"},
	} {
		t.Run(selection.yaml, func(t *testing.T) {
			dir := createSensorFixture(t)
			path := writeSensorFixtureConfig(t, dir, "  mode: manual\n", "filesystem: {enabled: true, paths: [fixture]"+selection.yaml+"}\ncbom: {source_id: fixture-sensor, version: '1.6'}\n")
			out, err := executeSensor(t, "run", "--config", path)
			require.NoError(t, err)
			var report struct {
				SpecVersion string            `json:"specVersion"`
				Components  []json.RawMessage `json:"components"`
			}
			require.NoError(t, json.Unmarshal(out, &report))
			require.Equal(t, "1.6", report.SpecVersion)
			require.Equal(t, selection.hasDER, bytes.Contains(out, []byte("sample.der")))
			require.Equal(t, selection.hasPEM, bytes.Contains(out, []byte("sample.pem")))
			if selection.hasDER || selection.hasPEM {
				require.NotEmpty(t, report.Components)
				require.Contains(t, string(out), "fixture-sensor")
			} else {
				require.Empty(t, report.Components)
			}
		})
	}
}

func TestMinimalLocalReport(t *testing.T) {
	dir := createSensorFixture(t)
	output := t.TempDir()
	path := writeSensorFixtureConfig(t, dir, "  dir: "+output+"\n", "filesystem: {enabled: true, paths: [fixture]}\n")
	out, err := executeSensor(t, "run", "--config", path)
	require.NoError(t, err)
	require.Empty(t, out)
	entries, err := os.ReadDir(output)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Regexp(t, `^cbom-lens-.*\.json$`, entries[0].Name())
	report, err := os.ReadFile(filepath.Join(output, entries[0].Name()))
	require.NoError(t, err)
	require.True(t, json.Valid(report))
	require.Contains(t, string(report), `"specVersion": "1.7"`)
}

func TestMinimalReportsArchiveAndUnavailableInputs(t *testing.T) {
	dir := createSensorFixture(t)
	fixture := filepath.Join(dir, "fixture")
	cert, err := os.ReadFile(filepath.Join(fixture, "sample.der"))
	require.NoError(t, err)
	var archive bytes.Buffer
	zipWriter := zip.NewWriter(&archive)
	member, err := zipWriter.Create("META-INF/cert.RSA")
	require.NoError(t, err)
	_, err = member.Write(cert)
	require.NoError(t, err)
	require.NoError(t, zipWriter.Close())
	require.NoError(t, os.WriteFile(filepath.Join(fixture, "signed.zip"), archive.Bytes(), 0o600))
	oversized := filepath.Join(fixture, "oversized.pem")
	require.NoError(t, os.WriteFile(oversized, nil, 0o600))
	require.NoError(t, os.Truncate(oversized, model.MaxScanFileSize+1))

	path := writeSensorFixtureConfig(t, dir, "  mode: manual\n", "filesystem: {enabled: true, paths: [missing, fixture]}\n")
	out, err := executeSensor(t, "run", "--config", path)
	require.NoError(t, err)
	require.Contains(t, string(out), "signed.zip!/META-INF/cert.RSA")
	require.Contains(t, string(out), "size_limit")
	require.Contains(t, string(out), "unavailable")
}

func TestMinimalReportsLocalPublicationFailure(t *testing.T) {
	dir := createSensorFixture(t)
	path := writeSensorFixtureConfig(t, dir, "  dir: "+filepath.Join(dir, "missing")+"\n", "filesystem: {enabled: true, paths: [fixture]}\n")
	out, err := executeSensor(t, "run", "--config", path)
	require.ErrorContains(t, err, "creating CBOM report")
	require.Empty(t, out)
}

func TestMinimalResourceLimitsPublishNothing(t *testing.T) {
	cases := []struct {
		name   string
		modify func(*sensorLimits)
		want   string
	}{
		{"entry", func(l *sensorLimits) { l.FilesystemEntries = 1 }, "filesystem entry limit exceeded"},
		{"evidence", func(l *sensorLimits) { l.EvidenceRecords = 1 }, "evidence record limit exceeded"},
		{"output", func(l *sensorLimits) { l.OutputBytes = 1 }, "output byte limit exceeded"},
		{"deadline", func(l *sensorLimits) { l.ScanSeconds = 0 }, "context deadline exceeded"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := createSensorFixture(t)
			output := t.TempDir()
			path := writeSensorFixtureConfig(t, dir, "  dir: "+output+"\n", "filesystem: {enabled: true, paths: [fixture]}\n")
			limits := minimalLimits()
			tc.modify(&limits)
			var stdout bytes.Buffer
			err := runSensor(t.Context(), path, false, &stdout, limits)
			require.ErrorContains(t, err, tc.want)
			require.Empty(t, stdout.Bytes())
			entries, err := os.ReadDir(output)
			require.NoError(t, err)
			require.Empty(t, entries)
		})
	}
}

func createSensorFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	fixture := filepath.Join(dir, "fixture")
	require.NoError(t, os.Mkdir(fixture, 0o700))
	content, err := os.ReadFile("../../internal/bom/testdata/fixtures/ec-p256-cert.pem")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(fixture, "sample.pem"), content, 0o600))
	content, err = os.ReadFile("../../testing/quality_corpus/testdata/listeners/reference-a.der")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(fixture, "sample.der"), content, 0o600))
	return dir
}

func writeSensorFixtureConfig(t *testing.T, dir, service, scan string) string {
	t.Helper()
	path := filepath.Join(dir, "sensor.yaml")
	require.NoError(t, os.WriteFile(path, []byte("version: 0\nservice:\n"+service+scan), 0o600))
	return path
}

func executeSensor(t *testing.T, args ...string) ([]byte, error) {
	t.Helper()
	root := newSensorCommand()
	root.SetArgs(args)
	var out bytes.Buffer
	root.SetOut(&out)
	err := root.ExecuteContext(t.Context())
	return out.Bytes(), err
}
