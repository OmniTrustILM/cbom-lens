package model

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestTLSRecordsConfigPaths(t *testing.T) {
	const input = `service: {mode: manual}
tls_records: {path: captures/connections.jsonl}
containers:
  enabled: true
  config: [{type: local, path: images/export.tar}]
`
	configPath := filepath.Join(t.TempDir(), "lens.yaml")
	require.NoError(t, os.WriteFile(configPath, []byte(input), 0o600))
	wantPath := filepath.Join(filepath.Dir(configPath), "captures", "connections.jsonl")

	config, err := LoadConfigFromPath(configPath)
	require.NoError(t, err)
	require.Equal(t, &TLSRecords{Path: wantPath}, config.TLSRecords)
	wantImagePath := filepath.Join(filepath.Dir(configPath), "images", "export.tar")
	require.Equal(t, wantImagePath, config.Containers.Config[0].Path)

	scanPath := filepath.Join(filepath.Dir(configPath), "scan.yaml")
	require.NoError(t, os.WriteFile(scanPath, []byte(strings.SplitN(input, "\n", 2)[1]), 0o600))
	scan, err := LoadScanConfigFromPath(scanPath)
	require.NoError(t, err)
	require.Equal(t, config.TLSRecords, scan.TLSRecords)
	require.Equal(t, wantImagePath, scan.Containers.Config[0].Path)

	var childYAML bytes.Buffer
	require.NoError(t, yaml.NewEncoder(&childYAML).Encode(scan))
	child, err := LoadScanConfig(&childYAML)
	require.NoError(t, err)
	require.Equal(t, scan.TLSRecords, child.TLSRecords)
	require.Equal(t, wantImagePath, child.Containers.Config[0].Path)

	stdin, err := os.Open(scanPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = stdin.Close() })
	oldStdin := os.Stdin
	os.Stdin = stdin
	t.Cleanup(func() { os.Stdin = oldStdin })
	fromStdin, err := LoadScanConfigFromPath("-")
	require.NoError(t, err)
	require.Equal(t, &TLSRecords{Path: filepath.Join("captures", "connections.jsonl")}, fromStdin.TLSRecords)
	require.Equal(t, filepath.Join("images", "export.tar"), fromStdin.Containers.Config[0].Path)
}

func TestTLSRecordsConfigValidation(t *testing.T) {
	t.Setenv("CBOM_TEST_TLS_EXPORT", "")
	for _, value := range []string{"null", "{}", "{path: 10}", `{path: ""}`, `{path: "  "}`,
		`{path: "-"}`, `{path: "$CBOM_TEST_TLS_EXPORT"}`, `{path: "https://example.test/records"}`,
		`{path: '//example.test/share/export.jsonl'}`, `{path: '\\example.test\share\export.jsonl'}`, `{path: records.jsonl, detectors: [x509]}`} {
		t.Run(value, func(t *testing.T) {
			const field = "tls_records: "
			_, err := LoadScanConfig(strings.NewReader(field + value))
			require.ErrorContains(t, err, "tls_records")
			_, err = LoadConfig(strings.NewReader("service: {mode: manual}\n" + field + value))
			require.ErrorContains(t, err, "tls_records")
		})
	}

	scan, err := LoadScanConfig(strings.NewReader("version: 0"))
	require.NoError(t, err)
	require.Nil(t, scan.TLSRecords)
	encoded, err := yaml.Marshal(scan)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "tls_records:")
	config, err := LoadConfig(strings.NewReader("service: {mode: manual}"))
	require.NoError(t, err)
	require.Nil(t, config.TLSRecords)
	encoded, err = yaml.Marshal(config)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "tls_records:")
}

func TestTLSRecordsPrecludeImageSubjectInference(t *testing.T) {
	for _, image := range []ContainerConfig{
		{Images: []string{"example:test"}},
		{Type: ContainerTypeLocal, LocalImageConfig: LocalImageConfig{Path: "export.tar"}},
	} {
		scan := Scan{Containers: Containers{Enabled: true, Config: ContainersConfig{image}}}
		require.True(t, scan.CanInferImageSubject())
		scan.TLSRecords = &TLSRecords{Path: "connections.jsonl"}
		require.False(t, scan.CanInferImageSubject())
		require.False(t, (Config{TLSRecords: scan.TLSRecords}).IsZero())
	}
}

func TestTLSRecordsNativeConfig(t *testing.T) {
	const valid = `tls_records:
  path: ssl.log
  format: zeek
  listener: tcp://[2001:db8::20]:443
  side: backend
  source: edge
  scope: segment-02
`
	cfg, err := LoadScanConfig(strings.NewReader(valid))
	require.NoError(t, err)
	require.Equal(t, &TLSRecords{Path: "ssl.log", Format: TLSRecordsZeek, Listener: "tcp://[2001:db8::20]:443",
		Side: "backend", Source: "edge", Scope: "segment-02"}, cfg.TLSRecords)
	encoded, err := yaml.Marshal(cfg)
	require.NoError(t, err)
	child, err := LoadScanConfig(bytes.NewReader(encoded))
	require.NoError(t, err)
	require.Equal(t, cfg.TLSRecords, child.TLSRecords)
	for _, test := range []struct{ old, value, message string }{
		{"format: zeek", "format: other", "tls_records.format"},
		{"format: zeek", "format: jsonl", "apply to Zeek or capture"},
		{"tcp://[2001:db8::20]:443", "tcp://example.test:443", "tls_records.listener"},
		{"tcp://[2001:db8::20]:443", "tcp://192.0.2.20:0", "tls_records.listener"},
		{"side: backend", "side: server", "tls_records.side"},
		{"  side: backend\n", "", "tls_records.side"},
		{"scope: segment-02", "scope: invalid/alias", "publication-safe aliases"},
	} {
		_, err := LoadScanConfig(strings.NewReader(strings.Replace(valid, test.old, test.value, 1)))
		require.ErrorContains(t, err, test.message)
	}
}
