package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/stretchr/testify/require"
)

const (
	testListener    = "tcp://192.0.2.20:443"
	noMatchListener = "tcp://192.0.2.30:443"
)

func TestCaptureWorkflow(t *testing.T) {
	lens := filepath.Join(t.TempDir(), "CBOM Lens")
	if runtime.GOOS == "windows" {
		lens += ".exe"
	}
	build := exec.CommandContext(t.Context(), "go", "build", "-o", lens, "../../cmd/cbom-lens")
	log, err := build.CombinedOutput()
	require.NoError(t, err, "%s", log)

	for _, test := range []struct {
		format, fixture, side, evidenceSide, outcome, noMatchOutcome string
	}{
		{"capture", "saved.pcap", "client-facing", "client-facing", "unknown", "unknown"},
		{"zeek", "zeek-ssl.log", "backend", "server-facing", "complete", "excluded"},
	} {
		for _, version := range []string{"1.6", "1.7"} {
			t.Run(test.format+"/"+version, func(t *testing.T) {
				dir := t.TempDir()
				capture := fixtureContents(t, test.fixture)
				input := filepath.Join(dir, "fixture-raw-name ' $HOME ; $(touch fixture-marker)")
				require.NoError(t, os.WriteFile(input, capture, 0o600))
				output := filepath.Join(dir, "CBOM output.json")

				// This override would beat --config if it reached CBOM Lens.
				t.Setenv("CBOMLENSCONFIG", filepath.Join(dir, "fixture-missing-override"))
				args := hookArgs(lens, test.format, input, test.side, output)
				if version != "1.7" {
					args = append(args, "--version", version)
				}
				var diagnostic bytes.Buffer
				require.Zero(t, run(args, &diagnostic), diagnostic.String())
				require.Empty(t, diagnostic.String())
				assertDirectoryEntries(t, dir, filepath.Base(input), filepath.Base(output))

				data, err := os.ReadFile(output)
				require.NoError(t, err)
				var doc cdx.BOM
				require.NoError(t, json.Unmarshal(data, &doc))
				require.Equal(t, version, doc.SpecVersion.String())
				require.Len(t, *doc.Services, 1)
				require.Equal(t, []string{testListener}, *(*doc.Services)[0].Endpoints)
				require.Len(t, *doc.Components, 1)
				evidence := (*doc.Components)[0].Evidence
				require.Len(t, *evidence.Occurrences, 1)
				var observed struct {
					Side       string `json:"side"`
					ServiceRef string `json:"serviceRef"`
				}
				require.NoError(t, json.Unmarshal([]byte((*evidence.Occurrences)[0].AdditionalContext), &observed))
				require.Equal(t, test.evidenceSide, observed.Side)
				require.Equal(t, (*doc.Services)[0].BOMRef, observed.ServiceRef)
				outcome, hasObservations, err := inspectCBOM(bytes.NewReader(data), version)
				require.NoError(t, err)
				require.Equal(t, test.outcome, outcome)
				require.True(t, hasObservations)
				require.NotContains(t, string(data), "fixture-")
				require.NotContains(t, string(data), "198.51.100.96")
				require.NotContains(t, string(data), "192.0.2.21")

				direct := directCBOM(t, lens, test.fixture, test.format, testListener, test.side, version)
				require.Equal(t, stableCBOM(t, direct), stableCBOM(t, data))
			})
		}
		t.Run(test.format+"/no match", func(t *testing.T) {
			output := filepath.Join(t.TempDir(), "no match.json")
			args := hookArgs(lens, test.format, filepath.Join("testdata", test.fixture), test.side, output)
			args = append(args, "--listener", noMatchListener)
			var diagnostic bytes.Buffer
			require.Zero(t, run(args, &diagnostic), diagnostic.String())
			require.Equal(t, "CBOM written with no matching TLS observations.\n", diagnostic.String())

			data, err := os.ReadFile(output)
			require.NoError(t, err)
			direct := directCBOM(t, lens, test.fixture, test.format, noMatchListener, test.side, "1.7")
			require.Equal(t, stableCBOM(t, direct), stableCBOM(t, data))
			outcome, hasObservations, err := inspectCBOM(bytes.NewReader(data), "1.7")
			require.NoError(t, err)
			require.Equal(t, test.noMatchOutcome, outcome)
			require.False(t, hasObservations)
		})
	}

	t.Run("failed or partial inputs", func(t *testing.T) {
		for _, test := range []struct {
			name, format, diagnostic string
			data                     []byte
			status                   int
		}{
			{"missing input", "capture", "accessible regular file", nil, 1},
			{"invalid capture", "capture", "could not inspect", fixtureContents(t, "saved.pcap")[:4], 1},
			{"invalid Zeek", "zeek", "could not inspect", []byte("fixture-private-malformed-row\n"), 1},
			{"format conflict", "zeek", "could not run the offline import", fixtureContents(t, "saved.pcap"), 1},
			{"partial Zeek", "zeek", "partial coverage", append(fixtureContents(t, "zeek-ssl.log"), "fixture-private-malformed-row\n"...), 0},
		} {
			t.Run(test.name, func(t *testing.T) {
				dir := t.TempDir()
				input := filepath.Join(dir, "fixture-private-input")
				var expected []string
				if test.data != nil {
					require.NoError(t, os.WriteFile(input, test.data, 0o600))
					expected = append(expected, filepath.Base(input))
				}
				output := filepath.Join(dir, "CBOM.json")
				var diagnostic bytes.Buffer
				require.Equal(t, test.status, run(hookArgs(lens, test.format, input, "backend", output), &diagnostic))
				require.Contains(t, diagnostic.String(), test.diagnostic)
				require.NotContains(t, diagnostic.String(), "fixture-private")
				if test.status == 0 {
					data, err := os.ReadFile(output)
					require.NoError(t, err)
					require.NotContains(t, string(data), "fixture-private")
					expected = append(expected, filepath.Base(output))
				}
				assertDirectoryEntries(t, dir, expected...)
			})
		}
	})

	t.Run("destination failures", func(t *testing.T) {
		dir := t.TempDir()
		input := filepath.Join(dir, "fixture-private-input")
		data := fixtureContents(t, "saved.pcap")
		require.NoError(t, os.WriteFile(input, data, 0o600))
		for _, test := range []struct{ destination, message string }{
			{input, "destination is in use"},
			{filepath.Join(dir, "missing", "CBOM.json"), "cannot create output"},
		} {
			var diagnostic bytes.Buffer
			require.Equal(t, 1, run(hookArgs(lens, "capture", input, "backend", test.destination), &diagnostic))
			require.Contains(t, diagnostic.String(), test.message)
			require.NotContains(t, diagnostic.String(), "fixture-private")
		}
		content, err := os.ReadFile(input)
		require.NoError(t, err)
		require.Equal(t, data, content)
		assertDirectoryEntries(t, dir, filepath.Base(input))
	})
}

func TestArgumentsAndDiagnostics(t *testing.T) {
	input := filepath.Join("testdata", "saved.pcap")
	output := filepath.Join(t.TempDir(), "CBOM.json")
	for _, test := range []struct {
		args    []string
		status  int
		message string
	}{
		{[]string{"--help"}, 0, "Usage:"},
		{[]string{"--fixture-private-invalid-flag"}, 2, "Usage:"},
		{append(hookArgs("cbom-lens", "capture", input, "backend", output), "--listener", "fixture-private-host"), 1, "listener must be"},
		{hookArgs(filepath.Join(t.TempDir(), "fixture-private-absent-binary"), "capture", input, "backend", output), 1, "cannot find CBOM Lens"},
	} {
		var diagnostic bytes.Buffer
		require.Equal(t, test.status, run(test.args, &diagnostic))
		require.Contains(t, diagnostic.String(), test.message)
		require.NotContains(t, diagnostic.String(), "fixture-private")
		require.NoFileExists(t, output)
	}
}

func TestInvalidCBOM(t *testing.T) {
	const document = `{"bomFormat":"CycloneDX","specVersion":"1.7"}`
	for _, test := range []struct{ document, message string }{
		{"fixture-private-invalid-json", "did not produce"},
		{document + " fixture-private-trailing-output", "unexpected data"},
		{document, "recognizable offline source coverage"},
	} {
		outcome, hasObservations, err := inspectCBOM(strings.NewReader(test.document), "1.7")
		require.Empty(t, outcome)
		require.False(t, hasObservations)
		require.ErrorContains(t, err, test.message)
		require.NotContains(t, err.Error(), "fixture-private")
	}
}

func hookArgs(lens, format, input, side, output string) []string {
	return []string{
		"--cbom-lens", lens, "--format", format, "--input", input,
		"--listener", testListener, "--side", side, "--output", output,
	}
}

func fixtureContents(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	require.NoError(t, err)
	return data
}

func assertDirectoryEntries(t *testing.T, dir string, expected ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	require.ElementsMatch(t, expected, names)
}

func directCBOM(t *testing.T, lens, fixture, format, listener, side, version string) []byte {
	t.Helper()
	input, err := filepath.Abs(filepath.Join("testdata", fixture))
	require.NoError(t, err)
	config := filepath.Join(t.TempDir(), "scan.json")
	document := map[string]any{
		"version": 0,
		"service": map[string]string{"mode": "manual"},
		"tls_records": map[string]string{
			"path": input, "format": format, "listener": listener, "side": side,
		},
		"cbom": map[string]string{"version": version},
	}
	data, err := json.Marshal(document)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(config, data, 0o600))
	cmd := exec.CommandContext(t.Context(), lens, "run", "--config", config)
	cmd.Env = append(cmd.Environ(), "CBOMLENSCONFIG="+config)
	var diagnostic bytes.Buffer
	cmd.Stderr = &diagnostic
	result, err := cmd.Output()
	require.NoError(t, err, diagnostic.String())
	return result
}

func stableCBOM(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var document map[string]any
	require.NoError(t, json.Unmarshal(data, &document))
	delete(document, "serialNumber")
	metadata, ok := document["metadata"].(map[string]any)
	require.True(t, ok)
	delete(metadata, "timestamp")
	return document
}
