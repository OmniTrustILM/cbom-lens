//go:build !sensor_minimal

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEnrichCommandWritesOnlyNewOutput(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "input.json")
	scan := filepath.Join(dir, "scan.json")
	output := filepath.Join(dir, "enriched.json")
	inputBytes := []byte("{\n  \"bomFormat\": \"CycloneDX\", \"specVersion\": \"1.7\"\n}\n")
	scanBytes := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.7"}`)
	require.NoError(t, os.WriteFile(input, inputBytes, 0600))
	require.NoError(t, os.WriteFile(scan, scanBytes, 0600))

	run := func(destination string, extra ...string) error {
		cmd := newEnrichCommand()
		cmd.SilenceUsage = true
		cmd.SilenceErrors = true
		cmd.SetArgs(append([]string{"--input", input, "--scan-results", scan, "--output", destination}, extra...))
		return cmd.Execute()
	}
	require.NoError(t, run(output, "--output-version", "1.7"))
	written, err := os.ReadFile(output)
	require.NoError(t, err)
	require.Contains(t, string(written), `"version": 2`)

	hardlink := filepath.Join(dir, "hardlink.json")
	require.NoError(t, os.Link(input, hardlink))
	aliases := []string{input, scan, output, hardlink}
	symlink := filepath.Join(dir, "symlink.json")
	if err := os.Symlink(input, symlink); err == nil {
		aliases = append(aliases, symlink)
	}
	for _, destination := range aliases {
		require.ErrorContains(t, run(destination), "publishing enrichment output at a new path")
	}
	conflict := filepath.Join(dir, "conflict.json")
	require.ErrorContains(t, run(conflict, "--output-version", "1.6"), "conflicts")
	require.NoFileExists(t, conflict)

	for path, want := range map[string][]byte{input: inputBytes, scan: scanBytes, output: written} {
		got, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
	temps, err := filepath.Glob(filepath.Join(dir, ".cbom-lens-enrich-*"))
	require.NoError(t, err)
	require.Empty(t, temps)
}
