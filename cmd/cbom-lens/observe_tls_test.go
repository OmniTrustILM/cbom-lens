//go:build !sensor_minimal

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/bom"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func passiveArgs(output string) []string {
	return []string{observeTLSCommandName, "--input", "-", "--output-dir", output,
		"--source", "synthetic", "--scope", "authorized-lab", "--listener", "tcp://192.0.2.10:443",
		"--side", "client-facing"}
}

func testPassiveCommand(args []string) *cobra.Command {
	root := &cobra.Command{Use: "cbom-lens", SilenceErrors: true, SilenceUsage: true}
	root.PersistentFlags().String("config", "", "")
	root.AddCommand(newObserveTLSCommand())
	root.SetArgs(args)
	return root
}

func TestObserveTLSRejectsActiveSettingsBeforeReading(t *testing.T) {
	t.Setenv("CBOMLENSCONFIG", "synthetic-active-config")
	err := testPassiveCommand(passiveArgs(t.TempDir())).ExecuteContext(t.Context())
	require.ErrorContains(t, err, "conflicts with scan configuration")
	require.NoError(t, os.Unsetenv("CBOMLENSCONFIG"))
	for _, flag := range []string{"--config", "--targets", "--ports", "--discovery"} {
		err := testPassiveCommand(append(passiveArgs(t.TempDir()), flag, "synthetic-active-value")).ExecuteContext(t.Context())
		require.ErrorContains(t, err, "conflict")
		require.NotContains(t, err.Error(), "synthetic-active-value")
	}
}

func TestObserveTLSSyntheticPipeWritesStandaloneSnapshot(t *testing.T) {
	t.Setenv("CBOMLENSCONFIG", "")
	require.NoError(t, os.Unsetenv("CBOMLENSCONFIG"))
	validator, err := bom.NewValidator(cdx.SpecVersion1_6, cdx.SpecVersion1_7)
	require.NoError(t, err)
	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			output := t.TempDir()
			reader, writer, err := os.Pipe()
			require.NoError(t, err)
			defer func() { _ = reader.Close() }()
			require.NoError(t, writer.Close())
			cmd := testPassiveCommand(append(passiveArgs(output), "--output-version", version))
			cmd.SetIn(reader)
			require.ErrorContains(t, cmd.ExecuteContext(t.Context()), "passive TLS feed interrupted")
			files, err := os.ReadDir(output)
			require.NoError(t, err)
			require.Len(t, files, 1)
			require.Equal(t, ".json", filepath.Ext(files[0].Name()))
			document, err := os.ReadFile(filepath.Join(output, files[0].Name()))
			require.NoError(t, err)
			require.NoError(t, validator.ValidateBytes(document))
			require.Contains(t, string(document), "partial")

			var snapshot cdx.BOM
			require.NoError(t, json.Unmarshal(document, &snapshot))
			if snapshot.Components != nil {
				require.Empty(t, *snapshot.Components)
			}
			require.NotNil(t, snapshot.Metadata)
			require.NotNil(t, snapshot.Metadata.Properties)
			var window struct {
				Attribution map[string]string `json:"attribution"`
			}
			for _, property := range *snapshot.Metadata.Properties {
				if property.Name == "cbom-lens:observation:window:v1" {
					require.NoError(t, json.Unmarshal([]byte(property.Value), &window))
				}
			}
			require.Equal(t, map[string]string{
				"source": "synthetic", "scope": "authorized-lab",
				"listener": "192.0.2.10:443", "side": "client-facing",
			}, window.Attribution)
		})
	}
}
