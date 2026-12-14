//go:build !sensor_minimal

package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/OmniTrustILM/cbom-lens/internal/enrichment"
	"github.com/spf13/cobra"
)

func newEnrichCommand() *cobra.Command {
	var input, scan, output, outputVersion string
	cmd := &cobra.Command{
		Use:   "enrich",
		Short: "Enrich a CycloneDX CBOM with findings from a completed scan",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			inputBytes, err := os.ReadFile(input)
			if err != nil {
				return fmt.Errorf("reading input BOM: %w", err)
			}
			scanBytes, err := os.ReadFile(scan)
			if err != nil {
				return fmt.Errorf("reading scan BOM: %w", err)
			}
			out, err := enrichment.Merge(inputBytes, scanBytes, enrichment.Options{
				OutputVersion: outputVersion, GeneratorVersion: version,
			})
			if err != nil {
				return err
			}
			return publishEnrichedBOM(output, out)
		},
	}
	flags := cmd.Flags()
	flags.StringVar(&input, "input", "", "existing CycloneDX JSON BOM")
	flags.StringVar(&scan, "scan-results", "", "CycloneDX JSON findings from a completed scan")
	flags.StringVar(&output, "output", "", "new path for the enriched document")
	flags.StringVar(&outputVersion, "output-version", "", "require this CycloneDX version (defaults to input version)")
	for _, name := range []string{"input", "scan-results", "output"} {
		if err := cmd.MarkFlagRequired(name); err != nil {
			panic(err)
		}
	}
	return cmd
}

func publishEnrichedBOM(path string, contents []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".cbom-lens-enrich-*")
	if err != nil {
		return fmt.Errorf("creating enrichment output: %w", err)
	}
	defer func() { _ = os.Remove(file.Name()) }()

	_, writeErr := file.Write(contents)
	closeErr := file.Close()
	if writeErr != nil {
		return fmt.Errorf("writing enrichment output: %w", writeErr)
	}
	if closeErr != nil {
		return fmt.Errorf("closing enrichment output: %w", closeErr)
	}
	// A hard link publishes the complete file without following an existing
	// destination, including an alias or symlink to either input.
	if err := os.Link(file.Name(), path); err != nil {
		return fmt.Errorf("publishing enrichment output at a new path: %w", err)
	}
	return nil
}
