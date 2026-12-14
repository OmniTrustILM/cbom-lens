//go:build !sensor_minimal

package main

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/OmniTrustILM/cbom-lens/internal/bom"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/scanner/artifact"
	"github.com/spf13/cobra"
)

func newScanArtifactCommand() *cobra.Command {
	var specVersion string
	cmd := &cobra.Command{
		Use:   "scan-artifact PATH",
		Short: "Inspect a local ELF file or ZIP firmware bundle for cryptographic assets",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("config") {
				return errors.New("scan-artifact takes its settings from command flags")
			}
			builder, err := bom.NewBuilder(model.CBOM{Version: specVersion})
			if err != nil {
				return err
			}
			input, reason := openRegularScanInput(args[0])
			if input == nil {
				return fmt.Errorf("opening artifact: %s", reason)
			}
			defer func() { _ = input.Close() }()
			detections, err := artifact.Scan(cmd.Context(), filepath.Base(args[0]), input)
			if err != nil {
				return err
			}
			builder.WithGeneratorVersion(version).AppendDetections(cmd.Context(), detections...)
			return builder.AsJSON(cmd.Context(), cmd.OutOrStdout())
		},
	}
	cmd.Flags().StringVar(&specVersion, "cbom-version", "1.7", "CycloneDX output version (1.6 or 1.7)")
	return cmd
}
