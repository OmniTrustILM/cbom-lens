//go:build !sensor_minimal

package main

import (
	"errors"
	"log/slog"

	"github.com/OmniTrustILM/cbom-lens/internal/log"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/creasty/defaults"
	"github.com/spf13/cobra"
)

func newScanImageCommand(metricsName string) *cobra.Command {
	var input model.LocalImageConfig
	var registry bool
	cmd := &cobra.Command{
		Use:   "scan-image [--registry] PATH_OR_REFERENCE",
		Short: "Scan a local image layout or archive, or an OCI registry image",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("config") {
				return errors.New("use run --config to scan from a YAML configuration")
			}
			source := model.ContainerConfig{Type: model.ContainerTypeLocal, LocalImageConfig: input}
			if registry {
				if cmd.Flags().Changed("reference") {
					return errors.New("supply the registry image reference as the argument when using --registry")
				}
				source.Type, source.Reference = model.ContainerTypeRegistry, args[0]
			} else {
				source.Path = args[0]
			}
			config := model.Scan{Containers: model.Containers{
				Enabled: true,
				Config:  model.ContainersConfig{source},
			}}
			if err := defaults.Set(&config.CBOM); err != nil {
				return err
			}
			slog.SetDefault(log.New(flagVerbose))
			lens, err := NewLens(cmd.Context(), stats.New(metricsName), config)
			if err != nil {
				return err
			}
			return lens.Do(cmd.Context(), cmd.OutOrStdout())
		},
	}
	cmd.Flags().StringVar(&input.Reference, "reference", "", "Select a reference or digest from a local image input")
	cmd.Flags().StringVar(&input.Platform, "platform", "", "Image platform as os/architecture[/variant]")
	cmd.Flags().BoolVar(&registry, "registry", false, "Read the specified image directly from its OCI registry over HTTPS")
	return cmd
}
