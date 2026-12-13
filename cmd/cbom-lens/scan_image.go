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

func newScanImageCommand() *cobra.Command {
	var input model.LocalImageConfig
	cmd := &cobra.Command{
		Use:   "scan-image PATH",
		Short: "Scan a local OCI image layout or saved image archive",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("config") {
				return errors.New("use run --config to scan from a YAML configuration")
			}
			input.Path = args[0]
			config := model.Scan{Containers: model.Containers{
				Enabled: true,
				Config:  model.ContainersConfig{{Type: model.ContainerTypeLocal, LocalImageConfig: input}},
			}}
			if err := defaults.Set(&config.CBOM); err != nil {
				return err
			}
			slog.SetDefault(log.New(flagVerbose))
			lens, err := NewLens(cmd.Context(), stats.New("cbom_lens"), config)
			if err != nil {
				return err
			}
			return lens.Do(cmd.Context(), cmd.OutOrStdout())
		},
	}
	cmd.Flags().StringVar(&input.Reference, "reference", "", "Image reference or digest")
	cmd.Flags().StringVar(&input.Platform, "platform", "", "Image platform as os/architecture[/variant]")
	return cmd
}
