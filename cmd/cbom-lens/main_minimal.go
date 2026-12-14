//go:build sensor_minimal

//go:debug x509negativeserial=1
//go:debug x509rsacrt=0

package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"
)

// The minimal scan runs in this process. The directives above match the X.509
// compatibility settings the standard supervisor applies to its scan process.
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := newSensorCommand().ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func newSensorCommand() *cobra.Command {
	var path string
	var verbose bool
	root := &cobra.Command{
		Use:           "cbom-lens",
		Short:         "Offline filesystem cryptography inventory",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.PersistentFlags().StringVar(&path, "config", "", "Local configuration file (required for run)")
	root.PersistentFlags().BoolVar(&verbose, "verbose", false, "verbose logging")
	root.AddCommand(&cobra.Command{
		Use:   "run",
		Short: "Run one offline filesystem scan",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if path == "" {
				return fmt.Errorf("minimal profile requires --config")
			}
			return runSensor(cmd.Context(), path, verbose, cmd.OutOrStdout(), minimalLimits())
		},
	}, &cobra.Command{
		Use:   "version",
		Short: "Report the CBOM-Lens version",
		Args:  cobra.NoArgs,
		RunE:  doVersion,
	}, newCapabilitiesCommand(minimalCapabilities()))
	return root
}
