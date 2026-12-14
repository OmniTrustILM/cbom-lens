//go:build !sensor_minimal

package main

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/observationwindow"
	"github.com/OmniTrustILM/cbom-lens/internal/passivetls"
	"github.com/OmniTrustILM/cbom-lens/internal/tlsrecords"
	"github.com/google/uuid"
	"github.com/spf13/cobra"
)

const observeTLSCommandName = "observe-tls"

type passiveOptions struct {
	input, directory, source, scope, listener, side, version string
	duration                                                 time.Duration
}

func newObserveTLSCommand() *cobra.Command {
	var options passiveOptions
	cmd := &cobra.Command{
		Use:   observeTLSCommandName,
		Short: "Inventory TLS metadata from an authorized local passive feed",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) != 0 {
				return errors.New("passive TLS accepts flags only")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			return options.run(cmd)
		},
	}
	cmd.SetFlagErrorFunc(func(_ *cobra.Command, _ error) error {
		return errors.New("invalid or conflicting passive TLS flags. See observe-tls --help")
	})
	flags := cmd.Flags()
	flags.StringVar(&options.input, "input", "", "authorized sensor pipe on standard input (-)")
	flags.StringVar(&options.directory, "output-dir", "", "existing local directory for standalone CBOM snapshots")
	flags.StringVar(&options.source, "source", "", "public source alias for the authorized sensor")
	flags.StringVar(&options.scope, "scope", "", "public alias for the authorized capture scope")
	flags.StringVar(&options.listener, "listener", "", "authorized listener as tcp://<IP>:<port>")
	flags.StringVar(&options.side, "side", "", "connection side (client-facing or backend)")
	flags.StringVar(&options.version, "output-version", "1.7", "CycloneDX output version (1.6 or 1.7)")
	flags.DurationVar(&options.duration, "window", time.Minute, "UTC observation window (1s to 1h)")
	return cmd
}

func (options passiveOptions) run(cmd *cobra.Command) error {
	if _, configured := os.LookupEnv("CBOMLENSCONFIG"); configured || cmd.Flags().Changed("config") {
		return errors.New("passive TLS conflicts with scan configuration options")
	}
	config, err := options.validate()
	if err != nil {
		return err
	}
	input, ok := cmd.InOrStdin().(*os.File)
	if !ok {
		return errors.New("passive TLS input must be a local pipe")
	}
	info, err := input.Stat()
	if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		return errors.New("passive TLS input must be a local pipe")
	}
	output, err := os.OpenRoot(options.directory)
	if err != nil {
		return errors.New("passive TLS cannot open the output directory")
	}
	defer func() { _ = output.Close() }()
	publish := passivePublisher(output)
	warn := func(message string) { _, _ = fmt.Fprintln(cmd.ErrOrStderr(), message) }
	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return passivetls.Run(ctx, input, config, publish, warn)
}

func (options passiveOptions) validate() (passivetls.Config, error) {
	if options.input != "-" {
		return passivetls.Config{}, errors.New("passive TLS requires --input - for the authorized local pipe")
	}
	if strings.TrimSpace(options.directory) == "" || strings.Contains(options.directory, "://") ||
		strings.HasPrefix(options.directory, "//") || strings.HasPrefix(options.directory, `\\`) {
		return passivetls.Config{}, errors.New("passive TLS requires an existing local --output-dir")
	}
	attribution := model.TLSRecords{Listener: options.listener, Side: options.side,
		Source: model.SourceID(options.source), Scope: model.SourceID(options.scope)}
	listener, side, err := attribution.NativeAttribution()
	if err != nil || !attribution.Source.Valid() || !attribution.Scope.Valid() {
		return passivetls.Config{}, errors.New("passive TLS requires an approved listener, side, source and scope")
	}
	if options.version != "1.6" && options.version != "1.7" {
		return passivetls.Config{}, errors.New("--output-version must be 1.6 or 1.7")
	}
	if options.duration < time.Second || options.duration > time.Hour {
		return passivetls.Config{}, errors.New("--window must be between 1s and 1h")
	}
	return passivetls.Config{
		Window: observationwindow.Config{
			Duration: options.duration, LateGrace: min(options.duration, 5*time.Second),
			MaxFutureSkew: min(options.duration, time.Second),
			MaxGroups:     256, MaxEventIDs: 4096, MaxPending: 4, MaxEventBytes: 4096, MaxDocumentBytes: 2 << 20,
		},
		CBOM:  model.CBOM{Version: options.version, SourceID: attribution.Source},
		Scope: tlsrecords.ImportScope{Source: attribution.Source, Scope: attribution.Scope, Listener: listener, Side: side},
	}, nil
}

func passivePublisher(output *os.Root) func([]byte) error {
	runID := uuid.NewString()
	var sequence uint64
	return func(document []byte) error {
		name := fmt.Sprintf("tls-%s-%08d.json", runID, sequence+1)
		temp := name + ".tmp"
		file, err := output.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		_, writeErr := file.Write(document)
		closeErr := file.Close()
		if err := errors.Join(writeErr, closeErr); err != nil {
			_ = output.Remove(temp)
			return err
		}
		if err := output.Rename(temp, name); err != nil {
			_ = output.Remove(temp)
			return err
		}
		sequence++
		return nil
	}
}
