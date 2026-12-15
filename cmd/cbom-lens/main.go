//go:build !sensor_minimal

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/OmniTrustILM/cbom-lens/internal/log"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/service"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

var (
	userConfigPath string // /default/config/path/cbom-lens on given OS

	flagConfigFilePath     string // value of --config flag
	flagVerbose            bool   // value of --verbose flag
	flagResolvedScanConfig bool
)

var rootCmd = &cobra.Command{
	Use:          "cbom-lens",
	Short:        "Tool detecting secrets and providing BOM",
	SilenceUsage: true,
}

var runCmd = &cobra.Command{
	Use:   "run",
	Short: "run command reads the configuration and executes the scan",
	RunE:  doRun,
}

var scanCmd = &cobra.Command{
	Use:    "_scan",
	Short:  "internal scan command",
	RunE:   doScan,
	Hidden: true,
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "version provides a version of CBOM-Lens",
	RunE:  doVersion,
}

func init() {
	// user configuration
	d, err := os.UserConfigDir()
	if err != nil {
		panic(err)
	}
	userConfigPath = filepath.Join(d, "cbom-lens")
}

func main() {
	// root flags
	rootCmd.PersistentFlags().StringVar(&flagConfigFilePath, "config", "", "Config file to load - default is cbom-lens.yaml in current directory or in "+userConfigPath)
	rootCmd.PersistentFlags().BoolVar(&flagVerbose, "verbose", false, "verbose logging")

	// never print messages and usage
	rootCmd.SilenceErrors = true
	rootCmd.SilenceUsage = true

	rootCmd.AddCommand(runCmd)
	rootCmd.AddCommand(newScanImageCommand("cbom_lens"))
	rootCmd.AddCommand(newScanArtifactCommand())
	rootCmd.AddCommand(newEnrichCommand())
	rootCmd.AddCommand(newImportObservationsCommand())
	rootCmd.AddCommand(newObserveTLSCommand())
	scanCmd.Flags().BoolVar(&flagResolvedScanConfig, "resolved-config", false, "Read an already resolved scan configuration from stdin")
	rootCmd.AddCommand(scanCmd)
	rootCmd.AddCommand(versionCmd, newCapabilitiesCommand(standardCapabilities()))

	if cmd, err := rootCmd.ExecuteC(); err != nil {
		slog.Error("cbom-lens failed", "err", err)
		if strings.HasPrefix(err.Error(), "unknown command") {
			_ = rootCmd.Help() // ./cmd bflmp
		} else if cmd.Name() != importObservationsCommandName && cmd.Name() != observeTLSCommandName {
			_ = cmd.Help() // ./cmd run gfagf (extra arg)
		}
		os.Exit(1)
	}
}

func doScan(cmd *cobra.Command, args []string) error {
	if flagConfigFilePath == "" {
		return fmt.Errorf("--config is mandatory flag for this command")
	}
	configPath = flagConfigFilePath
	ctx := cmd.Context()

	if flagVerbose {
		// initialize logging
		ctx = initDoScanLog(ctx, flagVerbose)
	}

	var config model.Scan
	var err error
	if flagResolvedScanConfig {
		if configPath != "-" {
			return errors.New("--resolved-config requires --config -")
		}
		if err := enterDiscoveryScanJob(); err != nil {
			return errors.New("cannot join the discovery scan job")
		}
		config, err = model.LoadResolvedScanConfigFromStdin()
	} else {
		config, err = model.LoadScanConfigFromPath(configPath)
	}
	if err != nil {
		if configPath == "-" {
			return fmt.Errorf("loading config: %w", err)
		}
		// Allow the same config file to be used with the supervisor and scan commands.
		serviceConfig, fallbackErr := model.LoadConfigFromPath(configPath)
		if fallbackErr != nil {
			return fmt.Errorf("loading config fail: %w", errors.Join(err, fallbackErr))
		}
		config = scanConfig(serviceConfig)
	}

	// --verbose has a precedence over config file
	if flagVerbose {
		config.Service.Verbose = true
	} else if !flagVerbose && config.Service.Verbose {
		ctx = initDoScanLog(ctx, true)
	} else {
		ctx = initDoScanLog(ctx, false)
	}

	slog.DebugContext(ctx, "_scan", "configPath", configPath)

	counter := stats.New("cbom_lens")
	lens, err := NewLens(ctx, counter, config)
	if err != nil {
		return err
	}
	return lens.Do(ctx, os.Stdout)
}

func initDoScanLog(ctx context.Context, verbose bool) context.Context {
	slog.SetDefault(log.New(verbose))
	attrs := slog.Group("cbom-lens",
		slog.String("cmd", "_scan"),
		slog.Int("pid", os.Getpid()),
	)
	return log.ContextAttrs(ctx, attrs)
}

func doRun(cmd *cobra.Command, args []string) error {
	if len(args) > 0 {
		return fmt.Errorf("unsupported arguments: %s", strings.Join(args, ", "))
	}
	config, err := loadConfig(cmd, args)
	if err != nil {
		return err
	}

	ctx := cmd.Context()

	attrs := slog.Group("cbom-lens",
		slog.String("cmd", "run"),
		slog.Int("pid", os.Getpid()),
	)
	ctx = log.ContextAttrs(ctx, attrs)

	scan := scanConfig(config)
	scan.Service.Verbose = flagVerbose || scan.Service.Verbose
	if config.Service.Mode == model.ServiceModeDiscovery {
		return runDiscovery(ctx, config.Service, scan)
	}

	supervisor, err := service.NewSupervisor(ctx, config)
	if err != nil {
		return err
	}
	errChan := make(chan error, 1)
	go func() {
		defer close(errChan)
		errChan <- supervisor.Do(ctx)
	}()
	supervisor.AddJob(ctx, configPath, scan)
	if config.Service.Mode == model.ServiceModeManual {
		supervisor.Start("**")
	}
	return <-errChan
}

func scanConfig(cfg model.Config) model.Scan {
	return model.Scan{
		Version:              cfg.Version,
		Filesystem:           cfg.Filesystem,
		Containers:           cfg.Containers,
		Ports:                cfg.Ports,
		IKEv2:                cfg.IKEv2,
		Registry:             cfg.Registry,
		TLSRecords:           cfg.TLSRecords,
		ApplianceTLS:         cfg.ApplianceTLS,
		Service:              cfg.Service.ServiceFields,
		CBOM:                 cfg.CBOM,
		ExternalObservations: cfg.ExternalObservations,
	}
}

func loadConfig(_ *cobra.Command, _ []string) (model.Config, error) {
	if envConfig, ok := os.LookupEnv("CBOMLENSCONFIG"); ok {
		configPath = envConfig
	} else if flagConfigFilePath != "" {
		configPath = flagConfigFilePath
	} else {
		for _, d := range []string{userConfigPath, "."} {
			path := filepath.Join(d, "cbom-lens.yaml")
			if exists(path) {
				configPath = path
				break
			}
		}
	}

	var config model.Config

	// store default configuration
	if configPath == "" {
		config = model.DefaultConfig(context.Background())
		configPath = filepath.Join(userConfigPath, "cbom-lens.yaml")
		err := os.MkdirAll(filepath.Dir(configPath), 0755)
		if err != nil {
			return config, fmt.Errorf("creating directory %s: %w", filepath.Dir(configPath), err)
		}

		f, err := os.Create(configPath)
		if err != nil {
			return config, fmt.Errorf("creating file %s: %w", configPath, err)
		}
		defer func() {
			_ = f.Close()
		}()
		enc := yaml.NewEncoder(f)
		err = enc.Encode(config)
		if err != nil {
			return config, fmt.Errorf("storing configuration: %w", err)
		}
	} else {
		var err error
		config, err = model.LoadConfigFromPath(configPath)
		if err != nil {
			return config, err
		}
	}

	// --verbose has a precedence over config file
	if flagVerbose {
		config.Service.Verbose = true
	}

	// initialize logging
	slog.SetDefault(log.New(config.Service.Verbose))

	slog.Debug("cbom-lens run", "configPath", configPath)
	return config, nil
}

func exists(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	return info.Mode().IsRegular()
}
