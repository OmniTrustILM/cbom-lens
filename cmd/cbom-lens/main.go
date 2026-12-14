package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/dscvr"
	"github.com/OmniTrustILM/cbom-lens/internal/log"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/service"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

const defaultHttpServerGracefulPeriod = 5 * time.Second

var version = "dev"

var (
	userConfigPath string // /default/config/path/cbom-lens on given OS
	configPath     string // actual config file used (if loaded)

	flagConfigFilePath string // value of --config flag
	flagVerbose        bool   // value of --verbose flag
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
	rootCmd.AddCommand(scanCmd)
	rootCmd.AddCommand(versionCmd)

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

func doVersion(cmd *cobra.Command, args []string) error {
	if configPath != "" {
		fmt.Printf("config: %s\n", configPath)
	}
	fmt.Printf("cbom-lens: %s\n", version)

	info, ok := debug.ReadBuildInfo()
	if !ok || info == nil {
		fmt.Printf("build info not available\n")
	} else {
		fmt.Printf("go:     %s\n", info.GoVersion)
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				fmt.Printf("commit: %s\n", s.Value)
			case "vcs.time":
				fmt.Printf("date:   %s\n", s.Value)
			case "vcs.modified":
				fmt.Printf("dirty:  %s\n", s.Value)
			}
		}
	}
	fmt.Println()

	return nil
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

	config, err := model.LoadScanConfigFromPath(configPath)
	if err != nil {
		if configPath == "-" {
			return fmt.Errorf("loading config: %w", err)
		}
		// Allow the same config file to be used with the supervisor and scan commands.
		serviceConfig, fallbackErr := model.LoadConfigFromPath(configPath)
		if fallbackErr != nil {
			return fmt.Errorf("loading config fail: %w", errors.Join(err, fallbackErr))
		}
		config = model.Scan{
			Version:      0,
			Filesystem:   serviceConfig.Filesystem,
			Containers:   serviceConfig.Containers,
			Ports:        serviceConfig.Ports,
			IKEv2:        serviceConfig.IKEv2,
			Registry:     serviceConfig.Registry,
			TLSRecords:   serviceConfig.TLSRecords,
			ApplianceTLS: serviceConfig.ApplianceTLS,
			Service:      serviceConfig.Service.ServiceFields,
			CBOM:         serviceConfig.CBOM,

			ExternalObservations: serviceConfig.ExternalObservations,
		}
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

	supervisor, err := service.NewSupervisor(ctx, config)
	if err != nil {
		return err
	}

	var dscvrSrv *dscvr.Server
	if config.Service.Mode == model.ServiceModeDiscovery {
		if dscvrSrv, err = configureDiscovery(ctx, config, supervisor, configPath); err != nil {
			return err
		}
	}

	errChan := make(chan error, 1)
	go func() {
		defer close(errChan)
		errChan <- supervisor.Do(ctx)
	}()
	supervisor.AddJob(ctx, configPath, model.Scan{
		Version:      0,
		Filesystem:   config.Filesystem,
		Containers:   config.Containers,
		Ports:        config.Ports,
		IKEv2:        config.IKEv2,
		Registry:     config.Registry,
		TLSRecords:   config.TLSRecords,
		ApplianceTLS: config.ApplianceTLS,
		Service: model.ServiceFields{
			Verbose: flagVerbose || config.Service.Verbose,
			Log:     config.Service.Log,
		},
		CBOM:                 config.CBOM,
		ExternalObservations: config.ExternalObservations,
	})

	var discoveryHttp *http.Server
	switch config.Service.Mode {
	case model.ServiceModeManual:
		supervisor.Start("**")

	case model.ServiceModeDiscovery:
		discoveryHttp = &http.Server{
			Addr:    config.Service.Server.Addr.String(),
			Handler: dscvrSrv.Handler(),
		}

		go func() {
			slog.InfoContext(ctx, "Starting http server.", slog.String("addr", config.Service.Server.Addr.String()))
			if err := discoveryHttp.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				slog.Error("`ListenAndServe()` failed.", slog.String("error", err.Error()))
			}
		}()
		if err := dscvrSrv.RegisterConnector(ctx); err != nil {
			return err
		}
	}

	retErr := <-errChan

	if discoveryHttp != nil {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), defaultHttpServerGracefulPeriod)
		defer shutdownCancel()

		if err := discoveryHttp.Shutdown(shutdownCtx); err != nil {
			slog.InfoContext(ctx, "Discovery server shutdown error.", slog.String("error", err.Error()))
		} else {
			slog.InfoContext(ctx, "Discovery server shutdown gracefully.")
		}
	}
	if dscvrSrv != nil {
		dscvrSrv.Close(ctx)
	}

	return retErr
}

func configureDiscovery(ctx context.Context, config model.Config, supervisor *service.Supervisor, jobName string) (*dscvr.Server, error) {
	server, err := dscvr.New(ctx, config.Service, supervisor, jobName)
	if err != nil {
		return nil, err
	}

	var uploaders []model.Uploader
	if config.Service.Dir != "" {
		uploader, err := service.NewOSRootUploader(config.Service.Dir)
		if err != nil {
			return nil, err
		}
		uploaders = append(uploaders, uploader)
	}
	bomUploader, err := service.NewBOMRepoUploader(config.Service.Repository.URL, config.CBOM.Version)
	if err != nil {
		return nil, err
	}
	bomUploader = bomUploader.WithUploadCallback(server.UploadedCallback)
	uploaders = append(uploaders, bomUploader)
	supervisor.WithUploaders(ctx, uploaders...)
	return server, nil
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
