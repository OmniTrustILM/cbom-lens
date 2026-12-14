//go:build sensor_minimal

package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/bom"
	"github.com/OmniTrustILM/cbom-lens/internal/log"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/service"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/OmniTrustILM/cbom-lens/internal/walk"
)

// Lens holds the shared filesystem scanner state used by this build.
type Lens struct {
	config    model.Scan
	detectors []service.Detector
	observe   func(service.DetectorExecution)
	counter   *stats.Stats
	coverage  *stats.Coverage
	sourceID  string
}

func minimalDetectorNames() []model.DetectorName {
	return []model.DetectorName{model.DetectorX509, model.DetectorPEM}
}

func minimalLimits() sensorLimits {
	return sensorLimits{FilesystemEntries: 10000, EvidenceRecords: 2500, OutputBytes: 8 << 20, ScanSeconds: 120, Workers: 1}
}

func minimalCapabilities() compiledCapabilities {
	limits := minimalLimits()
	return compiledCapabilities{
		Profile:      "minimal",
		Commands:     []string{"run"},
		Sources:      []string{"filesystem"},
		Detectors:    minimalDetectorNames(),
		ServiceModes: []string{model.ServiceModeManual},
		Outputs:      []string{"stdout", "directory"},
		Limits:       &limits,
	}
}

func validateMinimalConfig(config model.Config) error {
	unsupported := "minimal profile does not support %s"
	switch {
	case config.Service.Repository != nil:
		return fmt.Errorf(unsupported, "service.repository")
	case config.Service.Schedule != nil:
		return fmt.Errorf(unsupported, "service.schedule")
	case config.Service.Log != "" && config.Service.Log != model.LogStderr:
		return fmt.Errorf(unsupported, "service.log other than stderr")
	case config.Containers.Enabled:
		return fmt.Errorf(unsupported, "containers")
	case config.Ports.Enabled:
		return fmt.Errorf(unsupported, "ports")
	case config.IKEv2 != nil:
		return fmt.Errorf(unsupported, "ikev2")
	case config.Registry.Enabled:
		return fmt.Errorf(unsupported, "registry")
	case config.TLSRecords != nil:
		return fmt.Errorf(unsupported, "tls_records")
	case config.ApplianceTLS != nil:
		return fmt.Errorf(unsupported, "appliance_tls")
	case config.ExternalObservations != nil:
		return fmt.Errorf(unsupported, "external_observations")
	case config.Filesystem.TLSConfig:
		return fmt.Errorf(unsupported, "filesystem.tls_config")
	case !config.Filesystem.Enabled:
		return fmt.Errorf("minimal profile requires filesystem.enabled")
	}
	for _, extension := range config.CBOM.Extensions {
		if !strings.EqualFold(extension, "ilm") {
			return fmt.Errorf(unsupported, "the selected cbom.extensions entry")
		}
	}
	if err := validateMinimalDetectors(config.Filesystem.Detectors, "filesystem.detectors"); err != nil {
		return err
	}
	for i, root := range config.Filesystem.Roots {
		if err := validateMinimalDetectors(root.Detectors, fmt.Sprintf("filesystem.roots[%d].detectors", i)); err != nil {
			return err
		}
	}
	return nil
}

func validateMinimalDetectors(selection *model.DetectorSelection, path string) error {
	if selection == nil {
		return nil
	}
	supported := minimalDetectorNames()
	for _, name := range *selection {
		if !slices.Contains(supported, name) {
			return fmt.Errorf("minimal profile does not support detector %q in %s", name, path)
		}
	}
	return nil
}

func runSensor(ctx context.Context, path string, verbose bool, out io.Writer, limits sensorLimits) error {
	config, err := model.LoadConfigFromPath(path)
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}
	if err := validateMinimalConfig(config); err != nil {
		return err
	}
	slog.SetDefault(log.New(verbose || config.Service.Verbose))
	report, err := scanSensor(ctx, config, limits)
	if err != nil {
		return err
	}
	if config.Service.Dir != "" {
		return writeSensorReport(config.Service.Dir, report)
	}
	_, err = out.Write(report)
	return err
}

func scanSensor(parent context.Context, config model.Config, limits sensorLimits) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parent, time.Duration(limits.ScanSeconds)*time.Second)
	defer cancel()
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	sources, err := filesystemSources(config.Filesystem, minimalDetectorNames())
	if err != nil {
		return nil, err
	}
	lens := newSensorLens(config, sources)
	builder, err := bom.NewBuilder(config.CBOM)
	if err != nil {
		return nil, fmt.Errorf("creating CBOM builder: %w", err)
	}
	builder.WithSourceMetadata(model.SourceID(lens.sourceID), "")

	entries, evidenceRecords := 0, 0
	visit := walk.WithFilesystemVisit(func() bool {
		if entries == limits.FilesystemEntries {
			stop(fmt.Errorf("minimal profile filesystem entry limit exceeded (%d)", limits.FilesystemEntries))
			return false
		}
		entries++
		return true
	})
	consume := func(detection model.Detection) error {
		records := max(1, len(detection.Components)+len(detection.Dependencies)+len(detection.Observations)+len(detection.Rels))
		if records > limits.EvidenceRecords-evidenceRecords {
			stop(fmt.Errorf("minimal profile evidence record limit exceeded (%d)", limits.EvidenceRecords))
			return context.Cause(ctx)
		}
		evidenceRecords += records
		builder.AppendDetections(ctx, detection)
		return nil
	}
	for _, source := range sources {
		err := lens.scanFilesystem(ctx, source, nil, limits.Workers, consume, visit)
		if cause := context.Cause(ctx); cause != nil {
			return nil, fmt.Errorf("minimal scan stopped: %w", cause)
		}
		if err != nil {
			return nil, err
		}
	}

	report := boundedReport{limit: limits.OutputBytes}
	builder.WithCounter(lens.counter).WithCoverage(lens.coverage).WithGeneratorVersion(version)
	if err := builder.AsJSON(ctx, &report); err != nil {
		return nil, fmt.Errorf("formatting BOM as JSON: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("minimal scan stopped: %w", err)
	}
	return report.data.Bytes(), nil
}

func newSensorLens(config model.Config, sources []filesystemScanSource) Lens {
	requested := make(map[model.DetectorName]bool)
	for _, source := range sources {
		for _, name := range source.policy.Requested {
			requested[name] = true
		}
	}
	return Lens{
		config:    model.Scan{Filesystem: config.Filesystem},
		detectors: cryptoDetectors(requested, scanConverter(config.CBOM)),
		counter:   stats.NewLocal("cbom_lens"),
		coverage:  new(stats.Coverage),
		sourceID:  localSourceID(config.CBOM.SourceID),
	}
}

type boundedReport struct {
	data  bytes.Buffer
	limit int
}

func (r *boundedReport) Write(p []byte) (int, error) {
	if len(p) > r.limit-r.data.Len() {
		return 0, fmt.Errorf("minimal profile output byte limit exceeded (%d)", r.limit)
	}
	return r.data.Write(p)
}

func writeSensorReport(dir string, raw []byte) error {
	staging, err := os.CreateTemp(dir, ".cbom-lens-*")
	if err != nil {
		return fmt.Errorf("creating CBOM report: %w", err)
	}
	defer func() { _ = os.Remove(staging.Name()) }()
	_, writeErr := staging.Write(raw)
	closeErr := staging.Close()
	if writeErr != nil {
		return fmt.Errorf("writing CBOM report: %w", writeErr)
	}
	if closeErr != nil {
		return fmt.Errorf("closing CBOM report: %w", closeErr)
	}
	suffix := strings.TrimPrefix(filepath.Base(staging.Name()), ".cbom-lens-")
	filename := time.Now().Format("cbom-lens-2006-01-02-15-04-05-") + suffix + ".json"
	if err := os.Rename(staging.Name(), filepath.Join(dir, filename)); err != nil {
		return fmt.Errorf("publishing CBOM report: %w", err)
	}
	return nil
}

func (s Lens) addJVMPolicyAnalysis(*service.Scan, service.DetectorPolicy, string) {
	// JVM inventory is excluded from this profile.
}

func fatalSourceError(error) bool { return false }

func entryAnalysisSizeLimit(error) bool { return false }
