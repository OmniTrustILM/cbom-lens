//go:build !sensor_minimal

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/bom"
	dscvrv2 "github.com/OmniTrustILM/cbom-lens/internal/dscvr/v2"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/observations"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/OmniTrustILM/cbom-lens/internal/walk"
	"gopkg.in/yaml.v3"
)

func executeDiscoveryScan(ctx context.Context, scan model.Scan, window dscvrv2.Window) (dscvrv2.ScanResult, error) {
	if window.Since != nil {
		return scanObservationWindow(ctx, scan, *window.Since, window.Until)
	}
	output, err := executeFullDiscoveryScan(ctx, scan)
	if err != nil {
		return dscvrv2.ScanResult{}, err
	}
	outcome, err := fullDiscoveryOutcome(output)
	return dscvrv2.ScanResult{Document: output, Outcome: outcome}, err
}

func executeFullDiscoveryScan(ctx context.Context, scan model.Scan) ([]byte, error) {
	executable, err := os.Executable()
	if err != nil {
		return nil, errors.New("cannot locate the scan executable")
	}
	raw, err := yaml.Marshal(scan)
	if err != nil {
		return nil, errors.New("cannot prepare the scan configuration")
	}
	// Reuse the normal scanner in an isolated child so the work slice can
	// cancel the scan without depending on individual detectors.
	cmd := exec.CommandContext(ctx, executable, "_scan", "--config", "-", "--resolved-config")
	cmd.Stdin = bytes.NewReader(raw)
	cmd.Env = slices.DeleteFunc(os.Environ(), func(item string) bool {
		name, _, _ := strings.Cut(item, "=")
		return strings.EqualFold(name, discoveryCheckpointKeyEnv)
	})
	cmd.Env = append(cmd.Env, "GODEBUG=tlssha1=1,x509rsacrt=0,x509negativeserial=1")
	cmd.WaitDelay = 200 * time.Millisecond
	var output discoveryDocumentBuffer
	cmd.Stdout = &output
	if err := runDiscoveryScanProcess(cmd); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("scan subprocess failed")
	}
	return output.buffer.Bytes(), nil
}

type discoveryDocumentBuffer struct {
	buffer bytes.Buffer
}

func (b *discoveryDocumentBuffer) Write(data []byte) (int, error) {
	const maxDocumentBytes = 64 << 20
	if len(data) > maxDocumentBytes-b.buffer.Len() {
		return 0, errors.New("discovery CBOM exceeds the publication limit")
	}
	return b.buffer.Write(data)
}

type discoveryCoverage struct {
	covered bool
	missed  bool
	failed  bool
}

func (c *discoveryCoverage) add(outcome stats.CoverageOutcome) {
	switch outcome {
	case stats.OutcomeComplete, stats.OutcomeExcluded:
		c.covered = true
	case stats.OutcomePartial:
		c.covered, c.missed = true, true
	case stats.OutcomeFailed:
		c.missed, c.failed = true, true
	default:
		c.missed = true
	}
}

func fullDiscoveryOutcome(document []byte) (dscvrv2.Outcome, error) {
	var inventory struct {
		Components []json.RawMessage `json:"components"`
		Services   []json.RawMessage `json:"services"`
		Metadata   struct {
			Properties []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"properties"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(document, &inventory); err != nil {
		return "", errors.New("cannot read the generated discovery CBOM")
	}
	var coverage discoveryCoverage
	for _, property := range inventory.Metadata.Properties {
		if err := coverage.addProperty(property.Name, property.Value); err != nil {
			return "", err
		}
	}
	empty := len(inventory.Components) == 0 && len(inventory.Services) == 0
	if coverage.failed && !coverage.covered && empty {
		return "", errors.New("selected sources could not be inspected")
	}
	if coverage.missed {
		return dscvrv2.OutcomePartial, nil
	}
	if empty {
		return dscvrv2.OutcomeEmpty, nil
	}
	return dscvrv2.OutcomeComplete, nil
}

func (c *discoveryCoverage) addProperty(name, value string) error {
	switch name {
	case "cbom-lens:scan:coverage:v1":
		var report stats.CoverageReport
		if err := json.Unmarshal([]byte(value), &report); err != nil {
			return errors.New("cannot read scan coverage")
		}
		for _, source := range report.Sources {
			c.add(source.Outcome)
		}
		c.missed = c.missed || report.Truncated
	case model.ExternalObservationCoverageProperty:
		var report struct {
			Coverage struct {
				Outcome stats.CoverageOutcome `json:"outcome"`
			} `json:"coverage"`
		}
		if err := json.Unmarshal([]byte(value), &report); err != nil {
			return errors.New("cannot read observation coverage")
		}
		c.add(report.Coverage.Outcome)
	}
	return nil
}

func externalObservationsOnly(scan model.Scan) bool {
	return scan.ExternalObservations != nil &&
		!scan.Filesystem.Enabled && !scan.Containers.Enabled && !scan.Ports.Enabled &&
		!scan.Registry.Enabled && scan.IKEv2 == nil && scan.ApplianceTLS == nil && scan.TLSRecords == nil
}

func discoveryWindowAvailable(ctx context.Context, scan model.Scan) bool {
	if !externalObservationsOnly(scan) {
		return false
	}
	documents, err := readObservationFiles(ctx, scan.ExternalObservations.Paths)
	if err != nil || len(documents) == 0 {
		return false
	}
	for _, doc := range documents {
		if !doc.CanFilterByTime() || doc.DiscoveryCoverage() != stats.OutcomeComplete {
			return false
		}
	}
	return true
}

func scanObservationWindow(ctx context.Context, scan model.Scan, since, until time.Time) (dscvrv2.ScanResult, error) {
	if !externalObservationsOnly(scan) {
		return dscvrv2.ScanResult{}, errors.New("incremental discovery requires external observations as the only scan source")
	}
	documents, err := readObservationFiles(ctx, scan.ExternalObservations.Paths)
	if err != nil {
		return dscvrv2.ScanResult{}, err
	}
	changed := false
	for index, doc := range documents {
		if err := ctx.Err(); err != nil {
			return dscvrv2.ScanResult{}, err
		}
		filtered, found, err := doc.DiscoveryWindow(since, until)
		if err != nil {
			return dscvrv2.ScanResult{}, err
		}
		if filtered.DiscoveryCoverage() != stats.OutcomeComplete {
			return dscvrv2.ScanResult{Outcome: dscvrv2.OutcomePartial}, nil
		}
		changed = changed || found
		documents[index] = filtered
	}
	if !changed {
		return dscvrv2.ScanResult{Outcome: dscvrv2.OutcomeNoChanges}, nil
	}
	builder, err := bom.NewBuilder(scan.CBOM)
	if err != nil {
		return dscvrv2.ScanResult{}, err
	}
	if err := observations.AddToBOM(ctx, builder, documents); err != nil {
		return dscvrv2.ScanResult{}, err
	}
	var output discoveryDocumentBuffer
	err = builder.WithGeneratorVersion(version).WithClock(func() time.Time { return until }).AsJSON(ctx, &output)
	return dscvrv2.ScanResult{Document: output.buffer.Bytes(), Outcome: dscvrv2.OutcomeComplete}, err
}

func discoverySourceIdentity(ctx context.Context, scan model.Scan) (string, error) {
	digest := sha256.New()
	_, _ = fmt.Fprintf(digest, "%q\n", version)
	hostBound, err := discoveryUsesLocalSources(scan)
	if err != nil {
		return "", err
	}
	if hostBound {
		host, err := os.Hostname()
		if err != nil || host == "" {
			return "", errors.New("cannot identify the local scan host")
		}
		_, _ = fmt.Fprintf(digest, "%q\n", host)
	}
	if discoveryUsesWorkingDirectory(scan) {
		dir, err := os.Getwd()
		if err != nil {
			return "", errors.New("cannot identify the scan working directory")
		}
		_, _ = fmt.Fprintf(digest, "%q\n", dir)
	}
	if scan.ExternalObservations != nil {
		for _, path := range scan.ExternalObservations.Paths {
			contents, err := hashDiscoveryObservation(ctx, path)
			if err != nil {
				return "", err
			}
			digest.Write(contents)
		}
	}
	return hex.EncodeToString(digest.Sum(nil)), ctx.Err()
}

func discoveryUsesLocalSources(scan model.Scan) (bool, error) {
	if (scan.Filesystem.Enabled && scan.CBOM.SourceID == "") || scan.Registry.Enabled ||
		scan.TLSRecords != nil || scan.ApplianceTLS != nil {
		return true, nil
	}
	if scan.Containers.Enabled && slices.ContainsFunc(scan.Containers.Config, func(source model.ContainerConfig) bool {
		return source.Type == model.ContainerTypeLocal || walk.ContainerUsesLocalNamespace(source)
	}) {
		return true, nil
	}
	return discoveryUsesLocalNetwork(scan.Ports, scan.IKEv2)
}

func discoveryUsesLocalNetwork(ports model.Ports, ike *model.IKEv2) (bool, error) {
	if ports.Enabled {
		targets, err := ports.TargetPrefixes()
		if err != nil {
			return false, err
		}
		loopback, _ := targetAddressScopes(targets)
		if len(targets) == 0 || loopback || ports.NetworkID == "" {
			return true, nil
		}
	}
	if ike == nil {
		return false, nil
	}
	targets, err := ike.Endpoints()
	if err != nil {
		return false, err
	}
	return ike.NetworkID == "" || slices.ContainsFunc(targets, func(target netip.AddrPort) bool {
		return target.Addr().IsLoopback()
	}), nil
}

func discoveryUsesWorkingDirectory(scan model.Scan) bool {
	isRelative := func(path string) bool { return !filepath.IsAbs(path) }
	filesystem := scan.Filesystem
	if filesystem.Enabled && ((len(filesystem.Paths) == 0 && len(filesystem.Roots) == 0) ||
		slices.ContainsFunc(filesystem.Paths, isRelative) ||
		slices.ContainsFunc(filesystem.Roots, func(root model.FilesystemRoot) bool { return isRelative(root.Path) })) {
		return true
	}
	if (scan.TLSRecords != nil && isRelative(scan.TLSRecords.Path)) ||
		(scan.ApplianceTLS != nil && isRelative(scan.ApplianceTLS.Path)) {
		return true
	}
	if scan.Containers.Enabled && slices.ContainsFunc(scan.Containers.Config, func(source model.ContainerConfig) bool {
		return source.Type == model.ContainerTypeLocal && isRelative(source.Path)
	}) {
		return true
	}
	return scan.ExternalObservations != nil && slices.ContainsFunc(scan.ExternalObservations.Paths, isRelative)
}

func hashDiscoveryObservation(ctx context.Context, path string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	file, reason := openRegularScanInput(path)
	if reason != "" {
		return nil, errors.New("cannot open the discovery observation file")
	}
	defer func() { _ = file.Close() }()
	digest := sha256.New()
	const maxObservationBytes = 1 << 20
	read := discoveryReadFunc(func(data []byte) (int, error) {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		return file.Read(data)
	})
	count, err := io.Copy(digest, io.LimitReader(read, maxObservationBytes+1))
	if err != nil || count > maxObservationBytes {
		return nil, errors.New("cannot hash the discovery observation file")
	}
	return digest.Sum(nil), nil
}

type discoveryReadFunc func([]byte) (int, error)

func (read discoveryReadFunc) Read(data []byte) (int, error) {
	return read(data)
}
