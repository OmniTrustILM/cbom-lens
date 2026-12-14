package lens_test

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/bom"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/specs-go"
	oci "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/require"
)

const (
	localImageRepository = "registry.example.test/team/image"
	localImageReference  = localImageRepository + ":1.0"
	localImagePlatform   = "linux/amd64"
	localImageCertPath   = "etc/ssl/current #1.pem"
)

func TestLocalImageEntryPoints(t *testing.T) {
	t.Setenv("DOCKER_HOST", "unix:///nonexistent/cbom-lens-test.sock")
	root := t.TempDir()
	layout := filepath.Join(root, "layout")
	manifest := writeLocalImageFixture(t, layout, true)
	workingDirectory := t.TempDir()

	run := func(t *testing.T, args ...string) ([]byte, string, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, lensPath, args...)
		cmd.Dir = workingDirectory
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		output, err := cmd.Output()
		require.NoError(t, ctx.Err(), "command did not exit promptly: %s", stderr.String())
		return output, stderr.String(), err
	}

	t.Run("command with selectors", func(t *testing.T) {
		output, stderr, err := run(t, "scan-image", layout, "--reference", localImageReference, "--platform", localImagePlatform)
		require.NoError(t, err, "%s", stderr)
		requireLocalImageBOM(t, output, manifest, cdx.SpecVersion1_7, true)
		requireLocalImageCoverage(t, output, stats.OutcomePartial, 2, 1, stats.ReasonSizeLimit)
	})

	t.Run("YAML worker with relative path and source detector", func(t *testing.T) {
		config := writeLocalImageConfig(t, root, localImagePlatform, "[pem]")
		output, stderr, err := run(t, "run", "--config", config)
		require.NoError(t, err, "%s", stderr)
		requireLocalImageBOM(t, output, manifest, cdx.SpecVersion1_6, true)
	})

	t.Run("YAML source disables byte detectors", func(t *testing.T) {
		config := writeLocalImageConfig(t, root, localImagePlatform, "[]")
		output, stderr, err := run(t, "run", "--config", config)
		require.NoError(t, err, "%s", stderr)
		requireLocalImageBOM(t, output, manifest, cdx.SpecVersion1_6, false)
		requireLocalImageCoverage(t, output, stats.OutcomeExcluded, 2, 0, stats.ReasonSizeLimit, stats.ReasonDisabled)
	})

	t.Run("empty image reports complete coverage", func(t *testing.T) {
		layout := filepath.Join(root, "empty")
		manifest := writeLocalImageFixture(t, layout, false)
		output, stderr, err := run(t, "scan-image", layout)
		require.NoError(t, err, "%s", stderr)
		requireLocalImageBOM(t, output, manifest, cdx.SpecVersion1_7, false)
		requireLocalImageCoverage(t, output, stats.OutcomeComplete, 0, 0)
	})

	t.Run("command selection failure", func(t *testing.T) {
		output, stderr, err := run(t, "scan-image", layout, "--platform", "linux/s390x")
		require.Error(t, err)
		require.NotContains(t, string(output), `"bomFormat"`)
		require.Contains(t, stderr, "no image matches")
	})

	t.Run("YAML worker selection failure with another source", func(t *testing.T) {
		filesystem := filepath.Join(root, "filesystem")
		require.NoError(t, os.Mkdir(filesystem, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(filesystem, "certificate.pem"), certPEM, 0o600))
		config := writeLocalImageConfig(t, root, "linux/s390x", "[pem]")
		yaml, err := os.ReadFile(config)
		require.NoError(t, err)
		yaml = append(yaml, "filesystem:\n  enabled: true\n  paths: [./filesystem]\n"...)
		require.NoError(t, os.WriteFile(config, yaml, 0o600))
		output, stderr, err := run(t, "run", "--config", config)
		require.Error(t, err)
		require.NotContains(t, string(output), `"bomFormat"`)
		require.Contains(t, stderr, "no image matches")
	})
}

func writeLocalImageConfig(t *testing.T, root, platform, detectors string) string {
	t.Helper()
	const yaml = `version: 0
service:
  mode: manual
cbom:
  version: "1.6"
containers:
  enabled: true
  detectors: [x509]
  config:
    - type: local
      path: ./layout
      reference: %s
      platform: %s
      detectors: %s
`
	path := filepath.Join(root, "scan.yaml")
	require.NoError(t, os.WriteFile(path, fmt.Appendf(nil, yaml, localImageReference, platform, detectors), 0o600))
	return path
}

func requireLocalImageBOM(t *testing.T, output []byte, manifest oci.Manifest, version cdx.SpecVersion, wantCertificate bool) {
	t.Helper()
	schema, err := bom.NewValidator(version)
	require.NoError(t, err)
	require.NoError(t, schema.ValidateBytes(output))
	var document cdx.BOM
	require.NoError(t, json.Unmarshal(output, &document))
	require.Equal(t, version, document.SpecVersion)
	require.NotNil(t, document.Metadata)
	require.NotNil(t, document.Metadata.Component)
	require.Equal(t, cdx.ComponentTypeContainer, document.Metadata.Component.Type)
	require.Equal(t, localImageRepository, document.Metadata.Component.Name)
	manifestBytes, err := json.Marshal(manifest)
	require.NoError(t, err)
	manifestDigest := digest.FromBytes(manifestBytes).String()
	require.Equal(t, manifestDigest, document.Metadata.Component.Version)

	if !wantCertificate {
		require.True(t, document.Components == nil || len(*document.Components) == 0)
		return
	}
	require.NotNil(t, document.Components)
	var occurrences []cdx.EvidenceOccurrence
	for _, component := range *document.Components {
		if component.CryptoProperties != nil && component.CryptoProperties.AssetType == cdx.CryptoAssetTypeCertificate {
			require.NotNil(t, component.Evidence)
			require.NotNil(t, component.Evidence.Occurrences)
			occurrences = append(occurrences, *component.Evidence.Occurrences...)
		}
	}
	require.Len(t, occurrences, 1, "the removed lower-layer path must not appear")
	location, err := url.Parse(occurrences[0].Location)
	require.NoError(t, err)
	require.Equal(t, "/"+localImageReference+"/"+localImageCertPath, location.Path)
	var details model.ObservationContext
	require.NoError(t, json.Unmarshal([]byte(occurrences[0].AdditionalContext), &details))
	require.Equal(t, manifestDigest, details.Origin.Digest)
	require.Equal(t, manifest.Config.Digest.String(), details.Origin.ConfigDigest)
	require.Equal(t, manifest.Layers[0].Digest.String(), details.Origin.LayerDiffID)
	require.Equal(t, localImagePlatform, details.Origin.Platform)
}

func requireLocalImageCoverage(t *testing.T, output []byte, outcome stats.CoverageOutcome, considered, inspected uint64, reasons ...stats.CoverageReason) {
	t.Helper()
	var document cdx.BOM
	require.NoError(t, json.Unmarshal(output, &document))
	require.NotNil(t, document.Metadata)
	require.NotNil(t, document.Metadata.Properties)
	for _, property := range *document.Metadata.Properties {
		if property.Name != "cbom-lens:scan:coverage:v1" {
			continue
		}
		var report stats.CoverageReport
		require.NoError(t, json.Unmarshal([]byte(property.Value), &report))
		require.Len(t, report.Sources, 1)
		source := report.Sources[0]
		require.Equal(t, stats.SourceContainerImage, source.Kind)
		require.Equal(t, stats.ScopeImage, source.Scope)
		require.Equal(t, outcome, source.Outcome)
		require.Equal(t, stats.CoverageCounts{
			Considered: new(considered), Inspected: new(inspected),
			Excluded: new(considered - inspected), Failed: new(uint64(0)),
		}, source.Counts)
		require.ElementsMatch(t, reasons, source.Reasons)
		return
	}
	t.Fatal("missing local image coverage")
}

func writeLocalImageFixture(t *testing.T, dir string, withFiles bool) oci.Manifest {
	t.Helper()
	if !withFiles {
		return writeLocalImageFixtureLayers(t, dir)
	}
	return writeLocalImageFixtureLayers(t, dir, map[string][]byte{
		localImageCertPath: certPEM, "etc/ssl/deleted.pem": certPEM,
		"oversized.bin": make([]byte, model.MaxScanFileSize+1),
	}, map[string][]byte{"etc/ssl/.wh.deleted.pem": nil})
}

func writeLocalImageFixtureLayers(t *testing.T, dir string, entries ...map[string][]byte) oci.Manifest {
	t.Helper()
	write := func(name string, data []byte) {
		path := filepath.Join(dir, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
		require.NoError(t, os.WriteFile(path, data, 0o600))
	}
	encode := func(value any) []byte {
		data, err := json.Marshal(value)
		require.NoError(t, err)
		return data
	}
	blob := func(mediaType string, data []byte) oci.Descriptor {
		d := digest.FromBytes(data)
		write("blobs/sha256/"+d.Encoded(), data)
		return oci.Descriptor{MediaType: mediaType, Digest: d, Size: int64(len(data))}
	}
	layer := func(members map[string][]byte) oci.Descriptor {
		var buf bytes.Buffer
		tarWriter := tar.NewWriter(&buf)
		for name, data := range members {
			require.NoError(t, tarWriter.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data))}))
			_, err := tarWriter.Write(data)
			require.NoError(t, err)
		}
		require.NoError(t, tarWriter.Close())
		return blob(oci.MediaTypeImageLayer, buf.Bytes())
	}
	var layers []oci.Descriptor
	var diffIDs []digest.Digest
	for _, members := range entries {
		descriptor := layer(members)
		layers = append(layers, descriptor)
		diffIDs = append(diffIDs, descriptor.Digest)
	}
	platform := oci.Platform{OS: "linux", Architecture: "amd64"}
	config := blob(oci.MediaTypeImageConfig, encode(oci.Image{
		Platform: platform,
		RootFS:   oci.RootFS{Type: "layers", DiffIDs: diffIDs},
	}))
	manifest := oci.Manifest{
		Versioned: specs.Versioned{SchemaVersion: 2},
		Config:    config,
		Layers:    layers,
	}
	selected := blob(oci.MediaTypeImageManifest, encode(manifest))
	selected.Platform = &platform
	selected.Annotations = map[string]string{oci.AnnotationRefName: localImageReference}
	write("index.json", encode(oci.Index{Versioned: specs.Versioned{SchemaVersion: 2}, Manifests: []oci.Descriptor{selected}}))
	write("oci-layout", encode(oci.ImageLayout{Version: oci.ImageLayoutVersion}))
	return manifest
}
