package model_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/OmniTrustILM/cbom-lens/internal/model"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestLoadDetectorSelections(t *testing.T) {
	const input = `
filesystem:
  enabled: true
  detectors: [pem, jvm_policy]
  roots:
    - path: root-a
      detectors: []
    - path: root-b
containers:
  enabled: true
  detectors: [x509]
  config:
    - name: first
      host: unix:///synthetic-first.sock
      detectors: [pem, leaks]
    - name: second
      host: unix:///synthetic-second.sock
registry:
  enabled: true
  detectors: []
  paths:
    - hive: HKCU
`
	cfg, err := model.LoadScanConfig(strings.NewReader(input))
	require.NoError(t, err)
	require.NotNil(t, cfg.Filesystem.Detectors)
	require.Equal(t, model.DetectorSelection{"pem", "jvm_policy"}, *cfg.Filesystem.Detectors)
	require.Len(t, cfg.Filesystem.Roots, 2)
	require.NotNil(t, cfg.Filesystem.Roots[0].Detectors)
	require.Empty(t, *cfg.Filesystem.Roots[0].Detectors)
	require.Nil(t, cfg.Filesystem.Roots[1].Detectors)
	require.Empty(t, cfg.Filesystem.Roots[0].Detectors.Or(cfg.Filesystem.Detectors).Effective())
	require.Contains(t, cfg.Filesystem.Roots[1].Detectors.Or(cfg.Filesystem.Detectors).Effective(), model.DetectorJVMPolicy)
	require.NotNil(t, cfg.Containers.Detectors)
	require.Equal(t, model.DetectorSelection{"x509"}, *cfg.Containers.Detectors)
	require.Len(t, cfg.Containers.Config, 2)
	require.NotNil(t, cfg.Containers.Config[0].Detectors)
	require.Equal(t, model.DetectorSelection{"pem", "leaks"}, *cfg.Containers.Config[0].Detectors)
	require.Nil(t, cfg.Containers.Config[1].Detectors)
	require.NotNil(t, cfg.Registry.Detectors)
	require.Empty(t, *cfg.Registry.Detectors)

	// Service jobs pass YAML to the next scan process.
	out, err := yaml.Marshal(cfg)
	require.NoError(t, err)
	next, err := model.LoadScanConfig(strings.NewReader(string(out)))
	require.NoError(t, err)
	require.Equal(t, cfg.Filesystem, next.Filesystem)
	require.Equal(t, cfg.Containers.Detectors, next.Containers.Detectors)
	require.Len(t, next.Containers.Config, 2)
	for i, daemon := range cfg.Containers.Config {
		require.Equal(t, daemon.Detectors, next.Containers.Config[i].Detectors)
	}
	require.Equal(t, cfg.Registry.Detectors, next.Registry.Detectors)
}

func TestLoadDetectorRootPathsRelativeToConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "scan.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`
filesystem:
  enabled: true
  roots:
    - path: root-a
      detectors: [x509]
`), 0o600))

	cfg, err := model.LoadScanConfigFromPath(path)
	require.NoError(t, err)
	require.Empty(t, cfg.Filesystem.Paths)
	require.Len(t, cfg.Filesystem.Roots, 1)
	require.Equal(t, filepath.Join(dir, "root-a"), cfg.Filesystem.Roots[0].Path)
}

func TestRejectInvalidDetectorSelections(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input string
		field string
	}{
		{"unknown", "filesystem: {detectors: [unknown]}", "filesystem.detectors"},
		{"duplicate", "registry: {detectors: [leaks, leaks]}", "registry.detectors"},
		{"JVM policy in Windows Registry", "registry: {detectors: [jvm_policy]}", "registry.detectors[0]: JVM policy analysis requires a filesystem or container source"},
		{"entry detector", "filesystem: {detectors: [tls-config]}", "filesystem.detectors"},
		{"non-content source", "ports: {detectors: [x509]}", "ports.detectors"},
		{"null selection", "filesystem: {detectors: null}", "filesystem.detectors"},
		{"conflicting roots", "filesystem: {paths: [a], roots: [{path: b}]}", "filesystem"},
		{"conflicting empty paths", "filesystem: {paths: [], roots: [{path: b}]}", "filesystem"},
		{"empty roots", "filesystem: {roots: []}", "filesystem.roots"},
		{"blank root path", "filesystem: {roots: [{path: ''}]}", "filesystem.roots[0].path"},
		{"daemon selection", "containers: {config: [{host: 'unix:///synthetic.sock', detectors: [tls-config]}]}", "detectors"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := model.LoadScanConfig(strings.NewReader(tt.input))
			require.ErrorContains(t, err, tt.field)
			_, err = model.LoadConfig(strings.NewReader(tt.input))
			require.ErrorContains(t, err, tt.field)
		})
	}
}
