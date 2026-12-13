package model_test

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestLocalImageConfigRoundTrip(t *testing.T) {
	root := t.TempDir()
	configPath := filepath.Join(root, "scan.yaml")
	const configYAML = `version: 0
service:
  mode: manual
containers:
  enabled: true
  detectors: [x509]
  config:
    - type: local
      path: ./release/image.tar
      reference: registry.example.test/app:1.0
      platform: linux/amd64
      detectors: [pem]
    - name: daemon
      host: unix:///var/run/docker.sock
      images: [app:1.0]
`
	require.NoError(t, os.WriteFile(configPath, []byte(configYAML), 0o600))
	config, err := model.LoadConfigFromPath(configPath)
	require.NoError(t, err)
	require.Len(t, config.Containers.Config, 2)
	local := config.Containers.Config[0]
	require.Equal(t, model.ContainerTypeLocal, local.Type)
	require.Equal(t, model.LocalImageConfig{
		Path: filepath.Join(root, "release", "image.tar"), Reference: "registry.example.test/app:1.0", Platform: "linux/amd64",
	}, local.LocalImageConfig)
	require.Equal(t, []model.DetectorName{model.DetectorPEM}, local.Detectors.Effective())
	require.Equal(t, "unix:///var/run/docker.sock", config.Containers.Config[1].Host)

	encoded, err := yaml.Marshal(model.Scan{Containers: config.Containers})
	require.NoError(t, err)
	worker, err := model.LoadScanConfig(bytes.NewReader(encoded))
	require.NoError(t, err)
	require.Equal(t, config.Containers.Detectors, worker.Containers.Detectors)
	require.Len(t, worker.Containers.Config, 2)
	workerLocal := worker.Containers.Config[0]
	require.Empty(t, workerLocal.Images)
	workerLocal.Images = nil
	require.Equal(t, local, workerLocal)
	require.Equal(t, config.Containers.Config[1], worker.Containers.Config[1])
	require.False(t, worker.CanInferImageSubject(), "more than one source is configured")
	worker.Containers.Config = worker.Containers.Config[:1]
	require.True(t, worker.CanInferImageSubject())
}

func TestLocalImageConfigInvalidSources(t *testing.T) {
	const scanYAML = `version: 0
containers:
  enabled: true
  config:
    - %s
`
	for _, test := range []struct{ name, fields, want string }{
		{"missing local path", `type: local`, "path"},
		{"blank local path", "type: local\n      path: ' '", "nonblank local image path"},
		{"local with daemon host", "type: local\n      path: image.tar\n      host: unix:///daemon.sock", "host"},
		{"local with daemon images", "type: local\n      path: image.tar\n      images: [app:1.0]", "images"},
		{"daemon with local path", "type: docker\n      host: unix:///daemon.sock\n      path: image.tar", "path"},
		{"implicit daemon without host", `name: daemon`, "host"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := model.LoadScanConfig(strings.NewReader(fmt.Sprintf(scanYAML, test.fields)))
			require.ErrorContains(t, err, test.want)
		})
	}
}
