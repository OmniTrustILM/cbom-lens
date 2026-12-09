package model_test

import (
	"testing"

	"github.com/OmniTrustILM/cbom-lens/internal/dockertest"
	"github.com/OmniTrustILM/cbom-lens/internal/model"

	"github.com/stretchr/testify/require"
)

func TestDefaultConfig_ProbesDockerHost(t *testing.T) {
	// a stub daemon answering the /_ping probe
	daemon := dockertest.New(t)
	t.Setenv("DOCKER_HOST", daemon.Host)

	cfg := model.DefaultConfig(t.Context())

	require.Equal(t, "1.7", cfg.CBOM.Version)
	require.True(t, cfg.Containers.Enabled)
	// containment, not equality: machines with a real docker/podman
	// socket contribute additional entries
	require.Contains(t, cfg.Containers.Config, model.ContainerConfig{
		Name:   "docker",
		Type:   "docker",
		Host:   daemon.Host,
		Images: []string{},
	})
}
