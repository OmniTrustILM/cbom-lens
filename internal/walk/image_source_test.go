package walk

import (
	"strings"
	"testing"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/stretchr/testify/require"
)

func TestContainerSourceRetainsLabelsAndOmitsCredentials(t *testing.T) {
	const endpoint = "ssh://synthetic-user:synthetic-pass@docker.example:2222/path?key=synthetic-token#synthetic-fragment"
	require.Equal(t, "engine west @ docker.example:2222", containerSource(model.ContainerConfig{Name: "engine west", Host: endpoint}, "worker"))
	require.Equal(t, "docker.example:2222", containerSource(model.ContainerConfig{Name: endpoint, Host: endpoint}, "worker"))
	require.Empty(t, containerSource(model.ContainerConfig{Host: "invalid://unrelated.example:2376"}, "worker"))
}

func TestContainerSourceDistinguishesLocalEngines(t *testing.T) {
	primary := model.ContainerConfig{Name: "docker prod", Host: "unix:///var/run/docker.sock"}
	alternate := model.ContainerConfig{Name: "docker prod", Host: "unix:///var/run/alternate.sock"}
	first := containerSource(primary, "server-a")
	second := containerSource(alternate, "server-a")
	third := containerSource(primary, "server-b")
	require.NotEqual(t, first, second)
	require.NotEqual(t, first, third)
	require.True(t, strings.HasPrefix(first, "docker prod @ server-a#socket-"))
	require.True(t, strings.HasPrefix(second, "docker prod @ server-a#socket-"))
	require.True(t, strings.HasPrefix(third, "docker prod @ server-b#socket-"))
	require.NotContains(t, first, "/var/run/docker.sock")
	require.NotContains(t, second, "/var/run/alternate.sock")
}

func TestContainerSourceOmitsSocketIDWithoutLocalNamespace(t *testing.T) {
	for _, endpoint := range []string{"unix:///var/run/docker.sock", "npipe:////./pipe/docker_engine"} {
		require.Empty(t, containerSource(model.ContainerConfig{Host: endpoint}, ""))
		require.Equal(t, "production engine", containerSource(model.ContainerConfig{Name: "production engine", Host: endpoint}, ""))
	}
}
