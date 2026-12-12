package walk

import (
	"strings"
	"testing"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/require"
)

func TestContainerSourceRetainsLabelsAndOmitsCredentials(t *testing.T) {
	const endpoint = "ssh://synthetic-user:synthetic-pass@docker.example:2222/path?key=synthetic-token#synthetic-fragment"
	require.Equal(t, "engine west @ docker.example:2222", containerSource(model.ContainerConfig{Name: "engine west", Host: endpoint}, "worker"))
	require.Equal(t, "docker.example:2222", containerSource(model.ContainerConfig{Name: endpoint, Host: endpoint}, "worker"))
	require.Empty(t, containerSource(model.ContainerConfig{Host: "invalid://unrelated.example:2376"}, "worker"))
}

func TestContainerSourceDistinguishesIPv6Zones(t *testing.T) {
	for _, zone := range []string{"en0", "en1", "42"} {
		endpoint := "tcp://synthetic-user:synthetic-pass@[fe80::1%25" + zone + "]:2375/path?key=synthetic-token#synthetic-fragment"
		daemon, err := client.ParseHostURL(endpoint)
		require.NoError(t, err)
		require.Equal(t, "[fe80::1%"+zone+"]:2375", daemon.Host)
		config := model.ContainerConfig{Host: endpoint}
		require.Equal(t, daemon.Host, containerSource(config, ""))
		require.Equal(t, "worker-a#"+daemon.Host, containerSource(config, "worker-a"))
		require.Equal(t, "worker-b#"+daemon.Host, containerSource(config, "worker-b"))
	}
}

func TestContainerSourceObscuresUnusualIPv6ZoneText(t *testing.T) {
	first := model.ContainerConfig{Host: "tcp://[fe80::1%25private%20adapter]:2375"}
	second := model.ContainerConfig{Host: "tcp://[fe80::1%25another%20adapter]:2375"}
	source := containerSource(first, "worker")
	require.True(t, strings.HasPrefix(source, "worker#[fe80::1%~"))
	require.NotContains(t, source, "private")
	require.Equal(t, source, containerSource(first, "worker"))
	require.NotEqual(t, source, containerSource(second, "worker"))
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
