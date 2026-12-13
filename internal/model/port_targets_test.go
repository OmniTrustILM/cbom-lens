package model_test

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/stretchr/testify/require"
)

func TestLoadPortTargets(t *testing.T) {
	const config = "version: 0\nports:\n  enabled: true\n  targets: [192.0.2.3/28, '2001:db8::10']\n"
	scan, err := model.LoadScanConfig(strings.NewReader(config))
	require.NoError(t, err)
	supervisor, err := model.LoadConfig(strings.NewReader(config))
	require.NoError(t, err)
	require.Equal(t, []string{"192.0.2.3/28", "2001:db8::10"}, scan.Ports.Targets)
	require.Equal(t, scan.Ports, supervisor.Ports)
}

func TestLoadPortNetworkID(t *testing.T) {
	const input = "version: 0\nports:\n  enabled: true\n  network_id: prod-east_vpc.1\n  targets: [192.0.2.1]\n"
	scan, err := model.LoadScanConfig(strings.NewReader(input))
	require.NoError(t, err)
	require.Equal(t, model.SourceID("prod-east_vpc.1"), scan.Ports.NetworkID)
	for _, settings := range []string{"service: {mode: manual}\n", "service: {mode: timer, schedule: {cron: '@hourly'}}\n"} {
		config, err := model.LoadConfig(strings.NewReader(input + settings))
		require.NoError(t, err)
		require.Equal(t, scan.Ports.NetworkID, config.Ports.NetworkID)
	}

	t.Setenv("CBOM_TEST_NETWORK", "private-network-value")
	for _, value := range []string{"'${CBOM_TEST_NETWORK}'", "'https://host/path'", "[]", strings.Repeat("a", 129)} {
		_, err := model.LoadScanConfig(strings.NewReader("ports: {network_id: " + value + "}\n"))
		require.ErrorContains(t, err, "ports.network_id")
		require.NotContains(t, err.Error(), value)
		require.NotContains(t, err.Error(), "private-network-value")
	}
}

func TestPortTargetPrefixes(t *testing.T) {
	ports := model.Ports{
		Enabled: true, IPv4: true, IPv6: true,
		Targets: []string{"192.0.2.4", "192.0.2.3/28", "192.0.2.5/32", "::ffff:192.0.2.6", "2001:db8::10"},
	}
	prefixes, err := ports.TargetPrefixes()
	require.NoError(t, err)
	require.Equal(t, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/28"), netip.MustParsePrefix("2001:db8::10/128")}, prefixes)

	ports.IPv4 = false
	prefixes, err = ports.TargetPrefixes()
	require.NoError(t, err)
	require.Equal(t, []netip.Prefix{netip.MustParsePrefix("2001:db8::10/128")}, prefixes)

	ports.Enabled = false
	prefixes, err = ports.TargetPrefixes()
	require.NoError(t, err)
	require.Empty(t, prefixes)
}

func TestInvalidPortTargets(t *testing.T) {
	for _, line := range []string{
		"  targets: ['--script']\n",
		"  targets: ['2001:db8::/129']\n",
		"  targets: ['0.0.0.0']\n",
		"  targets: ['ff02::1']\n",
		"  targets: ['192.0.2.1']\n  ipv4: false\n",
	} {
		t.Run(strings.TrimSpace(line), func(t *testing.T) {
			config := "version: 0\nports:\n  enabled: true\n" + line
			_, err := model.LoadScanConfig(strings.NewReader(config))
			require.ErrorContains(t, err, "ports.targets")
			_, err = model.LoadConfig(strings.NewReader(config))
			require.ErrorContains(t, err, "ports.targets")
		})
	}
}
