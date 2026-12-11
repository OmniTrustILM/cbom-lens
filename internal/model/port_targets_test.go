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
