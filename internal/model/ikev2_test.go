package model

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLoadIKEv2Config(t *testing.T) {
	const input = `version: 0
ikev2:
  targets: ["127.0.0.1", "127.0.0.1:500", "[::ffff:127.0.0.1]:500", "[::1]:4500"]
  network_id: test-network
`
	scan, err := LoadScanConfig(strings.NewReader(input))
	require.NoError(t, err)
	config, err := LoadConfig(strings.NewReader(input + "service: {mode: manual}\n"))
	require.NoError(t, err)
	require.Equal(t, scan.IKEv2, config.IKEv2)
	require.Equal(t, SourceID("test-network"), scan.IKEv2.NetworkID)
	endpoints, err := scan.IKEv2.Endpoints()
	require.NoError(t, err)
	require.Equal(t, []netip.AddrPort{
		netip.MustParseAddrPort("127.0.0.1:500"), netip.MustParseAddrPort("[::1]:4500"),
	}, endpoints)
	require.False(t, scan.Ports.Enabled)
	require.False(t, (Config{IKEv2: config.IKEv2}).IsZero())

	scan.Containers = Containers{Enabled: true, Config: ContainersConfig{{Type: ContainerTypeLocal}}}
	require.False(t, scan.CanInferImageSubject())
	scan.IKEv2 = nil
	require.True(t, scan.CanInferImageSubject())
}

func TestIKEv2RequiresExplicitUnicastEndpoints(t *testing.T) {
	scan, err := LoadScanConfig(strings.NewReader("version: 0\n"))
	require.NoError(t, err)
	endpoints, err := scan.IKEv2.Endpoints()
	require.NoError(t, err)
	require.Empty(t, endpoints)
	_, err = (&IKEv2{}).Endpoints()
	require.ErrorContains(t, err, "ikev2.targets")
	_, err = (&IKEv2{Targets: []string{"127.0.0.1"}, NetworkID: "bad network"}).Endpoints()
	require.ErrorContains(t, err, "ikev2.network_id")
	for _, value := range []string{"", "some-gateway", "127.0.0.0/8", "127.0.0.1:0", "[::1]:65536", "0.0.0.0", "224.0.0.1", "ff02::1", "fe80::1%test"} {
		t.Run(value, func(t *testing.T) {
			_, err := (&IKEv2{Targets: []string{value}}).Endpoints()
			require.ErrorContains(t, err, "ikev2.targets[0]")
		})
	}
	_, err = LoadScanConfig(strings.NewReader("version: 0\nikev2: {targets: []}\n"))
	require.ErrorContains(t, err, "ikev2.targets")
	_, err = LoadConfig(strings.NewReader("version: 0\nservice: {mode: manual}\nikev2: {targets: [127.0.0.0/8]}\n"))
	require.ErrorContains(t, err, "ikev2.targets[0]")
}
