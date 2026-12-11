package netendpoint

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestValidAddress(t *testing.T) {
	for _, test := range []struct {
		address string
		want    bool
	}{
		{"", false},
		{"0.0.0.0", false},
		{"255.255.255.255", false},
		{"224.0.0.1", false},
		{"::", false},
		{"::%test", false},
		{"ff02::1", false},
		{"::ffff:0.0.0.0", false},
		{"::ffff:255.255.255.255", false},
		{"::ffff:224.0.0.1", false},
		{"127.0.0.1", true},
		{"::1", true},
		{"192.0.2.1", true},
		{"::ffff:192.0.2.1", true},
		{"2001:db8::1", true},
		{"169.254.1.1", true},
		{"fe80::1%test", true},
	} {
		t.Run(test.address, func(t *testing.T) {
			address, _ := netip.ParseAddr(test.address)
			require.Equal(t, test.want, ValidAddress(address))
		})
	}
}

func TestValidRequiresNonzeroPort(t *testing.T) {
	address := netip.MustParseAddr("192.0.2.1")
	require.False(t, Valid(netip.AddrPortFrom(address, 0)))
	require.True(t, Valid(netip.AddrPortFrom(address, 443)))
}
