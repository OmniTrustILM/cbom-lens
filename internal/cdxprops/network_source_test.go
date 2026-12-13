package cdxprops

import (
	"testing"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/stretchr/testify/require"
)

func TestObservedNetworkAndLocalSourceScopes(t *testing.T) {
	for _, test := range []struct{ address, endpoint, source, network string }{
		{"127.0.0.1", "tcp://127.0.0.1:443", "scanner-a", ""},
		{"::1", "tcp://[::1]:443", "scanner-a", ""},
		{"::ffff:127.0.0.1", "tcp://127.0.0.1:443", "scanner-a", ""},
		{"192.0.2.1", "tcp://192.0.2.1:443", "", "east-vpc"},
		{"2001:db8::1", "tcp://[2001:db8::1]:443", "", "east-vpc"},
		{"169.254.0.10", "tcp://169.254.0.10:443", "scanner-a", "east-vpc"},
		{"fe80::a", "tcp://[fe80::a]:443", "scanner-a", "east-vpc"},
		{"", "", "", ""},
	} {
		evidence := newNetworkEvidence(model.Nmap{Address: test.address, LocalSourceID: "scanner-a", NetworkID: "east-vpc"},
			model.NmapPort{PortNumber: 443, Protocol: "tcp"})
		require.Equal(t, test.endpoint, evidence.target.Endpoint, test.address)
		require.Equal(t, test.source, evidence.origin.Source, test.address)
		require.Equal(t, test.network, evidence.origin.NetworkID, test.address)
	}
	legacyLink := newNetworkEvidence(model.Nmap{Address: "169.254.0.10", LocalSourceID: "scanner-a"},
		model.NmapPort{PortNumber: 443, Protocol: "tcp"})
	require.Empty(t, legacyLink.origin.Source)
}
