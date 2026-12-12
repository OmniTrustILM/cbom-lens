package cdxprops

import (
	"testing"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/stretchr/testify/require"
)

func TestNetworkSourceIDOnlyQualifiesLoopback(t *testing.T) {
	for _, test := range []struct{ address, endpoint, source string }{
		{"127.0.0.1", "tcp://127.0.0.1:443", "scanner-a"},
		{"::1", "tcp://[::1]:443", "scanner-a"},
		{"::ffff:127.0.0.1", "tcp://127.0.0.1:443", "scanner-a"},
		{"192.0.2.1", "tcp://192.0.2.1:443", ""},
		{"2001:db8::1", "tcp://[2001:db8::1]:443", ""},
		{"", "", ""},
	} {
		evidence := newNetworkEvidence(model.Nmap{Address: test.address, LocalSourceID: "scanner-a"},
			model.NmapPort{PortNumber: 443, Protocol: "tcp"})
		require.Equal(t, test.endpoint, evidence.target.Endpoint, test.address)
		require.Equal(t, test.source, evidence.origin.Source, test.address)
	}
}
