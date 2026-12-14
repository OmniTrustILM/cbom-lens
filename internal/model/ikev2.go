package model

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/OmniTrustILM/cbom-lens/internal/netendpoint"
)

// IKEv2 selects explicitly configured UDP gateways for proposal discovery.
type IKEv2 struct {
	Targets   []string `json:"targets" yaml:"targets"`
	NetworkID SourceID `json:"network_id,omitempty" yaml:"network_id,omitempty"`
}

// Endpoints validates and normalizes the targets. A nil source selects no endpoints.
func (s *IKEv2) Endpoints() ([]netip.AddrPort, error) {
	if s == nil {
		return nil, nil
	}
	if len(s.Targets) == 0 {
		return nil, fmt.Errorf("ikev2.targets must contain at least one endpoint")
	}
	if s.NetworkID != "" && !s.NetworkID.Valid() {
		return nil, fmt.Errorf("ikev2.network_id must start with an ASCII letter or digit and use at most 128 letters, digits, dots, underscores or hyphens")
	}

	endpoints := make([]netip.AddrPort, 0, len(s.Targets))
	seen := make(map[netip.AddrPort]bool)
	for i, target := range s.Targets {
		target = strings.TrimSpace(target)
		var endpoint netip.AddrPort
		if addr, err := netip.ParseAddr(target); err == nil {
			endpoint = netip.AddrPortFrom(addr, 500)
		} else {
			endpoint, _ = netip.ParseAddrPort(target)
		}
		if !netendpoint.Valid(endpoint) || endpoint.Addr().Zone() != "" {
			return nil, fmt.Errorf("ikev2.targets[%d] must be a numeric unicast IP address with an optional UDP port", i)
		}
		endpoint = netip.AddrPortFrom(endpoint.Addr().Unmap(), endpoint.Port())
		if !seen[endpoint] {
			seen[endpoint] = true
			endpoints = append(endpoints, endpoint)
		}
	}
	return endpoints, nil
}
