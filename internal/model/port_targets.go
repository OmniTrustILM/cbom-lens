package model

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/OmniTrustILM/cbom-lens/internal/netendpoint"
)

// TargetPrefixes returns the explicit target set with the enabled IP families.
// An empty set selects the normal loopback behavior.
func (p Ports) TargetPrefixes() ([]netip.Prefix, error) {
	if err := p.validateNetworkID(); err != nil {
		return nil, err
	}
	if !p.Enabled || len(p.Targets) == 0 {
		return nil, nil
	}

	var prefixes []netip.Prefix
	for i, value := range p.Targets {
		prefix := parsePortTarget(strings.TrimSpace(value))
		if !prefix.IsValid() {
			return nil, fmt.Errorf("ports.targets[%d] must be a unicast IP address or CIDR prefix", i)
		}
		if prefix.Addr().Is4() && !p.IPv4 || prefix.Addr().Is6() && !p.IPv6 {
			continue
		}
		if slices.ContainsFunc(prefixes, func(existing netip.Prefix) bool {
			return containsPrefix(existing, prefix)
		}) {
			continue
		}
		prefixes = slices.DeleteFunc(prefixes, func(existing netip.Prefix) bool {
			return containsPrefix(prefix, existing)
		})
		prefixes = append(prefixes, prefix)
	}
	if len(prefixes) == 0 {
		return nil, fmt.Errorf("ports.targets contains no targets in the enabled IP families")
	}
	return prefixes, nil
}

func containsPrefix(outer, inner netip.Prefix) bool {
	return outer.Bits() <= inner.Bits() && outer.Contains(inner.Addr())
}

func parsePortTarget(value string) netip.Prefix {
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		addr, err := netip.ParseAddr(value)
		if err != nil || addr.Zone() != "" {
			return netip.Prefix{}
		}
		prefix = netip.PrefixFrom(addr, addr.BitLen())
	}
	addr, bits := prefix.Addr(), prefix.Bits()
	if addr.Is4In6() {
		addr, bits = addr.Unmap(), bits-96
	}
	if addr.IsMulticast() || bits == addr.BitLen() && !netendpoint.ValidAddress(addr) {
		return netip.Prefix{}
	}
	return netip.PrefixFrom(addr, bits).Masked()
}
