//go:build !sensor_minimal

package main

import (
	"net/netip"
	"runtime"
	"slices"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/walk"
)

func (s Lens) metadataSourceIDs() (source, network model.SourceID) {
	loopback, remote := targetAddressScopes(s.targets)
	localRegistry := s.config.Registry.Enabled && runtime.GOOS == "windows"
	localEngine := s.config.Containers.Enabled && slices.ContainsFunc(s.config.Containers.Config, walk.ContainerUsesLocalNamespace)
	if s.filesystems != nil || len(s.ips) != 0 || loopback || localRegistry || localEngine {
		source = model.SourceID(s.sourceID)
	}
	if remote {
		network = s.config.Ports.NetworkID
	}
	return source, network
}

var loopbackV4 = netip.MustParsePrefix("127.0.0.0/8")
var loopbackV6 = netip.MustParsePrefix("::1/128")

func targetAddressScopes(targets []netip.Prefix) (local, remote bool) {
	for _, target := range targets {
		loopback := loopbackV6
		if target.Addr().Is4() {
			loopback = loopbackV4
		}
		local = local || loopback.Overlaps(target)
		remote = remote || target.Bits() < loopback.Bits() || !loopback.Contains(target.Addr())
	}
	return local, remote
}
