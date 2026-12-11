// Package netendpoint validates numeric TCP endpoints.
package netendpoint

import "net/netip"

// ValidAddress reports whether addr is a numeric unicast address.
func ValidAddress(addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	return addr.IsGlobalUnicast() || addr.IsLoopback() || addr.IsLinkLocalUnicast()
}

// Valid reports whether endpoint has a unicast address and nonzero port.
func Valid(endpoint netip.AddrPort) bool {
	return endpoint.Port() != 0 && ValidAddress(endpoint.Addr())
}
