//go:build !sensor_minimal

package walk

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

var engineLabelPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,127}$`)

func containerSource(config model.ContainerConfig, localSourceID string) string {
	label := strings.TrimSpace(config.Name)
	if !engineLabelPattern.MatchString(label) {
		label = ""
	}
	endpoint, err := url.Parse(config.Host)
	if err != nil {
		return label
	}
	var authority string
	switch endpoint.Scheme {
	case "unix", "npipe":
		authority = engineSocketSource(endpoint, localSourceID)
	case "tcp", "http", "https", "ssh":
		authority = engineAuthority(endpoint, localSourceID)
	}
	if label != "" && authority != "" && label != authority {
		return label + " @ " + authority
	}
	return cmp.Or(label, authority)
}

func engineSocketSource(endpoint *url.URL, localSourceID string) string {
	if endpoint.Path == "" || localSourceID == "" {
		return ""
	}
	digest := sha256.Sum256([]byte(endpoint.Scheme + "\x00" + endpoint.Host + "\x00" + endpoint.Path))
	return localSourceID + "#socket-" + hex.EncodeToString(digest[:12])
}

// ContainerUsesLocalNamespace reports whether the engine locator is scoped to the scanner.
func ContainerUsesLocalNamespace(config model.ContainerConfig) bool {
	endpoint, err := url.Parse(config.Host)
	if err != nil {
		return false
	}
	switch endpoint.Scheme {
	case "unix", "npipe":
		return endpoint.Path != ""
	case "tcp", "http", "https", "ssh":
		return engineHostUsesLocalNamespace(endpoint.Hostname())
	default:
		return false
	}
}

func engineAuthority(endpoint *url.URL, localSourceID string) string {
	host := endpoint.Hostname()
	var namespace string
	if address, err := netip.ParseAddr(host); err == nil {
		if zone := address.Zone(); zone != "" && !model.SourceID(zone).Valid() {
			digest := sha256.Sum256([]byte(zone))
			address = address.WithZone("~" + hex.EncodeToString(digest[:12]))
		}
		host = address.String()
	} else if !model.SourceID(host).Valid() {
		return ""
	}
	if localSourceID != "" && engineHostUsesLocalNamespace(host) {
		namespace = localSourceID
	}
	if port := endpoint.Port(); port != "" {
		host = net.JoinHostPort(host, port)
	}
	if namespace != "" {
		return namespace + "#" + host
	}
	return host
}

func engineHostUsesLocalNamespace(host string) bool {
	if address, err := netip.ParseAddr(host); err == nil {
		scope := address.Unmap()
		return scope.IsLoopback() || scope.IsLinkLocalUnicast()
	}
	return strings.EqualFold(strings.TrimSuffix(host, "."), "localhost")
}
