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
		authority = engineAuthority(endpoint)
	}
	if label != "" && authority != "" && label != authority {
		return label + " @ " + authority
	}
	return cmp.Or(label, authority)
}

func engineSocketSource(endpoint *url.URL, localSourceID string) string {
	if endpoint.Path == "" {
		return ""
	}
	digest := sha256.Sum256([]byte(endpoint.Scheme + "\x00" + endpoint.Host + "\x00" + endpoint.Path))
	socket := "socket-" + hex.EncodeToString(digest[:12])
	if localSourceID != "" {
		return localSourceID + "#" + socket
	}
	return socket
}

func engineAuthority(endpoint *url.URL) string {
	host := endpoint.Hostname()
	if address, err := netip.ParseAddr(host); err == nil {
		host = address.WithZone("").String()
	} else if !model.SourceID(host).Valid() {
		return ""
	}
	if port := endpoint.Port(); port != "" {
		return net.JoinHostPort(host, port)
	}
	return host
}
