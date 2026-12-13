package tlsrecords

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"net/netip"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

const listenerScheme = "tcp://"

type connectionIdentity struct {
	ID       model.SourceID `json:"id"`
	Listener string         `json:"listener"`
}

func (i connectionIdentity) valid() bool {
	host, tcp := strings.CutPrefix(i.Listener, listenerScheme)
	address, err := netip.ParseAddrPort(host)
	return tcp && err == nil && address.Port() > 0 && address.Addr().Zone() == "" &&
		(i.ID == "" || i.ID.Valid())
}

type connectionKey struct {
	Source   model.SourceID
	Scope    model.SourceID
	Side     model.ConnectionSide
	Listener string
	ID       model.SourceID
}

func (k connectionKey) with(i connectionIdentity) connectionKey {
	// Canonical addresses let equivalent IPv6 spellings and IPv4-mapped
	// listeners join and yield the same scoped ref.
	address, _ := netip.ParseAddrPort(strings.TrimPrefix(i.Listener, listenerScheme))
	address = netip.AddrPortFrom(address.Addr().Unmap(), address.Port())
	k.ID, k.Listener = i.ID, listenerScheme+address.String()
	return k
}

func inputSide(value string) model.ConnectionSide {
	switch value {
	case "client-facing":
		return model.ConnectionClientFacing
	case "backend":
		return model.ConnectionServerFacing
	default:
		return ""
	}
}

type negotiation struct {
	Outcome           string         `json:"outcome"`
	TLSVersion        string         `json:"tlsVersion,omitempty"`
	Cipher            string         `json:"cipher,omitempty"`
	Group             string         `json:"group,omitempty"`
	ServerCertificate model.SourceID `json:"serverCertificate,omitempty"`
	ClientCertificate model.SourceID `json:"clientCertificate,omitempty"`
}

type connectionRecord struct {
	connectionIdentity `json:",inline"`
	negotiation        `json:",inline"`
	ObservedAt         string `json:"observedAt"`
}

type claim struct {
	Negotiation negotiation
	ObservedAt  time.Time
}

func (r connectionRecord) claim() (claim, bool) {
	switch r.Outcome {
	case "":
		r.Outcome = "unknown"
	case "success", "failed", "resumed", "unknown":
	default:
		return claim{}, false
	}
	switch r.TLSVersion {
	case "", "1.0", "1.1", "1.2", "1.3":
	default:
		return claim{}, false
	}
	if r.Cipher != "" {
		r.Cipher = connectionCipher(r.Cipher)
		if r.Cipher == "" {
			return claim{}, false
		}
	}
	if r.Group != "" {
		r.Group = groupName(r.Group)
		if r.Group == "" {
			return claim{}, false
		}
	}
	for _, handle := range []model.SourceID{r.ServerCertificate, r.ClientCertificate} {
		if handle != "" && !handle.Valid() {
			return claim{}, false
		}
	}
	observedAt, ok := connectionTime(r.ObservedAt)
	if !ok {
		return claim{}, false
	}
	return claim{Negotiation: r.negotiation, ObservedAt: observedAt}, true
}

func connectionTime(value string) (time.Time, bool) {
	if value == "" {
		return time.Time{}, true
	}
	at, err := time.Parse(time.RFC3339Nano, value)
	at = at.UTC()
	return at, err == nil && at.Year() >= 0 && at.Year() <= 9999
}

func connectionCipher(value string) string {
	cipher := cdxprops.CanonicalCipherSuiteName(value)
	if _, ok := cdxprops.Code(cipher); !ok || !strings.HasPrefix(cipher, "TLS_") || strings.HasSuffix(cipher, "_SCSV") {
		return ""
	}
	return cipher
}

var knownGroups = []string{
	"x25519", "x448", "secp256k1", "secp256r1", "secp384r1", "secp521r1",
	"brainpoolp256r1", "brainpoolp384r1", "brainpoolp512r1", "curvesm2",
	"brainpoolP256r1tls13", "brainpoolP384r1tls13", "brainpoolP512r1tls13",
	"ffdhe2048", "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192",
	"MLKEM512", "MLKEM768", "MLKEM1024", "X25519MLKEM768",
	"SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X25519Kyber768Draft00", "curveSM2MLKEM768",
}

func groupName(value string) string {
	for _, name := range knownGroups {
		if strings.EqualFold(value, name) {
			return name
		}
	}
	return ""
}

func (c claim) detection(key connectionKey, line int) model.Detection {
	// Only scoped connection IDs support replay detection. Distinguish unkeyed
	// observations by their input positions within this import.
	if key.ID != "" {
		line = 0
	}
	identity, _ := json.Marshal(struct {
		Connection connectionKey
		Claim      claim
		Line       int
	}{key, c, line})
	digest := sha256.Sum256(identity)
	ref := "crypto/protocol/tls-connection@" + hex.EncodeToString(digest[:])

	evidence := c.Negotiation
	protocol := cdx.CryptoProtocolProperties{Type: cdx.CryptoProtocolTypeTLS}
	var role model.EvidenceRole
	if evidence.Outcome == "success" {
		role = model.EvidenceObservedTraffic
		protocol.Version = evidence.TLSVersion
		if evidence.Cipher != "" {
			protocol.CipherSuites = &[]cdx.CipherSuite{{Name: evidence.Cipher}}
		}
	}
	record, _ := json.Marshal(evidence)
	return model.Detection{
		Source: "TLS-CONNECTION-RECORDS",
		Components: []cdx.Component{{
			BOMRef: ref, Name: "TLS connection observation", Type: cdx.ComponentTypeCryptographicAsset,
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetTypeProtocol, ProtocolProperties: &protocol,
			},
			Properties: &[]cdx.Property{{Name: "cbom-lens:tls-connection:record", Value: string(record)}},
		}},
		Observations: []model.Observation{{
			AssetRef: ref, Location: key.Listener,
			Context: model.ObservationContext{
				Origin: model.ObservationOrigin{Kind: model.OriginNetwork, Scope: string(key.Scope), Source: string(key.Source)},
				Method: "offline-connection-record", Detector: "tls-connection-records",
				Target: model.ObservationTarget{Endpoint: key.Listener, Ref: string(key.Side), Service: "tls"},
				Role:   role, Side: key.Side, Protocol: evidence.TLSVersion, ObservedAt: c.ObservedAt,
			},
		}},
	}
}
