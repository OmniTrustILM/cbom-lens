package observations

import (
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/model/cbom"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
)

// Document contains an observation file that has passed shape and semantic
// validation. IDs and references resolve only within that file.
type Document struct {
	data document
}

type document struct {
	provenance
	Assets           []asset                 `json:"assets"`
	Observations     []observation           `json:"observations"`
	Relationships    []relationship          `json:"relationships"`
	Coverage         *coverage               `json:"coverage"`
	TLSConfiguration *model.TLSConfiguration `json:"tlsConfiguration,omitempty"`
}

type provenance struct {
	Collector model.ExternalCollector `json:"collector"`
	Source    source                  `json:"source"`
}

type source struct {
	Kind  model.OriginKind `json:"kind"`
	Scope string           `json:"scope"`
	ID    string           `json:"id,omitempty"`
}

type asset struct {
	ID                string                 `json:"id"`
	Type              cdx.CryptoAssetType    `json:"type"`
	Name              string                 `json:"name"`
	OID               string                 `json:"oid,omitempty"`
	FingerprintSHA256 string                 `json:"fingerprintSha256,omitempty"`
	Format            string                 `json:"format,omitempty"`
	Protocol          cdx.CryptoProtocolType `json:"protocol,omitempty"`
	ProtocolVersion   string                 `json:"protocolVersion,omitempty"`
	CipherSuite       string                 `json:"cipherSuite,omitempty"`
}

type observation struct {
	ID            string                  `json:"id"`
	AssetID       string                  `json:"assetId"`
	Target        model.ObservationTarget `json:"target"`
	Location      string                  `json:"location"`
	Line          *int                    `json:"line"`
	Offset        *int                    `json:"offset"`
	Method        string                  `json:"method"`
	Detector      string                  `json:"detector"`
	Role          model.EvidenceRole      `json:"role"`
	Side          model.ConnectionSide    `json:"side"`
	ObservedAt    *time.Time              `json:"observedAt"`
	ObservedUntil *time.Time              `json:"observedUntil"`
}

type relationship struct {
	ID         string                `json:"id"`
	From       string                `json:"from"`
	Kind       cbom.RelationshipKind `json:"kind"`
	To         string                `json:"to,omitempty"`
	Unresolved string                `json:"unresolved,omitempty"`
}

type coverage struct {
	Outcome   stats.CoverageOutcome    `json:"outcome"`
	Counts    *stats.CoverageCounts    `json:"counts,omitempty"`
	Reasons   []stats.CoverageReason   `json:"reasons,omitzero"`
	Available *stats.CoverageInterval  `json:"available,omitempty"`
	Gaps      []stats.CoverageInterval `json:"gaps,omitzero"`
	Discarded *uint64                  `json:"discarded,omitempty"`
}

func (d *Document) checkClaims() error {
	if !safeLocation(d.data.Source.Scope, false) {
		return fmt.Errorf("/source/scope must be a publishable source label")
	}
	if err := d.checkTLSConfiguration(); err != nil {
		return err
	}
	assets := make(map[string]asset, len(d.data.Assets))
	for i := range d.data.Assets {
		a := &d.data.Assets[i]
		a.FingerprintSHA256 = strings.ToLower(a.FingerprintSHA256)
		if known, ok := assets[a.ID]; ok && known != *a {
			return fmt.Errorf("/assets/%d/id has conflicting declarations in this input", i)
		}
		assets[a.ID] = *a
	}
	for i, o := range d.data.Observations {
		if _, ok := assets[o.AssetID]; !ok {
			return fmt.Errorf("/observations/%d/assetId must resolve within this input", i)
		}
		if err := o.check(i); err != nil {
			return err
		}
	}
	for i, r := range d.data.Relationships {
		if err := r.check(i, assets); err != nil {
			return err
		}
	}
	if c := d.data.Coverage; c != nil {
		return c.check()
	}
	return nil
}

func (o observation) check(index int) error {
	if o.Location != "" && !safeLocation(o.Location, false) {
		return fmt.Errorf("/observations/%d/location must be a publishable path or credential-free URI", index)
	}
	if o.Target.Endpoint != "" && !safeLocation(o.Target.Endpoint, true) {
		return fmt.Errorf("/observations/%d/target/endpoint must be a credential-free listener URI", index)
	}
	if o.ObservedUntil != nil && o.ObservedAt == nil {
		return fmt.Errorf("/observations/%d/observedAt is required with observedUntil", index)
	}
	if !normalizeInterval(o.ObservedAt, o.ObservedUntil) {
		return fmt.Errorf("/observations/%d must specify ordered observation times", index)
	}
	return nil
}

func safeLocation(value string, endpoint bool) bool {
	decoded, err := url.PathUnescape(value)
	if err != nil || strings.ContainsAny(decoded, "@?#") ||
		strings.ContainsFunc(decoded, unicode.IsControl) ||
		strings.TrimSpace(decoded) != decoded {
		return false
	}
	if !strings.Contains(value, "://") {
		return !endpoint && !strings.HasPrefix(decoded, "//") && !strings.HasPrefix(decoded, `\\`)
	}
	location, err := url.Parse(value)
	if err != nil || location.User != nil || strings.ContainsRune(decoded, '\\') || strings.ContainsFunc(decoded, unicode.IsSpace) {
		return false
	}
	if endpoint {
		return location.Hostname() != "" && (location.Path == "" || location.Path == "/")
	}
	if location.Hostname() != "" {
		return true
	}
	return (location.Scheme == "file" || location.Scheme == "filesystem" || location.Scheme == "unix") &&
		strings.HasPrefix(location.Path, "/")
}

func (r relationship) check(index int, assets map[string]asset) error {
	from, ok := assets[r.From]
	if !ok {
		return fmt.Errorf("/relationships/%d/from must resolve within this input", index)
	}
	to, ok := assets[r.To]
	if r.To != "" && !ok {
		return fmt.Errorf("/relationships/%d/to must resolve within this input or use unresolved", index)
	}
	if r.From == r.To || !r.compatible(from.Type, to.Type) {
		return fmt.Errorf("/relationships/%d has incompatible asset types or references for its kind", index)
	}
	return nil
}

func (r relationship) compatible(from, to cdx.CryptoAssetType) bool {
	switch r.Kind {
	case cbom.RelSignatureAlgorithm:
		return from == cdx.CryptoAssetTypeCertificate && (to == "" || to == cdx.CryptoAssetTypeAlgorithm)
	case cbom.RelProtocolCrypto:
		return from == cdx.CryptoAssetTypeProtocol &&
			(to == "" || to == cdx.CryptoAssetTypeAlgorithm || to == cdx.CryptoAssetTypeCertificate)
	case cbom.RelDependsOn:
		return true
	default:
		return false
	}
}

func (c *coverage) check() error {
	if c.Available != nil && !normalizeInterval(c.Available.Start, c.Available.End) {
		return fmt.Errorf("/coverage/available must specify ordered interval bounds")
	}
	for i, gap := range c.Gaps {
		if !normalizeInterval(gap.Start, gap.End) {
			return fmt.Errorf("/coverage/gaps/%d must specify ordered interval bounds", i)
		}
	}
	return nil
}

func normalizeInterval(start, end *time.Time) bool {
	for _, bound := range []*time.Time{start, end} {
		if bound != nil {
			*bound = bound.UTC()
			if bound.IsZero() || bound.Year() < 1 || bound.Year() > 9999 {
				return false
			}
		}
	}
	return start == nil || end == nil || !end.Before(*start)
}
