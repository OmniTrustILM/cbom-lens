package model

import (
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/OmniTrustILM/cbom-lens/internal/model/cbom"
)

type DetectionType string

const (
	DetectionTypeUNKNOWN      DetectionType = "UNKNOWN"
	DetectionTypeLeakJWT      DetectionType = "JWT"
	DetectionTypeLeakTOKEN    DetectionType = "TOKEN"
	DetectionTypeLeakKEY      DetectionType = "KEY"
	DetectionTypeLeakPASSWORD DetectionType = "PASSWORD"
	DetectionTypeCertificate  DetectionType = "CERTIFICATE"
	DetectionTypePort         DetectionType = "PORT"
	DetectionTypePEM          DetectionType = "PEM"
	// DetectionTypeLeakPrivateKey is the value Converter.Leak has always
	// produced for the gitleaks "private-key" rule: the uppercase of
	// cdx.RelatedCryptoMaterialTypePrivateKey. It was never declared, so the
	// vocabulary above looked closed while the field carried a ninth value.
	//
	// It is deliberately not folded into DetectionTypeLeakKEY: that would merge
	// a leaked private key with an api-key finding and change a value tests
	// already assert.
	DetectionTypeLeakPrivateKey DetectionType = "PRIVATE-KEY"
)

// Detection is CycloneDX data converted from scanners
type Detection struct {
	Image ImageIdentity
	// Source is the scanner or crypto type
	// can be "PEM", "LEAKS", "DER", "NMAP", ...
	Source string
	// Type identifies the type of a crypto material
	// can be the rule-id for gitleaks
	// or private-key or pem-bundle in a case of other scanners
	Type DetectionType
	// Location is an identifier of the source data
	// eg /path/to/cert.pem, unix:///var/run/docker.sock:image:/path/to/cert.pem
	Location     string
	Components   []cdx.Component
	Dependencies []cdx.Dependency
	Services     []cdx.Service
	Observations []Observation
	// Rels are crypto relationships the converter states directly, for edges no
	// 1.6 reference field can carry. Endpoints are the converter's own raw
	// bom-refs; the Builder canonicalises them with everything else.
	//
	// Everything else a converter knows about crypto relationships travels in
	// the components themselves and is recovered by Builder.cryptoRels, which
	// reads the 1.6 ref fields back off them. That works because those edges
	// have a field to live in. A certificate request's edge to the key it asks
	// to have certified does not, so it is stated here instead of being
	// squeezed into algorithmRef, which is typed to an algorithm.
	Rels []cbom.Relationship
}

// OriginKind identifies the source of evidence.
type OriginKind string

const (
	OriginFile     OriginKind = "file"
	OriginImage    OriginKind = "image"
	OriginArchive  OriginKind = "archive"
	OriginKeystore OriginKind = "keystore"
	OriginRegistry OriginKind = "registry"
	OriginNetwork  OriginKind = "network"
)

// ObservationOrigin describes where the evidence came from. Scope is a portable
// identifier for the host, filesystem root, image, registry view, or listener.
// Source qualifies it with a host or engine identity. Member and Digest identify
// an entry and an artifact digest when available.
// NetworkID identifies the configured address space for remote listeners.
type ObservationOrigin struct {
	Kind         OriginKind    `json:"kind,omitempty"`
	Scope        string        `json:"scope,omitempty"`
	Source       string        `json:"source,omitempty"`
	NetworkID    string        `json:"networkId,omitempty"`
	Member       string        `json:"member,omitempty"`
	Digest       string        `json:"digest,omitempty"`
	ConfigDigest string        `json:"configDigest,omitempty"`
	Platform     string        `json:"platform,omitempty"`
	LayerDiffID  string        `json:"layerDiffID,omitempty"`
	Image        ImageIdentity `json:"-"`
}

// ImageIdentity pairs a repository with an immutable digest verified by the image source.
type ImageIdentity struct {
	Repository string
	Digest     string
}

// EvidenceRole records the claim an observation supports.
type EvidenceRole string

const (
	EvidenceStoredArtifact    EvidenceRole = "stored-artifact"
	EvidenceLibraryReference  EvidenceRole = "library-reference"
	EvidenceLibraryCapability EvidenceRole = "library-capability"
	EvidenceUnresolvedHint    EvidenceRole = "unresolved-hint"
	EvidenceConfiguration     EvidenceRole = "configuration"
	EvidenceAdvertisedOption  EvidenceRole = "advertised-option"
	EvidenceSuccessfulProbe   EvidenceRole = "successful-probe"
	EvidenceObservedTraffic   EvidenceRole = "observed-traffic-negotiation"
)

// ConnectionSide identifies the side of a connection at the observed target.
type ConnectionSide string

const (
	ConnectionClientFacing ConnectionSide = "client-facing"
	ConnectionServerFacing ConnectionSide = "server-facing"
)

// ObservationTarget describes the subject observed within the origin's scope.
// Endpoint is a credential-free listener URI. Service is the observed service
// name or protocol, when known. Ref is a producer-supplied scoped identifier.
type ObservationTarget struct {
	Ref      string `json:"ref,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
	Service  string `json:"service,omitempty"`
}

// ObservationArtifact describes optional static position and target metadata.
type ObservationArtifact struct {
	Format       string `json:"format,omitempty"`
	Architecture string `json:"architecture,omitempty"`
	ELFClass     string `json:"elfClass,omitempty"`
	ByteOrder    string `json:"byteOrder,omitempty"`
	BuildID      string `json:"buildId,omitempty"`
	Section      string `json:"section,omitempty"`
	SONAME       string `json:"soname,omitempty"`
	MemberIndex  *int   `json:"memberIndex,omitempty"`
}

// Property names for supplied observations in CycloneDX output.
const (
	ExternalObservationSourceProperty           = "cbom-lens:observation-import:source:v1"
	ExternalObservationTLSConfigurationProperty = "cbom-lens:observation-import:tls-configuration:v1"
	ExternalObservationCoverageProperty         = "cbom-lens:observation-import:coverage:v1"
	ExternalObservationAssetProperty            = "cbom-lens:observation-import:asset:v1"
	ExternalObservationRelationshipProperty     = "cbom-lens:observation-import:relationship:v1"
)

// ExternalCollector is the supplied identity and release of an independent collector.
type ExternalCollector struct {
	ID      string `json:"id"`
	Version string `json:"version"`
}

// ExternalObservationClaim marks a collector's claim and preserves its scoped IDs.
type ExternalObservationClaim struct {
	Collector        ExternalCollector `json:"collector"`
	ID               string            `json:"id"`
	AssetID          string            `json:"assetId"`
	LocationSupplied bool              `json:"locationSupplied,omitempty"`
}

// ObservationContext records the provenance and meaning of one observation.
// ObservedAt is an instant or the start of an interval, and ObservedUntil is
// the interval end. Zero values mean unknown. Collectors supply only identifiers
// suitable for publication in a standalone document.
type ObservationContext struct {
	Origin        ObservationOrigin         `json:"origin,omitzero"`
	Method        string                    `json:"method,omitempty"`
	Detector      string                    `json:"detector,omitempty"`
	Target        ObservationTarget         `json:"target,omitzero"`
	Role          EvidenceRole              `json:"role,omitempty"`
	Artifact      ObservationArtifact       `json:"artifact,omitzero"`
	Side          ConnectionSide            `json:"side,omitempty"`
	Protocol      string                    `json:"protocol,omitempty"` // protocol version or profile, when observed
	ObservedAt    time.Time                 `json:"observedAt,omitzero"`
	ObservedUntil time.Time                 `json:"observedUntil,omitzero"`
	ExternalClaim *ExternalObservationClaim `json:"externalClaim,omitempty"`

	Count          uint64 `json:"count,omitempty"` // aggregated deliveries when available
	CountUncertain bool   `json:"countUncertain,omitempty"`
}

// Observation records evidence about one asset, independently of its identity.
// AssetRef selects the raw component bom-ref; an empty ref applies to all
// components in the detection. A missing location can use the endpoint,
// detection location, or origin scope. Line and offset distinguish a known
// zero from an unknown position.
type Observation struct {
	AssetRef string
	Location string
	Line     *int
	Offset   *int
	Symbol   string
	Context  ObservationContext
}
