package observations

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"slices"
	"strconv"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/bom"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/model/cbom"
)

type assetClaim struct {
	provenance
	AssetID string `json:"assetId"`
	Key     string `json:"assetKey"`
}

type relationshipClaim struct {
	provenance
	relationship
	FromKey string `json:"fromAssetKey"`
	ToKey   string `json:"toAssetKey,omitempty"`
}

type coverageClaim struct {
	provenance
	Coverage coverage `json:"coverage"`
}

type tlsConfigurationClaim struct {
	provenance
	TLSConfiguration *model.TLSConfiguration `json:"tlsConfiguration"`
}

type importedAsset struct {
	facts        asset
	claims       map[cdx.Property]struct{}
	edges        map[cbom.RelationshipKind]map[string]struct{}
	observations []model.Observation
}

type projection struct {
	metadata map[cdx.Property]struct{}
	assets   map[string]*importedAsset
}

// WriteBOM writes a standalone CycloneDX document with extensions disabled.
func WriteBOM(ctx context.Context, output io.Writer, version, generatorVersion string, docs []Document) error {
	builder, err := bom.NewBuilder(model.CBOM{Version: version})
	if err != nil {
		return errors.New("cannot prepare the requested CycloneDX version")
	}
	if err := AddToBOM(ctx, builder, docs); err != nil {
		return err
	}
	if err := builder.WithGeneratorVersion(generatorVersion).AsJSON(ctx, output); err != nil {
		return errors.New("cannot emit a validated CycloneDX document to output")
	}
	return nil
}

// AddToBOM projects validated files into one scan while keeping collector
// provenance separate from native detections.
func AddToBOM(ctx context.Context, builder *bom.Builder, docs []Document) error {
	project := projection{
		metadata: make(map[cdx.Property]struct{}),
		assets:   make(map[string]*importedAsset),
	}
	for i, doc := range docs {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := project.add(doc.data); err != nil {
			return errors.New("cannot encode claims from input " + strconv.Itoa(i+1))
		}
	}
	builder.WithExternalObservationMetadata(sortedProperties(project.metadata)...)
	for _, key := range slices.Sorted(maps.Keys(project.assets)) {
		builder.AppendDetections(ctx, project.assets[key].detection(key))
	}
	return nil
}

func (p *projection) add(doc document) error {
	if err := addClaim(p.metadata, model.ExternalObservationSourceProperty, doc.provenance); err != nil {
		return err
	}
	if doc.Coverage != nil {
		claim := coverageClaim{provenance: doc.provenance, Coverage: *doc.Coverage}
		if err := addClaim(p.metadata, model.ExternalObservationCoverageProperty, claim); err != nil {
			return err
		}
	}
	if doc.TLSConfiguration != nil {
		claim := tlsConfigurationClaim{provenance: doc.provenance, TLSConfiguration: doc.TLSConfiguration}
		if err := addClaim(p.metadata, model.ExternalObservationTLSConfigurationProperty, claim); err != nil {
			return err
		}
	}
	keys := make(map[string]string, len(doc.Assets))
	for _, facts := range doc.Assets {
		key, err := p.addAsset(doc.provenance, facts)
		if err != nil {
			return err
		}
		keys[facts.ID] = key
	}
	for _, observed := range doc.Observations {
		key := keys[observed.AssetID]
		entry := p.assets[key]
		entry.observations = append(entry.observations, observed.evidence(doc.provenance, key, entry.facts))
	}
	for _, rel := range doc.Relationships {
		from, to := keys[rel.From], keys[rel.To]
		entry := p.assets[from]
		claim := relationshipClaim{provenance: doc.provenance, relationship: rel, FromKey: from, ToKey: to}
		if err := addClaim(entry.claims, model.ExternalObservationRelationshipProperty, claim); err != nil {
			return err
		}
		if to != "" {
			entry.addEdge(rel.Kind, to)
		}
	}
	return nil
}

func (p *projection) addAsset(origin provenance, facts asset) (string, error) {
	key, err := assetKey(origin, facts)
	if err != nil {
		return "", err
	}
	entry := p.assets[key]
	if entry == nil {
		entry = &importedAsset{facts: facts, claims: make(map[cdx.Property]struct{})}
		p.assets[key] = entry
	}
	claim := assetClaim{provenance: origin, AssetID: facts.ID, Key: key}
	return key, addClaim(entry.claims, model.ExternalObservationAssetProperty, claim)
}

func assetKey(origin provenance, facts asset) (string, error) {
	// A collector release is provenance, while its immutable public ID
	// defines the namespace across releases.
	identity := struct {
		Collector string
		Source    source
		Facts     asset
	}{origin.Collector.ID, origin.Source, facts}
	data, err := json.Marshal(identity)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:]), nil
}

func rawRef(key string) string {
	return "crypto/external@" + key
}

func addClaim(claims map[cdx.Property]struct{}, name string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	claims[cdx.Property{Name: name, Value: string(data)}] = struct{}{}
	return nil
}

func sortedProperties(claims map[cdx.Property]struct{}) []cdx.Property {
	return slices.SortedFunc(maps.Keys(claims), func(a, b cdx.Property) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Value, b.Value))
	})
}

func (a *importedAsset) addEdge(kind cbom.RelationshipKind, key string) {
	if a.edges == nil {
		a.edges = make(map[cbom.RelationshipKind]map[string]struct{})
	}
	if a.edges[kind] == nil {
		a.edges[kind] = make(map[string]struct{})
	}
	a.edges[kind][key] = struct{}{}
}

func (a *importedAsset) detection(key string) model.Detection {
	properties := sortedProperties(a.claims)
	facts := a.facts
	ref := rawRef(key)
	crypto := cdx.CryptoProperties{AssetType: facts.Type, OID: facts.OID}
	component := cdx.Component{
		BOMRef: ref, Name: facts.Name, Type: cdx.ComponentTypeCryptographicAsset,
		CryptoProperties: &crypto, Properties: &properties,
	}
	switch facts.Type {
	case cdx.CryptoAssetTypeCertificate:
		crypto.CertificateProperties = a.certificate()
		if facts.FingerprintSHA256 != "" {
			component.Hashes = &[]cdx.Hash{{Algorithm: cdx.HashAlgoSHA256, Value: facts.FingerprintSHA256}}
		}
	case cdx.CryptoAssetTypeProtocol:
		crypto.ProtocolProperties = a.protocol()
	}
	detection := model.Detection{
		Source: "OBSERVATION-IMPORT", Components: []cdx.Component{component}, Observations: a.observations,
	}
	if targets := a.edges[cbom.RelDependsOn]; len(targets) > 0 {
		deps := make([]string, 0, len(targets))
		for _, key := range slices.Sorted(maps.Keys(targets)) {
			deps = append(deps, rawRef(key))
		}
		detection.Dependencies = []cdx.Dependency{{Ref: ref, Dependencies: &deps}}
	}
	return detection
}

func (a *importedAsset) certificate() *cdx.CertificateProperties {
	properties := &cdx.CertificateProperties{CertificateFormat: a.facts.Format}
	targets := a.edges[cbom.RelSignatureAlgorithm]
	// Signature algorithm is singular. Claims with different targets are
	// kept in relationship properties, while the singular field stays unset.
	if len(targets) == 1 {
		for key := range targets {
			properties.SignatureAlgorithmRef = cdx.BOMReference(rawRef(key))
		}
	}
	return properties
}

func (a *importedAsset) protocol() *cdx.CryptoProtocolProperties {
	facts := a.facts
	properties := &cdx.CryptoProtocolProperties{Type: facts.Protocol, Version: facts.ProtocolVersion}
	if facts.CipherSuite != "" {
		properties.CipherSuites = &[]cdx.CipherSuite{{Name: facts.CipherSuite}}
	}
	if targets := a.edges[cbom.RelProtocolCrypto]; len(targets) > 0 {
		refs := make([]cdx.BOMReference, 0, len(targets))
		for _, key := range slices.Sorted(maps.Keys(targets)) {
			refs = append(refs, cdx.BOMReference(rawRef(key)))
		}
		properties.CryptoRefArray = &refs
	}
	return properties
}

func (o observation) evidence(origin provenance, key string, facts asset) model.Observation {
	context := model.ObservationContext{
		Origin: model.ObservationOrigin{
			Kind: origin.Source.Kind, Scope: origin.Source.Scope, Source: origin.Source.ID,
		},
		ExternalClaim: &model.ExternalObservationClaim{
			Collector: origin.Collector, ID: o.ID, AssetID: o.AssetID, LocationSupplied: o.Location != "",
		},
		Method: o.Method, Detector: o.Detector, Target: o.Target, Role: o.Role, Side: o.Side,
		Protocol: facts.ProtocolVersion,
	}
	if o.ObservedAt != nil {
		context.ObservedAt = *o.ObservedAt
	}
	if o.ObservedUntil != nil {
		context.ObservedUntil = *o.ObservedUntil
	}
	return model.Observation{
		AssetRef: rawRef(key), Location: o.Location, Line: o.Line, Offset: o.Offset, Context: context,
	}
}
