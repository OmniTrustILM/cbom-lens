package cdxprops

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops/ilm"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/model/cbom"
)

type Converter struct {
	// ilm control if extra ilm properties will be included or not
	ilm bool
	// bomRefHasher controls which algorithm will be used
	// to generate non-algorithm BOMRef. Defaults to sha256
	bomRefHasher func([]byte) string
	// implementationPlatform records explicitly supplied target evidence.
	implementationPlatform cdx.ImplementationPlatform
	tlsCapabilities        bool
}

func NewConverter() Converter {
	return Converter{
		ilm: false,
		bomRefHasher: func(b []byte) string {
			hash := sha256.Sum256(b)
			return "sha256:" + hex.EncodeToString(hash[:])
		},
	}
}

// WithIlmExtensions configures the mode in which ILM specific properties will be included in Components or not
// Default is no
func (c Converter) WithIlmExtensions(ilm bool) Converter {
	c.ilm = ilm
	return c
}

// WithImplementationPlatform sets a known target platform for signature and
// hash algorithms. An empty platform leaves the field unset.
func (c Converter) WithImplementationPlatform(platform cdx.ImplementationPlatform) Converter {
	c.implementationPlatform = platform
	return c
}

// WithTLSCapabilities enables endpoint-specific TLS protocols and cipher-suite
// capabilities when producing CycloneDX 1.7.
func (c Converter) WithTLSCapabilities(enabled bool) Converter {
	c.tlsCapabilities = enabled
	return c
}

// Leak converts Gitleaks findings to a detection.
// The rule ID determines the component's material type and the detection type.
// Returns nil if given Leak should be ignored
// safe to be used by different go routines
func (c Converter) Leak(ctx context.Context, leaks model.Leaks) *model.Detection {
	var compos = make([]cdx.Component, 0, len(leaks.Findings))
	var deps = make([]cdx.Dependency, 0, len(leaks.Findings))
	// The detection carries one type for a whole file of findings, so it takes
	// the type of the first finding that actually contributed a component --
	// which is the value this produced before, when the type was read back off
	// compos[0]. leakFinding derives it from the rule, so a private-key
	// finding no longer changes its label depending on whether a PEM bundle
	// came with it.
	var typ model.DetectionType
	var rels []cbom.Relationship
	var observations []model.Observation
	for _, finding := range leaks.Findings {
		d := c.leakFinding(ctx, leaks.Location, finding)
		if typ == "" && len(d.Components) > 0 {
			typ = d.Type
		}
		compos = append(compos, d.Components...)
		deps = append(deps, d.Dependencies...)
		rels = append(rels, d.Rels...)
		observations = append(observations, d.Observations...)
	}

	if len(compos) == 0 {
		return nil
	}
	if len(deps) == 0 {
		deps = nil
	}

	return &model.Detection{
		Source:       "LEAKS",
		Type:         typ,
		Location:     leaks.Location,
		Components:   compos,
		Dependencies: deps,
		Rels:         rels,
		Observations: observations,
	}
}

func (c Converter) CertHit(ctx context.Context, hit model.CertHit) *model.Detection {
	if hit.Cert == nil {
		return nil
	}

	compos, deps, err := c.certHitToComponents(ctx, hit)
	if err != nil {
		slog.ErrorContext(ctx, "can't parse certificate", "error", err)
		return nil
	}
	if compos == nil {
		return nil
	}

	return &model.Detection{
		Source:       hit.Source,
		Type:         model.DetectionTypeCertificate,
		Location:     hit.Location,
		Components:   compos,
		Dependencies: deps,
		Observations: certObservations(hit),
	}
}

func certObservations(hit model.CertHit) []model.Observation {
	origin := model.ObservationOrigin{Member: hit.Member}
	switch hit.Source {
	case "JKS", "JCEKS", "PKCS12", "PKCS12-PEM":
		origin.Kind = model.OriginKeystore
	}
	if origin == (model.ObservationOrigin{}) && hit.Line == nil && hit.Offset == nil {
		return nil
	}
	return []model.Observation{{
		Location: hit.Location,
		Line:     hit.Line,
		Offset:   hit.Offset,
		Context:  model.ObservationContext{Origin: origin, Detector: strings.ToLower(hit.Source)},
	}}
}

// Nmap converts nmap port scanning results into detections with CycloneDX components, dependencies and services.
//
// Returns nil if an error is encountered during processing.
// For empty nmap port scanning results, empty slice (not nil) is returned.
func (c Converter) Nmap(ctx context.Context, inventory model.Nmap) []model.Detection {
	detections := make([]model.Detection, len(inventory.Ports))
	for i, port := range inventory.Ports {
		evidence := newNetworkEvidence(inventory, port)
		compos, deps, services, err := c.parseNmap(ctx, inventory.Address, port, &evidence)

		if err != nil {
			slog.WarnContext(ctx, "failed to parse nmap", "error", err)
			return nil
		}

		detections[i] = model.Detection{
			Source:       cmp.Or(inventory.Source, "NMAP"),
			Type:         model.DetectionTypePort,
			Location:     evidence.location(),
			Components:   compos,
			Dependencies: deps,
			Services:     services,
			Observations: evidence.observations,
		}
	}

	return detections
}

func appendCertificateObservations(observations []model.Observation, detection *model.Detection) []model.Observation {
	for _, observation := range detection.Observations {
		for _, component := range detection.Components {
			observation.AssetRef = component.BOMRef
			observations = append(observations, observation)
		}
	}
	return observations
}

func (c Converter) PEMBundle(ctx context.Context, bundle model.PEMBundle) *model.Detection {
	var compos []cdx.Component
	var deps []cdx.Dependency
	var observations []model.Observation

	for _, cert := range bundle.Certificates {
		d := c.CertHit(ctx, cert)
		if d == nil {
			continue
		}
		compos = append(compos, d.Components...)
		deps = append(deps, d.Dependencies...)
		observations = appendCertificateObservations(observations, d)
	}

	for _, privKey := range bundle.PrivateKeys {
		pubKey, err := getPublicKey(privKey)
		if err != nil {
			slog.WarnContext(ctx, "can't extract a publicKey from a privateKey: skipping", "error", err, "bundle.location", bundle.Location)
			continue
		}
		pubKeyAlgo, pubKeyCompo := c.publicKeyComponents(
			ctx,
			getPublicKeyAlgorithm(pubKey),
			pubKey,
			nil,
		)
		// publicKeyComponents yields nothing for a key it cannot identify, and
		// the private key's own ref is derived from the public key's digest. An
		// empty pubKeyID would give every such private key the ref
		// crypto/private_key/<alg>@ with no digest, and since Builder keys
		// components by bom-ref, distinct private keys would collapse into one
		// — the same defect fixed for public keys, one field over.
		//
		// No key type reaches this state today: a DSA private key fails to parse
		// and post-quantum private keys land in ParseErrors, so neither enters
		// bundle.PrivateKeys. Guarded because the pem.go crash was also
		// unreachable until a change elsewhere made it reachable.
		//
		// The nil test has to come first, and this is the call site that made
		// the sentinel worth replacing: the digest is read out with strings.Cut
		// BEFORE anything is tested, so the old zero Component yielded an inert
		// empty string here while a nil pointer read the same way would take the
		// scan down. Both conditions answer the same question -- is there a
		// public key to hang this private key's identity on -- so they share the
		// branch rather than inviting a second opinion.
		var pubKeyID string
		if pubKeyCompo != nil {
			_, pubKeyID, _ = strings.Cut(pubKeyCompo.BOMRef, "@")
		}
		if pubKeyID == "" {
			slog.WarnContext(ctx, "skipping private key: its public key could not be identified",
				"bundle.location", bundle.Location)
			continue
		}
		privKeyAlgo, privKeyCompo := c.PrivateKey(ctx, pubKeyID, privKey)

		compos = append(compos, pubKeyAlgo, *pubKeyCompo, privKeyAlgo, privKeyCompo)
	}

	bundleCompos, bundleDeps, bundleRels, err := c.restOfPEMBundleToCDX(ctx, bundle)
	if err != nil {
		// This log is the error's only destination: PEMBundle has no error
		// return and the caller gets a Detection either way. It used to name
		// neither the file nor the block, so a host whose keys all sit under
		// OIDs the registry does not carry lost every one of them from the CBOM
		// and the operator got an anonymous multi-line blob per file.
		// restOfPEMBundleToCDX now tags each joined error with its block index
		// and PEM type.
		//
		// The location is NOT added here. service.scan already installs it on
		// the context with log.ContextAttrs, so a "location" attribute at this
		// call site emitted the key twice in every record -- last-wins in most
		// parsers, a validation error in some pipelines. Pinned by
		// TestPEMBundle_BundleErrorLogIdentifiesFileAndBlock.
		//
		// Giving PEMBundle an error return is the real fix and is out of
		// scope, so this stays a Warn.
		slog.WarnContext(ctx, "analyzing bundle returned an error", "error", err)
	}
	compos = append(compos, bundleCompos...)
	// Merged the same way the certificate loop above merges CertHit's edges: a
	// dependency the converter built but the Detection does not carry never
	// reaches the Builder, so the component pair would be emitted with nothing
	// between them.
	deps = append(deps, bundleDeps...)

	for i := range compos {
		setPEMFormat(&compos[i])
	}

	return &model.Detection{
		Source: "PEM",
		// A PEM bundle is not a port. DetectionTypePort here was a copy-paste
		// from the nmap converter, and it left DetectionTypePEM -- which exists
		// for exactly this -- assigned nowhere.
		Type:         model.DetectionTypePEM,
		Location:     bundle.Location,
		Components:   compos,
		Dependencies: deps,
		Observations: observations,
		// Carried for the same reason the dependencies above are: an edge the
		// converter built but the Detection does not carry never reaches the
		// Builder. This one has no 1.6 field to be recovered from later, so
		// dropping it here would lose it outright rather than degrade it.
		Rels: bundleRels,
	}
}

func (c Converter) ImplementationPlatform() cdx.ImplementationPlatform {
	return c.implementationPlatform
}

// BOMRefHash hashes the component JSON without its reference and evidence.
// Algorithm references also omit optional ILM family and size metadata.
func (c Converter) BOMRefHash(compo *cdx.Component, name string) {
	if compo == nil {
		return
	}
	identity := *compo
	identity.BOMRef = ""
	identity.Evidence = nil
	if cp := identity.CryptoProperties; cp != nil && cp.AssetType == cdx.CryptoAssetTypeAlgorithm &&
		identity.Properties != nil && len(*identity.Properties) != 0 {
		var properties []cdx.Property
		for _, property := range *identity.Properties {
			if !ilm.IsAlgorithmMetadata(property.Name) {
				properties = append(properties, property)
			}
		}
		identity.Properties = nil
		if len(properties) != 0 {
			identity.Properties = &properties
		}
	}
	b, _ := json.Marshal(&identity)
	h := c.bomRefHasher(b)
	compo.BOMRef = name + "@" + h
}

func setAlgorithmPrimitive(compo *cdx.Component, primitive cdx.CryptoPrimitive) {
	if compo == nil {
		return
	}
	if compo.CryptoProperties == nil {
		compo.CryptoProperties = &cdx.CryptoProperties{}
	}
	if compo.CryptoProperties.AlgorithmProperties == nil {
		compo.CryptoProperties.AlgorithmProperties = &cdx.CryptoAlgorithmProperties{}
	}
	compo.CryptoProperties.AlgorithmProperties.Primitive = primitive
}

// setPEMFormat records the bundle's serialisation on a component, but only on
// key material. relatedCryptoMaterialProperties describes a serialised object:
// an algorithm is not serialised and has no encoding, and a certificate's
// encoding belongs in certificateProperties.certificateFormat. Stamping it onto
// everything the bundle produced made 20 of 32 assets in a real scan answer
// "yes" to "is this key material?" (#213).
//
// The gate is the asset type, not "did the producer already build the struct":
// gating on the struct's existence would encode which producer happened to
// build it, so a future related-crypto-material producer that leaves it nil
// would silently lose its format.
//
// CryptoProperties is deliberately NOT created. A component can reach here
// without one, and inventing an assetType-less cryptoProperties on it is worse
// than leaving it for Builder.appendDetection to drop. This stays central
// rather than moving into the producers: the assignment lived in
// restOfPEMBundleToCDX once and dereferenced exactly that nil, taking the whole
// scan down (see pem.go).
func setPEMFormat(compo *cdx.Component) {
	if compo == nil || compo.CryptoProperties == nil {
		return
	}
	if compo.CryptoProperties.AssetType != cdx.CryptoAssetTypeRelatedCryptoMaterial {
		return
	}
	if compo.CryptoProperties.RelatedCryptoMaterialProperties == nil {
		compo.CryptoProperties.RelatedCryptoMaterialProperties = &cdx.RelatedCryptoMaterialProperties{}
	}
	compo.CryptoProperties.RelatedCryptoMaterialProperties.Format = "PEM"
}
