package bom

import (
	"context"
	"log/slog"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model/cbom"
)

// emit17 renders the BOMModel as CycloneDX 1.7 using crypto-registry
// semantics: crypto relationships come exclusively from BOMModel.Rels
// (canonical, resolvable by construction), deprecated 1.6 reference and
// rename fields are cleared, and the closed-enum fields are populated via
// the total mapping tables in cdx17map.go (omit on miss).
type emit17 struct{}

func (emit17) SpecVersion() cdx.SpecVersion { return cdx.SpecVersion1_7 }

// relatedCryptoType maps relationship kinds to the wire `type` vocabulary.
// The 1.7 schema has no enum here (free string, examples publicKey/
// privateKey/algorithm) — the golden test asserts these values.
// RelProtocolCrypto is target-aware (see Emit): a protocol's cryptoRefArray
// historically points at CERTIFICATES, and labeling those "algorithm" would
// be semantically wrong even though schema-legal.
var relatedCryptoType = map[cbom.RelationshipKind]string{
	cbom.RelSignatureAlgorithm: "algorithm",
	cbom.RelSubjectPublicKey:   "publicKey",
	cbom.RelMaterialAlgorithm:  "algorithm",
	cbom.RelProtocolCrypto:     "algorithm", // overridden per target asset type
	cbom.RelRequestedKey:       "publicKey",
}

func (emit17) Emit(ctx context.Context, m cbom.BOMModel) cdx.BOM {
	assetRefs := make(map[string]struct{}, len(m.Assets))
	assetTypes := make(map[string]cdx.CryptoAssetType, len(m.Assets))
	for _, a := range m.Assets {
		assetRefs[string(a.Ref)] = struct{}{}
		if a.Component.CryptoProperties != nil {
			assetTypes[string(a.Ref)] = a.Component.CryptoProperties.AssetType
		}
	}

	// Group crypto relationships by From, preserving within-From order
	// (m.Rels ordering contract).
	related := make(map[string][]cdx.RelatedCryptographicAsset)
	for _, r := range m.Rels {
		typ, ok := relatedCryptoType[r.Kind]
		if !ok {
			continue // RelDependsOn renders via regroupDependsOn below
		}
		// Derive from the target rather than defaulting to "algorithm": a
		// protocol's crypto refs point at algorithms and certificates today, but
		// a ref at key material would otherwise be mislabelled an algorithm.
		if r.Kind == cbom.RelProtocolCrypto {
			switch assetTypes[string(r.To)] {
			case cdx.CryptoAssetTypeCertificate:
				typ = "certificate"
			case cdx.CryptoAssetTypeRelatedCryptoMaterial:
				typ = "publicKey"
			}
		}
		// Safety net, not the normal path. Since #204 the reference targets the
		// key material, so this edge renders as "publicKey" -- the shape the
		// specification's own 1.7 conformance fixtures use, where a certificate
		// relates to an "algorithm" and a "publicKey". If some other converter
		// ever points it at an algorithm again, describe what the edge actually
		// targets rather than mislabelling it.
		if r.Kind == cbom.RelSubjectPublicKey && assetTypes[string(r.To)] == cdx.CryptoAssetTypeAlgorithm {
			typ = "algorithm"
		}
		related[string(r.From)] = append(related[string(r.From)],
			cdx.RelatedCryptographicAsset{Type: typ, Ref: string(r.To)})
	}

	components := make([]cdx.Component, 0, len(m.Assets))
	for _, a := range m.Assets {
		c := cloneComponent(a.Component)
		c.BOMRef = string(a.Ref)
		mapComponent17(ctx, &c, related[string(a.Ref)], assetRefs)
		components = append(components, c)
	}

	dependencies := regroupDependsOn(m.Rels)

	return cdx.BOM{
		JSONSchema:   "https://cyclonedx.org/schema/bom-1.7.schema.json",
		BOMFormat:    cdx.BOMFormat,
		SpecVersion:  cdx.SpecVersion1_7,
		SerialNumber: m.SerialNumber,
		Version:      1,
		Metadata:     emitMetadata(m),
		Components:   &components,
		Services:     emittedServices(m.Services),
		Dependencies: &dependencies,
		Properties:   &[]cdx.Property{},
	}
}

// cloneComponent copies the parts of a component that mapComponent17 mutates.
// Asset.Component shares nested pointers with live Builder state, so emit17
// must own its copy or a second BOM() call would see cleared reference fields.
//
// Copying explicitly rather than round-tripping through JSON: the round-trip
// returned the ORIGINAL on a marshal error and mapComponent17 then mutated it,
// corrupting Builder state on exactly the path that was supposed to be safe.
// "Marshal cannot fail" does not hold in general either -- cyclonedx-go defines
// failing marshalers for License, CertificateState, CertificateExtension,
// PatentChoice and AsserterChoice. This version cannot fail, and drops two JSON
// passes per component.
//
// Only cryptoProperties and its sub-structs are cloned, because that is all
// mapComponent17 writes to. If it grows to mutate anything else, extend this.
func cloneComponent(c cdx.Component) cdx.Component {
	if c.CryptoProperties == nil {
		return c
	}

	cp := *c.CryptoProperties

	if cp.AlgorithmProperties != nil {
		ap := *cp.AlgorithmProperties
		cp.AlgorithmProperties = &ap
	}
	if cp.CertificateProperties != nil {
		certp := *cp.CertificateProperties
		cp.CertificateProperties = &certp
	}
	if cp.RelatedCryptoMaterialProperties != nil {
		matp := *cp.RelatedCryptoMaterialProperties
		cp.RelatedCryptoMaterialProperties = &matp
	}
	if cp.ProtocolProperties != nil {
		pp := *cp.ProtocolProperties
		if pp.CipherSuites != nil {
			suites := make([]cdx.CipherSuite, len(*pp.CipherSuites))
			copy(suites, *pp.CipherSuites)
			// canonicalizeSuiteAlgorithms replaces these wholesale, but copy
			// them so the Builder's slices are never aliased in the interim.
			for i := range suites {
				if suites[i].Algorithms == nil {
					continue
				}
				algs := make([]cdx.BOMReference, len(*suites[i].Algorithms))
				copy(algs, *suites[i].Algorithms)
				suites[i].Algorithms = &algs
			}
			pp.CipherSuites = &suites
		}
		cp.ProtocolProperties = &pp
	}

	c.CryptoProperties = &cp
	return c
}

// mapComponent17 applies the 1.6→1.7 field migration to one (cloned)
// component: clears the deprecated ref-shaped fields, attaches
// relatedCryptographicAssets derived from the IR relationships, maps
// closed-enum fields, and canonicalizes cipherSuites[].algorithms.
func mapComponent17(ctx context.Context, c *cdx.Component, rels []cdx.RelatedCryptographicAsset, assetRefs map[string]struct{}) {
	cp := c.CryptoProperties
	if cp == nil {
		return
	}

	if ap := cp.AlgorithmProperties; ap != nil {
		// v0.11.0 declares EllipticCurve and AlgorithmFamily as plain string.
		// Sources checked in trust order: SSH curve field, EC-key/TLS-group
		// parameterSetIdentifier, OID-definitive names (Ed25519). The
		// fabricated hash-derived curve strings match none of these tables.
		if mapped, ok := curveField17[ap.Curve]; ok {
			ap.EllipticCurve = mapped
		} else if mapped, ok := paramSet17[ap.ParameterSetIdentifier]; ok {
			ap.EllipticCurve = mapped
		} else if mapped, ok := nameCurve17[c.Name]; ok {
			ap.EllipticCurve = mapped
		} else if ap.Curve != "" {
			slog.DebugContext(ctx, "no 1.7 ellipticCurve mapping; omitting", "curve", ap.Curve, "ref", c.BOMRef)
		}
		// `curve` is dual-emitted, NOT cleared. In 1.7 it is deprecated by
		// annotation only (JSON Schema draft-07 has no such keyword), it is
		// not mutually exclusive with ellipticCurve, and it is removed only
		// in 2.0. Since ellipticCurve is omitted wherever no trusted mapping
		// exists, and every downstream converter silently drops the new
		// field, clearing `curve` would destroy curve information outright
		// for exactly those assets. Dual-emit is the lossless migration
		// posture until 2.0.
		ap.AlgorithmFamily = algorithmFamily17(c.Name, ap.Primitive)
	}

	// rels attach to exactly one properties struct: certificate first, else
	// material, else protocol (assets carry one of the three in practice;
	// the guard prevents double-attachment on a hypothetical overlap).
	attached := false
	if certp := cp.CertificateProperties; certp != nil {
		// certificateExtension -> certificateFileExtension is a lossless
		// rename, so migrate and clear.
		certp.CertificateFileExtension = strings.TrimPrefix(certp.CertificateExtension, ".")
		certp.CertificateExtension = ""
		// The ref-shaped fields ARE cleared: relatedCryptographicAssets
		// supersedes them with structurally guaranteed ref integrity, and
		// re-emitting them would reintroduce the dangling-ref class emit17
		// exists to eliminate.
		certp.SignatureAlgorithmRef = ""
		certp.SubjectPublicKeyRef = ""
		if len(rels) > 0 {
			certp.RelatedCryptographicAssets = &rels
			attached = true
		}
	}

	if matp := cp.RelatedCryptoMaterialProperties; matp != nil {
		matp.AlgorithmRef = ""
		if len(rels) > 0 && !attached {
			matp.RelatedCryptographicAssets = &rels
			attached = true
		}
	}

	if pp := cp.ProtocolProperties; pp != nil {
		pp.CryptoRefArray = nil
		if len(rels) > 0 && !attached {
			pp.RelatedCryptographicAssets = &rels
		}
		if pp.CipherSuites != nil {
			for i := range *pp.CipherSuites {
				canonicalizeSuiteAlgorithms(ctx, &(*pp.CipherSuites)[i], assetRefs)
			}
		}
	}
}

// canonicalizeSuiteAlgorithms holds cipherSuites[].algorithms to 1.7's
// requirement of zero dangling refs: keep an entry that already names an
// asset, canonicalize one whose safeRef form names an asset, drop the rest
// with a warning.
//
// The Builder's reflection rewriter canonicalizes these elements before a
// model built by it reaches the emitter, so the safeRef branch is unreachable
// on that path. It is kept so the function is total for any cbom.BOMModel
// rather than only for the one the Builder produces;
// TestCanonicalizeSuiteAlgorithms exercises it directly.
func canonicalizeSuiteAlgorithms(ctx context.Context, suite *cdx.CipherSuite, assetRefs map[string]struct{}) {
	if suite.Algorithms == nil {
		return
	}
	out := make([]cdx.BOMReference, 0, len(*suite.Algorithms))
	for _, ref := range *suite.Algorithms {
		s := string(ref)
		if _, ok := assetRefs[s]; ok {
			out = append(out, ref)
			continue
		}
		canonical := safeRef(s)
		if _, ok := assetRefs[canonical]; ok {
			out = append(out, cdx.BOMReference(canonical))
			continue
		}
		slog.WarnContext(ctx, "dropping cipher-suite algorithm ref: no matching component", "ref", s)
	}
	if len(out) == 0 {
		suite.Algorithms = nil // omit rather than emit "algorithms": []
		return
	}
	suite.Algorithms = &out
}
