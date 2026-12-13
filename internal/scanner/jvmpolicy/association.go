package jvmpolicy

import (
	"encoding/json"
	"maps"
	"path"
	"slices"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

const (
	PolicyProperty       = "cbom-lens:jvm-policy:file:v1"
	AssociationProperty  = "cbom-lens:jvm-policy:association:v1"
	signatureRole        = "certificate-signature"
	subjectPublicKeyRole = "certificate-subject-key"
)

type policyFile struct {
	Location              string                  `json:"location"`
	Installation          string                  `json:"installation"`
	Origin                model.ObservationOrigin `json:"origin"`
	Activity              string                  `json:"activity"`
	MultipleInstallations bool                    `json:"multipleInstallations,omitempty"`
	CompetingFiles        bool                    `json:"competingFiles,omitempty"`
	Incomplete            bool                    `json:"incomplete,omitempty"`
	Rules                 []Rule                  `json:"rules,omitzero"`
}

type association struct {
	PolicyLocation   string                  `json:"policyLocation"`
	Installation     string                  `json:"installation"`
	Origin           model.ObservationOrigin `json:"origin"`
	EvidenceLocation string                  `json:"evidenceLocation"`
	EvidenceRole     string                  `json:"evidenceRole"`
	ObservedKeyBits  int                     `json:"observedKeyBits,omitempty"`
	Activity         string                  `json:"activity"`
	Applicability    string                  `json:"applicability"`
	Rule             Rule                    `json:"rule"`
}

type candidate struct {
	location  location
	algorithm string
	ref       string
	role      string
	bits      int
}

func (i *Inventory) recordCandidates(detections []model.Detection) {
	var candidates []candidate
	for _, detection := range detections {
		candidates = append(candidates, certificateCandidates(detection)...)
	}
	if len(candidates) == 0 {
		return
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.candidates == nil {
		i.candidates = make(map[candidate]struct{})
	}
	for _, evidence := range candidates {
		i.candidates[evidence] = struct{}{}
	}
}

func certificateCandidates(detection model.Detection) []candidate {
	hasCertificate := slices.ContainsFunc(detection.Components, func(component cdx.Component) bool {
		p := component.CryptoProperties
		return p != nil && p.CertificateProperties != nil
	})
	if !hasCertificate {
		return nil
	}
	byRef, names := indexCryptoComponents(detection.Components)

	var out []candidate
	for _, observation := range detection.Observations {
		if observation.Context.Role != model.EvidenceStoredArtifact {
			continue
		}
		loc, ok := scopedLocation(observation)
		if !ok || !loc.scope.supportsAssociation() || trustStore(loc.path) {
			continue
		}
		if observation.AssetRef != "" {
			out = collectCertificate(out, loc, byRef[observation.AssetRef], byRef, names)
			continue
		}
		for _, crypto := range byRef {
			out = collectCertificate(out, loc, crypto, byRef, names)
		}
	}
	return out
}

func indexCryptoComponents(components []cdx.Component) (map[string]*cdx.CryptoProperties, map[string]string) {
	byRef := make(map[string]*cdx.CryptoProperties, len(components))
	names := make(map[string]string, len(components))
	for _, component := range components {
		byRef[component.BOMRef] = component.CryptoProperties
		if component.CryptoProperties != nil && component.CryptoProperties.AssetType == cdx.CryptoAssetTypeAlgorithm {
			names[component.BOMRef] = component.Name
		}
	}
	return byRef, names
}

func trustStore(file string) bool {
	name := strings.ToLower(path.Base(file))
	return name == "cacerts" || name == "jssecacerts"
}

func collectCertificate(out []candidate, loc location, crypto *cdx.CryptoProperties, byRef map[string]*cdx.CryptoProperties, names map[string]string) []candidate {
	if crypto == nil || crypto.CertificateProperties == nil || crypto.AssetType != cdx.CryptoAssetTypeCertificate {
		return out
	}
	cert := crypto.CertificateProperties
	if cert.SubjectName == cert.IssuerName {
		return out
	}
	if ref := string(cert.SignatureAlgorithmRef); names[ref] != "" {
		out = append(out, candidate{location: loc, ref: ref, algorithm: names[ref], role: signatureRole})
	}
	key := byRef[string(cert.SubjectPublicKeyRef)]
	if key == nil || key.RelatedCryptoMaterialProperties == nil {
		return out
	}
	material := key.RelatedCryptoMaterialProperties
	if ref := string(material.AlgorithmRef); names[ref] != "" && material.Type == cdx.RelatedCryptoMaterialTypePublicKey {
		evidence := candidate{location: loc, ref: ref, algorithm: names[ref], role: subjectPublicKeyRole}
		if material.Size != nil {
			evidence.bits = jvmKeySize(evidence.algorithm, *material.Size)
		}
		out = append(out, evidence)
	}
	return out
}

func jvmKeySize(algorithm string, observedBits int) int {
	// OpenJDK counts 255 key bits for Ed25519. CBOM records its 256-bit encoding.
	if observedBits == 256 && strings.EqualFold(algorithm, "Ed25519") {
		return 255
	}
	return observedBits
}

// Properties joins stored certificate evidence with scanned policies. The asset
// properties are keyed by existing algorithm ref, without adding occurrences.
func (i *Inventory) Properties() ([]cdx.Property, map[string][]cdx.Property) {
	i.mu.Lock()
	defer i.mu.Unlock()
	installations := make(map[sourceScope]int)
	for home := range i.files {
		installations[home.scope]++
	}

	var files []cdx.Property
	for home, policyFiles := range i.files {
		for _, file := range policyFiles {
			file.MultipleInstallations = installations[home.scope] > 1
			file.CompetingFiles = len(policyFiles) > 1
			files = append(files, jsonProperty(PolicyProperty, file))
		}
	}
	slices.SortFunc(files, compareProperty)
	assets := make(map[string]map[cdx.Property]struct{})
	for evidence := range i.candidates {
		addEvidenceAssociations(assets, evidence, i.nearestPolicies(evidence.location))
	}
	algorithms := make(map[string][]cdx.Property, len(assets))
	for ref, properties := range assets {
		algorithms[ref] = slices.SortedFunc(maps.Keys(properties), compareProperty)
	}
	return files, algorithms
}

func addEvidenceAssociations(assets map[string]map[cdx.Property]struct{}, evidence candidate, policyFiles map[string]policyFile) {
	for _, file := range policyFiles {
		file.CompetingFiles = len(policyFiles) > 1
		for _, rule := range file.Rules {
			if property, ok := ruleAssociation(evidence, file, rule); ok {
				if assets[evidence.ref] == nil {
					assets[evidence.ref] = make(map[cdx.Property]struct{})
				}
				assets[evidence.ref][property] = struct{}{}
			}
		}
	}
}

func (i *Inventory) nearestPolicies(loc location) map[string]policyFile {
	for dir := path.Dir(loc.path); dir != "/"; dir = path.Dir(dir) {
		// Filesystem publication paths use /C: for a Windows drive root.
		if loc.scope.kind == model.OriginFile && len(dir) == 3 && dir[2] == ':' &&
			strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", rune(dir[1])) {
			break
		}
		if files := i.files[installation{scope: loc.scope, root: dir}]; len(files) != 0 {
			return files
		}
	}
	return nil
}

func ruleAssociation(evidence candidate, file policyFile, rule Rule) (cdx.Property, bool) {
	if rule.Purpose != CertificateValidation || !rule.MatchesAlgorithm(evidence.algorithm) {
		return cdx.Property{}, false
	}
	if rule.Algorithm == "ECDSA" && evidence.role == subjectPublicKeyRole {
		return cdx.Property{}, false
	}
	applicability := "matches"
	if file.CompetingFiles {
		applicability = "unresolved"
	}
	// JVM key-size checks compare the provider's key algorithm, which may be
	// EdDSA for Ed25519 or EC for a named-curve key.
	providerDependentSize := strings.EqualFold(evidence.algorithm, "Ed25519") || strings.HasPrefix(rule.Algorithm, "secp")
	for _, condition := range rule.Conditions {
		matches, known := condition.MatchesKeySize(evidence.bits)
		if known && !matches {
			return cdx.Property{}, false
		}
		if !known || providerDependentSize {
			applicability = "unresolved"
		}
	}
	return jsonProperty(AssociationProperty, association{
		PolicyLocation: file.Location, Installation: file.Installation, Origin: file.Origin,
		EvidenceLocation: evidence.location.url, EvidenceRole: evidence.role, ObservedKeyBits: evidence.bits,
		Activity: file.Activity, Applicability: applicability, Rule: rule,
	}), true
}

func jsonProperty(name string, value any) cdx.Property {
	data, _ := json.Marshal(value)
	return cdx.Property{Name: name, Value: string(data)}
}

func compareProperty(a, b cdx.Property) int {
	return strings.Compare(a.Value, b.Value)
}
