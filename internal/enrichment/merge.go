package enrichment

import (
	"encoding/hex"
	"fmt"
	"maps"
	"strconv"
	"strings"

	"github.com/google/uuid"
)

type entity struct {
	value  object
	parent *entity
	field  string
	target object
	replay bool
}

func entities(root object) []*entity {
	var all []*entity
	var visit func(object, *entity, string)
	visit = func(value object, parent *entity, field string) {
		item := &entity{value: value, parent: parent, field: field}
		all = append(all, item)
		for _, children := range []string{"components", "services"} {
			for _, child := range arrayField(value, children) {
				visit(child.(map[string]any), item, children)
			}
		}
	}
	for _, field := range []string{"components", "services"} {
		for _, value := range arrayField(root, field) {
			visit(value.(map[string]any), nil, field)
		}
	}
	if subject := objectField(objectField(root, "metadata"), "component"); subject != nil {
		visit(subject, nil, "components")
	}
	return all
}

func mergeFindings(base, scan object) error {
	baseRefs, err := collectRefs(base)
	if err != nil {
		return fmt.Errorf("input BOM: %w", err)
	}
	if err := prepareScan(scan); err != nil {
		return err
	}
	incoming := entities(scan)
	refs := assignEntityRefs(entities(base), incoming, baseRefs)
	if err := refs.assignNested(incoming); err != nil {
		return err
	}

	aliases, err := coalescedOccurrenceTargets(incoming, refs.resolver(nil, nil))
	if err != nil {
		return err
	}
	linked := make(map[string]bool)
	resolve := refs.resolver(linked, aliases)
	if err := applyFindings(base, incoming, resolve); err != nil {
		return err
	}
	if err := mergeDependencies(base, scan, resolve); err != nil {
		return err
	}
	mergeObservationMetadata(base, scan)
	mergeNativeMetadata(base, scan)
	reconcileObservationSignatures(base, incoming)
	return validateLinks(base, linked)
}

func prepareScan(scan object) error {
	if _, err := collectRefs(scan); err != nil {
		return fmt.Errorf("scan BOM: %w", err)
	}
	// A scan's explicit subject may have no reference and simply name the
	// thing scanned. A referenced scan subject can serve as finding context
	// and is imported as an ordinary component.
	metadata := objectField(scan, "metadata")
	subject := objectField(metadata, "component")
	if stringField(subject, bomRefField) == "" && len(arrayField(subject, "components")) == 0 {
		delete(metadata, "component")
	}
	return addReferencedTools(scan)
}

type refAssignments struct {
	occupied map[string]bool
	rewrites map[string]string
}

func assignEntityRefs(existing, incoming []*entity, reserved map[string]object) refAssignments {
	baseIdentities := indexIdentities(existing)
	scanIdentities := indexIdentities(incoming)
	refs := refAssignments{
		occupied: make(map[string]bool, len(reserved)+len(incoming)),
		rewrites: make(map[string]string, len(incoming)),
	}
	for ref := range reserved {
		refs.occupied[ref] = true
	}

	existingEntities := make(map[string]object, len(existing))
	for _, item := range existing {
		if ref := stringField(item.value, bomRefField); ref != "" {
			existingEntities[ref] = item.value
		}
	}
	claimed := make(map[string]bool)
	for _, item := range incoming {
		key := identity(item)
		if key != "" && len(scanIdentities[key]) == 1 && refs.assignIdentity(item, baseIdentities[key]) {
			continue
		}
		refs.assignReplayRef(item, existingEntities, claimed)
	}
	return refs
}

func (refs refAssignments) assignIdentity(item *entity, candidates []*entity) bool {
	rawRef := stringField(item.value, bomRefField)
	switch len(candidates) {
	case 1:
		item.target = candidates[0].value
		ref := stringField(item.target, bomRefField)
		if ref == "" && rawRef != "" {
			ref = availableRef(rawRef, refs.occupied)
			item.target[bomRefField] = ref
		}
		if rawRef != "" {
			refs.rewrites[rawRef] = ref
		}
		return true
	case 0:
		if rawRef != "" && !refs.occupied[rawRef] {
			refs.occupied[rawRef] = true
			refs.rewrites[rawRef] = rawRef
			return true
		}
	}
	return false
}

// A deterministic content-derived reference makes an unchanged ambiguous
// finding replayable without trusting its scan-local ref.
func (refs refAssignments) assignReplayRef(item *entity, existingEntities map[string]object, claimed map[string]bool) {
	rawRef := stringField(item.value, bomRefField)
	shape := comparableEntity(item.value, true)
	digest := jsonKey([]any{item.field, rawRef, item.value})
	for salt := 0; ; salt++ {
		ref := enrichedRef(rawRef, digest, salt)
		if stored := existingEntities[ref]; stored != nil && !claimed[ref] && comparableEntity(stored, true) == shape {
			item.target = stored
			item.replay = true
			claimed[ref] = true
		} else if refs.occupied[ref] {
			continue
		}
		refs.occupied[ref] = true
		if rawRef != "" {
			refs.rewrites[rawRef] = ref
		}
		item.value[bomRefField] = ref
		return
	}
}

func (refs refAssignments) assignNested(incoming []*entity) error {
	for _, item := range incoming {
		// Nested entities have their own reference pass.
		delete(item.value, "components")
		delete(item.value, "services")
		if item.replay {
			reuseNestedRefs(item.value, item.target, refs.rewrites)
		} else if item.target != nil {
			reuseMatchedRefs(item.value, item.target, refs.rewrites)
		}
		if err := assignNestedRefs(item.value, refs.occupied, refs.rewrites); err != nil {
			return err
		}
	}
	return nil
}

func reuseMatchedRefs(incoming, stored object, rewrites map[string]string) {
	reuseEvidenceLicenseRefs(objectField(incoming, evidenceField), objectField(stored, evidenceField), rewrites)

	incomingPedigree, storedPedigree := incoming[pedigreeField], stored[pedigreeField]
	if incomingPedigree == nil || storedPedigree == nil {
		return
	}
	if comparableEntity(object{pedigreeField: incomingPedigree}, true) == comparableEntity(object{pedigreeField: storedPedigree}, true) {
		pairNestedRefs(incomingPedigree, storedPedigree, rewrites)
		return
	}
	// A matched component keeps its original pedigree when both documents
	// supply different trees. Its scan-only tree must not supply link targets.
	delete(incoming, pedigreeField)
}

func applyFindings(base object, incoming []*entity, resolve refResolver) error {
	spec := stringField(base, "specVersion")
	for _, item := range incoming {
		if err := rewriteEntity(item.value, resolve); err != nil {
			return err
		}
		if item.target != nil {
			mergeEvidence(item.target, item.value, spec)
			mergeCrypto(item.target, item.value)
			mergeObservationAssetClaims(item.target, item.value)
			if pedigree := item.value[pedigreeField]; pedigree != nil && item.target[pedigreeField] == nil {
				item.target[pedigreeField] = pedigree
			}
			continue
		}
		item.target = item.value
		parent := base
		if item.parent != nil {
			parent = item.parent.target
		}
		parent[item.field] = append(arrayField(parent, item.field), item.value)
	}
	return nil
}

func availableRef(raw string, occupied map[string]bool) string {
	for salt := 0; ; salt++ {
		ref := raw
		if salt > 0 {
			ref = enrichedRef(raw, raw, salt)
		}
		if !occupied[ref] {
			occupied[ref] = true
			return ref
		}
	}
}

func enrichedRef(raw, seed string, salt int) string {
	prefix, _, _ := strings.Cut(raw, "@")
	derived := uuid.NewSHA1(uuid.NameSpaceDNS, []byte("cbom-lens:enrichment:"+strconv.Itoa(salt)+":"+seed)).String()
	if strings.HasPrefix(prefix, "crypto/") && !strings.Contains(prefix, ":") {
		return prefix + "@" + derived
	}
	return "cbom-lens:enriched:" + derived
}

func indexIdentities(items []*entity) map[string][]*entity {
	index := make(map[string][]*entity)
	for _, item := range items {
		if key := identity(item); key != "" {
			index[key] = append(index[key], item)
		}
	}
	return index
}

func identity(item *entity) string {
	value := item.value
	if key, supplied := observationAssetKey(value); supplied {
		assetType := stringField(objectField(value, "cryptoProperties"), "assetType")
		if key == "" || assetType == "" || stringField(value, "type") != "cryptographic-asset" {
			return ""
		}
		return "external-observation:" + assetType + ":" + key
	}
	return nativeIdentity(item)
}

func nativeIdentity(item *entity) string {
	value := item.value
	crypto := objectField(value, "cryptoProperties")
	assetType := stringField(crypto, "assetType")
	ref := stringField(value, bomRefField)
	if assetType == "certificate" && stringField(value, "type") == "cryptographic-asset" {
		if sha256 := fingerprint(value); sha256 != "" {
			return "certificate:" + sha256
		}
		return ""
	}
	if stringField(value, "type") == "container" {
		repository := stringField(value, "name")
		digest := stringField(value, "version")
		if repository != "" && strings.HasPrefix(digest, "sha256:") && isSHA256(digest[7:]) {
			return "container:" + jsonKey([]string{repository, strings.ToLower(digest)})
		}
	}

	prefix, suffix, qualified := strings.Cut(ref, "@")
	allowed := qualified && strings.HasPrefix(prefix, "crypto/") && assetType != ""
	if item.field == "services" && strings.HasPrefix(ref, "service:") && len(arrayField(value, "endpoints")) > 0 {
		suffix = strings.TrimPrefix(ref, "service:")
		allowed = true
	}
	if id, err := uuid.Parse(suffix); allowed && err == nil && id.Version() == 5 {
		// Published scan references carry content or scope. The structured
		// asset fields must agree as independent corroboration.
		return "scan:" + jsonKey([]string{item.field, ref, scanAssetShape(value, assetType)})
	}
	if assetType == "algorithm" && stringField(crypto, "oid") != "" {
		return "algorithm:" + comparableEntity(value, false)
	}

	return ""
}

func scanAssetShape(value object, assetType string) string {
	switch assetType {
	case "protocol":
		// Negotiated capabilities are findings about a protocol. Adding
		// another relationship must not change the protocol's identity.
		protocol := objectField(objectField(value, "cryptoProperties"), "protocolProperties")
		return jsonKey([]any{value["type"], value["name"], value["properties"], protocol["type"], protocol["version"]})
	case "related-crypto-material":
		material := objectField(objectField(value, "cryptoProperties"), "relatedCryptoMaterialProperties")
		return jsonKey([]any{value["type"], value["name"], material["type"], material["id"], material["size"], material["fingerprint"], material["value"], value["hashes"]})
	default:
		return comparableEntity(value, false)
	}
}

func fingerprint(value object) string {
	var result string
	for _, raw := range arrayField(value, "hashes") {
		hash := raw.(map[string]any)
		if stringField(hash, "alg") != "SHA-256" {
			continue
		}
		digest := strings.ToLower(stringField(hash, "content"))
		if !isSHA256(digest) || result != "" && result != digest {
			return ""
		}
		result = digest
	}
	return result
}

func isSHA256(value string) bool {
	_, err := hex.DecodeString(value)
	return len(value) == 64 && err == nil
}

func comparableEntity(value object, includeEvidence bool) string {
	// Copy only the entity fields. The reference walk edits this temporary
	// JSON object so identity never changes the input or the stored value.
	shape := maps.Clone(value)
	delete(shape, bomRefField)
	delete(shape, "components")
	delete(shape, "services")
	if !includeEvidence {
		delete(shape, evidenceField)
	}
	snapshot, err := decode([]byte(jsonKey(shape)))
	if err != nil {
		panic(err)
	}
	_ = rewriteEntity(snapshot, func(string) (string, error) { return "#", nil })
	_ = walk(snapshot, func(value object) error {
		delete(value, bomRefField)
		return nil
	})
	return jsonKey(snapshot)
}

const (
	evidenceField        = "evidence"
	identityField        = "identity"
	licenseEvidenceField = "licenses"
	occurrencesField     = "occurrences"
)

func mergeEvidence(base, scan object, spec string) {
	evidence := objectField(scan, evidenceField)
	if len(evidence) == 0 {
		return
	}
	target := ensureObject(base, evidenceField)
	mergeOccurrences(target, arrayField(evidence, occurrencesField))
	mergeIdentityEvidence(target, evidence[identityField])
	mergeLicenseEvidence(target, arrayField(evidence, licenseEvidenceField), spec)
	mergeArrays(target, evidence, "copyright")
	const callstackField = "callstack"
	if callstack := evidence[callstackField]; callstack != nil && target[callstackField] == nil {
		target[callstackField] = callstack
	}
}

func mergeOccurrences(target object, occurrences []any) {
	if len(occurrences) == 0 {
		return
	}
	original := arrayField(target, occurrencesField)
	seen := make(map[string]bool, len(original))
	for _, value := range original {
		seen[occurrenceKey(value.(map[string]any))] = true
	}
	for _, value := range occurrences {
		key := occurrenceKey(value.(map[string]any))
		if !seen[key] {
			original = append(original, value)
			seen[key] = true
		}
	}
	target[occurrencesField] = original
}

func mergeIdentityEvidence(target object, incoming any) {
	if incoming == nil {
		return
	}
	if target[identityField] == nil {
		target[identityField] = incoming
		return
	}
	stored := identityEntries(target[identityField])
	merged := union(stored, identityEntries(incoming))
	if len(merged) > len(stored) {
		target[identityField] = merged
	}
}

func identityEntries(value any) []any {
	if claim, ok := value.(map[string]any); ok {
		return []any{claim}
	}
	claims, _ := value.([]any)
	return claims
}

func mergeLicenseEvidence(target object, incoming []any, spec string) {
	if len(incoming) == 0 {
		return
	}
	stored := arrayField(target, licenseEvidenceField)
	// CycloneDX 1.6 permits a license list or exactly one expression.
	// An existing expression or license list takes precedence if the
	// two choices cannot be combined. CycloneDX 1.7 permits both together.
	if spec == "1.6" && len(stored) != 0 && (hasLicenseExpression(stored) || hasLicenseExpression(incoming)) {
		return
	}
	target[licenseEvidenceField] = union(stored, incoming)
}

func hasLicenseExpression(licenses []any) bool {
	return len(licenses) != 0 && licenses[0].(map[string]any)["expression"] != nil
}

// Match equal evidence entries one-for-one before allocating nested refs, so
// a license retains its stored reference when the same scan is replayed.
func reuseEvidenceLicenseRefs(incoming, stored object, rewrites map[string]string) {
	oldLicenses, newLicenses := arrayField(stored, licenseEvidenceField), arrayField(incoming, licenseEvidenceField)
	if len(oldLicenses) == 0 || len(newLicenses) == 0 {
		return
	}
	byContent := make(map[string][]any, len(oldLicenses))
	for _, license := range oldLicenses {
		key := licenseShape(license)
		byContent[key] = append(byContent[key], license)
	}
	for _, license := range newLicenses {
		key := licenseShape(license)
		if candidates := byContent[key]; len(candidates) != 0 {
			pairNestedRefs(license, candidates[0], rewrites)
			byContent[key] = candidates[1:]
		}
	}
}

func licenseShape(license any) string {
	snapshot, err := decode([]byte(jsonKey(license)))
	if err != nil {
		panic(err)
	}
	_ = walk(snapshot, func(value object) error {
		if value[bomRefField] != nil {
			value[bomRefField] = "#"
		}
		return nil
	})
	return jsonKey(snapshot)
}

func occurrenceKey(occurrence object) string {
	// Location is a literal coordinate. In particular no filesystem root,
	// absolute/relative path equivalence, or archive identity is inferred.
	context := stringField(occurrence, "additionalContext")
	if decoded, err := decode([]byte(context)); err == nil {
		context = jsonKey(decoded)
	}
	return jsonKey([]any{occurrence["location"], occurrence["line"], occurrence["offset"], occurrence["symbol"], context})
}

var cryptoDetailFields = []string{"certificateProperties", "relatedCryptoMaterialProperties", "protocolProperties"}
var cryptoScalarLinks = []string{"signatureAlgorithmRef", "subjectPublicKeyRef", "algorithmRef"}

func mergeCrypto(base, scan object) {
	crypto := objectField(scan, "cryptoProperties")
	if crypto == nil {
		return
	}
	for _, field := range cryptoDetailFields {
		incoming := objectField(crypto, field)
		links := make(object)
		for _, link := range cryptoScalarLinks {
			if incoming[link] != nil {
				links[link] = incoming[link]
			}
		}
		if securedBy := objectField(incoming, "securedBy"); securedBy["algorithmRef"] != nil {
			links["securedBy"] = securedBy
		}
		mergeArrays(links, incoming, "relatedCryptographicAssets", "cryptoRefArray", "cipherSuites")
		if transforms := objectField(incoming, "ikev2TransformTypes"); transforms != nil {
			mergeArrays(ensureObject(links, "ikev2TransformTypes"), transforms, "encr", "prf", "integ", "ke", "auth")
		}
		if len(links) != 0 {
			stored := ensureObject(ensureObject(base, "cryptoProperties"), field)
			mergeCryptoFields(stored, links)
		}
	}
}

func mergeCryptoFields(stored, links object) {
	for field, incoming := range links {
		switch value := incoming.(type) {
		case []any:
			stored[field] = union(arrayField(stored, field), value)
		case map[string]any:
			mergeCryptoFields(ensureObject(stored, field), value)
		default:
			if stored[field] == nil {
				stored[field] = incoming
			}
		}
	}
}

func mergeDependencies(base, scan object, resolve refResolver) error {
	if len(arrayField(scan, "dependencies")) == 0 {
		return nil
	}
	rows := arrayField(base, "dependencies")
	byRef := make(map[string]object, len(rows))
	for _, raw := range rows {
		row := raw.(map[string]any)
		ref := stringField(row, "ref")
		if byRef[ref] == nil {
			byRef[ref] = row
		}
	}
	for _, raw := range arrayField(scan, "dependencies") {
		row := raw.(map[string]any)
		if err := rewriteFields(row, dependencyRefFields, resolve); err != nil {
			return err
		}
		deduplicateRefLists(row, "dependsOn", "provides")
		ref := stringField(row, "ref")
		if stored := byRef[ref]; stored != nil {
			mergeArrays(stored, row, "dependsOn", "provides")
		} else {
			rows = append(rows, row)
			byRef[ref] = row
		}
	}
	base["dependencies"] = rows
	return nil
}
