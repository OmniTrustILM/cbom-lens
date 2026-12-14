package enrichment

import (
	"errors"
	"maps"
	"slices"
	"strings"
)

const (
	bomRefField   = "bom-ref"
	pedigreeField = "pedigree"
)

var dependencyRefFields = []string{"ref", "dependsOn", "provides"}

type refResolver func(string) (string, error)

func collectRefs(root object) (map[string]object, error) {
	definitions := make(map[string]object)
	err := walk(root, func(value object) error {
		ref := stringField(value, bomRefField)
		if ref == "" {
			return nil
		}
		if definitions[ref] != nil {
			return errors.New("duplicate bom-ref definition")
		}
		definitions[ref] = value
		return nil
	})
	return definitions, err
}

// addReferencedTools makes referenced scan tools available to the ordinary
// component/service merge. The input BOM's metadata.tools keeps its original
// shape, including legacy arrays, which cannot hold referenceable tools.
func addReferencedTools(scan object) error {
	tools := objectField(objectField(scan, "metadata"), "tools")
	roots, byRef, err := indexScanTools(tools)
	if err != nil || len(byRef) == 0 {
		return err
	}
	seen, err := referencedScanTools(scan, byRef)
	if err != nil {
		return err
	}
	for _, tool := range roots {
		if seen[tool] {
			scan[tool.field] = append(arrayField(scan, tool.field), tool.value)
		}
	}
	return nil
}

func indexScanTools(tools object) ([]*entity, map[string]*entity, error) {
	byRef := make(map[string]*entity)
	var roots []*entity
	for _, field := range []string{"components", "services"} {
		for _, raw := range arrayField(tools, field) {
			tool := &entity{value: raw.(map[string]any), field: field}
			roots = append(roots, tool)
			refs, err := collectRefs(tool.value)
			if err != nil {
				return nil, nil, err
			}
			for ref := range refs {
				byRef[ref] = tool
			}
		}
	}
	return roots, byRef, nil
}

func referencedScanTools(scan object, byRef map[string]*entity) (map[*entity]bool, error) {
	var selected []*entity
	seen := make(map[*entity]bool)
	selectTool := func(ref string) (string, error) {
		if tool := byRef[ref]; tool != nil && !seen[tool] {
			selected = append(selected, tool)
			seen[tool] = true
		}
		return ref, nil
	}
	if err := rewriteEntityLinks(entities(scan), selectTool); err != nil {
		return nil, err
	}
	if err := rewriteObjectLinks(arrayField(scan, "dependencies"), dependencyRefFields, selectTool); err != nil {
		return nil, err
	}
	for i := 0; i < len(selected); i++ {
		tool := selected[i]
		if err := rewriteEntityLinks(entities(object{tool.field: []any{tool.value}}), selectTool); err != nil {
			return nil, err
		}
	}
	return seen, nil
}

func rewriteEntityLinks(items []*entity, resolve refResolver) error {
	for _, item := range items {
		if err := rewriteEntity(item.value, resolve); err != nil {
			return err
		}
	}
	return nil
}

// reuseNestedRefs is called only after a deterministic replay candidate's
// reference-neutral content matches. Definitions are paired at their original
// positions, so references keep pointing to retained nested objects on replay.
func reuseNestedRefs(incoming, stored object, rewrites map[string]string) {
	for field, value := range incoming {
		pairNestedRefs(value, stored[field], rewrites)
	}
}

func pairNestedRefs(value, target any, rewrites map[string]string) {
	switch value := value.(type) {
	case map[string]any:
		fields, _ := target.(map[string]any)
		from, to := stringField(value, bomRefField), stringField(fields, bomRefField)
		if from != "" && to != "" {
			rewrites[from] = to
		}
		for field, child := range value {
			pairNestedRefs(child, fields[field], rewrites)
		}
	case []any:
		items, _ := target.([]any)
		for i := 0; i < min(len(value), len(items)); i++ {
			pairNestedRefs(value[i], items[i], rewrites)
		}
	}
}

func assignNestedRefs(entity object, occupied map[string]bool, rewrites map[string]string) error {
	children := maps.Clone(entity)
	delete(children, bomRefField)
	definitions, err := collectRefs(children)
	if err != nil {
		return err
	}
	for _, ref := range slices.Sorted(maps.Keys(definitions)) {
		target := rewrites[ref]
		if target == "" {
			target = availableRef(ref, occupied)
			rewrites[ref] = target
		}
		definitions[ref][bomRefField] = target
	}
	return nil
}

type retainedOccurrence struct {
	value       object
	fallbackRef string
}

func (occurrence *retainedOccurrence) ref() string {
	if ref := stringField(occurrence.value, bomRefField); ref != "" {
		return ref
	}
	// A coalesced occurrence only needs a BOM ref when a relationship
	// actually names it. Prefer the first allocated incoming ref.
	occurrence.value[bomRefField] = occurrence.fallbackRef
	return occurrence.fallbackRef
}

func coalescedOccurrenceTargets(incoming []*entity, resolve refResolver) (map[string]*retainedOccurrence, error) {
	aliases := make(map[string]*retainedOccurrence)
	for _, item := range incoming {
		// Exact replays already pair retained nested refs by position.
		if item.target == nil || item.replay {
			continue
		}
		oldOccurrences := arrayField(objectField(item.target, evidenceField), occurrencesField)
		newOccurrences := arrayField(objectField(item.value, evidenceField), occurrencesField)
		if err := indexOccurrenceAliases(oldOccurrences, newOccurrences, aliases, resolve); err != nil {
			return nil, err
		}
	}
	return aliases, nil
}

func indexOccurrenceAliases(original, incoming []any, aliases map[string]*retainedOccurrence, resolve refResolver) error {
	if len(incoming) == 0 {
		return nil
	}
	targets := retainedOccurrencesByKey(original)
	for _, raw := range incoming {
		occurrence := raw.(map[string]any)
		// Compare final scope refs without rewriting the actual occurrence
		// twice. The normal relationship pass will rewrite it once.
		mapped := maps.Clone(occurrence)
		if err := rewriteOccurrenceLinks(mapped, resolve); err != nil {
			return err
		}
		key := occurrenceKey(mapped)
		target := targets[key]
		if target == nil {
			targets[key] = &retainedOccurrence{value: occurrence}
			continue
		}
		if ref := stringField(occurrence, bomRefField); ref != "" {
			if target.fallbackRef == "" {
				target.fallbackRef = ref
			}
			aliases[ref] = target
		}
	}
	return nil
}

func retainedOccurrencesByKey(occurrences []any) map[string]*retainedOccurrence {
	targets := make(map[string]*retainedOccurrence, len(occurrences))
	for _, raw := range occurrences {
		occurrence := raw.(map[string]any)
		key := occurrenceKey(occurrence)
		current := targets[key]
		if current == nil || stringField(current.value, bomRefField) == "" && stringField(occurrence, bomRefField) != "" {
			targets[key] = &retainedOccurrence{value: occurrence}
		}
	}
	return targets
}

func rewriteEntity(entity object, resolve refResolver) error {
	if err := walk(objectField(entity, "cryptoProperties"), func(value object) error {
		return rewriteCryptoLinks(value, resolve)
	}); err != nil {
		return err
	}
	evidence := objectField(entity, evidenceField)
	if err := rewriteIdentityToolLinks(evidence, resolve); err != nil {
		return err
	}
	parameters := objectField(objectField(entity, "modelCard"), "modelParameters")
	if err := rewriteObjectLinks(arrayField(parameters, "datasets"), []string{"ref"}, resolve); err != nil {
		return err
	}
	for _, raw := range arrayField(evidence, occurrencesField) {
		if err := rewriteOccurrenceLinks(raw.(map[string]any), resolve); err != nil {
			return err
		}
	}
	return rewritePedigreeLinks(objectField(entity, pedigreeField), resolve)
}

func rewritePedigreeLinks(pedigree object, resolve refResolver) error {
	for _, branch := range []string{"ancestors", "descendants", "variants"} {
		if err := rewriteComponentTree(arrayField(pedigree, branch), resolve); err != nil {
			return err
		}
	}
	return nil
}

func rewriteComponentTree(components []any, resolve refResolver) error {
	for _, raw := range components {
		component := raw.(map[string]any)
		if err := rewriteEntity(component, resolve); err != nil {
			return err
		}
		if err := rewriteComponentTree(arrayField(component, "components"), resolve); err != nil {
			return err
		}
	}
	return nil
}

func rewriteCryptoLinks(value object, resolve refResolver) error {
	if err := rewriteFields(value, []string{
		"signatureAlgorithmRef", "subjectPublicKeyRef", "algorithmRef", "cryptoRefArray", "algorithms",
	}, resolve); err != nil {
		return err
	}
	if err := rewriteTransformLinks(objectField(value, "ikev2TransformTypes"), resolve); err != nil {
		return err
	}
	return rewriteObjectLinks(arrayField(value, "relatedCryptographicAssets"), []string{"ref"}, resolve)
}

func rewriteTransformLinks(transforms object, resolve refResolver) error {
	transformKinds := []string{"encr", "prf", "integ", "ke", "auth"}
	if err := rewriteFields(transforms, transformKinds, resolve); err != nil {
		return err
	}
	for _, kind := range transformKinds {
		for _, raw := range arrayField(transforms, kind) {
			transform, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			if err := rewriteFields(transform, []string{"algorithm"}, resolve); err != nil {
				return err
			}
		}
	}
	return nil
}

func rewriteIdentityToolLinks(evidence object, resolve refResolver) error {
	const toolsField = "tools"
	for _, raw := range identityEntries(evidence[identityField]) {
		identity := raw.(map[string]any)
		if err := rewriteArrayLinks(arrayField(identity, toolsField), resolve); err != nil {
			return err
		}
		deduplicateRefLists(identity, toolsField)
	}
	return nil
}

func deduplicateRefLists(value object, fields ...string) {
	for _, field := range fields {
		if refs := arrayField(value, field); len(refs) > 1 {
			value[field] = union(nil, refs)
		}
	}
}

func rewriteOccurrenceLinks(occurrence object, resolve refResolver) error {
	context, err := decode([]byte(stringField(occurrence, "additionalContext")))
	if err != nil {
		return nil
	}
	serviceRef, componentRef := stringField(context, "serviceRef"), stringField(context, "componentRef")
	if serviceRef == "" && componentRef == "" {
		return nil
	}
	if err := rewriteFields(context, []string{"serviceRef", "componentRef"}, resolve); err != nil {
		return err
	}
	if serviceRef != stringField(context, "serviceRef") || componentRef != stringField(context, "componentRef") {
		occurrence["additionalContext"] = jsonKey(context)
	}
	return nil
}

func rewriteObjectLinks(objects []any, names []string, resolve refResolver) error {
	for _, value := range objects {
		if err := rewriteFields(value.(map[string]any), names, resolve); err != nil {
			return err
		}
	}
	return nil
}

func rewriteFields(fields object, names []string, resolve refResolver) error {
	for _, name := range names {
		switch field := fields[name].(type) {
		case string:
			ref, err := resolve(field)
			if err != nil {
				return err
			}
			fields[name] = ref
		case []any:
			if err := rewriteArrayLinks(field, resolve); err != nil {
				return err
			}
		}
	}
	return nil
}

func rewriteArrayLinks(values []any, resolve refResolver) error {
	for i, value := range values {
		raw, ok := value.(string)
		if !ok {
			continue
		}
		ref, err := resolve(raw)
		if err != nil {
			return err
		}
		values[i] = ref
	}
	return nil
}

func (refs refAssignments) resolver(linked map[string]bool, aliases map[string]*retainedOccurrence) refResolver {
	return func(ref string) (string, error) {
		if mapped := refs.rewrites[ref]; mapped != "" {
			if target := aliases[mapped]; target != nil {
				mapped = target.ref()
			}
			if linked != nil {
				linked[mapped] = true
			}
			return mapped, nil
		}
		if !localRef(ref) {
			return ref, nil
		}
		return "", errors.New("scan BOM relationship refers to an unavailable object")
	}
}

func validateLinks(base object, linked map[string]bool) error {
	definitions, err := collectRefs(base)
	if err != nil {
		return err
	}
	for ref := range linked {
		if definitions[ref] == nil {
			return errors.New("scan BOM relationship refers to an object that was not retained during enrichment")
		}
	}
	return nil
}

func localRef(ref string) bool {
	return ref != "" && !strings.HasPrefix(ref, "urn:cdx:")
}
