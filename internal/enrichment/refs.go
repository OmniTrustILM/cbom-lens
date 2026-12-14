package enrichment

import (
	"errors"
	"maps"
	"slices"
	"strings"
)

type refResolver func(string) (string, error)

func collectRefs(root object) (map[string]object, error) {
	definitions := make(map[string]object)
	err := walk(root, func(value object) error {
		ref := stringField(value, "bom-ref")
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
	byRef := make(map[string]*entity)
	var roots []*entity
	for _, field := range []string{"components", "services"} {
		for _, raw := range arrayField(tools, field) {
			tool := &entity{value: raw.(map[string]any), field: field}
			roots = append(roots, tool)
			refs, err := collectRefs(tool.value)
			if err != nil {
				return err
			}
			for ref := range refs {
				byRef[ref] = tool
			}
		}
	}
	if len(byRef) == 0 {
		return nil
	}

	var selected []*entity
	seen := make(map[*entity]bool)
	selectTool := func(ref string) (string, error) {
		if tool := byRef[ref]; tool != nil && !seen[tool] {
			selected = append(selected, tool)
			seen[tool] = true
		}
		return ref, nil
	}
	for _, item := range entities(scan) {
		if err := rewriteEntity(item.value, selectTool); err != nil {
			return err
		}
	}
	for _, raw := range arrayField(scan, "dependencies") {
		if err := rewriteFields(raw.(map[string]any), []string{"ref", "dependsOn", "provides"}, selectTool); err != nil {
			return err
		}
	}
	for i := 0; i < len(selected); i++ {
		tool := selected[i]
		for _, item := range entities(object{tool.field: []any{tool.value}}) {
			if err := rewriteEntity(item.value, selectTool); err != nil {
				return err
			}
		}
	}
	for _, tool := range roots {
		if seen[tool] {
			scan[tool.field] = append(arrayField(scan, tool.field), tool.value)
		}
	}
	return nil
}

// reuseNestedRefs is called only after a deterministic replay candidate's
// reference-neutral content matches. Definitions are paired at their original
// positions, so references keep pointing to retained nested objects on replay.
func reuseNestedRefs(incoming, stored object, rewrites map[string]string) {
	var pair func(any, any)
	pair = func(value, target any) {
		switch value := value.(type) {
		case map[string]any:
			fields, _ := target.(map[string]any)
			from, to := stringField(value, "bom-ref"), stringField(fields, "bom-ref")
			if from != "" && to != "" {
				rewrites[from] = to
			}
			for field, child := range value {
				pair(child, fields[field])
			}
		case []any:
			items, _ := target.([]any)
			for i := 0; i < min(len(value), len(items)); i++ {
				pair(value[i], items[i])
			}
		}
	}
	for field, value := range incoming {
		pair(value, stored[field])
	}
}

func assignNestedRefs(entity object, occupied map[string]bool, rewrites map[string]string) error {
	children := maps.Clone(entity)
	delete(children, "bom-ref")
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
		definitions[ref]["bom-ref"] = target
	}
	return nil
}

func rewriteEntity(entity object, resolve refResolver) error {
	if err := walk(objectField(entity, "cryptoProperties"), func(value object) error {
		if err := rewriteFields(value, []string{
			"signatureAlgorithmRef", "subjectPublicKeyRef", "algorithmRef", "cryptoRefArray", "algorithms",
		}, resolve); err != nil {
			return err
		}
		transforms := objectField(value, "ikev2TransformTypes")
		transformKinds := []string{"encr", "prf", "integ", "ke", "auth"}
		if err := rewriteFields(transforms, transformKinds, resolve); err != nil {
			return err
		}
		for _, kind := range transformKinds {
			for _, raw := range arrayField(transforms, kind) {
				if transform, ok := raw.(map[string]any); ok {
					if err := rewriteFields(transform, []string{"algorithm"}, resolve); err != nil {
						return err
					}
				}
			}
		}
		for _, raw := range arrayField(value, "relatedCryptographicAssets") {
			if err := rewriteFields(raw.(map[string]any), []string{"ref"}, resolve); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}

	evidence := objectField(entity, "evidence")
	if identity := objectField(evidence, "identity"); identity != nil {
		if err := rewriteFields(identity, []string{"tools"}, resolve); err != nil {
			return err
		}
	}
	for _, raw := range arrayField(evidence, "identity") {
		if err := rewriteFields(raw.(map[string]any), []string{"tools"}, resolve); err != nil {
			return err
		}
	}

	parameters := objectField(objectField(entity, "modelCard"), "modelParameters")
	for _, raw := range arrayField(parameters, "datasets") {
		if err := rewriteFields(raw.(map[string]any), []string{"ref"}, resolve); err != nil {
			return err
		}
	}

	for _, raw := range arrayField(evidence, "occurrences") {
		occurrence := raw.(map[string]any)
		context, err := decode([]byte(stringField(occurrence, "additionalContext")))
		if err != nil {
			continue
		}
		serviceRef, componentRef := stringField(context, "serviceRef"), stringField(context, "componentRef")
		if serviceRef == "" && componentRef == "" {
			continue
		}
		if err := rewriteFields(context, []string{"serviceRef", "componentRef"}, resolve); err != nil {
			return err
		}
		if serviceRef != stringField(context, "serviceRef") || componentRef != stringField(context, "componentRef") {
			occurrence["additionalContext"] = jsonKey(context)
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
			for i, value := range field {
				raw, ok := value.(string)
				if !ok {
					continue
				}
				ref, err := resolve(raw)
				if err != nil {
					return err
				}
				field[i] = ref
			}
		}
	}
	return nil
}

func localRef(ref string) bool {
	return ref != "" && !strings.HasPrefix(ref, "urn:cdx:")
}
