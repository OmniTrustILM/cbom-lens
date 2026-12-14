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

func assignNestedRefs(entity object, occupied map[string]bool, rewrites map[string]string) error {
	children := maps.Clone(entity)
	delete(children, "bom-ref")
	definitions, err := collectRefs(children)
	if err != nil {
		return err
	}
	for _, ref := range slices.Sorted(maps.Keys(definitions)) {
		target := availableRef(ref, occupied)
		definitions[ref]["bom-ref"] = target
		rewrites[ref] = target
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

	for _, raw := range arrayField(objectField(entity, "evidence"), "occurrences") {
		occurrence := raw.(map[string]any)
		context, err := decode([]byte(stringField(occurrence, "additionalContext")))
		if err != nil {
			continue
		}
		if stringField(context, "serviceRef") == "" && stringField(context, "componentRef") == "" {
			continue
		}
		if err := rewriteFields(context, []string{"serviceRef", "componentRef"}, resolve); err != nil {
			return err
		}
		occurrence["additionalContext"] = jsonKey(context)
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
