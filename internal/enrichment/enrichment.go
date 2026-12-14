package enrichment

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/bom"
)

// Options identifies the enrichment generator and optionally asserts the output
// specification version. Both documents must already use the same version.
type Options struct {
	OutputVersion    string
	GeneratorVersion string
}

// Merge returns a new CycloneDX document containing the findings in scan. Both
// inputs are schema-validated and their buffers are left untouched.
func Merge(input, scan []byte, opts Options) ([]byte, error) {
	base, err := decode(input)
	if err != nil {
		return nil, fmt.Errorf("reading input BOM: %w", err)
	}
	spec := stringField(base, "specVersion")
	var schemaVersion cdx.SpecVersion
	switch spec {
	case "1.6":
		schemaVersion = cdx.SpecVersion1_6
	case "1.7":
		schemaVersion = cdx.SpecVersion1_7
	default:
		return nil, fmt.Errorf("unsupported input CycloneDX version %q (expected 1.6 or 1.7)", spec)
	}
	if opts.OutputVersion != "" && opts.OutputVersion != spec {
		return nil, fmt.Errorf("output CycloneDX version %q conflicts with input version %q", opts.OutputVersion, spec)
	}
	findings, err := decode(scan)
	if err != nil {
		return nil, fmt.Errorf("reading scan BOM: %w", err)
	}
	if scanned := stringField(findings, "specVersion"); scanned != spec {
		return nil, fmt.Errorf("scan CycloneDX version %q conflicts with input version %q", scanned, spec)
	}
	validator, err := bom.NewValidator(schemaVersion)
	if err != nil {
		return nil, err
	}
	for _, doc := range []struct {
		name string
		data []byte
		root object
	}{{"input", input, base}, {"scan", scan, findings}} {
		if err := validator.ValidateBytes(doc.data); err != nil {
			return nil, fmt.Errorf("validating %s BOM: %w", doc.name, err)
		}
		if err := walk(doc.root, func(value object) error {
			if _, signed := value["signature"]; signed {
				return fmt.Errorf("%s BOM contains a signature; enrichment requires unsigned documents", doc.name)
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}

	if err := mergeFindings(base, findings); err != nil {
		return nil, err
	}
	revision, err := nextRevision(base)
	if err != nil {
		return nil, err
	}
	base["version"] = json.Number(revision)
	appendGenerator(base, revision, opts.GeneratorVersion)

	result, err := json.MarshalIndent(base, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := validator.ValidateBytes(result); err != nil {
		return nil, fmt.Errorf("validating enriched BOM: %w", err)
	}
	return append(result, '\n'), nil
}

type object = map[string]any

func decode(data []byte) (object, error) {
	if !json.Valid(data) {
		return nil, errors.New("expected a single valid JSON document")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var root object
	if err := decoder.Decode(&root); err != nil {
		return nil, err
	}
	if root == nil {
		return nil, errors.New("expected a JSON object")
	}
	return root, nil
}

func objectField(fields object, name string) object {
	value, _ := fields[name].(map[string]any)
	return value
}

func stringField(fields object, name string) string {
	value, _ := fields[name].(string)
	return value
}

func arrayField(fields object, name string) []any {
	values, _ := fields[name].([]any)
	return values
}

func ensureObject(fields object, name string) object {
	if value := objectField(fields, name); value != nil {
		return value
	}
	value := make(object)
	fields[name] = value
	return value
}

func walk(value any, visit func(object) error) error {
	switch value := value.(type) {
	case map[string]any:
		if err := visit(value); err != nil {
			return err
		}
		for _, child := range value {
			if err := walk(child, visit); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range value {
			if err := walk(child, visit); err != nil {
				return err
			}
		}
	}
	return nil
}

func nextRevision(base object) (string, error) {
	if base["version"] == nil {
		return "2", nil
	}
	number, ok := new(big.Rat).SetString(string(base["version"].(json.Number)))
	if !ok || !number.IsInt() || number.Sign() < 1 {
		return "", errors.New("invalid input BOM revision")
	}
	return new(big.Int).Add(number.Num(), big.NewInt(1)).String(), nil
}

func appendGenerator(base object, revision, version string) {
	if version == "" {
		version = "dev"
	}
	metadata := ensureObject(base, "metadata")
	if legacy, ok := metadata["tools"].([]any); ok {
		metadata["tools"] = append(legacy, object{"vendor": "OmniTrust", "name": "CBOM-Lens", "version": version})
		return
	}
	tools := ensureObject(metadata, "tools")
	tools["components"] = union(arrayField(tools, "components"), []any{object{
		"type": "application", "name": "CBOM-Lens", "version": version,
		"manufacturer": object{"name": "OmniTrust"},
		"properties":   []any{object{"name": "cbom-lens:enrichment:revision", "value": revision}},
	}})
}

// union preserves the first list verbatim and appends only unseen JSON values.
func union(original, additions []any) []any {
	seen := make(map[string]struct{}, len(original)+len(additions))
	for _, item := range original {
		seen[jsonKey(item)] = struct{}{}
	}
	for _, item := range additions {
		key := jsonKey(item)
		if _, exists := seen[key]; !exists {
			seen[key] = struct{}{}
			original = append(original, item)
		}
	}
	return original
}

func mergeArrays(base, scan object, fields ...string) {
	for _, field := range fields {
		if values := arrayField(scan, field); len(values) != 0 {
			base[field] = union(arrayField(base, field), values)
		}
	}
}

func jsonKey(value any) string {
	// All values originate in JSON or are assembled from JSON primitives.
	encoded, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return string(encoded)
}
