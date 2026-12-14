package observations

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	jss "github.com/kaptinlin/jsonschema"
)

const (
	maxDocumentBytes = 1 << 20
	maxJSONDepth     = 16
)

//go:embed observation-v1.schema.json
var version1Schema []byte

var compileVersion1 = sync.OnceValues(func() (*jss.Schema, error) {
	compiler := jss.NewCompiler()
	clear(compiler.Loaders)
	compiler.SetAssertFormat(true)
	schema, err := compiler.Compile(version1Schema)
	if err != nil || len(schema.UnresolvedReferenceURIs()) != 0 {
		return nil, errors.New("cannot load embedded observation schema")
	}
	return schema, nil
})

// Read validates one bounded v1 document. Diagnostics contain no input values.
func Read(input io.Reader) (Document, error) {
	raw, err := io.ReadAll(io.LimitReader(input, maxDocumentBytes+1))
	if err != nil {
		return Document{}, errors.New("cannot read observation input")
	}
	if len(raw) > maxDocumentBytes {
		return Document{}, errors.New("observation input exceeds 1 MiB")
	}
	if err := checkJSON(raw); err != nil {
		return Document{}, err
	}
	var header struct {
		Version json.RawMessage `json:"version"`
	}
	if err := json.Unmarshal(raw, &header); err != nil {
		return Document{}, errors.New("expected a JSON observation object")
	}
	if len(header.Version) == 0 {
		return Document{}, errors.New("/version is required")
	}
	if string(header.Version) != "1" {
		return Document{}, errors.New("/version must be the supported observation version 1")
	}
	schema, err := compileVersion1()
	if err != nil {
		return Document{}, err
	}
	if evaluation := schema.Validate(raw); !evaluation.Valid {
		return Document{}, shapeError(evaluation)
	}
	var doc Document
	if err := json.Unmarshal(raw, &doc.data); err != nil {
		return Document{}, typedDecodeError(err)
	}
	if err := doc.checkClaims(); err != nil {
		return Document{}, err
	}
	return doc, nil
}

func checkJSON(raw []byte) error {
	if !utf8.Valid(raw) {
		return errors.New("observation input must be UTF-8")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	open, err := decoder.Token()
	if err != nil || open != json.Delim('{') {
		return errors.New("expected a JSON observation object")
	}
	if err := checkJSONContainer(decoder, json.Delim('{'), 1); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("expected exactly one JSON observation object")
	}
	return nil
}

func checkJSONContainer(decoder *json.Decoder, open json.Delim, depth int) error {
	if depth > maxJSONDepth {
		return errors.New("observation input exceeds 16 JSON levels")
	}
	var keys map[string]struct{}
	if open == '{' {
		keys = make(map[string]struct{})
	}
	for decoder.More() {
		if err := checkJSONItem(decoder, keys, depth); err != nil {
			return err
		}
	}
	if _, err := decoder.Token(); err != nil {
		return malformedJSON(decoder)
	}
	return nil
}

func checkJSONItem(decoder *json.Decoder, keys map[string]struct{}, depth int) error {
	if keys != nil {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return malformedJSON(decoder)
		}
		if _, duplicate := keys[key]; duplicate {
			return fmt.Errorf("duplicate JSON object key near byte %d", decoder.InputOffset())
		}
		keys[key] = struct{}{}
	}
	token, err := decoder.Token()
	if err != nil {
		return malformedJSON(decoder)
	}
	if child, ok := token.(json.Delim); ok && (child == '{' || child == '[') {
		return checkJSONContainer(decoder, child, depth+1)
	}
	return nil
}

func malformedJSON(decoder *json.Decoder) error {
	return fmt.Errorf("malformed JSON near byte %d", decoder.InputOffset())
}

// shapeError reports a JSON Schema keyword and only known path fields and
// schema array positions. Validator descriptions may quote supplied fields.
func shapeError(result *jss.EvaluationResult) error {
	bestPath, keyword := mostSpecificSchemaError(result)
	if keyword == "" {
		return errors.New("input does not conform to observation schema v1")
	}
	if bestPath == "" {
		bestPath = "/"
	}
	switch keyword {
	case "dependentRequired":
		return errors.New("observation schema v1: observations with observedUntil require observedAt")
	case "format":
		return fmt.Errorf("observation schema v1: %s must be an RFC 3339 date-time", bestPath)
	default:
		return fmt.Errorf("observation schema v1: %s fails %s", bestPath, keyword)
	}
}

func mostSpecificSchemaError(result *jss.EvaluationResult) (string, string) {
	bestPath, keyword := "", ""
	pending := []*jss.EvaluationResult{result}
	for len(pending) > 0 {
		next := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if next.Valid {
			continue
		}
		path := safeSchemaPath(next.InstanceLocation)
		for found := range next.Errors {
			if !slices.Contains(schemaKeywords, found) {
				continue
			}
			if keyword == "" || len(path) > len(bestPath) ||
				(len(path) == len(bestPath) && path+found < bestPath+keyword) {
				bestPath, keyword = path, found
			}
		}
		pending = append(pending, next.Details...)
	}
	return bestPath, keyword
}

var schemaKeywords = []string{
	"additionalProperties", "const", "dependentRequired", "enum", "false",
	"format", "maxItems", "maxLength", "minimum", "minLength", "minProperties",
	"not", "oneOf", "pattern", "required", "type", "uniqueItems",
}

var schemaFields = []string{
	"version", "collector", "source", "assets", "observations", "relationships",
	"id", "kind", "scope", "type", "name", "oid", "fingerprintSha256", "format",
	"protocol", "protocolVersion", "cipherSuite", "assetId", "method", "role",
	"target", "location", "line", "offset", "observedAt", "observedUntil", "side",
	"detector", "ref", "endpoint", "service", "from", "to", "unresolved", "coverage",
	"outcome", "counts", "reasons", "available", "gaps", "discarded", "considered",
	"inspected", "excluded", "failed", "start", "end",
	"tlsConfiguration", "revision", "listeners", "profiles", "certificates", "issues",
	"declaredProfileFields", "position", "mode", "backend", "bindings", "profile",
	"parent", "settings", "incomplete", "value", "code", "owner", "reference",
	"proxySsl", "proxySslPassthrough", "sslForwardProxy", "sslForwardProxyBypass",
	"ciphers", "cipherGroup",
}

func safeSchemaPath(pointer string) string {
	var path strings.Builder
	arrayIndex := false
	for field := range strings.SplitSeq(strings.TrimPrefix(pointer, "/"), "/") {
		if arrayIndex {
			index, err := strconv.Atoi(field)
			if err != nil || index < 0 || index >= 1024 || strconv.Itoa(index) != field {
				break
			}
		} else if !slices.Contains(schemaFields, field) {
			break
		}
		path.WriteByte('/')
		path.WriteString(field)
		switch field {
		case "assets", "observations", "relationships", "gaps", "reasons",
			"listeners", "profiles", "certificates", "bindings", "issues":
			arrayIndex = true
		default:
			arrayIndex = false
		}
	}
	return path.String()
}

func typedDecodeError(err error) error {
	var typeError *json.UnmarshalTypeError
	if errors.As(err, &typeError) {
		path := safeSchemaPath(strings.ReplaceAll(typeError.Field, ".", "/"))
		if path != "" {
			return fmt.Errorf("%s contains a value outside the supported type or range", path)
		}
	}
	return errors.New("observation values must use supported numeric ranges and RFC 3339 times")
}
