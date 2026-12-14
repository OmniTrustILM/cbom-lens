package observationwindow

import (
	"reflect"
	"sync"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

// eventBudget counts a lower bound before cloning, indexing, URI parsing, or
// invoking a JSON marshaler. String bytes and collection entries bound the
// size and number of values the encoder can expand. The final JSON length
// still determines acceptance because escaping and field names add bytes.
type eventBudget struct {
	left int
}

// Bound the walk of cyclic or deeply nested CycloneDX graphs even when the
// configured byte budget is large. This matches the JSON encoder's limit.
const maxEventJSONDepth = 10000

func fitsEventBudget(detection model.Detection, limit int) bool {
	budget := eventBudget{left: limit}
	observations := detection.Observations
	detection.Observations = nil
	if !budget.take(len(observations)) || !budget.visit(reflect.ValueOf(detection), 1) {
		return false
	}
	for _, observation := range observations {
		// Retention supplies image identity separately from the observation JSON.
		if !budget.visit(reflect.ValueOf(observation), 3) ||
			!budget.visit(reflect.ValueOf(observation.Context.Origin.Image), 2) {
			return false
		}
	}
	return true
}

func (budget *eventBudget) take(n int) bool {
	if n > budget.left {
		return false
	}
	budget.left -= n
	return true
}

func (budget *eventBudget) visit(value reflect.Value, depth int) bool {
	if depth > maxEventJSONDepth {
		return false
	}
	for value.Kind() == reflect.Pointer {
		value = value.Elem()
	}
	switch value.Kind() {
	case reflect.String:
		return budget.take(value.Len())
	case reflect.Slice, reflect.Array:
		return budget.visitArray(value, depth)
	case reflect.Struct:
		return budget.visitStruct(value, depth)
	case reflect.Invalid, reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64:
		return true
	default:
		// The guarded schema has no arbitrary dynamic JSON values.
		return false
	}
}

func (budget *eventBudget) visitArray(value reflect.Value, depth int) bool {
	// Brackets and separators alone cover one byte per element, including
	// repeated empty values. Binary slices use base64 and need no walk.
	if !budget.take(value.Len()) {
		return false
	}
	if value.Type().Elem().Kind() == reflect.Uint8 {
		return true
	}
	for i := range value.Len() {
		if !budget.visit(value.Index(i), depth+1) {
			return false
		}
	}
	return true
}

func (budget *eventBudget) visitStruct(value reflect.Value, depth int) bool {
	if value.IsZero() || value.Type() == reflect.TypeFor[time.Time]() {
		return true
	}
	if handled, fits := budget.visitChoice(value, depth); handled {
		return fits
	}
	if !budget.take(2) {
		return false
	}
	for _, index := range eventJSONFields(value.Type()) {
		if !budget.visit(value.Field(index), depth+1) {
			return false
		}
	}
	return true
}

// The cache is keyed by the concrete, closed set of model and CDX schema types.
var eventFieldCache sync.Map

func eventJSONFields(typ reflect.Type) []int {
	if fields, found := eventFieldCache.Load(typ); found {
		return fields.([]int)
	}
	var fields []int
	for i := range typ.NumField() {
		field := typ.Field(i)
		if field.IsExported() && field.Tag.Get("json") != "-" {
			fields = append(fields, i)
		}
	}
	eventFieldCache.Store(typ, fields)
	return fields
}

// These CDX marshalers choose the first populated arm instead of encoding
// their fields as a JSON object. The ignored arms do not consume the limit.
var eventChoiceFields = map[reflect.Type][]string{
	reflect.TypeFor[cdx.MLDatasetChoice]():        {"Ref", "ComponentData"},
	reflect.TypeFor[cdx.EvidenceIdentityChoice](): {"Identity", "Identities"},
	reflect.TypeFor[cdx.CertificateState]():       {"Predefined", "Custom"},
	reflect.TypeFor[cdx.CertificateExtension]():   {"Common", "Custom"},
	reflect.TypeFor[cdx.AsserterChoice]():         {"Organization", "Individual", "BOMRef"},
	reflect.TypeFor[cdx.PatentChoice]():           {"Patent", "PatentFamily"},
}

func (budget *eventBudget) visitChoice(value reflect.Value, depth int) (handled, fits bool) {
	typ := value.Type()
	if fields, ok := eventChoiceFields[typ]; ok {
		for _, name := range fields {
			if field := value.FieldByName(name); !field.IsZero() {
				return true, budget.visit(field, depth)
			}
		}
		return true, true
	}
	switch typ {
	case reflect.TypeFor[cdx.EnvironmentVariableChoice]():
		if property := value.FieldByName("Property").Elem(); property.IsValid() && !property.IsZero() {
			return true, budget.visit(property, depth)
		}
		return true, budget.visit(value.FieldByName("Value"), depth)
	case reflect.TypeFor[cdx.ToolsChoice]():
		if tools := value.FieldByName("Tools"); !tools.IsNil() {
			return true, budget.visit(tools, depth)
		}
		return true, budget.visit(value.FieldByName("Components"), depth+1) &&
			budget.visit(value.FieldByName("Services"), depth+1)
	case reflect.TypeFor[cdx.IKEv2Auth](), reflect.TypeFor[cdx.IKEv2Enc](), reflect.TypeFor[cdx.IKEv2Integ](),
		reflect.TypeFor[cdx.IKEv2Ke](), reflect.TypeFor[cdx.IKEv2Prf]():
		if ref := value.FieldByName("BOMRef"); ref.Len() != 0 {
			return true, budget.visit(ref, depth)
		}
	}
	return false, false
}
