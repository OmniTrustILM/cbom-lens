package bom

import (
	"cmp"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/google/uuid"
)

type observationContext struct {
	model.ObservationContext
	ObservedAt    string `json:"observedAt,omitempty"`
	ObservedUntil string `json:"observedUntil,omitempty"`
	ServiceRef    string `json:"serviceRef,omitempty"`
	ComponentRef  string `json:"componentRef,omitempty"`
}

type detectionEvidence struct {
	location     string
	observations map[string][]model.Observation
	components   map[string]componentEvidence
}

type componentEvidence struct {
	legacy        []cdx.EvidenceOccurrence
	needsLocation bool
}

func newDetectionEvidence(detection model.Detection) detectionEvidence {
	evidence := detectionEvidence{
		location:     publicationLocation(detection.Location),
		observations: make(map[string][]model.Observation),
		components:   make(map[string]componentEvidence),
	}
	for _, observation := range detection.Observations {
		evidence.observations[observation.AssetRef] = append(evidence.observations[observation.AssetRef], observation)
	}
	return evidence
}

func (e *detectionEvidence) addComponent(incoming cdx.Component) {
	observed := legacyOccurrences(incoming.Evidence)
	component := e.components[incoming.BOMRef]
	if e.location != "" && !component.needsLocation && !slices.ContainsFunc(observed, func(occurrence cdx.EvidenceOccurrence) bool {
		return occurrence.Location == e.location
	}) {
		component.needsLocation = true
	}
	component.legacy = append(component.legacy, observed...)
	e.components[incoming.BOMRef] = component
}

func (b *Builder) mergeDetectionEvidence(evidence detectionEvidence) {
	for ref, component := range evidence.components {
		observed := component.legacy
		var typed bool
		if b.windowOccurrences != nil {
			typed = b.mergeWindowOccurrences(ref, evidence)
		} else {
			observed = b.appendTypedOccurrences(observed, evidence.observations[""], evidence.location)
			observed = b.appendTypedOccurrences(observed, evidence.observations[ref], evidence.location)
			typed = len(observed) != len(component.legacy)
		}
		if !typed && component.needsLocation {
			observed = append(observed, cdx.EvidenceOccurrence{Location: evidence.location})
		}
		b.mergeOccurrences(ref, observed)
	}
}

func (b *Builder) mergeOccurrences(ref string, observed []cdx.EvidenceOccurrence) {
	if len(observed) == 0 {
		return
	}

	storedOccurrences := b.storedOccurrences(ref)
	keys := b.occurrenceKeys[ref]
	if keys == nil {
		keys = make(map[occurrenceKey]struct{}, len(observed))
		b.occurrenceKeys[ref] = keys
	}
	for _, occurrence := range observed {
		key := occurrenceKey{
			location: occurrence.Location,
			line:     positionKey(occurrence.Line),
			offset:   positionKey(occurrence.Offset),
			symbol:   occurrence.Symbol,
			context:  occurrence.AdditionalContext,
		}
		if _, exists := keys[key]; exists {
			continue
		}
		keys[key] = struct{}{}
		*storedOccurrences = append(*storedOccurrences, occurrence)
	}
}

func (b *Builder) storedOccurrences(ref string) *[]cdx.EvidenceOccurrence {
	stored := b.components[ref]
	if stored.Evidence == nil {
		stored.Evidence = &cdx.Evidence{}
	}
	if stored.Evidence.Occurrences == nil {
		stored.Evidence.Occurrences = new([]cdx.EvidenceOccurrence)
	}
	return stored.Evidence.Occurrences
}

type occurrenceKey struct {
	location     string
	line, offset occurrencePosition
	symbol       string
	context      string
}

type occurrencePosition struct {
	value   int
	present bool
}

func positionKey(value *int) occurrencePosition {
	if value == nil {
		return occurrencePosition{}
	}
	return occurrencePosition{value: *value, present: true}
}

func componentOccurrences(evidence *cdx.Evidence) *[]cdx.EvidenceOccurrence {
	if evidence == nil {
		return nil
	}
	return evidence.Occurrences
}

func sortedOccurrences(evidence *cdx.Evidence) *[]cdx.EvidenceOccurrence {
	occurrences := componentOccurrences(evidence)
	if occurrences == nil {
		return nil
	}
	snapshot := slices.Clone(*occurrences)
	for idx := range snapshot {
		snapshot[idx].Line = copyPosition(snapshot[idx].Line)
		snapshot[idx].Offset = copyPosition(snapshot[idx].Offset)
	}
	slices.SortFunc(snapshot, compareOccurrences)
	return &snapshot
}

func legacyOccurrences(evidence *cdx.Evidence) []cdx.EvidenceOccurrence {
	occurrences := componentOccurrences(evidence)
	if occurrences == nil {
		return nil
	}
	var observed []cdx.EvidenceOccurrence
	for _, occurrence := range *occurrences {
		location := publicationLocation(occurrence.Location)
		if location == "" {
			continue
		}
		// Copy the collector's structured position. The legacy context
		// field may contain arbitrary text such as source snippets.
		observed = append(observed, cdx.EvidenceOccurrence{
			Location: location,
			Line:     copyPosition(occurrence.Line),
			Offset:   copyPosition(occurrence.Offset),
			Symbol:   occurrence.Symbol,
		})
	}
	return observed
}

func (b *Builder) appendTypedOccurrences(observed []cdx.EvidenceOccurrence, observations []model.Observation, fallback string) []cdx.EvidenceOccurrence {
	for _, observation := range observations {
		location, details := publishedObservation(observation, fallback)
		if location == "" {
			continue
		}
		observed = append(observed, cdx.EvidenceOccurrence{
			Location:          location,
			Line:              copyPosition(observation.Line),
			Offset:            copyPosition(observation.Offset),
			Symbol:            observation.Symbol,
			AdditionalContext: b.renderObservationContext(details),
		})
	}
	return observed
}

// HasPublishableObservationLocations reports whether every typed observation
// resolves to a location after applying publication sanitization and fallbacks.
func HasPublishableObservationLocations(detection model.Detection) bool {
	fallback := publicationLocation(detection.Location)
	for _, observation := range detection.Observations {
		location, _ := publishedObservation(observation, fallback)
		if location == "" {
			return false
		}
	}
	return true
}

func publishedObservation(observation model.Observation, fallback string) (string, model.ObservationContext) {
	details := observation.Context
	details.Target.Endpoint = publicationListenerURI(details.Target.Endpoint)
	location := cmp.Or(publicationLocation(observation.Location), details.Target.Endpoint, fallback, details.Origin.Scope)
	return location, details
}

func publicationLocation(location string) string {
	scheme, _, uri := strings.Cut(location, "://")
	if !uri || strings.ContainsAny(scheme, "/\\?#") {
		return location
	}
	localFile := strings.EqualFold(scheme, "filesystem") || strings.EqualFold(scheme, "file")
	return publicationURI(location, localFile)
}

func publicationListenerURI(value string) string {
	return publicationURI(value, false)
}

func publicationURI(value string, localFile bool) string {
	endpoint, err := url.Parse(value)
	if err != nil || endpoint.Scheme == "" {
		return ""
	}
	localPath := (endpoint.Scheme == "unix" || localFile) && strings.HasPrefix(endpoint.Path, "/")
	if endpoint.Hostname() == "" && !localPath {
		return ""
	}
	endpoint.User = nil
	endpoint.RawQuery, endpoint.Fragment, endpoint.RawFragment = "", "", ""
	endpoint.ForceQuery = false
	return endpoint.String()
}

func compareOccurrences(a, b cdx.EvidenceOccurrence) int {
	return cmp.Or(
		strings.Compare(a.Location, b.Location),
		comparePositions(a.Line, b.Line),
		comparePositions(a.Offset, b.Offset),
		strings.Compare(a.Symbol, b.Symbol),
		strings.Compare(a.AdditionalContext, b.AdditionalContext),
	)
}

func comparePositions(a, b *int) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return -1
	case b == nil:
		return 1
	default:
		return cmp.Compare(*a, *b)
	}
}

func copyPosition(position *int) *int {
	if position == nil {
		return nil
	}
	return new(*position)
}

func (b *Builder) renderObservationContext(details model.ObservationContext) string {
	var imageRef string
	if details.ExternalClaim == nil {
		b.WithSourceMetadata(model.SourceID(details.Origin.Source), model.SourceID(details.Origin.NetworkID))
		imageRef = b.recordImage(details.Origin.Image)
	}
	// The schema has native position fields and a string for further context.
	// Encode the scoped fields together so each occurrence keeps its own claim.
	payload, _ := json.Marshal(observationContext{
		ObservationContext: details,
		ObservedAt:         observationTime(details.ObservedAt),
		ObservedUntil:      observationTime(details.ObservedUntil),
		ServiceRef:         b.recordObservedService(details.Origin, details.Target, details.ExternalClaim),
		ComponentRef:       imageRef,
	})
	if string(payload) == "{}" {
		return ""
	}
	return string(payload)
}

func observationTime(value time.Time) string {
	if value.IsZero() {
		return ""
	}
	return value.UTC().Format(time.RFC3339Nano)
}

func (b *Builder) recordObservedService(origin model.ObservationOrigin, target model.ObservationTarget, claim *model.ExternalObservationClaim) string {
	if target.Endpoint == "" || target.Service == "" {
		return ""
	}
	fields := []string{origin.Scope, target.Ref, target.Endpoint}
	if origin.Source != "" {
		fields = append(fields, origin.Source)
	}
	if origin.NetworkID != "" {
		fields = append(fields, "network", origin.NetworkID)
	}
	if claim != nil {
		// The supplied label distinguishes collector claims about one listener.
		// Each claim retains its service ref when imported on its own.
		fields = append(fields, "collector", claim.Collector.ID, string(origin.Kind), target.Service)
	}
	identity, _ := json.Marshal(fields)
	if claim != nil {
		identity = append([]byte("external-observation:"), identity...)
	}
	ref := "service:" + uuid.NewSHA1(uuid.NameSpaceURL, identity).String()
	service, exists := b.services[ref]
	if !exists {
		service = cdx.Service{BOMRef: ref, Name: target.Service, Endpoints: &[]string{target.Endpoint}}
		if origin.NetworkID != "" {
			service.Properties = &[]cdx.Property{{Name: networkIDProperty, Value: origin.NetworkID}}
		}
	} else if service.Name != target.Service {
		// Keep conflicting claims in their own occurrences and use the
		// endpoint as the service label when the names disagree.
		service.Name = target.Endpoint
	}
	b.services[ref] = service
	return ref
}

func emittedServices(services []cdx.Service) *[]cdx.Service {
	if len(services) == 0 {
		return nil
	}
	return &services
}
