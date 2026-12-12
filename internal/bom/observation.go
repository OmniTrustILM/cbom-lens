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
}

func (b *Builder) mergeDetectionEvidence(stored *cdx.Component, incoming cdx.Component, detection model.Detection) {
	location := detection.Location
	if len(detection.Observations) != 0 {
		location = publicationLocation(location)
	}
	typed := b.typedOccurrences(detection.Observations, incoming.BOMRef, location)
	observed := legacyOccurrences(incoming.Evidence)
	if len(typed) == 0 && location != "" && !slices.ContainsFunc(observed, func(occurrence cdx.EvidenceOccurrence) bool {
		return occurrence.Location == location
	}) {
		observed = append(observed, cdx.EvidenceOccurrence{Location: location})
	}
	observed = append(observed, typed...)
	if len(observed) == 0 {
		return
	}

	if stored.Evidence == nil {
		stored.Evidence = &cdx.Evidence{}
	}
	if previous := componentOccurrences(stored.Evidence); previous != nil {
		observed = append(observed, (*previous)...)
	}
	slices.SortFunc(observed, compareOccurrences)
	observed = slices.CompactFunc(observed, func(a, b cdx.EvidenceOccurrence) bool {
		return compareOccurrences(a, b) == 0
	})
	stored.Evidence.Occurrences = &observed
}

func componentOccurrences(evidence *cdx.Evidence) *[]cdx.EvidenceOccurrence {
	if evidence == nil {
		return nil
	}
	return evidence.Occurrences
}

func legacyOccurrences(evidence *cdx.Evidence) []cdx.EvidenceOccurrence {
	occurrences := componentOccurrences(evidence)
	if occurrences == nil {
		return nil
	}
	var observed []cdx.EvidenceOccurrence
	for _, occurrence := range *occurrences {
		if occurrence.Location == "" {
			continue
		}
		// Copy the collector's structured position. The legacy context
		// field may contain arbitrary text such as source snippets.
		observed = append(observed, cdx.EvidenceOccurrence{
			Location: occurrence.Location,
			Line:     copyPosition(occurrence.Line),
			Offset:   copyPosition(occurrence.Offset),
			Symbol:   occurrence.Symbol,
		})
	}
	return observed
}

func (b *Builder) typedOccurrences(observations []model.Observation, componentRef, fallback string) []cdx.EvidenceOccurrence {
	var observed []cdx.EvidenceOccurrence
	for _, observation := range observations {
		if observation.AssetRef != "" && observation.AssetRef != componentRef {
			continue
		}
		details := observation.Context
		details.Target.Endpoint = publicationListenerURI(details.Target.Endpoint)
		location := cmp.Or(publicationLocation(observation.Location), details.Target.Endpoint, fallback, details.Origin.Scope)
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

func publicationLocation(location string) string {
	scheme, _, uri := strings.Cut(location, "://")
	if !uri || strings.ContainsAny(scheme, "/\\?#") {
		return location
	}
	return publicationURI(location, scheme == "filesystem")
}

func publicationListenerURI(value string) string {
	return publicationURI(value, false)
}

func publicationURI(value string, filesystem bool) string {
	endpoint, err := url.Parse(value)
	if err != nil || endpoint.Scheme == "" {
		return ""
	}
	localPath := (endpoint.Scheme == "unix" || filesystem) && strings.HasPrefix(endpoint.Path, "/")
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
	// The schema has native position fields and a string for further context.
	// Encode the scoped fields together so each occurrence keeps its own claim.
	payload, _ := json.Marshal(observationContext{
		ObservationContext: details,
		ObservedAt:         observationTime(details.ObservedAt),
		ObservedUntil:      observationTime(details.ObservedUntil),
		ServiceRef:         b.recordObservedService(details.Origin.Scope, details.Target),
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

func (b *Builder) recordObservedService(scope string, target model.ObservationTarget) string {
	if target.Endpoint == "" || target.Service == "" {
		return ""
	}
	identity, _ := json.Marshal([3]string{scope, target.Ref, target.Endpoint})
	ref := "service:" + uuid.NewSHA1(uuid.NameSpaceURL, identity).String()
	service, exists := b.services[ref]
	if !exists {
		service = cdx.Service{BOMRef: ref, Name: target.Service, Endpoints: &[]string{target.Endpoint}}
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
