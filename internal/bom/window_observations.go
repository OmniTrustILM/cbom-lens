package bom

import (
	"math"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

type windowOccurrenceKey struct {
	location     string
	line, offset occurrencePosition
	symbol       string
	memberIndex  occurrencePosition
	claim        model.ObservationContext
}

type windowOccurrence struct {
	index       int
	first, last time.Time
	count       uint64
	uncertain   bool
}

func (b *Builder) mergeWindowOccurrences(ref string, evidence detectionEvidence) bool {
	seen := make(map[windowOccurrenceKey]struct{})
	for _, observations := range [2][]model.Observation{evidence.observations[""], evidence.observations[ref]} {
		for _, observation := range observations {
			location, details := publishedObservation(observation, evidence.location)
			if location == "" {
				continue
			}
			key := windowClaimKey(observation, location, details)
			if _, duplicate := seen[key]; duplicate {
				continue
			}
			seen[key] = struct{}{}
			b.mergeWindowOccurrence(ref, key, observation, details)
		}
	}
	return len(seen) != 0
}

func windowClaimKey(observation model.Observation, location string, claim model.ObservationContext) windowOccurrenceKey {
	memberIndex := positionKey(claim.Artifact.MemberIndex)
	claim.Artifact.MemberIndex = nil
	claim.ObservedAt, claim.ObservedUntil = time.Time{}, time.Time{}
	claim.Count, claim.CountUncertain = 0, false
	return windowOccurrenceKey{
		location:    location,
		line:        positionKey(observation.Line),
		offset:      positionKey(observation.Offset),
		symbol:      observation.Symbol,
		memberIndex: memberIndex,
		claim:       claim,
	}
}

func (b *Builder) mergeWindowOccurrence(ref string, key windowOccurrenceKey, observation model.Observation, details model.ObservationContext) {
	claims := b.windowOccurrences[ref]
	if claims == nil {
		claims = make(map[windowOccurrenceKey]windowOccurrence)
		b.windowOccurrences[ref] = claims
	}

	stored := b.storedOccurrences(ref)
	previous, found := claims[key]
	if found {
		details = previous.add(details)
	} else {
		previous.index = len(*stored)
		*stored = append(*stored, cdx.EvidenceOccurrence{
			Location: key.location,
			Line:     copyPosition(observation.Line),
			Offset:   copyPosition(observation.Offset),
			Symbol:   observation.Symbol,
		})
	}
	(*stored)[previous.index].AdditionalContext = b.renderObservationContext(details)
	claims[key] = windowOccurrence{
		index: previous.index, first: details.ObservedAt, last: details.ObservedUntil,
		count: details.Count, uncertain: details.CountUncertain,
	}
}

func (occurrence windowOccurrence) add(details model.ObservationContext) model.ObservationContext {
	if occurrence.first.Before(details.ObservedAt) {
		details.ObservedAt = occurrence.first
	}
	if occurrence.last.After(details.ObservedUntil) {
		details.ObservedUntil = occurrence.last
	}
	details.Count += min(occurrence.count, math.MaxUint64-details.Count)
	details.CountUncertain = occurrence.uncertain || details.CountUncertain
	return details
}
