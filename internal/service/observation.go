package service

import (
	"cmp"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

func addEntryEvidence(entry model.Entry, detections []model.Detection) {
	observed, ok := entry.(model.ObservedEntry)
	if !ok {
		return
	}
	source := observed.Observation()
	for i := range detections {
		addSourceEvidence(&detections[i], source)
	}
}

func addSourceEvidence(detection *model.Detection, source model.Observation) {
	source.Location = cmp.Or(source.Location, detection.Location)
	source.Context.Detector = strings.ToLower(detection.Source)
	source.Context.Role = cmp.Or(source.Context.Role, model.EvidenceStoredArtifact)
	switch source.Context.Origin.Kind {
	case model.OriginArchive, model.OriginImage:
		source.Context.Method = "artifact-parse"
	case model.OriginFile:
		source.Context.Method = "file-parse"
	case model.OriginRegistry:
		source.Context.Method = "registry-value-parse"
	}
	if detection.Source == "LEAKS" {
		source.Context.Method = "pattern-match"
		source.Context.Detector = "gitleaks"
	}

	covered := make(map[string]bool)
	for i := range detection.Observations {
		observation := &detection.Observations[i]
		covered[observation.AssetRef] = true
		if observation.Location == "" || observation.Location == detection.Location {
			observation.Location = source.Location
		}
		observation.Context = entryContext(observation.Context, source.Context)
	}
	for i := range detection.Components {
		component := &detection.Components[i]
		if covered[""] || covered[component.BOMRef] {
			continue
		}
		appendComponentOccurrences(detection, component, source)
	}
}

func appendComponentOccurrences(detection *model.Detection, component *cdx.Component, source model.Observation) {
	source.AssetRef = component.BOMRef
	if component.Evidence == nil || component.Evidence.Occurrences == nil || len(*component.Evidence.Occurrences) == 0 {
		detection.Observations = append(detection.Observations, source)
		return
	}
	for _, occurrence := range *component.Evidence.Occurrences {
		observation := source
		if occurrence.Location != "" && occurrence.Location != detection.Location {
			observation.Location = occurrence.Location
		}
		observation.Line, observation.Offset, observation.Symbol = occurrence.Line, occurrence.Offset, occurrence.Symbol
		detection.Observations = append(detection.Observations, observation)
	}
	evidence := *component.Evidence
	evidence.Occurrences = nil
	component.Evidence = &evidence
}

func entryContext(details, source model.ObservationContext) model.ObservationContext {
	origin := source.Origin
	// A keystore embedded in an archive or image keeps the source's scope.
	// The location already includes any outer archive member.
	if details.Origin.Kind != "" && (origin.Kind == "" || origin.Kind == model.OriginFile) {
		origin.Kind = details.Origin.Kind
	}
	origin.Scope = cmp.Or(details.Origin.Scope, origin.Scope)
	origin.Member = cmp.Or(details.Origin.Member, origin.Member)
	origin.Digest = cmp.Or(details.Origin.Digest, origin.Digest)
	origin.Source = cmp.Or(details.Origin.Source, origin.Source)
	origin.NetworkID = cmp.Or(origin.NetworkID, details.Origin.NetworkID)
	origin.ConfigDigest = cmp.Or(origin.ConfigDigest, details.Origin.ConfigDigest)
	origin.Platform = cmp.Or(origin.Platform, details.Origin.Platform)
	origin.LayerDiffID = cmp.Or(origin.LayerDiffID, details.Origin.LayerDiffID)
	// Repository and digest describe one verified identity.
	origin.Image = cmp.Or(origin.Image, details.Origin.Image)
	details.Origin = origin
	details.Method = cmp.Or(details.Method, source.Method)
	details.Detector = cmp.Or(details.Detector, source.Detector)
	details.Role = cmp.Or(details.Role, source.Role)
	// An unscoped source can describe general side and protocol context.
	emptyTarget := model.ObservationTarget{}
	if details.Target == emptyTarget || source.Target == emptyTarget || sameEntryTarget(details.Target, source.Target) {
		details.Target.Ref = cmp.Or(details.Target.Ref, source.Target.Ref)
		details.Target.Endpoint = cmp.Or(details.Target.Endpoint, source.Target.Endpoint)
		details.Target.Service = cmp.Or(details.Target.Service, source.Target.Service)
		details.Side = cmp.Or(details.Side, source.Side)
		details.Protocol = cmp.Or(details.Protocol, source.Protocol)
		inheritEntryTimes(&details, source)
	}
	return details
}

func inheritEntryTimes(details *model.ObservationContext, source model.ObservationContext) {
	if details.ObservedAt.IsZero() && (details.ObservedUntil.IsZero() || !source.ObservedAt.After(details.ObservedUntil)) {
		details.ObservedAt = source.ObservedAt
	}
	if details.ObservedUntil.IsZero() && (details.ObservedAt.IsZero() || !source.ObservedUntil.Before(details.ObservedAt)) {
		details.ObservedUntil = source.ObservedUntil
	}
}

func sameEntryTarget(detector, source model.ObservationTarget) bool {
	if detector.Ref != "" && source.Ref != "" && detector.Ref != source.Ref ||
		detector.Endpoint != "" && source.Endpoint != "" && detector.Endpoint != source.Endpoint {
		return false
	}
	return detector.Ref != "" && detector.Ref == source.Ref ||
		detector.Endpoint != "" && detector.Endpoint == source.Endpoint
}
