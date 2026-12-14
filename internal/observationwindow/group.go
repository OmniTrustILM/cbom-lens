package observationwindow

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/bom"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

type digest = [sha256.Size]byte

var errEventSize = errors.New("observation exceeds the event size limit")

type group struct {
	payload     []byte
	first, last time.Time
	count       uint64
	uncertain   bool
}

// The published observation model omits the verified image identity from its
// context JSON. Retain it explicitly for identity and for Builder attribution.
type retainedDetection struct {
	Detection model.Detection
	Images    map[int]model.ImageIdentity `json:",omitempty"`
}

func prepareDetection(detection model.Detection, limit int) (digest, []byte, error) {
	normalizeOfflineRecord(&detection, limit)
	if !fitsEventBudget(detection, limit) {
		return digest{}, nil, errEventSize
	}
	if err := validateDetectionReferences(detection); err != nil {
		return digest{}, nil, err
	}
	if !bom.HasPublishableObservationLocations(detection) {
		return digest{}, nil, errors.New("window observation requires a publishable location")
	}
	detection.Observations = slices.Clone(detection.Observations)
	retained := retainedDetection{Detection: detection}
	for i := range detection.Observations {
		details := &detection.Observations[i].Context
		if image := details.Origin.Image; image != (model.ImageIdentity{}) {
			if retained.Images == nil {
				retained.Images = make(map[int]model.ImageIdentity)
			}
			retained.Images[i] = image
		}
		details.ObservedAt, details.ObservedUntil = time.Time{}, time.Time{}
		details.Count, details.CountUncertain = 0, false
	}
	payload, err := json.Marshal(retained)
	if err != nil {
		return digest{}, nil, errors.New("cannot encode observation facts")
	}
	if len(payload) > limit {
		return digest{}, nil, errEventSize
	}
	return sha256.Sum256(payload), payload, nil
}

func validateDetectionReferences(detection model.Detection) error {
	if len(detection.Components) == 0 || len(detection.Observations) == 0 {
		return errors.New("window detection requires components and typed observations")
	}
	refs := make(map[string]struct{}, len(detection.Components))
	for _, component := range detection.Components {
		if !bom.HasComponentIdentity(component) {
			return errors.New("window detection component requires a BOM reference and name")
		}
		refs[component.BOMRef] = struct{}{}
	}
	for _, observation := range detection.Observations {
		if observation.AssetRef == "" {
			continue
		}
		if _, found := refs[observation.AssetRef]; !found {
			return errors.New("window observation refers to a missing component")
		}
	}
	return nil
}

func (entry *group) add(at time.Time, uncertain bool) {
	if at.Before(entry.first) {
		entry.first = at
	}
	if at.After(entry.last) {
		entry.last = at
	}
	entry.count++
	entry.uncertain = entry.uncertain || uncertain
}

func (entry *group) detection(key digest) (model.Detection, error) {
	var retained retainedDetection
	if err := json.Unmarshal(entry.payload, &retained); err != nil {
		return model.Detection{}, errors.New("cannot decode retained observation facts")
	}
	detection := retained.Detection
	for i := range detection.Observations {
		details := &detection.Observations[i].Context
		details.Origin.Image = retained.Images[i]
		details.ObservedAt, details.ObservedUntil = entry.first, entry.last
		details.Count, details.CountUncertain = entry.count, entry.uncertain
	}
	bom.QualifyProtocolRefs(&detection, hex.EncodeToString(key[:]))
	return detection, nil
}
