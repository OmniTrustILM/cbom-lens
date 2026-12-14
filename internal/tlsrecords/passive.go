package tlsrecords

import (
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

// PassiveHandshake contains only fields that can cross the capture boundary.
// IDs identify deliveries and must be opaque to the observer.
type PassiveHandshake struct {
	ID         model.SourceID `json:"id"`
	Listener   string         `json:"listener"`
	ObservedAt time.Time      `json:"observedAt"`
	Outcome    string         `json:"outcome"`
	TLSVersion string         `json:"tlsVersion"`
	Cipher     string         `json:"cipher"`
	Group      string         `json:"group"`
}

// PassiveObservation projects the same TLS facts as a replayed connection row.
func PassiveObservation(scope ImportScope, input PassiveHandshake) (model.Detection, bool) {
	identity := connectionIdentity{ID: input.ID, Listener: input.Listener}
	if !scope.valid() || !identity.valid() || input.ObservedAt.IsZero() {
		return model.Detection{}, false
	}
	key := scope.key(input.ID)
	if key.with(identity).Listener != key.Listener {
		return model.Detection{}, false
	}
	record := connectionRecord{
		negotiation: negotiation{
			Outcome: input.Outcome, TLSVersion: input.TLSVersion,
			Cipher: input.Cipher, Group: input.Group,
		},
		ObservedAt: input.ObservedAt.Format(time.RFC3339Nano),
	}
	facts, valid := record.claim()
	if !valid {
		return model.Detection{}, false
	}
	detection := facts.detection(key, 0)
	detection.Observations[0].Context.Method = "passive-connection-record"
	return detection, true
}
