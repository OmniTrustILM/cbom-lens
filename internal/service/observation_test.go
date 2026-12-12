package service

import (
	"testing"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/stretchr/testify/require"
)

func TestEntryContextInheritsMissingSourceTimes(t *testing.T) {
	started := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	ended := started.Add(time.Second)
	source := model.ObservationContext{ObservedAt: started, ObservedUntil: ended}
	knownStart, knownEnd := started.Add(time.Millisecond), ended.Add(-time.Millisecond)

	for _, test := range []struct {
		name                   string
		started, ended         time.Time
		wantStarted, wantEnded time.Time
	}{
		{"inherit both", time.Time{}, time.Time{}, started, ended},
		{"preserve start", knownStart, time.Time{}, knownStart, ended},
		{"preserve end", time.Time{}, knownEnd, started, knownEnd},
		{"preserve both", knownStart, knownEnd, knownStart, knownEnd},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := entryContext(model.ObservationContext{ObservedAt: test.started, ObservedUntil: test.ended}, source)
			require.Equal(t, test.wantStarted, got.ObservedAt)
			require.Equal(t, test.wantEnded, got.ObservedUntil)
		})
	}
}
