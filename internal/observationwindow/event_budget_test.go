package observationwindow

import (
	"bytes"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/tlsrecords"
	"github.com/stretchr/testify/require"
)

func TestPreparationRejectsOversizedEventsWithoutLargeTemporaryAllocations(t *testing.T) {
	const limit = 16 << 10
	for _, test := range []struct {
		name   string
		expand func(*model.Detection)
	}{
		{
			name: "component string",
			expand: func(detection *model.Detection) {
				detection.Components[0].Description = strings.Repeat("<", 8<<20)
			},
		},
		{
			name: "CycloneDX choice marshaler",
			expand: func(detection *model.Detection) {
				detection.Components[0].Evidence = &cdx.Evidence{
					Identity: &cdx.EvidenceIdentityChoice{
						Identity: &cdx.EvidenceIdentity{ConcludedValue: strings.Repeat("x", 8<<20)},
					},
				}
			},
		},
		{
			name: "oversized offline reference",
			expand: func(detection *model.Detection) {
				detection.Source = "TLS-CONNECTION-RECORDS"
				ref := strings.Repeat("x", 8<<20)
				detection.Components[0].BOMRef = ref
				detection.Components[0].Properties = &[]cdx.Property{{Name: "cbom-lens:tls-connection:record"}}
				detection.Observations[0].AssetRef = ref
			},
		},
		{
			name: "repeated observations",
			expand: func(detection *model.Detection) {
				original := detection.Observations[0]
				detection.Observations = make([]model.Observation, 2*limit)
				for i := range detection.Observations {
					detection.Observations[i] = original
				}
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			detection := certificateEvent("", "oversized", testEpoch).Detection
			test.expand(&detection)

			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			_, _, err := prepareDetection(detection, limit)
			runtime.ReadMemStats(&after)

			require.ErrorIs(t, err, errEventSize)
			require.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(1<<20))
		})
	}
}

func TestPreparationKeepsNormalizedTLSRecordAtExactEventBudget(t *testing.T) {
	raw, err := os.ReadFile("../tlsrecords/testdata/paired.jsonl")
	require.NoError(t, err)
	evidence, report := tlsrecords.Import(bytes.NewReader(raw))
	require.Empty(t, report.Issues)
	require.NotEmpty(t, evidence)
	detection := evidence[0]
	rawRef := detection.Components[0].BOMRef
	require.NotEqual(t, offlineTLSProtocolRef, rawRef)

	_, payload, err := prepareDetection(detection, 1<<20)
	require.NoError(t, err)
	require.NotContains(t, string(payload), rawRef)
	require.Equal(t, rawRef, detection.Observations[0].AssetRef)

	now := testEpoch
	config := testConfig(&now)
	event := Event{ID: "stable-id", ObservedAt: detection.Observations[0].Context.ObservedAt, Detection: detection}
	config.MaxEventBytes = len(payload) + len(event.ID)
	set, err := New(config)
	require.NoError(t, err)
	require.NoError(t, set.Add(event))
	require.NoError(t, set.Add(event))

	config.MaxEventBytes--
	set, err = New(config)
	require.NoError(t, err)
	require.ErrorIs(t, set.Add(event), errEventSize)
}

func TestPreparationIgnoresUnselectedCycloneDXChoice(t *testing.T) {
	detection := certificateEvent("", "choice", testEpoch).Detection
	asserter := &cdx.AsserterChoice{
		Organization: &cdx.OrganizationalEntity{Name: "issuer"},
		Individual:   &cdx.OrganizationalContact{Name: strings.Repeat("unused", 4096)},
	}
	detection.Components[0].PatentAssertions = &[]cdx.PatentAssertion{{Asserter: asserter}}
	_, payload, err := prepareDetection(detection, 1<<20)
	require.NoError(t, err)
	_, exact, err := prepareDetection(detection, len(payload))
	require.NoError(t, err)
	require.Equal(t, payload, exact)
	require.NotContains(t, string(exact), "unused")
}

func TestPreparationStopsAtCyclicCycloneDXGraph(t *testing.T) {
	detection := certificateEvent("", "cycle", testEpoch).Detection
	detection.Components[0].Components = &detection.Components

	_, _, err := prepareDetection(detection, 1<<20)
	require.ErrorIs(t, err, errEventSize)
}

func TestWindowAdvanceDuringIntakeUsesTheCurrentReceiptWindow(t *testing.T) {
	now := testEpoch
	set, err := New(testConfig(&now))
	require.NoError(t, err)
	event := certificateEvent("", "prepared", now)
	key, payload, err := prepareDetection(event.Detection, set.config.MaxEventBytes)
	require.NoError(t, err)

	set.intake.Lock()
	defer set.intake.Unlock()
	set.mu.Lock()
	err = set.checkDeliveryTime(event.ObservedAt)
	set.mu.Unlock()
	require.NoError(t, err)

	now = testEpoch.Add(time.Minute + 10*time.Second)
	advanced := make(chan struct{})
	go func() {
		defer close(advanced)
		set.Advance()
	}()
	select {
	case <-advanced:
	case <-time.After(5 * time.Second):
		t.Fatal("advancing windows blocked behind event preparation")
	}
	attributed, err := set.commitDelivery(event.ObservedAt, false, digest{}, key, payload, nil)
	require.False(t, attributed)
	require.ErrorContains(t, err, "already closed")

	_, old := testExport(t, set, "1.7")
	var previous windowMetadata
	testProperty(t, old, "cbom-lens:observation:window:v1", &previous)
	require.Zero(t, previous.Accepted)
	require.Zero(t, previous.Loss.Late)

	now = testEpoch.Add(2*time.Minute + 10*time.Second)
	set.Advance()
	_, receipt := testExport(t, set, "1.7")
	var current windowMetadata
	testProperty(t, receipt, "cbom-lens:observation:window:v1", &current)
	require.Equal(t, testEpoch.Add(time.Minute), current.Start)
	require.EqualValues(t, 1, current.Loss.Late)
	require.Zero(t, current.Accepted)
}
