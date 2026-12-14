package passivetls

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/bom"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/observationwindow"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/OmniTrustILM/cbom-lens/internal/tlsrecords"
	"github.com/stretchr/testify/require"
)

var (
	testStart = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	testScope = tlsrecords.ImportScope{
		Source: "synthetic", Scope: "authorized-lab", Listener: netip.MustParseAddrPort("192.0.2.10:443"),
		Side: model.ConnectionServerFacing,
	}
)

const testListener = "tcp://192.0.2.10:443"

func testWindow(now *time.Time) observationwindow.Config {
	return observationwindow.Config{
		Duration: time.Minute, LateGrace: 5 * time.Second, MaxGroups: 10, MaxPending: 4,
		MaxEventIDs: 10, MaxDocumentBytes: 64 << 10, MaxEventBytes: 4096,
		Clock: func() time.Time { return *now },
	}
}

func handshake(id, outcome string) string {
	return fmt.Sprintf(
		`{"kind":"handshake","listener":%q,"id":%q,"observedAt":%q,"outcome":%q,"tlsVersion":"1.3","cipher":"TLS_AES_128_GCM_SHA256","group":"x25519"}`,
		testListener, id, testStart.Format(time.RFC3339), outcome)
}

func TestPassiveProjectionAgreesWithReplay(t *testing.T) {
	for _, outcome := range []string{"success", "failed", "resumed", "unknown", ""} {
		t.Run(outcome, func(t *testing.T) {
			active, ok := decodeFrame([]byte(handshake("id", outcome)), testScope)
			require.True(t, ok)
			replay := fmt.Sprintf(`{"version":1,"kind":"connection","source":"synthetic","scope":"authorized-lab","side":"backend","connection":{"id":"id","listener":%q,"observedAt":%q,"outcome":%q,"tlsVersion":"1.3","cipher":"TLS_AES_128_GCM_SHA256","group":"x25519"}}`,
				testListener, testStart.Format(time.RFC3339), outcome)
			detections, report := tlsrecords.Import(strings.NewReader(replay))
			require.Empty(t, report.Issues)
			require.Len(t, detections, 1)
			projected := active.event.Detection
			require.Equal(t, "passive-connection-record", projected.Observations[0].Context.Method)
			projected.Observations[0].Context.Method = detections[0].Observations[0].Context.Method
			require.Equal(t, detections[0], projected)
			protocol := projected.Components[0].CryptoProperties.ProtocolProperties
			if outcome == "success" {
				require.Equal(t, "1.3", protocol.Version)
				require.NotNil(t, protocol.CipherSuites)
			} else {
				require.Empty(t, protocol.Version)
				require.Nil(t, protocol.CipherSuites)
				require.Empty(t, projected.Observations[0].Context.Role)
			}
		})
	}
}

func TestPassiveFeedRejectsFieldsAndBoundsTheQueue(t *testing.T) {
	record := handshake("opaque", "unknown")
	for _, raw := range []string{
		`{"kind":"capture"}`, `{"kind":`, `{"kind":"handshake","kind":"coverage"}`,
		strings.Replace(record, testListener, "tcp://192.0.2.11:443", 1),
		strings.TrimSuffix(record, "}") + `,"clientAddress":"192.0.2.99","payload":"fixture"}`,
		strings.Replace(record, `"tlsVersion":"1.3"`, `"tlsVersion":"unknown-version"`, 1),
		strings.Replace(record, testStart.Format(time.RFC3339), "invalid-time", 1),
	} {
		_, valid := decodeFrame([]byte(raw), testScope)
		require.False(t, valid)
	}
	output := make(chan frame, 1)
	var loss inputLoss
	input := strings.NewReader(strings.Repeat("x", 2*maxFrameBytes) + "\n" + record + "\n" + record + "\n" + record)
	readFeed(t.Context(), input, testScope, output, &loss)
	require.EqualValues(t, 2, loss.malformed.Load())
	require.EqualValues(t, 1, loss.overflow.Load())
	require.Len(t, output, 1)
	require.Equal(t, "opaque", (<-output).event.ID)
	_, open := <-output
	require.False(t, open)
}

func TestPassiveSyntheticPipePublishesStandaloneDocuments(t *testing.T) {
	validator, err := bom.NewValidator(cdx.SpecVersion1_6, cdx.SpecVersion1_7)
	require.NoError(t, err)
	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			now := testStart.Add(32 * time.Second)
			config := Config{Window: testWindow(&now), Scope: testScope, CBOM: model.CBOM{Version: version}}
			reader, writer := io.Pipe()
			sent := make(chan error, 1)
			sensitive := `{"kind":"handshake","clientAddress":"192.0.2.99","secret":"synthetic-secret"}`
			go func() {
				_, err := fmt.Fprintln(writer, strings.Join([]string{
					handshake("opaque-id", "unknown"),
					handshake("opaque-id", "unknown"),
					handshake("", "unknown"),
					sensitive,
				}, "\n"))
				sent <- errors.Join(err, writer.Close())
			}()
			var document []byte
			var warnings []string
			err := run(t.Context(), reader, config, nil, func(data []byte) error {
				document = data
				return nil
			}, func(message string) { warnings = append(warnings, message) })
			require.ErrorContains(t, err, "feed interrupted")
			require.NoError(t, <-sent)
			require.Empty(t, warnings)
			require.NoError(t, validator.ValidateBytes(document))
			for _, hidden := range []string{"opaque-id", "192.0.2.99", "synthetic-secret", "clientAddress"} {
				require.NotContains(t, string(document)+err.Error(), hidden)
			}
			var cbom cdx.BOM
			require.NoError(t, json.Unmarshal(document, &cbom))
			require.NotNil(t, cbom.Components)
			require.Len(t, *cbom.Components, 1)
			component := (*cbom.Components)[0]
			require.NotNil(t, component.Evidence)
			require.NotNil(t, component.Evidence.Occurrences)
			require.Len(t, *component.Evidence.Occurrences, 1)
			var context model.ObservationContext
			require.NoError(t, json.Unmarshal([]byte((*component.Evidence.Occurrences)[0].AdditionalContext), &context))
			require.Equal(t, testStart, context.ObservedAt)
			require.Equal(t, "synthetic", context.Origin.Source)
			require.Equal(t, "authorized-lab", context.Origin.Scope)
			require.Equal(t, model.ConnectionServerFacing, context.Side)
			require.Equal(t, testListener, context.Target.Endpoint)
			require.EqualValues(t, 2, context.Count)
			require.True(t, context.CountUncertain)
			coverage := snapshotCoverage(t, document)
			require.Equal(t, stats.OutcomePartial, coverage.Outcome)
			require.Contains(t, coverage.Reasons, stats.ReasonUnavailable)
			require.Contains(t, coverage.Reasons, stats.ReasonReadError)
			require.EqualValues(t, 1, *coverage.Observation.Discarded)
		})
	}
}

func TestPassiveCancellationPublishesFinalPartialWindow(t *testing.T) {
	now := testStart.Add(32 * time.Second)
	config := Config{Window: testWindow(&now), Scope: testScope, CBOM: model.CBOM{Version: "1.7"}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	reader, writer := io.Pipe()
	defer func() { _ = writer.Close() }()
	type result struct {
		document []byte
		err      error
	}
	finished := make(chan result, 1)
	go func() {
		var document []byte
		err := run(ctx, reader, config, nil, func(data []byte) error {
			document = data
			return nil
		}, func(string) {})
		finished <- result{document: document, err: err}
	}()
	// Keep the input open so cancellation exercises shutdown rather than EOF.
	_, err := io.WriteString(writer, "\n")
	require.NoError(t, err)
	cancel()
	select {
	case final := <-finished:
		require.NoError(t, final.err)
		coverage := snapshotCoverage(t, final.document)
		require.Equal(t, stats.OutcomePartial, coverage.Outcome)
		require.Contains(t, coverage.Reasons, stats.ReasonUnavailable)
	case <-time.After(5 * time.Second):
		t.Fatal("canceled observer did not finish")
	}
}

func TestPassiveCountsDeliveriesBeforeTheirWindow(t *testing.T) {
	for _, scenario := range []struct {
		name, secondID, secondOutcome string
		outcome                       stats.CoverageOutcome
		discarded                     uint64
	}{
		{name: "replay", secondID: "future", secondOutcome: "unknown", outcome: stats.OutcomeComplete},
		{name: "group limit", secondID: "distinct", secondOutcome: "failed", outcome: stats.OutcomePartial, discarded: 1},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			next := testStart.Add(time.Minute)
			now := next.Add(-500 * time.Millisecond)
			config := testWindow(&now)
			config.MaxFutureSkew = time.Second
			config.MaxGroups = 1
			set, err := observationwindow.New(config)
			require.NoError(t, err)
			var loss inputLoss
			health := newFeedHealth(config, set, &loss)
			health.refresh(false)

			observedAt := next.Add(250 * time.Millisecond)
			for _, delivery := range []struct{ id, outcome string }{
				{"future", "unknown"}, {scenario.secondID, scenario.secondOutcome}, {"too-far", "unknown"},
			} {
				at := observedAt
				if delivery.id == "too-far" {
					at = observedAt.Add(time.Second)
				}
				raw := strings.Replace(handshake(delivery.id, delivery.outcome), testStart.Format(time.RFC3339), at.Format(time.RFC3339Nano), 1)
				record, ok := decodeFrame([]byte(raw), testScope)
				require.True(t, ok)
				health.add(*record.event)
			}
			require.NotContains(t, health.active, next)

			now = next
			health.refresh(false)
			now = next.Add(time.Minute)
			health.refresh(false)
			health.apply(&feedStatus{WindowStart: next, Discarded: new(uint64), Observations: new(uint64(2)), Gaps: []feedGap{}})

			set.Close()
			var records []stats.CoverageRecord
			for range 2 {
				exported, err := set.ExportNext(t.Context(), model.CBOM{Version: "1.7"}, func(document []byte) error {
					records = append(records, snapshotCoverage(t, document))
					return nil
				})
				require.NoError(t, err)
				require.True(t, exported)
			}
			require.Equal(t, scenario.outcome, records[1].Outcome)
			require.NotContains(t, records[1].Reasons, stats.ReasonReadError)
			require.NotNil(t, records[1].Observation.Discarded)
			require.Equal(t, scenario.discarded, *records[1].Observation.Discarded)
			require.NotNil(t, records[1].Counts.Inspected)
			require.EqualValues(t, 2, *records[1].Counts.Inspected)
		})
	}
}

func TestPassiveKeepsSkippedWindowDuringGrace(t *testing.T) {
	for _, scenario := range []struct {
		name       string
		deliveries uint64
	}{{"idle", 0}, {"ahead delivery", 1}} {
		t.Run(scenario.name, func(t *testing.T) {
			next := testStart.Add(time.Second)
			now := next.Add(-100 * time.Millisecond)
			config := testWindow(&now)
			config.Duration, config.LateGrace, config.MaxFutureSkew = time.Second, time.Second, time.Second
			set, err := observationwindow.New(config)
			require.NoError(t, err)
			var loss inputLoss
			health := newFeedHealth(config, set, &loss)
			health.refresh(false)

			if scenario.deliveries != 0 {
				at := next.Add(100 * time.Millisecond)
				raw := strings.Replace(handshake("ahead", "unknown"), testStart.Format(time.RFC3339), at.Format(time.RFC3339Nano), 1)
				record, ok := decodeFrame([]byte(raw), testScope)
				require.True(t, ok)
				health.add(*record.event)
			}
			require.NotContains(t, health.active, next)

			now = next.Add(1100 * time.Millisecond)
			health.refresh(false)
			require.Len(t, health.active, 2)
			require.NotContains(t, health.active, testStart)
			health.apply(&feedStatus{WindowStart: next, Discarded: new(uint64), Observations: &scenario.deliveries, Gaps: []feedGap{}})
			require.Zero(t, loss.malformed.Load())

			set.Close()
			var records []stats.CoverageRecord
			for range 2 {
				exported, err := set.ExportNext(t.Context(), model.CBOM{Version: "1.7"}, func(document []byte) error {
					records = append(records, snapshotCoverage(t, document))
					return nil
				})
				require.NoError(t, err)
				require.True(t, exported)
			}
			coverage := records[1]
			require.Equal(t, stats.OutcomeComplete, coverage.Outcome)
			require.NotNil(t, coverage.Observation.Available.Start)
			require.Equal(t, next, *coverage.Observation.Available.Start)
			require.NotNil(t, coverage.Counts.Inspected)
			require.Equal(t, scenario.deliveries, *coverage.Counts.Inspected)
		})
	}
}

func TestPassiveHealthIdleLossAndRestarts(t *testing.T) {
	now := testStart
	config := testWindow(&now)
	set, err := observationwindow.New(config)
	require.NoError(t, err)
	var loss inputLoss
	health := newFeedHealth(config, set, &loss)
	health.refresh(false)
	now = now.Add(time.Minute)
	health.refresh(false)
	health.apply(&feedStatus{WindowStart: testStart, Discarded: new(uint64), Observations: new(uint64), Gaps: []feedGap{}})

	now = now.Add(time.Minute)
	health.refresh(false)
	first := now.Add(-time.Minute)
	health.apply(&feedStatus{
		WindowStart: first, Discarded: new(uint64(2)), Observations: new(uint64(3)),
		Gaps:        []feedGap{{Start: first.Add(time.Second), End: first.Add(2 * time.Second)}},
		Interrupted: true, Restarted: true, Overloaded: true,
	})

	now = now.Add(time.Minute)
	health.refresh(false)
	health.apply(&feedStatus{WindowStart: now.Add(-time.Minute), Discarded: new(uint64), Observations: new(uint64)})

	loss.overflow.Add(2)
	health.refresh(true)
	set.Close()
	var records []stats.CoverageRecord
	for range 4 {
		exported, err := set.ExportNext(t.Context(), model.CBOM{Version: "1.7"}, func(document []byte) error {
			records = append(records, snapshotCoverage(t, document))
			return nil
		})
		require.NoError(t, err)
		require.True(t, exported)
	}
	require.Equal(t, stats.OutcomeComplete, records[0].Outcome)
	require.NotNil(t, records[0].Counts.Inspected)
	require.Zero(t, *records[0].Counts.Inspected)
	require.Empty(t, records[0].Observation.Gaps)
	require.EqualValues(t, 0, *records[0].Observation.Discarded)
	require.Equal(t, stats.OutcomePartial, records[1].Outcome)
	require.EqualValues(t, 5, *records[1].Observation.Discarded)
	require.Len(t, records[1].Observation.Gaps, 1)
	for _, reason := range []stats.CoverageReason{stats.ReasonRetention, stats.ReasonUnavailable, stats.ReasonSizeLimit, stats.ReasonReadError} {
		require.Contains(t, records[1].Reasons, reason)
	}
	require.Equal(t, stats.OutcomePartial, records[2].Outcome)
	require.Nil(t, records[2].Counts.Inspected)
	require.Equal(t, stats.OutcomePartial, records[3].Outcome)
	require.EqualValues(t, 2, *records[3].Observation.Discarded)

	// A new process starts with its own observation window and no known coverage.
	restarted, err := observationwindow.New(config)
	require.NoError(t, err)
	restartHealth := newFeedHealth(config, restarted, &loss)
	restartHealth.refresh(true)
	restarted.Close()
	exported, err := restarted.ExportNext(t.Context(), model.CBOM{Version: "1.7"}, func(document []byte) error {
		require.Equal(t, stats.OutcomePartial, snapshotCoverage(t, document).Outcome)
		return nil
	})
	require.NoError(t, err)
	require.True(t, exported)
}

func TestPassiveExportRetriesSameDocument(t *testing.T) {
	now := testStart
	set, err := observationwindow.New(testWindow(&now))
	require.NoError(t, err)
	set.Close()
	cfg := model.CBOM{Version: "1.7"}
	var failed []byte
	err = exportPending(t.Context(), set, cfg, func(data []byte) error {
		failed = data
		return errors.New("synthetic write failure")
	}, func(string) {})
	require.Error(t, err)
	require.NotEmpty(t, failed)
	var retried []byte
	require.NoError(t, exportPending(t.Context(), set, cfg, func(data []byte) error {
		retried = data
		return nil
	}, func(string) {}))
	require.True(t, bytes.Equal(failed, retried))
	require.Zero(t, set.Dropped())
}

func snapshotCoverage(t *testing.T, document []byte) stats.CoverageRecord {
	t.Helper()
	var cbom cdx.BOM
	require.NoError(t, json.Unmarshal(document, &cbom))
	for _, property := range *cbom.Metadata.Properties {
		if property.Name == "cbom-lens:scan:coverage:v1" {
			var report stats.CoverageReport
			require.NoError(t, json.Unmarshal([]byte(property.Value), &report))
			require.Len(t, report.Sources, 1)
			return report.Sources[0]
		}
	}
	t.Fatal("snapshot coverage is missing")
	return stats.CoverageRecord{}
}
