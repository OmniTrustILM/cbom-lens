package tlsrecords

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/bom"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/stretchr/testify/require"
)

func TestPairedStandalone(t *testing.T) {
	input := fixture(t, "paired")
	detections, report := Import(bytes.NewReader(append(bytes.Clone(input), input...)))
	require.Equal(t, new(2), report.Connections)
	require.Equal(t, 2, report.DuplicateObservations)
	require.Empty(t, report.Issues)

	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			components, raw := standalone(t, version, detections)
			require.Len(t, components, 2)
			for _, want := range []struct {
				side                                        model.ConnectionSide
				listener, at, cipher, group, server, client string
			}{
				{model.ConnectionClientFacing, "tcp://192.0.2.10:24443", "2026-01-15T12:00:00.1Z", "TLS_AES_128_GCM_SHA256", "X25519MLKEM768", "alias-edge-server", "alias-edge-client"},
				{model.ConnectionServerFacing, "tcp://192.0.2.20:25443", "2026-01-15T12:00:00.2Z", "TLS_AES_256_GCM_SHA384", "x25519", "alias-back-server", "alias-back-client"},
			} {
				component, ctx := componentAt(t, components, want.listener)
				require.Equal(t, model.ObservationContext{
					Origin: model.ObservationOrigin{Kind: model.OriginNetwork, Source: "edge", Scope: "capture-01"},
					Method: "offline-connection-record", Detector: "tls-connection-records",
					Target:     model.ObservationTarget{Endpoint: want.listener, Ref: string(want.side), Service: "tls"},
					ObservedAt: parseTime(t, want.at), Side: want.side, Protocol: "1.3", Role: model.EvidenceObservedTraffic,
				}, ctx)
				require.Equal(t, negotiation{
					Outcome: "success", TLSVersion: "1.3", Cipher: want.cipher, Group: want.group,
					ServerCertificate: model.SourceID(want.server), ClientCertificate: model.SourceID(want.client),
				}, details(t, component))
				protocol := component.CryptoProperties.ProtocolProperties
				require.Equal(t, "1.3", protocol.Version)
				require.Equal(t, &[]cdx.CipherSuite{{Name: want.cipher}}, protocol.CipherSuites)
			}
			for _, secret := range []string{"CANARY", "198.51.100.55", "front-internal-id", "back-internal-id", "certificateProperties"} {
				require.NotContains(t, raw, secret)
			}
		})
	}
}

func TestJoinedReuseAndOutcomes(t *testing.T) {
	detections, report := Import(bytes.NewReader(fixture(t, "joined")))
	require.Equal(t, new(2), report.Connections)
	require.Equal(t, 1, report.DuplicateObservations)
	require.Equal(t, 2, report.MatchedRequests)
	require.Zero(t, report.UnmatchedRequests)
	require.Empty(t, report.Issues)

	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			components, raw := standalone(t, version, detections)
			require.Len(t, components, 2)
			for _, want := range []struct {
				listener string
				record   negotiation
			}{
				{"tcp://192.0.2.20:25443", negotiation{Outcome: "resumed", TLSVersion: "1.3", Cipher: "TLS_AES_128_GCM_SHA256", ServerCertificate: "alias-session"}},
				{"tcp://192.0.2.10:24443", negotiation{Outcome: "failed", TLSVersion: "1.2", Cipher: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", ClientCertificate: "alias-client"}},
			} {
				component, ctx := componentAt(t, components, want.listener)
				require.Equal(t, want.record, details(t, component))
				require.Empty(t, ctx.Role)
				require.Empty(t, component.CryptoProperties.ProtocolProperties.Version)
				require.Nil(t, component.CryptoProperties.ProtocolProperties.CipherSuites)
			}
			require.NotContains(t, raw, "CANARY")
			require.NotContains(t, raw, "reused-backend")
			require.NotContains(t, raw, "failed-front")
		})
	}
}

func TestScopeAndUncertainCount(t *testing.T) {
	const connection = `{"version":1,"kind":"connection","source":"edge","scope":"capture","side":"backend","connection":{"listener":"tcp://192.0.2.20:443","id":"id"}}`
	const request = `{"version":1,"kind":"request","source":"edge","scope":"capture","side":"backend","connection":{"listener":"tcp://192.0.2.20:443","id":"id"}}`
	for _, tc := range []struct {
		name, input                                string
		detections, matched, unmatched, duplicates int
		issues                                     []Issue
	}{
		{"wrong scope", connection + "\n" + strings.Replace(request, "capture", "other", 1), 1, 0, 1, 0, []Issue{{2, UnmatchedRequest}}},
		{"wrong source", connection + "\n" + strings.Replace(request, "edge", "other", 1), 1, 0, 1, 0, []Issue{{2, UnmatchedRequest}}},
		{"wrong side", connection + "\n" + strings.Replace(request, "backend", "client-facing", 1), 1, 0, 1, 0, []Issue{{2, UnmatchedRequest}}},
		{"wrong listener", connection + "\n" + strings.Replace(request, ":443", ":8443", 1), 1, 0, 1, 0, []Issue{{2, UnmatchedRequest}}},
		{"both sides use same key", connection + "\n" + strings.Replace(connection, "backend", "client-facing", 1) + "\n" + request, 2, 1, 0, 0, nil},
		{"unkeyed copies", strings.Repeat(strings.Replace(connection, `,"id":"id"`, "", 1)+"\n", 2), 2, 0, 0, 0, []Issue{{1, UnkeyedConnection}, {2, UnkeyedConnection}}},
		{"conflicting reuse", request + "\n" + connection + "\n" + strings.Replace(connection, `"id":"id"`, `"id":"id","outcome":"failed"`, 1) + "\n" + connection, 2, 0, 1, 1, []Issue{{3, AmbiguousConnection}, {1, UnmatchedRequest}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			detections, report := Import(strings.NewReader(tc.input))
			require.Len(t, detections, tc.detections)
			require.Equal(t, tc.issues, report.Issues)
			require.Equal(t, tc.matched, report.MatchedRequests)
			require.Equal(t, tc.unmatched, report.UnmatchedRequests)
			require.Equal(t, tc.duplicates, report.DuplicateObservations)
			if tc.issues != nil {
				require.Nil(t, report.Connections)
			} else {
				require.Equal(t, &tc.detections, report.Connections)
			}
		})
	}
}

func TestIPv4MappedJSONLJoinsAndDeduplicates(t *testing.T) {
	const paired = `{"version":1,"kind":"paired","source":"edge","scope":"capture","clientFacing":{"listener":"tcp://192.0.2.20:443","id":"id"},"backend":{"listener":"tcp://[::ffff:192.0.2.20]:443","id":"id"}}`
	const connection = `{"version":1,"kind":"connection","source":"edge","scope":"capture","side":"backend","connection":{"listener":"tcp://192.0.2.20:443","id":"id"}}`
	const request = `{"version":1,"kind":"request","source":"edge","scope":"capture","side":"client-facing","connection":{"listener":"tcp://[::ffff:192.0.2.20]:443","id":"id"}}`
	input := strings.Join([]string{paired, connection, request}, "\n")
	detections, report := Import(strings.NewReader(input))
	require.Len(t, detections, 2)
	require.Empty(t, report.Issues)
	require.Equal(t, new(2), report.Connections)
	require.Equal(t, 1, report.DuplicateObservations)
	require.Equal(t, 1, report.MatchedRequests)
	for i, side := range []model.ConnectionSide{model.ConnectionClientFacing, model.ConnectionServerFacing} {
		observation := detections[i].Observations[0]
		require.Equal(t, side, observation.Context.Side)
		require.Equal(t, "tcp://192.0.2.20:443", observation.Context.Target.Endpoint)
	}
}

func TestPartialAndMalformedRows(t *testing.T) {
	const input = `{"version":1,"kind":"paired","source":"edge","scope":"capture","clientFacing":{"listener":"tcp://192.0.2.10:443","id":"front","outcome":"success","tlsVersion":"1.2","cipher":"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}}
{"version":1,"kind":"paired","source":"edge","scope":"capture","clientFacing":{"listener":"tcp://192.0.2.10:8443","id":"front"},"backend":{"listener":"tcp://user:CANARY-password@192.0.2.20:443/path"}}
{"version":1,"kind":"connection","source":"edge","scope":"capture","side":"backend","connection":{"listener":"tcp://192.0.2.20:443","outcome":"success","outcome":"failed"}}
{"version":2,"kind":"connection","source":"edge","scope":"capture","side":"backend"}
{"version":1,"kind":"request","source":"edge","scope":"capture","side":"backend","connection":{"listener":"tcp://192.0.2.20:443"}}
{"payload":"CANARY-invalid"
{"version":1,"kind":"connection","source":"edge","scope":"capture","side":"backend","connection":{"listener":"tcp://192.0.2.20:0","id":"bad"}}
{"version":1,"kind":"unknown","source":"edge","scope":"capture"}
{"version":1,"kind":"paired","source":"edge","scope":"capture"}
{"version":1,"kind":"connection","source":"edge","scope":"capture","side":"CANARY-side","connection":{}}
{"version":1,"kind":"connection","source":"edge","scope":"capture","side":"backend","connection":{"listener":"tcp://192.0.2.20:443","id":"CANARY@client.test"}}
{"version":1,"kind":"connection","source":"edge","scope":"capture","side":"backend","connection":{"listener":"tcp://192.0.2.20:443","id":"bad","group":"CANARY-group"}}
{"version":1,"kind":"connection","source":"edge","scope":"capture","side":"backend","connection":{"listener":"tcp://192.0.2.20:443","id":"bad","observedAt":"CANARY-time"}}
{"version":1,"kind":"connection","source":"edge","scope":"capture","side":"backend","connection":{"listener":"tcp://192.0.2.20:443","id":"bad","observedAt":"9999-12-31T23:59:59-01:00"}}`
	detections, report := Import(strings.NewReader(input))
	require.Nil(t, report.Connections)
	require.Equal(t, uint64(14), report.RecordsRead)
	require.Equal(t, uint64(1), report.RecordsInspected)
	require.Equal(t, []Issue{{1, MissingSide}, {2, InvalidConnection}, {3, InvalidRecord}, {4, InvalidRecord},
		{5, InvalidRequest}, {6, InvalidRecord}, {7, InvalidConnection}, {8, InvalidRecord}, {9, InvalidRecord},
		{10, InvalidRecord}, {11, InvalidConnection}, {12, InvalidConnection}, {13, InvalidConnection}, {14, InvalidConnection}}, report.Issues)
	require.NotContains(t, fmt.Sprint(report), "CANARY")
	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			components, raw := standalone(t, version, detections)
			require.Len(t, components, 2)
			component, ctx := componentAt(t, components, "tcp://192.0.2.10:443")
			require.Equal(t, model.ConnectionClientFacing, ctx.Side)
			require.Empty(t, details(t, component).Group)
			require.Equal(t, &[]cdx.CipherSuite{{Name: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}}, component.CryptoProperties.ProtocolProperties.CipherSuites)
			component, ctx = componentAt(t, components, "tcp://192.0.2.10:8443")
			require.True(t, ctx.ObservedAt.IsZero())
			require.Equal(t, negotiation{Outcome: "unknown"}, details(t, component))
			require.NotContains(t, raw, "CANARY")
			require.NotContains(t, raw, "server-facing")
		})
	}
}

func TestImportRetainsCompleteFinalRowOnReadFailure(t *testing.T) {
	const connection = `{"version":1,"kind":"connection","source":"edge","scope":"capture","side":"backend","connection":{"listener":"tcp://192.0.2.20:443","id":"first"}}`
	const zeek = `{"uid":"first","id.resp_h":"192.0.2.20","id.resp_p":443,"version":"TLSv13"}`
	for _, test := range []struct {
		name, row string
		load      func(io.Reader) ([]model.Detection, Report)
	}{
		{"Lens JSONL", connection, Import},
		{"Zeek JSON", zeek, func(reader io.Reader) ([]model.Detection, Report) {
			return ImportZeek(reader, captureScope("192.0.2.20"))
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			last := strings.Replace(test.row, "first", "second", 1)
			for _, suffix := range []struct {
				name, row string
				count     int
			}{
				{"complete", last, 2},
				{"truncated", last[:len(last)-1], 1},
			} {
				t.Run(suffix.name, func(t *testing.T) {
					data := test.row + "\n" + suffix.row
					found, report := test.load(finalReadFailure{strings.NewReader(data)})
					require.Len(t, found, suffix.count)
					require.Equal(t, uint64(suffix.count), report.RecordsRead)
					require.Equal(t, uint64(suffix.count), report.RecordsInspected)
					require.True(t, report.Incomplete)
					require.Nil(t, report.Connections)
					require.Equal(t, []Issue{{2, ReadFailure}}, report.Issues)
				})
			}
		})
	}
	_, report := importRecords(finalReadFailure{strings.NewReader(connection)}, limits{len(connection) - 1, len(connection), 1})
	require.Zero(t, report.RecordsRead)
	require.Equal(t, []Issue{{1, InputLimit}}, report.Issues)
}

type finalReadFailure struct{ *strings.Reader }

func (r finalReadFailure) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if r.Len() == 0 {
		return n, errors.New("CANARY-final-read")
	}
	return n, err
}

func TestProcessingBounds(t *testing.T) {
	input := fixture(t, "paired")
	for _, tc := range []struct {
		name   string
		reader func() *strings.Reader
		limits limits
		line   int
	}{
		{"input bytes", func() *strings.Reader { return strings.NewReader(string(input) + string(input)) }, limits{len(input), len(input), 2}, 2},
		{"line bytes", func() *strings.Reader { return strings.NewReader(string(input) + strings.Repeat("x", len(input)+1)) }, limits{3 * len(input), len(input), 2}, 2},
		{"line count", func() *strings.Reader { return strings.NewReader(string(input) + "\n") }, limits{2 * len(input), len(input), 1}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			detections, report := importRecords(tc.reader(), tc.limits)
			require.Len(t, detections, 2)
			require.Nil(t, report.Connections)
			require.Equal(t, []Issue{{tc.line, InputLimit}}, report.Issues)
			require.True(t, report.Incomplete)
		})
	}
	_, report := Import(readFailure{})
	require.Equal(t, []Issue{{1, ReadFailure}}, report.Issues)
	require.True(t, report.Incomplete)
	require.Nil(t, report.Connections)
	require.NotContains(t, fmt.Sprint(report), "CANARY")
}

type readFailure struct{}

func (readFailure) Read([]byte) (int, error) { return 0, errors.New("CANARY-reader") }

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name+".jsonl"))
	require.NoError(t, err)
	return raw
}

func standalone(t *testing.T, version string, detections []model.Detection) ([]cdx.Component, string) {
	t.Helper()
	builder, err := bom.NewBuilder(model.CBOM{Version: version})
	require.NoError(t, err)
	var buffer bytes.Buffer
	require.NoError(t, builder.AppendDetections(t.Context(), detections...).AsJSON(t.Context(), &buffer))
	var doc cdx.BOM
	require.NoError(t, json.Unmarshal(buffer.Bytes(), &doc))
	require.NotNil(t, doc.Components)
	require.NotNil(t, doc.Dependencies)
	require.Empty(t, *doc.Dependencies)
	require.NotNil(t, doc.Services)
	services := make(map[string]cdx.Service)
	for _, service := range *doc.Services {
		services[service.BOMRef] = service
	}
	seen := map[string]bool{}
	usedServices := map[string]bool{}
	for _, component := range *doc.Components {
		require.False(t, seen[component.BOMRef])
		seen[component.BOMRef] = true
		require.Nil(t, component.Hashes)
		protocol := component.CryptoProperties.ProtocolProperties
		require.Equal(t, cdx.CryptoProtocolTypeTLS, protocol.Type)
		require.Nil(t, protocol.CryptoRefArray)
		require.Nil(t, protocol.RelatedCryptographicAssets)
		require.Len(t, *component.Evidence.Occurrences, 1)
		occurrence := (*component.Evidence.Occurrences)[0]
		var details struct {
			ServiceRef string `json:"serviceRef"`
		}
		require.NoError(t, json.Unmarshal([]byte(occurrence.AdditionalContext), &details))
		service, found := services[details.ServiceRef]
		require.True(t, found)
		require.Equal(t, "tls", service.Name)
		require.Equal(t, &[]string{occurrence.Location}, service.Endpoints)
		usedServices[details.ServiceRef] = true
	}
	require.Len(t, usedServices, len(services))
	return *doc.Components, buffer.String()
}

func componentAt(t *testing.T, components []cdx.Component, location string) (cdx.Component, model.ObservationContext) {
	t.Helper()
	for _, component := range components {
		require.Len(t, *component.Evidence.Occurrences, 1)
		occurrence := (*component.Evidence.Occurrences)[0]
		if occurrence.Location == location {
			var ctx model.ObservationContext
			require.NoError(t, json.Unmarshal([]byte(occurrence.AdditionalContext), &ctx))
			return component, ctx
		}
	}
	t.Fatalf("no occurrence at %s", location)
	return cdx.Component{}, model.ObservationContext{}
}

func details(t *testing.T, component cdx.Component) negotiation {
	t.Helper()
	require.Len(t, *component.Properties, 1)
	property := (*component.Properties)[0]
	require.Equal(t, "cbom-lens:tls-connection:record", property.Name)
	var value negotiation
	require.NoError(t, json.Unmarshal([]byte(property.Value), &value))
	return value
}

func parseTime(t *testing.T, value string) time.Time {
	t.Helper()
	at, err := time.Parse(time.RFC3339Nano, value)
	require.NoError(t, err)
	return at
}
