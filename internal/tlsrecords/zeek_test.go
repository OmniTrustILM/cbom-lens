package tlsrecords

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"encoding/json/jsontext"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/stretchr/testify/require"
)

func TestImportZeek(t *testing.T) {
	scope := ImportScope{Source: "edge", Scope: "zeek-export", Side: model.ConnectionServerFacing, Listener: netip.MustParseAddrPort("192.0.2.20:443")}
	const selected = `"id.resp_h":"192.0.2.20","id.resp_p":443`
	fresh := `{"uid":"PRIVATE-fresh",` + selected + `,"ts":1598377391.921726,"version":"TLSv12","cipher":"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256","curve":"secp256r1","established":true,"resumed":false,"cert_chain_fuids":["PRIVATE-server","PRIVATE-chain"],"client_cert_chain_fuids":["PRIVATE-client"],"server_name":"PRIVATE-sni","id.orig_h":"198.51.100.96","id.orig_p":15432,"subject":"PRIVATE-subject","client_subject":"PRIVATE-client-subject","pem":"PRIVATE-cert"}`
	fingerprint := strings.Repeat("ba", 32)
	resumed := `{"uid":"PRIVATE-resumed",` + selected + `,"ts":"2026-01-15T12:00:00.123Z","version":"TLSv13","cipher":"TLS_AES_256_GCM_SHA384","curve":"X25519MLKEM768","established":true,"resumed":true,"cert_chain_fps":["` + fingerprint + `"]}`
	unknown := `{"uid":"PRIVATE-unknown",` + selected + `,"version":"TLSv10","established":true}`
	invalid := `{"uid":"PRIVATE-invalid",` + selected + `,"version":"TLSv11","cipher":"PRIVATE-unsupported","curve":"PRIVATE-group","ts":"PRIVATE-time","established":false,"resumed":false}`
	rows := []string{fresh, fresh, resumed, unknown, invalid,
		`{"uid":"PRIVATE-other","id.resp_h":"192.0.2.99","id.resp_p":443,"cipher":123}`,
		`{"uid":"PRIVATE-dtls",` + selected + `,"version":"DTLSv12"}`,
		`{"uid":"PRIVATE-no-listener","cipher":"TLS_AES_128_GCM_SHA256"}`}
	detections, report := ImportZeek(strings.NewReader(strings.Join(rows, "\n")), scope)
	require.Len(t, detections, 4)
	require.Equal(t, uint64(8), report.RecordsRead)
	require.Equal(t, uint64(4), report.RecordsInspected)
	require.Equal(t, uint64(2), report.RecordsExcluded)
	require.Equal(t, 1, report.DuplicateObservations)
	require.Nil(t, report.Connections)
	require.Equal(t, []Issue{{5, InvalidConnection}, {8, InvalidRecord}}, report.Issues)
	for _, version := range []string{"1.6", "1.7"} {
		components, raw := standalone(t, version, detections)
		require.Len(t, components, 4)
		want := map[string][]string{
			"1.0": {"unknown", "", ""}, "1.1": {"unknown", "", ""},
			"1.2": {"success", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "secp256r1"},
			"1.3": {"resumed", "TLS_AES_256_GCM_SHA384", "X25519MLKEM768"},
		}
		for _, component := range components {
			record := details(t, component)
			require.Equal(t, want[record.TLSVersion], []string{record.Outcome, record.Cipher, record.Group})
			switch record.Outcome {
			case "success":
				require.NotEmpty(t, record.ServerCertificate)
				require.NotEmpty(t, record.ClientCertificate)
				require.NotEqual(t, record.ServerCertificate, record.ClientCertificate)
			case "resumed":
				require.NotEmpty(t, record.ServerCertificate)
				require.Empty(t, record.ClientCertificate)
			}
		}
		for _, canary := range []string{"PRIVATE-", "198.51.100.96", "15432", fingerprint, "192.0.2.99"} {
			require.NotContains(t, raw, canary)
			require.NotContains(t, fmt.Sprint(report), canary)
		}
	}
	context := detections[0].Observations[0].Context
	require.Equal(t, scope.Side, context.Side)
	require.Equal(t, "tcp://192.0.2.20:443", context.Target.Endpoint)
	require.Equal(t, "offline-zeek-ssl-log", context.Method)
	require.Equal(t, "zeek-ssl-log", context.Detector)
	require.Equal(t, "edge", context.Origin.Source)
	require.Equal(t, "zeek-export", context.Origin.Scope)
	require.Equal(t, time.Unix(1598377391, 921726000).UTC(), context.ObservedAt)
	require.Equal(t, time.Date(2026, 1, 15, 12, 0, 0, 123000000, time.UTC), detections[1].Observations[0].Context.ObservedAt)

	scope.Scope = "another-export"
	other, _ := ImportZeek(strings.NewReader(fresh), scope)
	require.NotEqual(t, detections[0].Components[0].BOMRef, other[0].Components[0].BOMRef)
	require.NotEqual(t, details(t, detections[0].Components[0]).ServerCertificate, details(t, other[0].Components[0]).ServerCertificate)
}

func TestZeekTimeAndScopeValidation(t *testing.T) {
	for _, test := range []struct {
		value string
		want  time.Time
		valid bool
	}{
		{"", time.Time{}, true}, {"null", time.Time{}, true},
		{"-0.2500123456", time.Unix(-1, 749987655).UTC(), true},
		{"1.25e2", time.Unix(125, 0).UTC(), true},
		{"-1.700000000123456e9", time.Unix(-1700000000, -123456000).UTC(), true},
		{"1E-9", time.Unix(0, 1).UTC(), true},
		{"9e-10", time.Unix(0, 0).UTC(), true},
		{"1e-" + strings.Repeat("9", 4096), time.Unix(0, 0).UTC(), true},
		{"0e+999999999999999999999", time.Unix(0, 0).UTC(), true},
		{"1e+999999999999999999999", time.Time{}, false},
		{"2.53402300799999999999e11", time.Unix(253402300799, 999999999).UTC(), true},
		{"-6.21672192e10", time.Unix(-62167219200, 0).UTC(), true},
		{"-62167219200.000000001", time.Time{}, false},
		{"1e1000", time.Time{}, false}, {"253402300800", time.Time{}, false},
		{"true", time.Time{}, false}, {`"bad-time"`, time.Time{}, false},
	} {
		got, valid := zeekTimestamp(jsontext.Value(test.value))
		require.Equal(t, test.valid, valid, test.value)
		require.Equal(t, test.want, got, test.value)
	}
	_, report := ImportZeek(strings.NewReader(""), ImportScope{})
	require.True(t, report.Incomplete)
	require.Equal(t, []Issue{{Code: InvalidZeekScope}}, report.Issues)
}

func TestZeekEquivalentEpochNotationsDeduplicate(t *testing.T) {
	const row = `{"ts":%s,"uid":"sample","id.resp_h":"192.0.2.20","id.resp_p":443,"version":"TLSv13"}`
	var log strings.Builder
	for _, timestamp := range []string{"1700000000.123456", "1.700000000123456e9", "1700000000123456e-6"} {
		fmt.Fprintf(&log, row+"\n", timestamp)
	}
	found, report := ImportZeek(strings.NewReader(log.String()), captureScope("192.0.2.20"))
	require.Empty(t, report.Issues)
	require.Equal(t, 2, report.DuplicateObservations)
	require.Equal(t, new(1), report.Connections)
	require.Len(t, found, 1)
	require.Equal(t, time.Unix(1700000000, 123456000).UTC(), found[0].Observations[0].Context.ObservedAt)
}

func TestTLS13BrainpoolGroupsAcrossInputs(t *testing.T) {
	scope := captureScope("192.0.2.20")
	for _, test := range []struct {
		id           uint16
		name, legacy string
	}{
		{31, "brainpoolP256r1tls13", "brainpoolp256r1"},
		{32, "brainpoolP384r1tls13", "brainpoolp384r1"},
		{33, "brainpoolP512r1tls13", "brainpoolp512r1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			hello := testHello(0x0304, 0x1301, test.id, false)
			fields, status := serverNegotiation(hello)
			require.Equal(t, helloFound, status)
			require.Equal(t, test.name, fields.Group)
			require.Equal(t, test.legacy, wireGroups[test.id-5])

			jsonl := fmt.Sprintf(`{"version":1,"kind":"connection","source":"edge","scope":"capture","side":"backend","connection":{"listener":"tcp://192.0.2.20:443","id":"sample","tlsVersion":"1.3","group":%q}}`, strings.ToLower(test.name))
			zeek := fmt.Sprintf(`{"uid":"sample","id.resp_h":"192.0.2.20","id.resp_p":443,"version":"TLSv13","curve":%q}`, strings.ToLower(test.name))
			jsonlDetections, jsonlReport := Import(strings.NewReader(jsonl))
			zeekDetections, zeekReport := ImportZeek(strings.NewReader(zeek), scope)
			require.Empty(t, jsonlReport.Issues)
			require.Empty(t, zeekReport.Issues)
			for _, detections := range [][]model.Detection{jsonlDetections, zeekDetections} {
				require.Len(t, detections, 1)
				require.Equal(t, test.name, details(t, detections[0].Components[0]).Group)
			}
		})
	}
}
