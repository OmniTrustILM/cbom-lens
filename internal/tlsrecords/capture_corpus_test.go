package tlsrecords

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/bom"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/gopacket/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestCaptureStandaloneCorpus(t *testing.T) {
	const (
		name        = "private-hello.example"
		key         = "PRIVATE-KEY-SHARE"
		payload     = "PRIVATE-APP-DATA"
		certificate = "PRIVATE-CERTIFICATE"
	)
	scope := captureScope("192.0.2.10")
	frame := func(peerPort uint16) testFrame {
		return testFrame{link: layers.LinkTypeRaw, src: scope.Listener.Addr(), peerPort: peerPort}
	}
	client := frame(54000)
	client.reverse = true
	unrelated := captureScope("192.0.2.20")
	otherListener := testFrame{link: layers.LinkTypeRaw, src: unrelated.Listener.Addr()}

	tls13 := testHello(0x0304, 0x1301, 29, false)
	copy(tls13[len(tls13)-32:], key)
	tls12 := testHello(0x0303, 0xc02f, 0, false)
	certList := append([]byte{0, 0, byte(len(certificate) + 3), 0, 0, byte(len(certificate))}, certificate...)
	certMessage := tlsRecord(append([]byte{11, 0, 0, byte(len(certList))}, certList...))
	psk := testHello(0x0304, 0x1301, 0, false, 0, 41, 0, 2, 0, 0)
	encrypted := append([]byte{23, 3, 3, 0, byte(len(payload))}, payload...)

	first := frame(54000).packet(t, 100, false, false, tls13[:12])
	packets := [][]byte{
		client.packet(t, 1000, false, false, testCaptureClientHello(name)),
		first,
		first, // Retransmission of the first TLS 1.3 fragment.
		frame(54000).packet(t, 112, false, false, tls13[12:]),
		frame(54000).packet(t, 100+uint32(len(tls13)), false, false, encrypted),
		frame(54001).packet(t, 100, false, false, append(tls12, certMessage...)),
		frame(54002).packet(t, 100, false, false, psk),
		frame(54003).packet(t, 100, false, false, psk),        // Same selection on a distinct peer port.
		frame(54004).packet(t, 100, false, false, tls13[:12]), // Incomplete record.
		otherListener.packet(t, 100, false, false, testHello(0x0304, 0x1302, 24, false)),
	}

	at := func(second int) time.Time { return captureTestTime.Add(time.Duration(second) * time.Second) }
	selected13 := negotiation{Outcome: "unknown", TLSVersion: "1.3", Cipher: "TLS_AES_128_GCM_SHA256", Group: "x25519"}
	selected12 := negotiation{Outcome: "unknown", TLSVersion: "1.2", Cipher: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}
	selectedPSK := negotiation{Outcome: "unknown", TLSVersion: "1.3", Cipher: "TLS_AES_128_GCM_SHA256"}
	want := map[negotiation][][2]time.Time{
		selected13:  {{at(1), at(3)}},
		selected12:  {{at(5), {}}},
		selectedPSK: {{at(6), {}}, {at(7), {}}},
	}

	const structured = `{"version":1,"kind":"connection","source":"capture-test","scope":"capture-01","side":"backend","connection":{"listener":"tcp://192.0.2.10:443","id":"reported","observedAt":"2026-01-15T12:00:01.123Z","outcome":"success","tlsVersion":"1.3","cipher":"TLS_AES_128_GCM_SHA256","group":"x25519"}}`
	declared, structuredReport := Import(strings.NewReader(structured))
	require.Empty(t, structuredReport.Issues)

	validator, err := bom.NewValidator(cdx.SpecVersion1_6, cdx.SpecVersion1_7)
	require.NoError(t, err)
	for _, format := range []struct {
		name string
		ng   bool
	}{{"pcap", false}, {"pcapng", true}} {
		t.Run(format.name, func(t *testing.T) {
			file := testCaptureAtInterval(t, layers.LinkTypeRaw, format.ng, time.Second, packets...)
			found, report := ImportCapture(t.Context(), bytes.NewReader(file), scope)
			require.Equal(t, Report{Capture: true, Issues: []Issue{{0, CaptureGap}}}, report)
			diagnostics, err := json.Marshal(report)
			require.NoError(t, err)

			for _, version := range []string{"1.6", "1.7"} {
				t.Run(version, func(t *testing.T) {
					components, raw := standalone(t, version, found)
					require.NoError(t, validator.ValidateBytes([]byte(raw)))
					got := make(map[negotiation][][2]time.Time)
					for _, component := range components {
						occurrence := (*component.Evidence.Occurrences)[0]
						var observation model.ObservationContext
						require.NoError(t, json.Unmarshal([]byte(occurrence.AdditionalContext), &observation))
						fields := details(t, component)
						listener := "tcp://" + scope.Listener.String()
						require.Equal(t, listener, occurrence.Location)
						require.Equal(t, model.ObservationOrigin{Kind: model.OriginNetwork, Source: string(scope.Source), Scope: string(scope.Scope)}, observation.Origin)
						require.Equal(t, model.ObservationTarget{Endpoint: listener, Ref: string(scope.Side), Service: "tls"}, observation.Target)
						require.Equal(t, scope.Side, observation.Side)
						require.Equal(t, "offline-packet-capture", observation.Method)
						require.Equal(t, fields.TLSVersion, observation.Protocol)
						require.Empty(t, observation.Role)
						require.Empty(t, component.CryptoProperties.ProtocolProperties.Version)
						require.Nil(t, component.CryptoProperties.ProtocolProperties.CipherSuites)
						got[fields] = append(got[fields], [2]time.Time{observation.ObservedAt, observation.ObservedUntil})
					}
					require.Len(t, got, len(want))
					for record, times := range want {
						require.ElementsMatch(t, times, got[record], "unexpected observations for %+v", record)
					}
					for _, hidden := range []string{name, key, payload, certificate, "198.51.100.96", "192.0.2.20", ":54000",
						"TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_256_GCM_SHA384", "secp384r1", "serverCertificate", "clientCertificate"} {
						require.NotContains(t, raw, hidden)
						require.NotContains(t, string(diagnostics), hidden)
					}

					reported, reportedRaw := standalone(t, version, declared)
					require.NoError(t, validator.ValidateBytes([]byte(reportedRaw)))
					reportedComponent, reportedContext := componentAt(t, reported, "tcp://"+scope.Listener.String())
					reportedFields := details(t, reportedComponent)
					expected := selected13
					expected.Outcome = "success"
					require.Equal(t, expected, reportedFields)
					require.Equal(t, at(1), reportedContext.ObservedAt)
					require.Equal(t, model.EvidenceObservedTraffic, reportedContext.Role)
					protocol := reportedComponent.CryptoProperties.ProtocolProperties
					require.Equal(t, expected.TLSVersion, protocol.Version)
					require.Equal(t, &[]cdx.CipherSuite{{Name: expected.Cipher}}, protocol.CipherSuites)
				})
			}
		})
	}
}

func testCaptureClientHello(serverName string) []byte {
	extensions := []byte{
		0, 10, 0, 6, 0, 4, 0, 24, 0, 29, // supported_groups: secp384r1 and x25519
		0, 43, 0, 3, 2, 3, 4, // supported_versions: TLS 1.3
		0, 13, 0, 4, 0, 2, 8, 4, // signature_algorithms: rsa_pss_rsae_sha256
		0, 0, 0, byte(len(serverName) + 5), 0, byte(len(serverName) + 3), 0, 0, byte(len(serverName)),
	}
	extensions = append(extensions, serverName...)
	extensions = append(extensions, 0, 51, 0, 38, 0, 36, 0, 29, 0, 32) // An x25519 key share.
	extensions = append(extensions, make([]byte, 32)...)
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0, 0, 4, 0x13, 0x03, 0x13, 0x01, 1, 0) // Empty ID, two cipher offers, null compression.
	body = binary.BigEndian.AppendUint16(body, uint16(len(extensions)))
	body = append(body, extensions...)
	return tlsRecord(append([]byte{1, 0, 0, byte(len(body))}, body...))
}
