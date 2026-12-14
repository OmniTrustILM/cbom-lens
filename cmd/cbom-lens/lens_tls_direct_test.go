//go:build !sensor_minimal

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/OmniTrustILM/cbom-lens/internal/tlsrecords"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestLensTLSRecordsDirectInputs(t *testing.T) {
	const selected = `{"ts":1598377391.921726,"uid":"CANARY-uid","id.resp_h":"192.0.2.20","id.resp_p":443,"id.orig_h":"198.51.100.96","id.orig_p":12345,"version":"TLSv13","cipher":"TLS_AES_128_GCM_SHA256","curve":"x25519","resumed":false,"established":true,"server_name":"CANARY-sni","subject":"CANARY-subject"}`
	const unrelated = `{"uid":"CANARY-other","id.resp_h":"192.0.2.21","id.resp_p":443,"established":false}`
	for _, test := range []struct {
		name, origin, outcome, method string
		input                         []byte
		capture                       bool
	}{
		{"zeek", "zeek", "success", "offline-zeek-ssl-log", []byte(unrelated + "\n" + selected + "\n"), false},
		{"pcap", "capture", "unknown", "offline-packet-capture", lensTestCapture(t, false), true},
		{"pcapng", "capture", "unknown", "offline-packet-capture", lensTestCapture(t, true), true},
	} {
		var reference string
		for _, version := range []string{"1.6", "1.7"} {
			t.Run(test.name+"/"+version, func(t *testing.T) {
				dir := t.TempDir()
				filename := "CANARY-export.data"
				require.NoError(t, os.WriteFile(filepath.Join(dir, filename), test.input, 0o600))
				configFile := filepath.Join(dir, "scan.yaml")
				configText := fmt.Sprintf("tls_records:\n  path: %s\n  listener: tcp://192.0.2.20:443\n  side: backend\ncbom: {version: %q}\n", filename, version)
				require.NoError(t, os.WriteFile(configFile, []byte(configText), 0o600))
				config, err := model.LoadScanConfigFromPath(configFile)
				require.NoError(t, err)
				logs := captureTLSRecordsLogs(t)
				lens, err := NewLens(t.Context(), stats.New(t.Name()), config)
				require.NoError(t, err)
				require.Empty(t, lens.targets)
				require.Empty(t, lens.ips)
				var output bytes.Buffer
				require.NoError(t, lens.Do(t.Context(), &output))
				var document cdx.BOM
				require.NoError(t, json.Unmarshal(output.Bytes(), &document))
				require.Equal(t, version, document.SpecVersion.String())
				require.Len(t, *document.Components, 1)
				require.Len(t, *document.Services, 1)
				require.Empty(t, *document.Dependencies)
				component := (*document.Components)[0]
				if reference != "" {
					require.Equal(t, reference, component.BOMRef)
				}
				reference = component.BOMRef
				var fields importedTLSRecord
				require.NoError(t, json.Unmarshal([]byte((*component.Properties)[0].Value), &fields))
				require.Equal(t, importedTLSRecord{Outcome: test.outcome, Cipher: "TLS_AES_128_GCM_SHA256", Group: "x25519"}, fields)
				var evidence struct {
					model.ObservationContext
					ServiceRef string `json:"serviceRef"`
				}
				require.NoError(t, json.Unmarshal([]byte((*component.Evidence.Occurrences)[0].AdditionalContext), &evidence))
				require.Equal(t, "1.3", evidence.Protocol)
				require.Equal(t, test.method, evidence.Method)
				require.Equal(t, test.origin, evidence.Origin.Source)
				require.True(t, strings.HasPrefix(evidence.Origin.Scope, "input-"))
				require.Equal(t, model.ConnectionServerFacing, evidence.Side)
				service := (*document.Services)[0]
				require.Equal(t, evidence.ServiceRef, service.BOMRef)
				require.Equal(t, []string{"tcp://192.0.2.20:443"}, *service.Endpoints)
				coverage, _ := sourceCoverageProperty(t, document)
				require.Len(t, coverage.Sources, 1)
				if test.capture {
					require.Equal(t, stats.OutcomeUnknown, coverage.Sources[0].Outcome)
					require.Equal(t, stats.CoverageCounts{}, coverage.Sources[0].Counts)
					require.Contains(t, logs.String(), `"connections":null`)
				} else {
					want := stats.CoverageCounts{Considered: new(uint64(2)), Inspected: new(uint64(1)), Excluded: new(uint64(1)), Failed: new(uint64(0))}
					require.Equal(t, stats.OutcomeComplete, coverage.Sources[0].Outcome)
					require.Equal(t, want, coverage.Sources[0].Counts)
					require.Contains(t, logs.String(), `"connections":1`)
				}
				for _, secret := range []string{"CANARY-", "198.51.100.96", "192.0.2.21"} {
					require.NotContains(t, output.String(), secret)
					require.NotContains(t, logs.String(), secret)
				}
			})
		}
	}
}

func TestLensTLSRecordsNativeAttributionRequired(t *testing.T) {
	for _, test := range []struct {
		name, suffix, input string
	}{
		{"zeek", "ssl.log", ""},
		{"capture", "saved.pcap", "\xd4\xc3\xb2\xa1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), test.suffix)
			require.NoError(t, os.WriteFile(path, []byte(test.input), 0o600))
			cfg := model.Scan{TLSRecords: &model.TLSRecords{Path: path}, CBOM: model.CBOM{Version: "1.7"}}
			lens, err := NewLens(t.Context(), stats.New(t.Name()), cfg)
			require.NoError(t, err)
			var output bytes.Buffer
			require.ErrorContains(t, lens.Do(t.Context(), &output), "tls_records.listener")
			require.Empty(t, output.String())
		})
	}
}

func TestTLSRecordsRecoversAfterPartialPreRead(t *testing.T) {
	const jsonl = `{"version":1,"kind":"connection","source":"edge","scope":"export","side":"backend","connection":{"listener":"tcp://192.0.2.20:443","id":"sample"}}` + "\n"
	const zeekFinal = `{"uid":"sample","id.resp_h":"192.0.2.20","id.resp_p":443,"version":"TLSv13","curve":"x25519"}`
	const zeek = zeekFinal + "\n"
	capture := lensTestCapture(t, false)
	native := model.TLSRecords{Path: "records.data", Listener: "tcp://192.0.2.20:443", Side: "backend"}
	for _, test := range []struct {
		name          string
		data          []byte
		cfg           model.TLSRecords
		failAt, bytes int
		streamFails   bool
		capture       bool
		want          int
		line          int
	}{
		{"JSONL probe", []byte(jsonl), model.TLSRecords{Path: "records.data"}, 1, len(jsonl), true, false, 1, 2},
		{"Zeek probe", []byte(zeek), native, 1, len(zeek), false, false, 1, 0},
		{"Zeek probe with complete final row", []byte(zeekFinal), native, 1, len(zeekFinal), false, false, 1, 0},
		{"capture probe", capture, native, 1, 4, false, true, 1, 0},
		{"Zeek scope", []byte(zeek), native, 2, len(zeek) - 1, false, false, 1, 0},
		{"capture scope", capture, native, 2, len(capture) - 1, false, true, 1, 0},
		{"no probe bytes", []byte(jsonl), model.TLSRecords{Path: "records.data"}, 1, 0, false, false, 0, 0},
		{"no scope bytes", capture, native, 2, 0, false, true, 0, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			var stream io.Reader = bytes.NewReader(test.data)
			if test.streamFails {
				stream = io.MultiReader(stream, iotest.ErrReader(errors.New("CANARY-sequential-read")))
			}
			input := &tlsRecordsReadAtFault{Reader: stream, at: bytes.NewReader(test.data), call: test.failAt, prefix: test.bytes}
			found, report, err := importTLSRecords(t.Context(), input, test.cfg)
			require.NoError(t, err)
			require.Len(t, found, test.want)
			require.Equal(t, test.capture, report.Capture)
			require.True(t, report.Incomplete)
			require.Nil(t, report.Connections)
			require.Equal(t, []tlsrecords.Issue{{Line: test.line, Code: tlsrecords.ReadFailure}}, report.Issues)
			if test.failAt == 2 && test.bytes != 0 {
				partialScope := found[0].Observations[0].Context.Origin.Scope
				require.True(t, model.SourceID(partialScope).Valid())
				// The same prefix read successfully belongs to a different namespace.
				format := model.TLSRecordsZeek
				if test.capture {
					format = model.TLSRecordsCapture
				}
				cleanScope, err := tlsrecords.DefaultScope(bytes.NewReader(test.data[:test.bytes]), format)
				require.NoError(t, err)
				require.NotEqual(t, string(cleanScope), partialScope)
			}
			coverage := tlsRecordsCoverage(report, len(found))
			if test.want != 0 {
				require.Equal(t, stats.OutcomePartial, coverage.Outcome)
			} else {
				require.Equal(t, stats.OutcomeFailed, coverage.Outcome)
			}
			require.Equal(t, []stats.CoverageReason{stats.ReasonReadError}, coverage.Reasons)
		})
	}

	conflict := &tlsRecordsReadAtFault{Reader: bytes.NewReader(capture), at: bytes.NewReader(capture), call: 1, prefix: 4}
	found, _, err := importTLSRecords(t.Context(), conflict, model.TLSRecords{Path: "capture.pcap", Format: model.TLSRecordsJSONL})
	require.ErrorContains(t, err, "conflicts with the packet capture header")
	require.NotContains(t, err.Error(), "CANARY")
	require.Empty(t, found)
}

type tlsRecordsReadAtFault struct {
	io.Reader
	at           io.ReaderAt
	call, prefix int
	seen         int
}

func (r *tlsRecordsReadAtFault) ReadAt(buf []byte, off int64) (int, error) {
	r.seen++
	if r.seen != r.call {
		return r.at.ReadAt(buf, off)
	}
	n, _ := r.at.ReadAt(buf[:min(r.prefix, len(buf))], off)
	return n, errors.New("CANARY-read-at")
}

func TestLensTLSRecordsReportsPartialCaptureByPacket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "capture.pcap")
	data := append(lensTestCapture(t, false), make([]byte, 8)...)
	require.NoError(t, os.WriteFile(path, data, 0o600))
	logs := captureTLSRecordsLogs(t)
	cfg := model.Scan{TLSRecords: &model.TLSRecords{Path: path, Listener: "tcp://192.0.2.20:443", Side: "client-facing"},
		CBOM: model.CBOM{Version: "1.7"}}
	lens, err := NewLens(t.Context(), stats.New(t.Name()), cfg)
	require.NoError(t, err)
	doc := doCoverageScan(t, t.Context(), lens)
	require.Len(t, *doc.Components, 1)
	coverage, _ := sourceCoverageProperty(t, doc)
	require.Equal(t, stats.OutcomePartial, coverage.Sources[0].Outcome)
	require.Equal(t, stats.CoverageCounts{}, coverage.Sources[0].Counts)
	require.Contains(t, logs.String(), `"packet":2,"code":"capture-gap"`)
	require.NotContains(t, logs.String(), `"line":`)
}

func lensTestCapture(t *testing.T, ng bool) []byte {
	t.Helper()
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(192, 0, 2, 20), DstIP: net.IPv4(198, 51, 100, 96)}
	tcp := &layers.TCP{SrcPort: 443, DstPort: 12345, Seq: 9, ACK: true}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
	server := []byte{22, 3, 3, 0, 59, 2, 0, 0, 55, 3, 3}
	server = append(server, make([]byte, 32)...)
	server = append(server, 0, 0x13, 1, 0, 0, 15, 0, 43, 0, 2, 3, 4, 0, 51, 0, 5, 0, 29, 0, 1, 0)
	server = append(server, "CANARY-packet"...)
	data := gopacket.NewSerializeBuffer()
	options := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	require.NoError(t, gopacket.SerializeLayers(data, options, ip, tcp, gopacket.Payload(server)))
	packet := data.Bytes()
	info := gopacket.CaptureInfo{Timestamp: time.Unix(1598377391, 0), CaptureLength: len(packet), Length: len(packet)}
	var output bytes.Buffer
	if ng {
		writer, err := pcapgo.NewNgWriter(&output, layers.LinkTypeRaw)
		require.NoError(t, err)
		require.NoError(t, writer.WritePacket(info, packet))
		require.NoError(t, writer.Flush())
	} else {
		writer := pcapgo.NewWriter(&output)
		require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeRaw))
		require.NoError(t, writer.WritePacket(info, packet))
	}
	return output.Bytes()
}
