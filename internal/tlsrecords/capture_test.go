package tlsrecords

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

var captureTestTime = time.Date(2026, 1, 15, 12, 0, 0, 123000000, time.UTC)

func TestImportCaptureContainersAndLinkTypes(t *testing.T) {
	cases := []struct {
		name string
		ng   bool
		link layers.LinkType
		host string
		vlan bool
	}{
		{"libpcap", false, layers.LinkTypeEthernet, "192.0.2.10", false},
		{"pcapng-vlan", true, layers.LinkTypeEthernet, "192.0.2.10", true},
		{"tcpdump-cooked", false, layers.LinkTypeLinuxSLL, "192.0.2.10", false},
		{"pcapng-cooked-ipv6", true, layers.LinkTypeLinuxSLL2, "2001:db8::10", false},
		{"raw-ipv6", false, layers.LinkTypeRaw, "2001:db8::10", false},
		{"loopback", false, layers.LinkTypeNull, "192.0.2.10", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			scope := captureScope(tc.host)
			options := testFrame{link: tc.link, src: scope.Listener.Addr(), vlan: tc.vlan}
			payload := append(testHello(0x0304, 0x1301, 4588, false), []byte("RAW-PAYLOAD-CANARY")...)
			packet := options.packet(t, 100, false, false, payload)
			file := testCapture(t, tc.link, tc.ng, packet)
			detections, report := ImportCapture(t.Context(), bytes.NewReader(file), scope)
			require.True(t, report.Capture)
			require.False(t, report.Incomplete)
			require.Nil(t, report.Connections)
			require.Zero(t, report.RecordsRead)
			require.Zero(t, report.RecordsInspected)
			require.Empty(t, report.Issues)

			for _, version := range []string{"1.6", "1.7"} {
				components, raw := standalone(t, version, detections)
				require.Len(t, components, 1)
				component, context := componentAt(t, components, "tcp://"+scope.Listener.String())
				require.Equal(t, negotiation{
					Outcome: "unknown", TLSVersion: "1.3", Cipher: "TLS_AES_128_GCM_SHA256",
					Group: "X25519MLKEM768",
				}, details(t, component))
				require.Equal(t, captureTestTime, context.ObservedAt)
				require.Zero(t, context.ObservedUntil)
				require.Equal(t, model.ConnectionServerFacing, context.Side)
				require.Equal(t, "offline-packet-capture", context.Method)
				require.Equal(t, "capture-test", context.Origin.Source)
				require.Equal(t, "capture-01", context.Origin.Scope)
				require.Empty(t, component.CryptoProperties.ProtocolProperties.Version)
				require.NotContains(t, raw, "RAW-PAYLOAD-CANARY")
				require.NotContains(t, raw, "198.51.100.96")
			}
			replay, _ := ImportCapture(t.Context(), bytes.NewReader(file), scope)
			require.Equal(t, detections[0].Components[0].BOMRef, replay[0].Components[0].BOMRef)
		})
	}
}

func TestCaptureSeparatesVLANStacks(t *testing.T) {
	scope := captureScope("192.0.2.10")
	frame := testFrame{link: layers.LinkTypeEthernet, src: scope.Listener.Addr()}
	syn := frame.packet(t, 99, true, false, nil)
	reuse := frame.packet(t, 199, true, false, nil)
	first := frame.packet(t, 100, false, false, testHello(0x0304, 0x1301, 29, false))
	second := frame.packet(t, 100, false, false, testHello(0x0304, 0x1302, 29, false))
	for _, test := range []struct {
		name string
		a, b []uint16
	}{
		{"different tags", []uint16{1701}, []uint16{2713}},
		{"shared inner tag", []uint16{1701, 2713}, []uint16{2901, 2713}},
		{"same tags in a different order", []uint16{1701, 2713}, []uint16{2713, 1701}},
		{"untagged and priority tagged", []uint16{0}, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			priority := append([]uint16(nil), test.a...)
			priority[0] |= 0xf000
			packets := [][]byte{
				testVLANTags(syn, test.a...),
				testVLANTags(first, test.a...),
				testVLANTags(reuse, test.a...),
				testVLANTags(syn, test.b...),
				testVLANTags(second, test.b...),
				testVLANTags(first, priority...),
			}
			found, report := ImportCapture(t.Context(), bytes.NewReader(testCapture(t, frame.link, true, packets...)), scope)
			require.Empty(t, report.Issues)
			require.Len(t, found, 2)
			for _, detection := range found {
				context := detection.Observations[0].Context
				require.Equal(t, scope.Side, context.Side)
				require.Equal(t, string(scope.Source), context.Origin.Source)
				require.Equal(t, string(scope.Scope), context.Origin.Scope)
				require.Equal(t, "tcp://192.0.2.10:443", context.Target.Endpoint)
			}
			for _, version := range []string{"1.6", "1.7"} {
				components, raw := standalone(t, version, found)
				require.Len(t, components, 2)
				require.ElementsMatch(t, []string{"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"},
					[]string{details(t, components[0]).Cipher, details(t, components[1]).Cipher})
				require.NotContains(t, raw, "vlan")
				require.NotContains(t, raw, "198.51.100.96")
			}
		})
	}
}

func TestCaptureBoundsVLANDepth(t *testing.T) {
	scope := captureScope("192.0.2.10")
	frame := testFrame{link: layers.LinkTypeEthernet, src: scope.Listener.Addr()}
	first := frame.packet(t, 100, false, false, testHello(0x0304, 0x1301, 29, false))
	second := frame.packet(t, 100, false, false, testHello(0x0304, 0x1302, 29, false))
	packets := [][]byte{testVLANTags(first, 1, 2, 3, 4), testVLANTags(first, 1, 2, 3, 4, 5), second}
	found, report := ImportCapture(t.Context(), bytes.NewReader(testCapture(t, frame.link, true, packets...)), scope)
	require.Equal(t, []Issue{{2, InputLimit}}, report.Issues)
	require.False(t, report.Incomplete)
	require.Len(t, found, 2)
	require.Equal(t, "TLS_AES_128_GCM_SHA256", details(t, found[0].Components[0]).Cipher)
	require.Equal(t, "TLS_AES_256_GCM_SHA384", details(t, found[1].Components[0]).Cipher)
}

func testVLANTags(packet []byte, tags ...uint16) []byte {
	const ethernetTypeOffset = 12
	tagged := bytes.Clone(packet[:ethernetTypeOffset])
	for i, tag := range tags {
		etherType := layers.EthernetTypeDot1Q
		if i == 0 && len(tags) > 1 {
			etherType = layers.EthernetTypeQinQ
		}
		tagged = binary.BigEndian.AppendUint16(tagged, uint16(etherType))
		tagged = binary.BigEndian.AppendUint16(tagged, tag)
	}
	return append(tagged, packet[ethernetTypeOffset:]...)
}

func TestCaptureReassemblesRetryRetransmitsAndReuse(t *testing.T) {
	scope := captureScope("192.0.2.10")
	frame := testFrame{link: layers.LinkTypeEthernet, src: scope.Listener.Addr()}
	retry := testHello(0x0304, 0x1301, 29, true)
	final := testHello(0x0304, 0x1302, 4588, false)
	// Split the handshake across two TLS records as well as TCP segments.
	body := final[5:]
	flight := bytes.Join([][]byte{
		retry, {20, 3, 3, 0, 1, 1}, tlsRecord(body[:19]), tlsRecord(body[19:]),
	}, nil)
	start := uint32(0xfffffff0)
	packets := [][]byte{
		frame.packet(t, start-1, true, false, nil),
		frame.packet(t, start+30, false, false, flight[30:]),
		frame.packet(t, start, false, false, flight[:12]),
		frame.packet(t, start, false, false, flight[:12]),
		frame.packet(t, start+12, false, false, flight[12:30]),
		frame.packet(t, start+30, false, false, flight[30:]),
		frame.packet(t, 500, true, false, nil),
		frame.packet(t, 501, false, true, testHello(0x0303, 0xc02f, 0, false)),
	}
	detections, report := ImportCapture(t.Context(), bytes.NewReader(testCapture(t, frame.link, true, packets...)), scope)
	require.Empty(t, report.Issues)
	require.Len(t, detections, 2)
	require.Equal(t, negotiation{Outcome: "unknown", TLSVersion: "1.3", Cipher: "TLS_AES_256_GCM_SHA384",
		Group: "X25519MLKEM768"}, details(t, detections[0].Components[0]))
	require.Equal(t, negotiation{Outcome: "unknown", TLSVersion: "1.2", Cipher: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"},
		details(t, detections[1].Components[0]))
	require.NotEqual(t, detections[0].Components[0].BOMRef, detections[1].Components[0].BOMRef)
}

func TestCaptureKeepsFinishedIdentityOnDelayedSYN(t *testing.T) {
	scope := captureScope("192.0.2.10")
	frame := testFrame{link: layers.LinkTypeEthernet, src: scope.Listener.Addr()}
	first := testHello(0x0304, 0x1301, 29, false)
	second := testHello(0x0304, 0x1302, 29, false)
	packets := [][]byte{
		frame.packet(t, 100, false, false, first),
		frame.packet(t, 99, true, false, nil),
		frame.packet(t, 100, false, false, first),
		frame.packet(t, 199, true, false, nil),
		frame.packet(t, 200, false, false, second),
	}
	found, report := ImportCapture(t.Context(), bytes.NewReader(testCapture(t, frame.link, false, packets...)), scope)
	require.Empty(t, report.Issues)
	require.Len(t, found, 2)
	require.Equal(t, "TLS_AES_128_GCM_SHA256", details(t, found[0].Components[0]).Cipher)
	require.Equal(t, "TLS_AES_256_GCM_SHA384", details(t, found[1].Components[0]).Cipher)
}

func TestCapturePreservesBufferedTailOnDelayedSYN(t *testing.T) {
	scope := captureScope("192.0.2.10")
	frame := testFrame{link: layers.LinkTypeEthernet, src: scope.Listener.Addr()}
	hello := testHello(0x0304, 0x1301, 29, false)
	const start = uint32(0xfffffff8)
	split := uint32(20)
	packets := [][]byte{
		frame.packet(t, start+split, false, false, hello[split:]),
		frame.packet(t, start-1, true, false, nil),
		frame.packet(t, start, false, false, hello[:split]),
	}
	found, report := ImportCapture(t.Context(), bytes.NewReader(testCapture(t, frame.link, false, packets...)), scope)
	require.Empty(t, report.Issues)
	require.Len(t, found, 1)
	require.Equal(t, "TLS_AES_128_GCM_SHA256", details(t, found[0].Components[0]).Cipher)
}

func TestCaptureSuppressesRetiredStartAfterTupleReuse(t *testing.T) {
	scope := captureScope("192.0.2.10")
	frame := testFrame{link: layers.LinkTypeEthernet, src: scope.Listener.Addr()}
	first := testHello(0x0304, 0x1301, 29, false)
	second := testHello(0x0304, 0x1302, 29, false)
	const olderStart, newerStart = 150_000, 100
	olderSYN := frame.packet(t, olderStart-1, true, false, nil)
	olderData := frame.packet(t, olderStart, false, false, first)
	packets := [][]byte{
		olderSYN, olderData,
		frame.packet(t, 249_999, true, false, nil),
		frame.packet(t, newerStart-1, true, false, nil),
		frame.packet(t, newerStart, false, false, second[:12]),
		olderSYN, olderData,
		frame.packet(t, newerStart+12, false, false, second[12:]),
		olderSYN, olderData,
	}
	found, report := ImportCapture(t.Context(), bytes.NewReader(testCapture(t, frame.link, false, packets...)), scope)
	require.Empty(t, report.Issues)
	require.Len(t, found, 2)
	require.Equal(t, "TLS_AES_128_GCM_SHA256", details(t, found[0].Components[0]).Cipher)
	require.Equal(t, "TLS_AES_256_GCM_SHA384", details(t, found[1].Components[0]).Cipher)
}

func TestCaptureRetainsEarlierDataAfterFIN(t *testing.T) {
	scope := captureScope("192.0.2.10")
	frame := testFrame{link: layers.LinkTypeEthernet, src: scope.Listener.Addr()}
	hello := testHello(0x0304, 0x1301, 29, false)
	const start = 100
	for _, syn := range []bool{false, true} {
		var packets [][]byte
		if syn {
			packets = append(packets, frame.packet(t, start-1, true, false, nil))
		}
		packets = append(packets,
			frame.packet(t, start, false, false, hello[:10]),
			frame.packet(t, start+uint32(len(hello)), false, true, nil),
			frame.packet(t, start+10, false, false, hello[10:]),
		)
		found, report := ImportCapture(t.Context(), bytes.NewReader(testCapture(t, frame.link, false, packets...)), scope)
		require.Empty(t, report.Issues)
		require.Len(t, found, 1)
		require.Equal(t, "x25519", details(t, found[0].Components[0]).Group)
	}
}

func TestCaptureOnlyReparsesChangedPrefix(t *testing.T) {
	scan := captureScan{scope: captureScope("192.0.2.10"), streams: make(map[captureFlow]*captureStream)}
	peer := netip.MustParseAddrPort("198.51.100.96:54000")
	key := captureFlow{peer: peer}
	hello := testHello(0x0304, 0x1301, 29, false)
	seq := uint32(100 + 2*len(hello))
	tail := serverPacket{peer: peer, seq: seq, payload: bytes.Repeat([]byte{1}, len(hello))}
	scan.observe(key, tail, captureTestTime, 1)
	stream := scan.streams[key]
	require.Equal(t, helloNonTLS, stream.status)
	// An unchanged prefix must retain its prior parse state and still update timing.
	stream.status = helloPending
	earlier := captureTestTime.Add(-time.Second)
	scan.observe(key, tail, earlier, 2)
	require.Equal(t, helloPending, stream.status)
	require.Equal(t, earlier, stream.at)

	// The new prefix has the same length at an earlier sequence number.
	scan.observe(key, serverPacket{peer: peer, seq: 100, payload: hello}, captureTestTime, 3)
	require.Len(t, scan.detections, 1)
	require.Equal(t, earlier, scan.detections[0].Observations[0].Context.ObservedAt)
	require.Zero(t, scan.active)
	require.Zero(t, scan.buffered)
}

func TestCaptureObservationInterval(t *testing.T) {
	scan := captureScan{scope: captureScope("192.0.2.10"), streams: make(map[captureFlow]*captureStream)}
	key := captureFlow{peer: netip.MustParseAddrPort("198.51.100.96:54000")}
	hello := testHello(0x0304, 0x1301, 29, false)
	first := captureTestTime.Add(-time.Second)
	last := captureTestTime.Add(time.Second)
	scan.observe(key, serverPacket{seq: 99, syn: true}, first.Add(-time.Second), 1)
	scan.observe(key, serverPacket{seq: 112, payload: hello[12:]}, last.In(time.FixedZone("test", 3600)), 2)
	scan.observe(key, serverPacket{seq: 112, payload: hello[12:]}, first, 3)
	scan.observe(key, serverPacket{seq: 112, payload: hello[12:]}, time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC), 4)
	scan.observe(key, serverPacket{seq: 99, payload: hello[:1]}, first.Add(-time.Second), 5)
	scan.observe(key, serverPacket{seq: 100, payload: hello[:12]}, captureTestTime, 6)
	scan.observe(key, serverPacket{seq: 112, payload: hello[12:]}, last.Add(time.Second), 7)
	require.Len(t, scan.detections, 1)
	observation := scan.detections[0].Observations[0].Context
	require.Equal(t, last, observation.ObservedUntil)
	require.Equal(t, first, observation.ObservedAt)
}

func TestCaptureReleasesCompletedSlotsAndBoundsIdentities(t *testing.T) {
	scope := captureScope("192.0.2.10")
	frame := testFrame{link: layers.LinkTypeRaw, src: scope.Listener.Addr()}
	hello := testHello(0x0304, 0x1301, 29, false)
	packets := make([][]byte, 0, maxCaptureStreams+2)
	for i := 0; i <= maxCaptureStreams; i++ {
		frame.peerPort = uint16(20000 + i)
		packets = append(packets, frame.packet(t, 100, false, false, hello))
	}
	packets = append(packets, packets[0])
	found, report := ImportCapture(t.Context(), bytes.NewReader(testCapture(t, frame.link, false, packets...)), scope)
	require.Empty(t, report.Issues)
	require.Len(t, found, maxCaptureStreams+1)

	scan := captureScan{scope: scope, streams: make(map[captureFlow]*captureStream), identities: maxCaptureIdentities - 1}
	peer := netip.MustParseAddrPort("198.51.100.96:54000")
	key := captureFlow{peer: peer}
	packet := serverPacket{peer: peer, seq: 100, payload: hello}
	scan.observe(key, packet, captureTestTime, 1)
	scan.observe(key, packet, captureTestTime, 2)
	packet.syn, packet.seq = true, 200
	scan.observe(key, packet, captureTestTime, 3)
	require.Len(t, scan.detections, 1)
	require.Equal(t, maxCaptureIdentities, scan.identities)
	require.Equal(t, []Issue{{3, InputLimit}}, scan.report.Issues)
	require.False(t, scan.report.Incomplete)
}

func TestCaptureReleasesExhaustedBuffers(t *testing.T) {
	scope := captureScope("192.0.2.10")
	peer := netip.MustParseAddrPort("198.51.100.96:54000")
	key := captureFlow{peer: peer}
	const available = 128
	scan := captureScan{scope: scope, streams: make(map[captureFlow]*captureStream), buffered: maxCaptureBuffers - available}
	partial := tlsRecord(make([]byte, 1024))
	scan.observe(key, serverPacket{peer: peer, seq: 100, payload: partial[:available]}, captureTestTime, 1)
	require.Equal(t, maxCaptureBuffers, scan.buffered)
	scan.observe(key, serverPacket{peer: peer, seq: 100 + available, payload: partial[available : available+1]}, captureTestTime, 2)
	require.Equal(t, maxCaptureBuffers-available, scan.buffered)
	require.True(t, scan.streams[key].done)
	require.Empty(t, scan.streams[key].data)
	other := captureFlow{peer: netip.MustParseAddrPort("198.51.100.96:54001")}
	hello := testHello(0x0304, 0x1301, 29, false)
	scan.observe(other, serverPacket{peer: other.peer, seq: 100, payload: hello}, captureTestTime, 3)
	require.Len(t, scan.detections, 1)
	require.Equal(t, []Issue{{2, InputLimit}}, scan.report.Issues)
	require.False(t, scan.report.Incomplete)

	fragment := make([]byte, (maxStreamBytes/4)-5)
	copy(fragment, []byte{2, 0xff, 0xff, 0xff})
	prefix := bytes.Repeat(tlsRecord(fragment), 4)
	scan = captureScan{scope: scope, streams: make(map[captureFlow]*captureStream)}
	scan.observe(key, serverPacket{peer: peer, seq: 100, payload: prefix}, captureTestTime, 1)
	require.Equal(t, []Issue{{1, InputLimit}}, scan.report.Issues)
	require.Zero(t, scan.active)
	require.Zero(t, scan.buffered)
	require.Empty(t, scan.detections)

	// A clipped segment can still hold a usable ServerHello in the accepted prefix.
	prefix = append(bytes.Clone(hello), prefix...)
	scan.observe(other, serverPacket{peer: other.peer, seq: 100, payload: prefix}, captureTestTime, 2)
	require.Len(t, scan.detections, 1)
	require.Zero(t, scan.active)
	require.Zero(t, scan.buffered)
}

func TestCaptureDistinguishesPartialAndUnrelatedEvidence(t *testing.T) {
	scope := captureScope("192.0.2.10")
	selected := testFrame{link: layers.LinkTypeEthernet, src: scope.Listener.Addr()}
	unrelated := testFrame{link: selected.link, src: netip.MustParseAddr("192.0.2.20")}
	payload := testHello(0x0304, 0x1301, 29, false)
	for _, tc := range []struct {
		name    string
		packets [][]byte
		issues  []Issue
	}{
		{"partial", [][]byte{
			selected.packet(t, 1, true, false, nil),
			selected.packet(t, 2, false, false, payload[:15]),
			selected.packet(t, 30, false, false, payload[28:]),
		}, []Issue{{0, CaptureGap}}},
		{"conflicting retransmit", [][]byte{
			selected.packet(t, 1, true, false, nil),
			selected.packet(t, 2, false, false, payload[:15]),
			selected.packet(t, 8, false, false, []byte("different")),
		}, []Issue{{3, CaptureGap}}},
		{"unrelated or plaintext", [][]byte{
			unrelated.packet(t, 100, false, false, payload),
			selected.packet(t, 1, true, false, nil),
			selected.packet(t, 2, false, true, []byte("HTTP/1.1 200 OK")),
		}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			found, report := ImportCapture(t.Context(), bytes.NewReader(testCapture(t, selected.link, false, tc.packets...)), scope)
			require.Empty(t, found)
			require.Equal(t, tc.issues, report.Issues)
			require.False(t, report.Incomplete)
		})
	}
}

func TestCaptureFiltersUnrelatedTrafficBeforeReportingGaps(t *testing.T) {
	for _, host := range []string{"192.0.2.10", "2001:db8::10"} {
		t.Run(host, func(t *testing.T) {
			scope := captureScope(host)
			frame := testFrame{link: layers.LinkTypeRaw, src: scope.Listener.Addr()}
			packet := frame.packet(t, 100, false, false, []byte("payload"))
			decoder := captureDecoder{parsers: make(map[layers.LinkType]*gopacket.DecodingLayerParser)}
			headerLength := 20
			if frame.src.Is6() {
				headerLength = 40
			}
			unrelatedPort := bytes.Clone(packet)
			binary.BigEndian.PutUint16(unrelatedPort[headerLength:], 8443)
			_, issue := decoder.serverPacket(frame.link, unrelatedPort[:headerLength+2], scope.Listener)
			require.Empty(t, issue)
			_, issue = decoder.serverPacket(frame.link, packet[:headerLength+2], scope.Listener)
			require.Equal(t, CaptureGap, issue)
			_, issue = decoder.serverPacket(frame.link, packet[:headerLength+1], scope.Listener)
			require.Equal(t, CaptureGap, issue)

			fragment := func(data []byte, protocol layers.IPProtocol, later bool) []byte {
				data = bytes.Clone(data)
				var offset uint16
				if later {
					offset = 1
				}
				if frame.src.Is4() {
					data[9] = byte(protocol)
					binary.BigEndian.PutUint16(data[6:8], 0x2000|offset)
					return data
				}
				data[6] = byte(layers.IPProtocolIPv6Fragment)
				length := binary.BigEndian.Uint16(data[4:6])
				binary.BigEndian.PutUint16(data[4:6], length+8)
				fragmentHeader := []byte{byte(protocol), 0, 0, 0, 0, 0, 0, 1}
				binary.BigEndian.PutUint16(fragmentHeader[2:4], offset<<3|1)
				return bytes.Join([][]byte{data[:40], fragmentHeader, data[40:]}, nil)
			}
			_, issue = decoder.serverPacket(frame.link, fragment(packet, layers.IPProtocolUDP, true), scope.Listener)
			require.Empty(t, issue)
			_, issue = decoder.serverPacket(frame.link, fragment(unrelatedPort, layers.IPProtocolTCP, false), scope.Listener)
			require.Empty(t, issue)
			_, issue = decoder.serverPacket(frame.link, fragment(unrelatedPort, layers.IPProtocolTCP, true), scope.Listener)
			require.Equal(t, CaptureGap, issue)
			_, issue = decoder.serverPacket(frame.link, fragment(packet, layers.IPProtocolTCP, false), scope.Listener)
			require.Equal(t, CaptureGap, issue)
		})
	}
}

func TestCaptureIPv6AtomicFragment(t *testing.T) {
	scope := captureScope("2001:db8::10")
	frame := testFrame{link: layers.LinkTypeRaw, src: scope.Listener.Addr()}
	packet := frame.packet(t, 100, false, false, testHello(0x0304, 0x1301, 29, false))
	ip := bytes.Clone(packet[:40])
	ip[6] = byte(layers.IPProtocolIPv6Fragment)
	binary.BigEndian.PutUint16(ip[4:6], binary.BigEndian.Uint16(ip[4:6])+8)
	fragment := []byte{byte(layers.IPProtocolTCP), 0, 0, 0, 0, 0, 0, 1}
	input := bytes.Join([][]byte{ip, fragment, packet[40:]}, nil)
	found, report := ImportCapture(t.Context(), bytes.NewReader(testCapture(t, frame.link, true, input)), scope)
	require.Empty(t, report.Issues)
	require.Len(t, found, 1)
	require.Equal(t, "x25519", details(t, found[0].Components[0]).Group)

	input[43] = 1 // More fragments follow.
	found, report = ImportCapture(t.Context(), bytes.NewReader(testCapture(t, frame.link, true, input)), scope)
	require.Empty(t, found)
	require.Equal(t, []Issue{{1, CaptureGap}}, report.Issues)
}

func TestCaptureInputAndFramingLimits(t *testing.T) {
	scope := captureScope("192.0.2.10")
	frame := testFrame{link: layers.LinkTypeEthernet, src: scope.Listener.Addr()}
	packet := frame.packet(t, 100, false, false, testHello(0x0304, 0x1301, 29, false))
	valid := testCapture(t, frame.link, true, packet, packet)
	truncated := valid[:len(valid)-5]
	classic := testCapture(t, frame.link, false, packet, packet)
	classicNoBody := classic[:len(classic)-len(packet)]
	invalidTrailer := bytes.Clone(valid)
	invalidTrailer[len(invalidTrailer)-1] ^= 0x01
	oversizedBlock := bytes.Clone(valid)
	binary.LittleEndian.PutUint32(oversizedBlock[4:8], maxCaptureBlock+4)
	for _, tc := range []struct {
		name  string
		body  []byte
		count int
		issue Issue
	}{
		{"bad magic", []byte("BAD! CANARY RAW DATA"), 0, Issue{0, InvalidCapture}},
		{"partial header", valid[:8], 0, Issue{0, CaptureGap}},
		{"partial packet", truncated, 1, Issue{2, CaptureGap}},
		{"classic packet without body", classicNoBody, 1, Issue{2, CaptureGap}},
		{"bad trailer", invalidTrailer, 1, Issue{2, InvalidCapture}},
		{"oversized block", oversizedBlock, 0, Issue{0, InputLimit}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			detections, report := ImportCapture(t.Context(), bytes.NewReader(tc.body), scope)
			require.Len(t, detections, tc.count)
			require.True(t, report.Incomplete)
			require.Equal(t, []Issue{tc.issue}, report.Issues)
		})
	}

	badScope := ImportScope{Side: model.ConnectionServerFacing}
	_, report := ImportCapture(t.Context(), bytes.NewReader(valid), badScope)
	require.Equal(t, []Issue{{0, InvalidCaptureScope}}, report.Issues)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, report = ImportCapture(ctx, bytes.NewReader(valid), scope)
	require.Equal(t, []Issue{{0, CaptureCancelled}}, report.Issues)

	size := captureInput(t.Context(), bytes.NewReader([]byte("abcd")), 3)
	data, err := io.ReadAll(size)
	require.Equal(t, "abc", string(data))
	require.ErrorIs(t, err, errCaptureLimit)

	stream := captureStream{base: 10, syn: true}
	require.Equal(t, InputLimit, stream.insert(10, []byte{1, 2}, captureTestTime, 1))
	require.Empty(t, stream.data)
}

func TestCaptureInputPreservesTerminalReadErrors(t *testing.T) {
	const data = "abcd"
	readFailure := errors.New("CANARY-capture-read")
	for _, test := range []struct {
		name     string
		terminal error
		cancel   bool
		want     error
	}{
		{"read failure", readFailure, false, errCaptureRead},
		{"unexpected EOF", io.ErrUnexpectedEOF, false, io.ErrUnexpectedEOF},
		{"clean EOF", io.EOF, false, io.EOF},
		{"cancellation takes precedence", readFailure, true, context.Canceled},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)
			reader := terminalCaptureReader{bytes.NewReader([]byte(data)), test.terminal}
			input := captureInput(ctx, reader, int64(len(data)))
			var buf [len(data)]byte
			n, err := io.ReadFull(input, buf[:])
			require.NoError(t, err)
			require.Equal(t, len(data), n)
			require.Equal(t, data, string(buf[:]))
			n, err = input.Read(nil)
			require.NoError(t, err)
			require.Zero(t, n)
			if test.cancel {
				cancel()
			}
			n, err = input.Read(buf[:1])
			require.ErrorIs(t, err, test.want)
			require.Zero(t, n)
		})
	}
}

func TestImportCaptureReportsReadErrorAfterCompletePacket(t *testing.T) {
	scope := captureScope("192.0.2.10")
	frame := testFrame{link: layers.LinkTypeEthernet, src: scope.Listener.Addr()}
	payload := append(testHello(0x0304, 0x1301, 29, false), make([]byte, 8<<10)...)
	packet := frame.packet(t, 100, false, false, payload)
	for _, ng := range []bool{false, true} {
		data := testCapture(t, frame.link, ng, packet)
		reader := terminalCaptureReader{bytes.NewReader(data), errors.New("CANARY-capture-read")}
		found, report := ImportCapture(t.Context(), reader, scope)
		require.Len(t, found, 1)
		require.Equal(t, "TLS_AES_128_GCM_SHA256", details(t, found[0].Components[0]).Cipher)
		require.True(t, report.Incomplete)
		require.Nil(t, report.Connections)
		require.Equal(t, []Issue{{2, ReadFailure}}, report.Issues)
	}
}

type terminalCaptureReader struct {
	*bytes.Reader
	terminal error
}

func (r terminalCaptureReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if n > 0 && r.Len() == 0 {
		return n, r.terminal
	}
	return n, err
}

func TestCapturePcapngMetadataLimits(t *testing.T) {
	scope := captureScope("192.0.2.10")
	frame := testFrame{link: layers.LinkTypeRaw, src: scope.Listener.Addr()}
	header := testCapture(t, frame.link, true)
	sectionLength := binary.LittleEndian.Uint32(header[4:8])
	interfaceBlock := header[sectionLength:]
	packet := frame.packet(t, 100, false, false, testHello(0x0304, 0x1301, 29, false))
	input := testCapture(t, frame.link, true, packet)
	for _, test := range []struct {
		name  string
		block []byte
		limit int
	}{
		{"interfaces", interfaceBlock, maxCaptureInterfaces},
		{"sections", header, maxCaptureSections},
	} {
		t.Run(test.name, func(t *testing.T) {
			atLimit := append(bytes.Clone(input), bytes.Repeat(test.block, test.limit-1)...)
			found, report := ImportCapture(t.Context(), bytes.NewReader(atLimit), scope)
			require.Len(t, found, 1)
			require.Empty(t, report.Issues)
			aboveLimit := append(atLimit, test.block...)
			found, report = ImportCapture(t.Context(), bytes.NewReader(aboveLimit), scope)
			require.Len(t, found, 1)
			require.True(t, report.Incomplete)
			require.Equal(t, []Issue{{2, InputLimit}}, report.Issues)
		})
	}
}

func TestCaptureBigEndianPcapngAndUnsupportedLink(t *testing.T) {
	scope := captureScope("192.0.2.10")
	frame := testFrame{link: layers.LinkTypeEthernet, src: scope.Listener.Addr()}
	packet := frame.packet(t, 1, false, false, testHello(0x0304, 0x1301, 29, false))
	// A big-endian section, interface and simple packet. The simple packet
	// has no timestamp; the separate section verifies the byte order resets.
	buffer := bytes.NewBuffer(testCapture(t, frame.link, true))
	block := func(kind uint32, body []byte) {
		size := uint32(len(body) + 12)
		for _, value := range []uint32{kind, size} {
			require.NoError(t, binary.Write(buffer, binary.BigEndian, value))
		}
		buffer.Write(body)
		require.NoError(t, binary.Write(buffer, binary.BigEndian, size))
	}
	block(0x0a0d0d0a, []byte{0x1a, 0x2b, 0x3c, 0x4d, 0, 1, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	block(1, []byte{0, 1, 0, 0, 0, 4, 0, 0})
	body := binary.BigEndian.AppendUint32(nil, uint32(len(packet)))
	body = append(body, packet...)
	body = append(body, make([]byte, (4-len(body)%4)%4)...)
	block(3, body)
	found, report := ImportCapture(t.Context(), buffer, scope)
	require.Len(t, found, 1)
	require.Empty(t, report.Issues)
	require.True(t, found[0].Observations[0].Context.ObservedAt.IsZero())

	found, report = ImportCapture(t.Context(),
		bytes.NewReader(testCapture(t, layers.LinkTypeIEEE802_11, false, packet)), scope)
	require.Empty(t, found)
	require.Equal(t, []Issue{{1, UnsupportedCapture}}, report.Issues)
}

func TestServerHelloUnknownAndMalformedSelections(t *testing.T) {
	for _, tc := range []struct {
		name   string
		input  []byte
		status helloStatus
	}{
		{"retry without final", testHello(0x0304, 0x1301, 29, true), helloPending},
		{"unknown selection", testHello(0x0304, 0xffff, 0xffff, false), helloFound},
		{"TLS malformed header", []byte{22, 3, 3, 0, 0}, helloInvalid},
		{"TLS malformed hello", tlsRecord([]byte{2, 0, 0, 1, 0}), helloInvalid},
		{"wrong handshake", tlsRecord([]byte{1, 0, 0, 1, 0}), helloNonTLS},
		{"random data", []byte("HTTP/1.1"), helloNonTLS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			selected, status := serverNegotiation(tc.input)
			require.Equal(t, tc.status, status)
			if status == helloFound {
				require.Equal(t, negotiation{Outcome: "unknown", TLSVersion: "1.3"}, selected)
			}
		})
	}
}

func TestServerHelloTLS13RequiresSelectedVersionAndLegacyTLS12(t *testing.T) {
	validTLS13 := testHello(0x0304, 0x1301, 29, false)
	legacyOnly := testHello(0x0303, 0x1301, 0, false)
	wrongLegacy := bytes.Clone(validTLS13)
	binary.BigEndian.PutUint16(legacyOnly[tlsRecordHeaderSize+4:], 0x0304)
	binary.BigEndian.PutUint16(wrongLegacy[tlsRecordHeaderSize+4:], 0x0302)
	for _, test := range []struct {
		name    string
		input   []byte
		version string
		status  helloStatus
	}{
		{"TLS 1.2", testHello(0x0303, 0xc02f, 0, false), "1.2", helloFound},
		{"TLS 1.3", validTLS13, "1.3", helloFound},
		{"TLS 1.3 in legacy version only", legacyOnly, "", helloInvalid},
		{"TLS 1.3 selected with an incompatible legacy version", wrongLegacy, "", helloInvalid},
		{"unrecognized version with a known cipher", testHello(0x7f1c, 0x1301, 0, false), "", helloFound},
	} {
		t.Run(test.name, func(t *testing.T) {
			fields, status := serverNegotiation(test.input)
			require.Equal(t, test.status, status)
			require.Equal(t, test.version, fields.TLSVersion)
		})
	}
}

func TestServerHelloCompatibilityCCS(t *testing.T) {
	hello := testHello(0x0304, 0x1301, 29, false)
	ccs := []byte{20, 3, 3, 0, 1, 1}
	for _, test := range []struct {
		name   string
		input  []byte
		status helloStatus
	}{
		{"before ServerHello", bytes.Join([][]byte{ccs, hello}, nil), helloFound},
		{"after retry", bytes.Join([][]byte{testHello(0x0304, 0x1301, 29, true), ccs, hello}, nil), helloFound},
		{"CCS alone", ccs, helloPending},
		{"invalid value", bytes.Join([][]byte{{20, 3, 3, 0, 1, 2}, hello}, nil), helloInvalid},
		{"interleaved handshake", bytes.Join([][]byte{tlsRecord(hello[5:15]), ccs, tlsRecord(hello[15:])}, nil), helloInvalid},
	} {
		t.Run(test.name, func(t *testing.T) {
			selected, status := serverNegotiation(test.input)
			require.Equal(t, test.status, status)
			if status == helloFound {
				require.Equal(t, negotiation{Outcome: "unknown", TLSVersion: "1.3", Cipher: "TLS_AES_128_GCM_SHA256", Group: "x25519"}, selected)
			} else {
				require.Empty(t, selected)
			}
		})
	}
}

func captureScope(host string) ImportScope {
	return ImportScope{
		Source: "capture-test", Scope: "capture-01", Side: model.ConnectionServerFacing,
		Listener: netip.AddrPortFrom(netip.MustParseAddr(host), 443),
	}
}

type testFrame struct {
	link     layers.LinkType
	src      netip.Addr
	vlan     bool
	peerPort uint16
	reverse  bool
}

func (f testFrame) packet(t *testing.T, seq uint32, syn, fin bool, payload []byte) []byte {
	t.Helper()
	var network gopacket.NetworkLayer
	ethType := layers.EthernetTypeIPv4
	tcp := layers.TCP{SrcPort: 443, DstPort: 54000, Seq: seq, ACK: true, SYN: syn, FIN: fin}
	if f.peerPort != 0 {
		tcp.DstPort = layers.TCPPort(f.peerPort)
	}
	src, dst := net.IP(f.src.AsSlice()), net.IP{198, 51, 100, 96}
	if f.src.Is6() {
		dst = net.ParseIP("2001:db8::96")
	}
	if f.reverse {
		src, dst = dst, src
		tcp.SrcPort, tcp.DstPort = tcp.DstPort, tcp.SrcPort
	}
	if f.src.Is4() {
		network = &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: src, DstIP: dst}
	} else {
		ethType = layers.EthernetTypeIPv6
		network = &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolTCP, SrcIP: src, DstIP: dst}
	}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(network))
	serial := []gopacket.SerializableLayer{network.(gopacket.SerializableLayer), &tcp, gopacket.Payload(payload)}
	buf := gopacket.NewSerializeBuffer()
	switch f.link {
	case layers.LinkTypeEthernet:
		eth := &layers.Ethernet{EthernetType: ethType,
			SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}}
		if f.vlan {
			eth.EthernetType = layers.EthernetTypeDot1Q
			serial = append([]gopacket.SerializableLayer{&layers.Dot1Q{VLANIdentifier: 1, Type: ethType}}, serial...)
		}
		serial = append([]gopacket.SerializableLayer{eth}, serial...)
	case layers.LinkTypeNull:
		serial = append([]gopacket.SerializableLayer{&layers.Loopback{Family: layers.ProtocolFamilyIPv4}}, serial...)
	}
	require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, serial...))
	switch f.link {
	case layers.LinkTypeLinuxSLL:
		header := make([]byte, 16)
		binary.BigEndian.PutUint16(header[14:], uint16(ethType))
		return append(header, buf.Bytes()...)
	case layers.LinkTypeLinuxSLL2:
		header := make([]byte, 20)
		binary.BigEndian.PutUint16(header, uint16(ethType))
		return append(header, buf.Bytes()...)
	default:
		return buf.Bytes()
	}
}

func testCapture(t *testing.T, link layers.LinkType, ng bool, packets ...[]byte) []byte {
	t.Helper()
	return testCaptureAtInterval(t, link, ng, 0, packets...)
}

func testCaptureAtInterval(t *testing.T, link layers.LinkType, ng bool, interval time.Duration, packets ...[]byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	var writer interface {
		WritePacket(gopacket.CaptureInfo, []byte) error
	}
	if ng {
		w, err := pcapgo.NewNgWriter(&buffer, link)
		require.NoError(t, err)
		writer = w
	} else {
		w := pcapgo.NewWriterNanos(&buffer)
		require.NoError(t, w.WriteFileHeader(maxCaptureBlock, link))
		writer = w
	}
	for i, packet := range packets {
		at := captureTestTime.Add(time.Duration(i) * interval)
		info := gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(packet), Length: len(packet)}
		require.NoError(t, writer.WritePacket(info, packet))
	}
	if w, ok := writer.(*pcapgo.NgWriter); ok {
		require.NoError(t, w.Flush())
	}
	return buffer.Bytes()
}

func testHello(version, cipher, group uint16, retry bool, extraExtensions ...byte) []byte {
	legacy := version
	if version == 0x0304 {
		legacy = 0x0303
	}
	body := binary.BigEndian.AppendUint16(nil, legacy)
	random := make([]byte, 32)
	if retry {
		copy(random, helloRetryRandom)
	}
	body = append(body, random...)
	body = append(body, 0)
	body = binary.BigEndian.AppendUint16(body, cipher)
	body = append(body, 0)
	if version == 0x0304 {
		ext := []byte{0, 43, 0, 2, 3, 4}
		if group != 0 {
			parameters := binary.BigEndian.AppendUint16(nil, group)
			if !retry {
				keyLen := 32
				if group == 4588 {
					keyLen = 1120
				}
				parameters = binary.BigEndian.AppendUint16(parameters, uint16(keyLen))
				parameters = append(parameters, make([]byte, keyLen)...)
			}
			ext = binary.BigEndian.AppendUint16(ext, 51)
			ext = binary.BigEndian.AppendUint16(ext, uint16(len(parameters)))
			ext = append(ext, parameters...)
		}
		ext = append(ext, extraExtensions...)
		body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
		body = append(body, ext...)
	}
	return tlsRecord(append([]byte{2, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...))
}

func tlsRecord(data []byte) []byte {
	return append(binary.BigEndian.AppendUint16([]byte{22, 3, 3}, uint16(len(data))), data...)
}
