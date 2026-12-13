package tlsrecords

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

const (
	maxStreamBytes  = 64 << 10
	maxStreamRanges = 64
	maxVLANTags     = 4
)

type captureVLANStack struct {
	ids   [maxVLANTags]uint16
	depth uint8
}

type captureVLANDecoder struct {
	layers.Dot1Q
	stack captureVLANStack
}

func (d *captureVLANDecoder) DecodeFromBytes(data []byte, feedback gopacket.DecodeFeedback) error {
	if d.stack.depth == maxVLANTags {
		return errCaptureLimit
	}
	if err := d.Dot1Q.DecodeFromBytes(data, feedback); err != nil {
		return err
	}
	d.stack.ids[d.stack.depth] = d.VLANIdentifier
	d.stack.depth++
	return nil
}

type captureDecoder struct {
	parsers   map[layers.LinkType]*gopacket.DecodingLayerParser
	decoded   []gopacket.LayerType
	vlan      captureVLANDecoder
	ip4       layers.IPv4
	ip6       layers.IPv6
	extension layers.IPv6ExtensionSkipper
	fragment  layers.IPv6Fragment
	tcp       layers.TCP
}

func (d *captureDecoder) parser(link layers.LinkType, data []byte) *gopacket.DecodingLayerParser {
	if parser := d.parsers[link]; parser != nil {
		return parser
	}
	var start gopacket.LayerType
	switch link {
	case layers.LinkTypeEthernet:
		start = layers.LayerTypeEthernet
	case layers.LinkTypeLinuxSLL:
		start = layers.LayerTypeLinuxSLL
	case layers.LinkTypeLinuxSLL2:
		start = layers.LayerTypeLinuxSLL2
	case layers.LinkTypeNull, layers.LinkTypeLoop:
		start = layers.LayerTypeLoopback
	case layers.LinkTypeRaw, 12, 14:
		if len(data) == 0 {
			return nil
		}
		switch data[0] >> 4 {
		case 4:
			return d.parser(layers.LinkTypeIPv4, data)
		case 6:
			return d.parser(layers.LinkTypeIPv6, data)
		default:
			return nil
		}
	case layers.LinkTypeIPv4:
		start = layers.LayerTypeIPv4
	case layers.LinkTypeIPv6:
		start = layers.LayerTypeIPv6
	default:
		return nil
	}
	parser := gopacket.NewDecodingLayerParser(start, &layers.Ethernet{}, &d.vlan,
		&layers.LinuxSLL{}, &layers.LinuxSLL2{}, &layers.Loopback{}, &d.ip4, &d.ip6,
		&d.extension, &d.fragment, &d.tcp)
	parser.IgnoreUnsupported = true
	d.parsers[link] = parser
	return parser
}

type serverPacket struct {
	peer    netip.AddrPort
	vlan    captureVLANStack
	seq     uint32
	syn     bool
	closed  bool
	payload []byte
}

func (d *captureDecoder) serverPacket(link layers.LinkType, data []byte, listener netip.AddrPort) (serverPacket, IssueCode) {
	parser := d.parser(link, data)
	if parser == nil {
		return serverPacket{}, UnsupportedCapture
	}
	d.vlan.stack = captureVLANStack{}
	err := parser.DecodeLayers(data, &d.decoded)
	if errors.Is(err, errCaptureLimit) {
		return serverPacket{}, InputLimit
	}
	network := d.networkFields()
	if network.src.Unmap() != listener.Addr() {
		return serverPacket{}, ""
	}
	if network.protocol != layers.IPProtocolTCP {
		if !network.ipv6 || !layers.LayerClassIPv6Extension.Contains(network.protocol.LayerType()) {
			return serverPacket{}, ""
		}
	} else if len(network.transport) >= 2 && binary.BigEndian.Uint16(network.transport[:2]) != listener.Port() {
		return serverPacket{}, ""
	}
	if network.headers != 1 || network.fragment || err != nil {
		return serverPacket{}, CaptureGap
	}
	if !slices.Contains(d.decoded, layers.LayerTypeTCP) {
		return serverPacket{}, CaptureGap
	}
	packet := serverPacket{
		peer: netip.AddrPortFrom(network.dst.Unmap(), uint16(d.tcp.DstPort)),
		vlan: d.vlan.stack,
		seq:  d.tcp.Seq, syn: d.tcp.SYN, closed: d.tcp.FIN || d.tcp.RST,
		payload: d.tcp.Payload,
	}
	if parser.Truncated {
		packet.closed = false
		return packet, CaptureGap
	}
	return packet, ""
}

type captureNetwork struct {
	src, dst       netip.Addr
	headers        int
	ipv6, fragment bool
	protocol       layers.IPProtocol
	transport      []byte
}

func (d *captureDecoder) networkFields() captureNetwork {
	var network captureNetwork
	for _, layer := range d.decoded {
		switch layer {
		case layers.LayerTypeIPv4:
			network.src, _ = netip.AddrFromSlice(d.ip4.SrcIP)
			network.dst, _ = netip.AddrFromSlice(d.ip4.DstIP)
			network.headers++
			network.ipv6 = false
			network.fragment = d.ip4.FragOffset != 0 || d.ip4.Flags&layers.IPv4MoreFragments != 0
			network.protocol, network.transport = d.ip4.Protocol, d.ip4.Payload
			if d.ip4.FragOffset != 0 {
				network.transport = nil
			}
		case layers.LayerTypeIPv6:
			network.src, _ = netip.AddrFromSlice(d.ip6.SrcIP)
			network.dst, _ = netip.AddrFromSlice(d.ip6.DstIP)
			network.headers++
			network.ipv6, network.fragment = true, false
			network.protocol, network.transport = d.ip6.NextHeader, d.ip6.Payload
			if d.ip6.HopByHop != nil {
				network.protocol = d.ip6.HopByHop.NextHeader
			}
		case layers.LayerTypeIPv6HopByHop, layers.LayerTypeIPv6Routing, layers.LayerTypeIPv6Destination:
			network.protocol, network.transport = d.extension.NextHeader, d.extension.Payload
		case layers.LayerTypeIPv6Fragment:
			network.fragment = network.fragment || d.fragment.FragmentOffset != 0 || d.fragment.MoreFragments
			network.protocol, network.transport = d.fragment.NextHeader, d.fragment.Payload
			if d.fragment.FragmentOffset != 0 {
				network.transport = nil
			}
		}
	}
	return network
}

// captureStream retains only a bounded server prefix until a final
// ServerHello is decoded. Ranges prevent filling capture gaps with zero bytes.
type captureStream struct {
	base   uint32
	end    uint32
	id     int
	syn    bool
	ending bool
	done   bool
	at     time.Time
	lastAt time.Time
	status helloStatus
	data   []byte
	ranges []captureRange
}

func (s *captureStream) pending() bool {
	return !s.done && s.status == helloPending && (len(s.ranges) != 0 || (s.syn && s.ending && int32(s.end-s.base) > 0))
}

type captureRange struct {
	start, end int
}

func (s *captureStream) insert(seq uint32, payload []byte, timestamp time.Time, budget int) IssueCode {
	offset := int(int32(seq - s.base))
	if offset < 0 && s.syn {
		skip := min(len(payload), -offset)
		offset += skip
		payload = payload[skip:]
	}
	if len(payload) == 0 {
		return ""
	}
	if offset < -maxStreamBytes || offset >= maxStreamBytes {
		return InputLimit
	}
	shift := max(0, -offset)
	offset += shift
	end := offset + min(len(payload), maxStreamBytes-offset)
	if len(s.data)+shift > maxStreamBytes {
		return InputLimit
	}
	needed := max(len(s.data)+shift, end)
	if !s.reserve(needed, budget) {
		return InputLimit
	}
	if shift > 0 {
		s.shiftBase(seq, shift)
	}
	if !s.include(offset, payload[:end-offset]) {
		return CaptureGap
	}
	s.recordTimestamp(timestamp)
	if end-offset != len(payload) {
		return InputLimit
	}
	return ""
}

func (s *captureStream) recordTimestamp(timestamp time.Time) {
	timestamp = timestamp.UTC()
	if timestamp.IsZero() || timestamp.Year() < 0 || timestamp.Year() > 9999 {
		return
	}
	if s.at.IsZero() || timestamp.Before(s.at) {
		s.at = timestamp
	}
	if s.lastAt.IsZero() || timestamp.After(s.lastAt) {
		s.lastAt = timestamp
	}
}

func (s *captureStream) reserve(needed, budget int) bool {
	if needed > cap(s.data) {
		capacity := min(maxStreamBytes, max(needed, 2*cap(s.data)))
		if capacity-cap(s.data) > budget {
			return false
		}
		data := make([]byte, needed, capacity)
		copy(data, s.data)
		s.data = data
	} else {
		s.data = s.data[:needed]
	}
	return true
}

func (s *captureStream) shiftBase(seq uint32, shift int) {
	copy(s.data[shift:], s.data[:len(s.data)-shift])
	s.base = seq
	for i := range s.ranges {
		s.ranges[i].start += shift
		s.ranges[i].end += shift
	}
}

func (s *captureStream) include(offset int, payload []byte) bool {
	end := offset + len(payload)
	merged := captureRange{offset, end}
	first := 0
	for first < len(s.ranges) && s.ranges[first].end < offset {
		first++
	}
	last := first
	for last < len(s.ranges) && s.ranges[last].start <= end {
		existing := s.ranges[last]
		left, right := max(offset, existing.start), min(end, existing.end)
		if left < right && !bytes.Equal(s.data[left:right], payload[left-offset:right-offset]) {
			return false
		}
		merged.start = min(merged.start, existing.start)
		merged.end = max(merged.end, existing.end)
		last++
	}
	if first == last && len(s.ranges) == maxStreamRanges {
		return false
	}
	copy(s.data[offset:end], payload)
	s.ranges = slices.Replace(s.ranges, first, last, merged)
	return true
}

func (s *captureStream) contiguous() []byte {
	if len(s.ranges) == 0 || s.ranges[0].start != 0 {
		return nil
	}
	return s.data[:s.ranges[0].end]
}
