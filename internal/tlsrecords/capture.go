package tlsrecords

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"strconv"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

const (
	maxCaptureBytes      = 64 << 20
	maxCapturePackets    = 250000
	maxCaptureStreams    = 4096
	maxCaptureIdentities = 32768
	maxCaptureBuffers    = 16 << 20
)

// ImportScope supplies publication-safe evidence attribution and the one
// listener from which to accept traffic.
type ImportScope struct {
	Source   model.SourceID
	Scope    model.SourceID
	Side     model.ConnectionSide
	Listener netip.AddrPort
}

func (s ImportScope) valid() bool {
	return s.Source.Valid() && s.Scope.Valid() &&
		(s.Side == model.ConnectionClientFacing || s.Side == model.ConnectionServerFacing) &&
		s.Listener.IsValid() && s.Listener.Port() != 0 && s.Listener.Addr().Zone() == ""
}

func (s ImportScope) key(id model.SourceID) connectionKey {
	return connectionKey{
		Source: s.Source, Scope: s.Scope, Side: s.Side,
		Listener: listenerScheme + s.Listener.String(), ID: id,
	}
}

// ImportCapture reads saved pcap/pcapng data and reports only observed
// plaintext server negotiations for the selected listener.
func ImportCapture(ctx context.Context, reader io.Reader, scope ImportScope) ([]model.Detection, Report) {
	scan := captureScan{
		scope: scope, report: Report{Capture: true},
		decoder: captureDecoder{parsers: make(map[layers.LinkType]*gopacket.DecodingLayerParser)},
		streams: make(map[captureFlow]*captureStream),
	}
	if !scope.valid() {
		scan.report.Incomplete = true
		scan.issue(0, InvalidCaptureScope)
		return nil, scan.report
	}
	scan.scope.Listener = netip.AddrPortFrom(scope.Listener.Addr().Unmap(), scope.Listener.Port())
	r := captureInput(ctx, reader, maxCaptureBytes)
	file, err := openCapture(r)
	if err != nil {
		scan.stop(0, err)
		return nil, scan.report
	}
	scan.read(ctx, file)
	return scan.detections, scan.report
}

type captureFlow struct {
	peer    netip.AddrPort
	section uint32
	iface   int
	vlan    captureVLANStack
}

type captureStart struct {
	flow captureFlow
	seq  uint32
}

type captureScan struct {
	scope      ImportScope
	report     Report
	decoder    captureDecoder
	streams    map[captureFlow]*captureStream
	retired    map[captureStart]struct{}
	detections []model.Detection
	buffered   int
	active     int
	identities int
}

func (c *captureScan) read(ctx context.Context, file *captureFile) {
	for ordinal := 1; ; ordinal++ {
		if err := ctx.Err(); err != nil {
			c.stop(ordinal, err)
			break
		}
		data, info, link, err := file.next()
		if err == io.EOF {
			break
		}
		if err != nil {
			c.stop(ordinal, err)
			break
		}
		if ordinal > maxCapturePackets {
			c.stop(ordinal, errCaptureLimit)
			break
		}
		packet, issue := c.decoder.serverPacket(link, data, c.scope.Listener)
		if issue != "" {
			c.issue(ordinal, issue)
		}
		if packet.peer.IsValid() {
			key := captureFlow{peer: packet.peer, section: file.section, iface: info.InterfaceIndex, vlan: packet.vlan}
			c.observe(key, packet, info.Timestamp, ordinal)
		}
	}
	for _, stream := range c.streams {
		if stream.pending() {
			c.issue(0, CaptureGap)
			break
		}
	}
}

func (c *captureScan) observe(key captureFlow, packet serverPacket, timestamp time.Time, ordinal int) {
	seq := packet.seq
	if packet.syn {
		seq++
	}
	stream := c.streamForPacket(key, packet, seq, ordinal)
	if stream == nil || stream.done {
		return
	}
	if len(packet.payload) > 0 {
		c.inspect(stream, packet, seq, timestamp, ordinal)
	}
	if packet.closed && !stream.ending {
		stream.end, stream.ending = seq+uint32(len(packet.payload)), true
	}
	end := int32(stream.end - stream.base)
	if !stream.done && stream.syn && stream.ending && end >= 0 && end <= int32(len(stream.contiguous())) {
		c.closeStream(stream, ordinal)
	}
}

func (c *captureScan) streamForPacket(key captureFlow, packet serverPacket, seq uint32, ordinal int) *captureStream {
	stream := c.streams[key]
	if c.isRetiredPacket(key, packet, seq, stream) {
		return nil
	}
	if stream == nil {
		return c.startStream(key, nil, packet, seq, ordinal)
	}
	if !packet.syn {
		return stream
	}
	if stream.base == seq {
		stream.syn = true
		return stream
	}
	if c.anchorStream(stream, seq, ordinal) {
		return stream
	}
	return c.startStream(key, stream, packet, seq, ordinal)
}

func (c *captureScan) isRetiredPacket(key captureFlow, packet serverPacket, seq uint32, current *captureStream) bool {
	_, retired := c.retired[captureStart{key, seq}]
	// An exact retired payload start outside the current anchored prefix cannot
	// contribute to that prefix. Other segments still go through normal reassembly.
	return retired && (packet.syn || (current != nil && current.syn && int32(seq-current.base) >= maxStreamBytes))
}

func (c *captureScan) anchorStream(stream *captureStream, seq uint32, ordinal int) bool {
	shift := int(int32(stream.base - seq))
	if stream.syn || stream.done || shift < 0 || shift > maxStreamBytes-len(stream.data) {
		return false
	}
	allocated := cap(stream.data)
	if !stream.reserve(len(stream.data)+shift, maxCaptureBuffers-c.buffered) {
		c.issue(ordinal, InputLimit)
		return false
	}
	stream.shiftBase(seq, shift)
	stream.syn, stream.status = true, helloPending
	c.buffered += cap(stream.data) - allocated
	return true
}

func (c *captureScan) startStream(key captureFlow, previous *captureStream, packet serverPacket, seq uint32, ordinal int) *captureStream {
	if len(packet.payload) == 0 && !packet.syn {
		return nil
	}
	if previous != nil {
		if previous.syn || previous.status == helloFound {
			c.rememberStart(key, previous.base)
		}
		c.closeStream(previous, ordinal)
	}
	if c.active == maxCaptureStreams || c.identities == maxCaptureIdentities {
		c.issue(ordinal, InputLimit)
		return nil
	}
	stream := &captureStream{base: seq, id: ordinal, syn: packet.syn}
	c.streams[key] = stream
	c.active++
	c.identities++
	return stream
}

func (c *captureScan) rememberStart(key captureFlow, seq uint32) {
	// Each tracked stream contributes at most one start on replacement.
	if c.retired == nil {
		c.retired = make(map[captureStart]struct{})
	}
	c.retired[captureStart{key, seq}] = struct{}{}
}

func (c *captureScan) inspect(stream *captureStream, packet serverPacket, seq uint32, timestamp time.Time, ordinal int) {
	base, length := stream.base, len(stream.contiguous())
	old := cap(stream.data)
	issue := stream.insert(seq, packet.payload, maxCaptureBuffers-c.buffered)
	c.buffered += cap(stream.data) - old
	if issue != "" {
		c.issue(ordinal, issue)
		if issue == CaptureGap {
			c.finish(stream)
			return
		}
	}
	if !timestamp.IsZero() && (stream.at.IsZero() || timestamp.Before(stream.at)) {
		stream.at = timestamp.UTC()
	}
	prefix := stream.contiguous()
	if stream.base != base || len(prefix) != length {
		c.parsePrefix(stream, prefix, ordinal)
	}
	if !stream.done && (issue == InputLimit || len(prefix) == maxStreamBytes) {
		c.issue(ordinal, InputLimit)
		c.finish(stream)
	}
}

func (c *captureScan) parsePrefix(stream *captureStream, prefix []byte, ordinal int) {
	fields, status := serverNegotiation(prefix)
	stream.status = status
	switch status {
	case helloFound:
		at := stream.at
		if at.Year() < 0 || at.Year() > 9999 {
			at = time.Time{}
		}
		id := model.SourceID("capture-" + strconv.Itoa(stream.id))
		detection := claim{Negotiation: fields, ObservedAt: at}.detection(c.scope.key(id), 0)
		detection.Observations[0].Context.Method = "offline-packet-capture"
		c.detections = append(c.detections, detection)
		c.finish(stream)
	case helloInvalid:
		c.issue(ordinal, InvalidCapture)
		c.finish(stream)
	case helloNonTLS:
		if stream.syn {
			c.finish(stream)
		}
	}
}

func (c *captureScan) closeStream(stream *captureStream, ordinal int) {
	if stream.pending() {
		c.issue(ordinal, CaptureGap)
	}
	c.finish(stream)
}

func (c *captureScan) finish(stream *captureStream) {
	if stream.done {
		return
	}
	c.buffered -= cap(stream.data)
	c.active--
	stream.done = true
	stream.data, stream.ranges = nil, nil
}

func (c *captureScan) stop(ordinal int, err error) {
	c.report.Incomplete = true
	switch {
	case errors.Is(err, errCaptureLimit):
		c.issue(ordinal, InputLimit)
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		c.issue(ordinal, CaptureCancelled)
	case errors.Is(err, errCaptureRead):
		c.issue(ordinal, ReadFailure)
	case errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF):
		c.issue(ordinal, CaptureGap)
	default:
		c.issue(ordinal, InvalidCapture)
	}
}

func (c *captureScan) issue(ordinal int, code IssueCode) {
	for _, issue := range c.report.Issues {
		if issue.Code == code {
			return
		}
	}
	c.report.Issues = append(c.report.Issues, Issue{Line: ordinal, Code: code})
}
