package tlsrecords

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

const (
	maxCaptureBlock      = 256 << 10
	maxCaptureSections   = 128
	maxCaptureInterfaces = 256
)

var (
	errCaptureLimit   = errors.New("capture input limit")
	errCaptureFraming = errors.New("invalid capture framing")
	errCaptureRead    = errors.New("capture read failed")
)

var pcapngMagic = [4]byte{0x0a, 0x0d, 0x0d, 0x0a}

// IsCaptureMagic recognizes uncompressed pcap and pcapng file headers.
func IsCaptureMagic(header []byte) bool {
	if len(header) < 4 {
		return false
	}
	switch [4]byte(header) {
	case pcapngMagic,
		[4]byte{0xa1, 0xb2, 0xc3, 0xd4}, [4]byte{0xd4, 0xc3, 0xb2, 0xa1},
		[4]byte{0xa1, 0xb2, 0x3c, 0x4d}, [4]byte{0x4d, 0x3c, 0xb2, 0xa1}:
		return true
	default:
		return false
	}
}

type captureReaderFunc func([]byte) (int, error)

func (f captureReaderFunc) Read(p []byte) (int, error) {
	return f(p)
}

func captureInput(ctx context.Context, reader io.Reader, remaining int64) io.Reader {
	var pending error
	return captureReaderFunc(func(p []byte) (int, error) {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if len(p) == 0 {
			return 0, nil
		}
		if pending != nil {
			return 0, pending
		}
		if remaining == 0 {
			var extra [1]byte
			if n, err := reader.Read(extra[:]); n == 0 {
				return 0, captureReadError(err)
			}
			return 0, errCaptureLimit
		}
		n, err := reader.Read(p[:min(int64(len(p)), remaining)])
		remaining -= int64(n)
		err = captureReadError(err)
		if n > 0 && err != nil && err != io.EOF {
			// io.ReadFull can discard an error returned with a complete buffer.
			pending = err
			return n, nil
		}
		return n, err
	})
}

func captureReadError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, io.EOF):
		return io.EOF
	case errors.Is(err, io.ErrUnexpectedEOF):
		return io.ErrUnexpectedEOF
	default:
		return errCaptureRead
	}
}

type packetInput interface {
	ZeroCopyReadPacketData() ([]byte, gopacket.CaptureInfo, error)
}

type captureFile struct {
	reader  packetInput
	link    layers.LinkType
	section uint32
}

func openCapture(r io.Reader) (*captureFile, error) {
	buffer := bufio.NewReader(r)
	header, err := buffer.Peek(4)
	if err != nil {
		return nil, err
	}
	file := &captureFile{}
	switch {
	case bytes.Equal(header, pcapngMagic[:]):
		reader, err := pcapgo.NewNgReader(&pcapngBlocks{r: buffer}, pcapgo.NgReaderOptions{
			WantMixedLinkType: true,
			SectionEndCallback: func([]pcapgo.NgInterface, pcapgo.NgSectionInfo) {
				file.section++
			},
		})
		if err != nil {
			return nil, err
		}
		file.reader = reader
	case IsCaptureMagic(header):
		reader, err := pcapgo.NewReader(buffer)
		if err != nil {
			return nil, err
		}
		reader.SetSnaplen(maxCaptureBlock)
		file.reader, file.link = reader, reader.LinkType()
	default:
		return nil, errCaptureFraming
	}
	return file, nil
}

func (f *captureFile) next() ([]byte, gopacket.CaptureInfo, layers.LinkType, error) {
	data, info, err := f.reader.ZeroCopyReadPacketData()
	if err == io.EOF && info.CaptureLength > 0 {
		err = io.ErrUnexpectedEOF
	}
	link := f.link
	if len(info.AncillaryData) != 0 {
		link, _ = info.AncillaryData[0].(layers.LinkType)
	}
	return data, info, link, err
}

// pcapngBlocks bounds each block before handing it to the capture decoder.
// Only section, interface and packet blocks are needed. Other blocks can
// include hostnames, statistics or TLS secrets and are skipped.
type pcapngBlocks struct {
	r          io.Reader
	order      binary.ByteOrder
	block      []byte
	pos        int
	sections   int
	interfaces int
}

func (r *pcapngBlocks) Read(p []byte) (int, error) {
	for r.pos == len(r.block) {
		blockType, err := r.readBlock()
		if err == io.ErrUnexpectedEOF {
			// The decoder sees zero bytes for a rejected block. Keep this error
			// distinct from the clean EOF it expects between blocks.
			return 0, fmt.Errorf("pcapng block: %w", err)
		}
		if err != nil {
			return 0, err
		}
		switch blockType {
		case 0x0a0d0d0a, 1, 2, 3, 6:
			r.pos = 0
		default:
			r.pos = len(r.block)
		}
	}
	n := copy(p, r.block[r.pos:])
	r.pos += n
	return n, nil
}

func (r *pcapngBlocks) readBlock() (uint32, error) {
	var header [12]byte
	if _, err := io.ReadFull(r.r, header[:8]); err != nil {
		return 0, err
	}
	headerLen := 8
	if bytes.Equal(header[:4], pcapngMagic[:]) {
		headerLen = 12
		if err := readCaptureBytes(r.r, header[8:]); err != nil {
			return 0, err
		}
		switch binary.BigEndian.Uint32(header[8:]) {
		case 0x1a2b3c4d:
			r.order = binary.BigEndian
		case 0x4d3c2b1a:
			r.order = binary.LittleEndian
		default:
			return 0, errCaptureFraming
		}
	}
	if r.order == nil {
		return 0, errCaptureFraming
	}
	n := r.order.Uint32(header[4:8])
	if n > maxCaptureBlock {
		return 0, errCaptureLimit
	}
	if n%4 != 0 || n < uint32(headerLen+4) {
		return 0, errCaptureFraming
	}
	blockType := r.order.Uint32(header[:4])
	switch blockType {
	case 0x0a0d0d0a:
		if r.sections == maxCaptureSections {
			return 0, errCaptureLimit
		}
		r.sections++
		r.interfaces = 0
	case 1:
		if r.interfaces == maxCaptureInterfaces {
			return 0, errCaptureLimit
		}
		r.interfaces++
	}
	if cap(r.block) < int(n) {
		r.block = make([]byte, n)
	} else {
		r.block = r.block[:n]
	}
	copy(r.block, header[:headerLen])
	if err := readCaptureBytes(r.r, r.block[headerLen:]); err != nil {
		return 0, err
	}
	if r.order.Uint32(r.block[n-4:]) != n {
		return 0, errCaptureFraming
	}
	return blockType, nil
}

func readCaptureBytes(r io.Reader, dst []byte) error {
	_, err := io.ReadFull(r, dst)
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}
