package tlsprobe

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/netendpoint"
	"golang.org/x/crypto/cryptobyte"
)

const (
	sslProbeTimeout   = 250 * time.Millisecond
	sslScanTimeout    = time.Second
	ssl3RecordLimit   = 16 * 1024
	ssl3ResponseLimit = 64 * 1024
	ssl2WireVersion   = 0x0002
	ssl3WireVersion   = 0x0300
	ssl3Handshake     = 22
	ssl3ClientHello   = 1
	ssl3ServerHello   = 2
	ssl3Certificate   = 11
)

var errInvalidSSL3Record = errors.New("invalid SSLv3 handshake record")

// SSLVersion describes a version-specific peer hello. SSLv2 advertises
// three-byte cipher IDs; SSLv3 selects a two-byte ID in each response.
type SSLVersion struct {
	Name        string
	CipherIDs   []uint32
	Certificate *x509.Certificate
}

// ScanSSL collects evidence from SSLv2 and SSLv3 server hellos on a TCP
// endpoint. The probes end before establishing a session.
func ScanSSL(ctx context.Context, address netip.AddrPort) []SSLVersion {
	if !netendpoint.Valid(address) {
		return nil
	}
	address = netip.AddrPortFrom(address.Addr().Unmap(), address.Port())
	ctx, cancel := context.WithTimeout(ctx, sslScanTimeout)
	defer cancel()
	var evidence []SSLVersion
	if ssl2 := exchangeSSL(ctx, address, ssl2Hello(), readSSL2Reply); len(ssl2.CipherIDs) != 0 {
		evidence = append(evidence, ssl2)
	}
	if ssl3 := scanSSL3(ctx, address); len(ssl3.CipherIDs) != 0 {
		evidence = append(evidence, ssl3)
	}
	return evidence
}

func exchangeSSL[T any](ctx context.Context, address netip.AddrPort, request []byte, read func(io.Reader) T) (result T) {
	ctx, cancel := context.WithTimeout(ctx, sslProbeTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", address.String())
	if err != nil {
		return result
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return result
	}
	if _, err := conn.Write(request); err != nil {
		return result
	}
	return read(conn)
}

func ssl2Hello() []byte {
	// The seven SSLv2 cipher specs from RFC 6101 Appendix E.
	specs := []byte{1, 0, 0x80, 2, 0, 0x80, 3, 0, 0x80, 4, 0, 0x80, 5, 0, 0x80, 6, 0, 0x40, 7, 0, 0xc0}
	var challenge [32]byte
	_, _ = rand.Read(challenge[:])
	body := binary.BigEndian.AppendUint16([]byte{1, 0, ssl2WireVersion}, uint16(len(specs)))
	body = append(body, 0, 0, 0, byte(len(challenge))) // Empty session ID and challenge length.
	body = append(body, specs...)
	body = append(body, challenge[:]...)
	return append(binary.BigEndian.AppendUint16(nil, 0x8000|uint16(len(body))), body...)
}

func readSSL2Reply(reader io.Reader) SSLVersion {
	var header [3]byte
	if _, err := io.ReadFull(reader, header[:2]); err != nil {
		return SSLVersion{}
	}
	length := int(binary.BigEndian.Uint16(header[:2]) & 0x7fff)
	var padding int
	if header[0]&0x80 == 0 {
		if header[0]&0x40 != 0 {
			return SSLVersion{}
		}
		if _, err := io.ReadFull(reader, header[2:]); err != nil {
			return SSLVersion{}
		}
		padding = int(header[2])
	}
	if length-padding < 11 {
		return SSLVersion{}
	}
	data := make(cryptobyte.String, length)
	if _, err := io.ReadFull(reader, data); err != nil {
		return SSLVersion{}
	}
	return parseSSL2Hello(data[:length-padding])
}

func parseSSL2Hello(body cryptobyte.String) SSLVersion {
	if !slices.Equal(body[:5], []byte{4, 0, 1, 0, ssl2WireVersion}) { // ServerHello, new session, X.509, SSLv2.
		return SSLVersion{}
	}
	certLength := int(binary.BigEndian.Uint16(body[5:7]))
	ciphersLength := int(binary.BigEndian.Uint16(body[7:9]))
	connectionIDLength := int(binary.BigEndian.Uint16(body[9:11]))
	if certLength == 0 || ciphersLength == 0 || ciphersLength%3 != 0 ||
		connectionIDLength < 16 || connectionIDLength > 32 ||
		11+certLength+ciphersLength+connectionIDLength != len(body) {
		return SSLVersion{}
	}
	ciphers := body[11+certLength : 11+certLength+ciphersLength]
	var ids []uint32
	for !ciphers.Empty() {
		var id uint32
		ciphers.ReadUint24(&id)
		if id > 0xffff { // A zero first byte identifies an SSLv3 code.
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	cert, _ := x509.ParseCertificate(body[11 : 11+certLength])
	return SSLVersion{Name: "SSLv2", CipherIDs: slices.Compact(ids), Certificate: cert}
}

func scanSSL3(ctx context.Context, address netip.AddrPort) SSLVersion {
	// RFC 6101 Appendix A.6 suites and AES-CBC suites accepted by SSLv3 endpoints.
	offer := make([]uint16, 0, 30)
	for id := uint16(1); id <= 0x001b; id++ {
		offer = append(offer, id)
	}
	offer = append(offer, 0x002f, 0x0033, 0x0035)
	result := SSLVersion{Name: "SSLv3"}
	for len(offer) != 0 && ctx.Err() == nil {
		reply := exchangeSSL(ctx, address, ssl3Hello(offer), func(reader io.Reader) ssl3Reply {
			return readSSL3Reply(reader, offer, result.Certificate == nil)
		})
		if reply.cipher == 0 {
			break
		}
		result.CipherIDs = append(result.CipherIDs, uint32(reply.cipher))
		if reply.certificate != nil {
			result.Certificate = reply.certificate
		}
		index := slices.Index(offer, reply.cipher)
		offer = slices.Delete(offer, index, index+1)
	}
	slices.Sort(result.CipherIDs)
	return result
}

func ssl3Hello(offer []uint16) []byte {
	var random [32]byte
	_, _ = rand.Read(random[:])
	body := binary.BigEndian.AppendUint16(nil, ssl3WireVersion)
	body = append(body, random[:]...)
	body = append(body, 0) // Empty session ID.
	body = binary.BigEndian.AppendUint16(body, uint16(2*len(offer)))
	for _, id := range offer {
		body = binary.BigEndian.AppendUint16(body, id)
	}
	body = append(body, 1, 0) // One compression method: null.
	header := binary.BigEndian.AppendUint16([]byte{ssl3Handshake}, ssl3WireVersion)
	header = binary.BigEndian.AppendUint16(header, uint16(4+len(body)))
	return append(append(header, ssl3ClientHello, 0, 0, byte(len(body))), body...)
}

type ssl3Reply struct {
	cipher      uint16
	certificate *x509.Certificate
}

func readSSL3Reply(reader io.Reader, offer []uint16, collectCertificate bool) ssl3Reply {
	stream := &ssl3Records{reader: io.LimitReader(reader, ssl3ResponseLimit)}
	kind, hello := readSSL3Message(stream)
	if kind != ssl3ServerHello {
		return ssl3Reply{}
	}
	var version, selected uint16
	var sessionID cryptobyte.String
	var compression uint8
	if !hello.ReadUint16(&version) || version != ssl3WireVersion || !hello.Skip(32) ||
		!hello.ReadUint8LengthPrefixed(&sessionID) || len(sessionID) > 32 ||
		!hello.ReadUint16(&selected) || !slices.Contains(offer, selected) ||
		!hello.ReadUint8(&compression) || compression != 0 || !validSSL3Extensions(hello) {
		return ssl3Reply{}
	}
	result := ssl3Reply{cipher: selected}
	if collectCertificate {
		kind, certs := readSSL3Message(stream)
		var chain, leaf cryptobyte.String
		if kind == ssl3Certificate && certs.ReadUint24LengthPrefixed(&chain) && certs.Empty() && chain.ReadUint24LengthPrefixed(&leaf) {
			result.certificate, _ = x509.ParseCertificate(leaf)
		}
	}
	return result
}

func validSSL3Extensions(hello cryptobyte.String) bool {
	if hello.Empty() {
		return true
	}
	var extensions cryptobyte.String
	if !hello.ReadUint16LengthPrefixed(&extensions) || !hello.Empty() {
		return false
	}
	for !extensions.Empty() {
		var payload cryptobyte.String
		if !extensions.Skip(2) || !extensions.ReadUint16LengthPrefixed(&payload) {
			return false
		}
	}
	return true
}

func readSSL3Message(reader io.Reader) (byte, cryptobyte.String) {
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return 0, nil
	}
	length := int(header[1])<<16 | int(header[2])<<8 | int(header[3])
	if length > ssl3ResponseLimit {
		return 0, nil
	}
	body := make(cryptobyte.String, length)
	if _, err := io.ReadFull(reader, body); err != nil {
		return 0, nil
	}
	return header[0], body
}

// ssl3Records exposes the handshake byte stream, including messages split
// across records and records that contain multiple messages.
type ssl3Records struct {
	reader  io.Reader
	pending []byte
}

func (r *ssl3Records) Read(buffer []byte) (int, error) {
	if len(r.pending) == 0 {
		var header [5]byte
		if _, err := io.ReadFull(r.reader, header[:]); err != nil {
			return 0, err
		}
		length := int(binary.BigEndian.Uint16(header[3:]))
		if header[0] != ssl3Handshake || binary.BigEndian.Uint16(header[1:]) != ssl3WireVersion || length == 0 || length > ssl3RecordLimit {
			return 0, errInvalidSSL3Record
		}
		r.pending = make([]byte, length)
		if _, err := io.ReadFull(r.reader, r.pending); err != nil {
			return 0, err
		}
	}
	n := copy(buffer, r.pending)
	r.pending = r.pending[n:]
	return n, nil
}
