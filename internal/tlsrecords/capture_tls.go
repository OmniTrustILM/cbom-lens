package tlsrecords

import (
	"bytes"
	"encoding/binary"

	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops"
	"golang.org/x/crypto/cryptobyte"
)

type helloStatus uint8

const (
	helloPending helloStatus = iota
	helloNonTLS
	helloInvalid
	helloFound
)

const helloRetryRandom = "\xcf\x21\xad\x74\xe5\x9a\x61\x11\xbe\x1d\x8c\x02\x1e\x65\xb8\x91\xc2\xa2\x11\x16\x7a\xbb\x8c\x5e\x07\x9e\x09\xe2\xc8\xa8\x33\x9c"
const tlsRecordHeaderSize = 5

// serverNegotiation reads the initial plaintext server flight. The capture
// can show selected parameters even when it cannot establish the outcome.
func serverNegotiation(stream []byte) (negotiation, helloStatus) {
	var flight serverFlight
	for len(stream) > 0 {
		size, status := handshakeRecordSize(stream)
		if size == 0 {
			return negotiation{}, status
		}
		contentType := stream[0]
		payload := stream[tlsRecordHeaderSize:size]
		stream = stream[size:]
		if contentType == 20 {
			if len(flight.fragments) != 0 || !bytes.Equal(payload, []byte{1}) {
				return negotiation{}, helloInvalid
			}
			continue
		}
		fields, status := flight.read(payload)
		if status != helloPending {
			return fields, status
		}
	}
	return negotiation{}, helloPending
}

// handshakeRecordSize returns the framed size or the parser status when it
// cannot read a complete plaintext handshake or compatibility record.
func handshakeRecordSize(stream []byte) (int, helloStatus) {
	if len(stream) < tlsRecordHeaderSize {
		return 0, helloPending
	}
	contentType, major, minor := stream[0], stream[1], stream[2]
	if major != 3 || minor > 3 || (contentType != 22 && contentType != 20) {
		return 0, helloNonTLS
	}
	length := int(binary.BigEndian.Uint16(stream[3:tlsRecordHeaderSize]))
	if length == 0 || length > 16<<10 {
		return 0, helloInvalid
	}
	size := tlsRecordHeaderSize + length
	if len(stream) < size {
		return 0, helloPending
	}
	return size, helloPending
}

type serverFlight struct {
	fragments []byte
	retry     bool
}

func (f *serverFlight) read(payload []byte) (negotiation, helloStatus) {
	if len(f.fragments) != 0 {
		f.fragments = append(f.fragments, payload...)
		payload = f.fragments
	}
	message := cryptobyte.String(payload)
	var messageType uint8
	var body cryptobyte.String
	if !message.ReadUint8(&messageType) {
		return negotiation{}, helloInvalid
	}
	if messageType != 2 {
		return negotiation{}, helloNonTLS
	}
	if !message.ReadUint24LengthPrefixed(&body) {
		if len(f.fragments) == 0 {
			f.fragments = bytes.Clone(payload)
		}
		return negotiation{}, helloPending
	}
	fields, isRetry, ok := decodeServerHello(body)
	if !ok || (isRetry && f.retry) {
		return negotiation{}, helloInvalid
	}
	if !isRetry {
		return fields, helloFound
	}
	f.retry = true
	f.fragments = nil
	if !message.Empty() {
		return negotiation{}, helloInvalid
	}
	return negotiation{}, helloPending
}

func decodeServerHello(body cryptobyte.String) (negotiation, bool, bool) {
	var version, cipher uint16
	var random []byte
	var sessionID, extensions cryptobyte.String
	var compression uint8
	if !body.ReadUint16(&version) || !body.ReadBytes(&random, 32) ||
		!body.ReadUint8LengthPrefixed(&sessionID) || len(sessionID) > 32 ||
		!body.ReadUint16(&cipher) || !body.ReadUint8(&compression) {
		return negotiation{}, false, false
	}
	retry := string(random) == helloRetryRandom
	if !body.Empty() && (!body.ReadUint16LengthPrefixed(&extensions) || !body.Empty()) {
		return negotiation{}, false, false
	}

	selected, group, ok := serverExtensions(extensions, retry)
	if !ok {
		return negotiation{}, false, false
	}
	version, ok = serverHelloVersion(version, selected, compression)
	if !ok {
		return negotiation{}, false, false
	}
	info := negotiation{Outcome: "unknown", TLSVersion: wireTLSVersion(version)}
	name := cdxprops.SSLWireCipher(uint32(cipher)).Name
	if _, ok := cdxprops.Code(name); ok && cipher != 0x00ff && cipher != 0x5600 {
		info.Cipher = name
	}
	if version == 0x0304 {
		info.Group = wireGroups[group]
	}
	return info, retry, info.TLSVersion != "" || info.Cipher != ""
}

func serverHelloVersion(legacy, selected uint16, compression uint8) (uint16, bool) {
	switch selected {
	case 0:
		return legacy, legacy != 0x0304
	case 0x0304:
		return selected, legacy == 0x0303 && compression == 0
	default:
		return selected, true
	}
}

func serverExtensions(extensions cryptobyte.String, retry bool) (version, group uint16, ok bool) {
	var hasVersion, hasGroup bool
	for !extensions.Empty() {
		var kind uint16
		var value cryptobyte.String
		if !extensions.ReadUint16(&kind) || !extensions.ReadUint16LengthPrefixed(&value) {
			return 0, 0, false
		}
		switch kind {
		case 43:
			if hasVersion || !value.ReadUint16(&version) || !value.Empty() {
				return 0, 0, false
			}
			hasVersion = true
		case 51:
			if group, ok = serverKeyShareGroup(value, retry); hasGroup || !ok {
				return 0, 0, false
			}
			hasGroup = true
		}
	}
	return version, group, true
}

func serverKeyShareGroup(value cryptobyte.String, retry bool) (uint16, bool) {
	var group uint16
	if !value.ReadUint16(&group) {
		return 0, false
	}
	if retry {
		return group, value.Empty()
	}
	var key cryptobyte.String
	return group, value.ReadUint16LengthPrefixed(&key) && !key.Empty() && value.Empty()
}

func wireTLSVersion(code uint16) string {
	switch code {
	case 0x0301:
		return "1.0"
	case 0x0302:
		return "1.1"
	case 0x0303:
		return "1.2"
	case 0x0304:
		return "1.3"
	default:
		return ""
	}
}

// IANA TLS Supported Groups. Only recognized names are published.
var wireGroups = map[uint16]string{
	22: "secp256k1", 23: "secp256r1", 24: "secp384r1", 25: "secp521r1",
	26: "brainpoolp256r1", 27: "brainpoolp384r1", 28: "brainpoolp512r1",
	29: "x25519", 30: "x448", 31: "brainpoolP256r1tls13", 32: "brainpoolP384r1tls13",
	33: "brainpoolP512r1tls13", 41: "curvesm2",
	256: "ffdhe2048", 257: "ffdhe3072", 258: "ffdhe4096", 259: "ffdhe6144", 260: "ffdhe8192",
	512: "MLKEM512", 513: "MLKEM768", 514: "MLKEM1024",
	4587: "SecP256r1MLKEM768", 4588: "X25519MLKEM768", 4589: "SecP384r1MLKEM1024",
	4590: "curveSM2MLKEM768", 25497: "X25519Kyber768Draft00",
}
