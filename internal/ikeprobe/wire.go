package ikeprobe

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"math/big"
	"slices"
)

const (
	encryption uint8 = 1
	prf        uint8 = 2
	integrity  uint8 = 3
	kex        uint8 = 4

	payloadSA     = 33
	payloadKE     = 34
	payloadNonce  = 40
	payloadNotify = 41

	headerSize      = 28
	ikeVersion      = 0x20
	ikeSAInit       = 34
	flagInitiator   = 0x08
	flagResponse    = 0x20
	flagCritical    = 0x80
	protocolIKE     = 1
	modp2048        = 14
	modpPublicSize  = 256
	keyLengthTV     = 0x800e
	noProposal      = 14
	notifyStatusMin = 16384
)

// These are the only offers made by the probe. Encryption key sizes are
// alternatives of the same type within each proposal.
var offers = [][]Transform{
	{
		{Type: encryption, ID: 20, KeyLength: 256},
		{Type: encryption, ID: 20, KeyLength: 128},
		{Type: prf, ID: 5},
		{Type: kex, ID: modp2048},
	},
	{
		{Type: encryption, ID: 12, KeyLength: 256},
		{Type: encryption, ID: 12, KeyLength: 128},
		{Type: prf, ID: 5},
		{Type: integrity, ID: 12},
		{Type: kex, ID: modp2048},
	},
}

// RFC 3526 section 3 defines the public modulus for IKE group 14.
var modpPrime, _ = new(big.Int).SetString(
	"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"+
		"29024E088A67CC74020BBEA63B139B22514A08798E3404DD"+
		"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"+
		"E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"+
		"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"+
		"C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"+
		"83655D23DCA3AD961C62F356208552BB9ED529077096966D"+
		"670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"+
		"E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"+
		"DE2BCBF6955817183995497CEA956AE515D2261898FA0510"+
		"15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)

var errInvalidProposal = errors.New("invalid IKEv2 proposal selection")

func initialRequest() []byte {
	request := make([]byte, headerSize)
	for binary.BigEndian.Uint64(request[:8]) == 0 {
		// crypto/rand.Read always fills the buffer or terminates the process.
		rand.Read(request[:8])
	}
	request[16] = payloadSA
	request[17] = ikeVersion
	request[18] = ikeSAInit
	request[19] = flagInitiator

	var sa []byte
	for index, transforms := range offers {
		sa = appendOffer(sa, uint8(index+1), index == len(offers)-1, transforms)
	}
	var exponent [32]byte
	rand.Read(exponent[:])
	exponent[0] |= 0x80
	public := new(big.Int).Exp(big.NewInt(2), new(big.Int).SetBytes(exponent[:]), modpPrime)
	ke := make([]byte, 4+modpPublicSize)
	binary.BigEndian.PutUint16(ke, modp2048)
	public.FillBytes(ke[4:])

	var nonce [32]byte
	rand.Read(nonce[:])
	request = appendPayload(request, payloadKE, sa)
	request = appendPayload(request, payloadNonce, ke)
	request = appendPayload(request, 0, nonce[:])
	binary.BigEndian.PutUint32(request[24:28], uint32(len(request)))
	return request
}

func appendOffer(packet []byte, number uint8, last bool, transforms []Transform) []byte {
	offset := len(packet)
	packet = append(packet, 0, 0, 0, 0, number, protocolIKE, 0, uint8(len(transforms)))
	if !last {
		packet[offset] = 2 // Another proposal follows.
	}
	for index, transform := range transforms {
		var next, size byte = 0, 8
		if index < len(transforms)-1 {
			next = 3 // Another transform follows.
		}
		if transform.KeyLength != 0 {
			size = 12
		}
		packet = append(packet, next, 0, 0, size, transform.Type, 0)
		packet = binary.BigEndian.AppendUint16(packet, transform.ID)
		if transform.KeyLength != 0 {
			packet = binary.BigEndian.AppendUint16(packet, keyLengthTV)
			packet = binary.BigEndian.AppendUint16(packet, transform.KeyLength)
		}
	}
	binary.BigEndian.PutUint16(packet[offset+2:], uint16(len(packet)-offset))
	return packet
}

func appendPayload(packet []byte, next byte, body []byte) []byte {
	packet = append(packet, next, 0)
	packet = binary.BigEndian.AppendUint16(packet, uint16(4+len(body)))
	return append(packet, body...)
}

func parseResponse(request, response []byte) (Result, error) {
	inconclusive := Result{Status: Inconclusive}
	if !validHeader(request, response) {
		return inconclusive, errors.New("invalid IKE_SA_INIT response header")
	}
	payloads, err := readInitialPayloads(response[16], response[headerSize:])
	if err != nil {
		return inconclusive, err
	}
	if payloads.failure == noProposal && payloads.sa == nil && payloads.ke == nil && payloads.nonce == nil {
		return Result{Status: Rejected}, nil
	}
	if payloads.failure != 0 || binary.BigEndian.Uint64(response[8:16]) == 0 ||
		len(payloads.nonce) < 16 || len(payloads.nonce) > 256 || !validKeyExchange(payloads.ke) {
		return inconclusive, errors.New("incomplete IKE_SA_INIT selection")
	}
	return parseProposal(payloads.sa)
}

func validHeader(request, response []byte) bool {
	return len(response) >= headerSize && bytes.Equal(response[:8], request[:8]) &&
		response[17]&0xf0 == ikeVersion && response[18] == ikeSAInit &&
		response[19]&(flagInitiator|flagResponse) == flagResponse &&
		binary.BigEndian.Uint32(response[20:24]) == 0 &&
		uint32(len(response)) == binary.BigEndian.Uint32(response[24:28])
}

type initialPayloads struct {
	sa, ke, nonce []byte
	failure       uint16
}

func readInitialPayloads(next uint8, body []byte) (initialPayloads, error) {
	var payloads initialPayloads
	for next != 0 {
		if len(body) < 4 {
			return initialPayloads{}, errors.New("invalid IKE_SA_INIT payload header")
		}
		size := int(binary.BigEndian.Uint16(body[2:4]))
		if size < 4 || size > len(body) {
			return initialPayloads{}, errors.New("invalid IKE_SA_INIT payload length")
		}
		if err := payloads.add(next, body[1]&flagCritical != 0, body[4:size]); err != nil {
			return initialPayloads{}, err
		}
		next, body = body[0], body[size:]
	}
	if len(body) != 0 {
		return initialPayloads{}, errors.New("trailing bytes in IKE_SA_INIT response")
	}
	return payloads, nil
}

func (p *initialPayloads) add(kind uint8, critical bool, payload []byte) error {
	var target *[]byte
	switch kind {
	case payloadSA:
		target = &p.sa
	case payloadKE:
		target = &p.ke
	case payloadNonce:
		target = &p.nonce
	case payloadNotify:
		return p.addNotification(payload)
	default:
		if critical {
			return errors.New("unsupported critical IKE_SA_INIT payload")
		}
		return nil
	}
	if *target != nil {
		return errors.New("duplicate IKE_SA_INIT payload")
	}
	*target = payload
	return nil
}

func (p *initialPayloads) addNotification(payload []byte) error {
	if len(payload) < 4 || int(payload[1]) > len(payload)-4 {
		return errors.New("invalid IKEv2 notification")
	}
	code := binary.BigEndian.Uint16(payload[2:4])
	if code >= notifyStatusMin {
		return nil
	}
	if code == 0 || p.failure != 0 || (code == noProposal && len(payload) != 4) {
		return errors.New("invalid IKEv2 error notification")
	}
	p.failure = code
	return nil
}

func validKeyExchange(ke []byte) bool {
	if len(ke) != 4+modpPublicSize || binary.BigEndian.Uint16(ke) != modp2048 {
		return false
	}
	public := new(big.Int).SetBytes(ke[4:])
	one := big.NewInt(1)
	return public.Cmp(one) > 0 && public.Cmp(new(big.Int).Sub(modpPrime, one)) < 0
}

func parseProposal(sa []byte) (Result, error) {
	inconclusive := Result{Status: Inconclusive}
	if len(sa) < 8 || sa[0] != 0 || int(binary.BigEndian.Uint16(sa[2:4])) != len(sa) ||
		sa[4] == 0 || int(sa[4]) > len(offers) || sa[5] != protocolIKE || sa[6] != 0 {
		return inconclusive, errInvalidProposal
	}
	number, count := sa[4], int(sa[7])
	offer := offers[number-1]
	// Each offer has two encryption alternatives but a selection has only one.
	if count != len(offer)-1 {
		return inconclusive, errInvalidProposal
	}

	transforms := make([]Transform, 0, count)
	var seen uint8
	body := sa[8:]
	for index := range count {
		transform, size, ok := readTransform(body, index == count-1)
		if !ok || !slices.Contains(offer, transform) || seen&(1<<transform.Type) != 0 {
			return inconclusive, errInvalidProposal
		}
		seen |= 1 << transform.Type
		transforms = append(transforms, transform)
		body = body[size:]
	}
	if len(body) != 0 {
		return inconclusive, errInvalidProposal
	}
	slices.SortFunc(transforms, func(a, b Transform) int { return int(a.Type) - int(b.Type) })
	return Result{Status: Selected, ProposalNumber: number, Transforms: transforms}, nil
}

func readTransform(body []byte, last bool) (Transform, int, bool) {
	var transform Transform
	if len(body) < 8 || (!last && body[0] != 3) || (last && body[0] != 0) {
		return transform, 0, false
	}
	size := int(binary.BigEndian.Uint16(body[2:4]))
	if size > len(body) || (size != 8 && size != 12) {
		return transform, 0, false
	}
	transform = Transform{Type: body[4], ID: binary.BigEndian.Uint16(body[6:8])}
	if size == 12 {
		transform.KeyLength = binary.BigEndian.Uint16(body[10:12])
		if binary.BigEndian.Uint16(body[8:10]) != keyLengthTV || transform.KeyLength == 0 {
			return transform, 0, false
		}
	}
	return transform, size, true
}
