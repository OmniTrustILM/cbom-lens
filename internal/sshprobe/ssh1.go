package sshprobe

import (
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash/crc32"
	"io"
	"math/big"
	"strconv"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"golang.org/x/crypto/cryptobyte"
)

const (
	ssh1Version13     = "SSH-1.3-"
	ssh1Version15     = "SSH-1.5-"
	ssh1MaxPacket     = 8192
	ssh1PublicKeyType = 2
)

var errSSH1PublicKey = errors.New("SSH version 1 public key message was unavailable or invalid")

func collectSSH1HostKey(conn io.Writer, reader io.Reader, version string) (*model.SSHHostKey, error) {
	if _, err := io.WriteString(conn, version+"CBOM-Lens\r\n"); err != nil {
		return nil, errSSH1PublicKey
	}
	packet, err := readSSH1Packet(reader)
	if err != nil {
		return nil, err
	}
	var message uint8
	if !packet.ReadUint8(&message) || message != ssh1PublicKeyType || !packet.Skip(8) {
		return nil, errSSH1PublicKey
	}
	if serverKey, _ := readSSH1RSA(&packet); serverKey == nil {
		return nil, errSSH1PublicKey
	}
	modulus, exponent := readSSH1RSA(&packet)
	if modulus == nil || len(packet) != 12 { // Protocol flags and two supported-method masks.
		return nil, errSSH1PublicKey
	}
	// Inventory uses Nmap's legacy fingerprint of the public RSA integers.
	fingerprint := md5.Sum(append(modulus.Bytes(), exponent.Bytes()...))
	return &model.SSHHostKey{
		Type:        "rsa1",
		Bits:        strconv.Itoa(modulus.BitLen()),
		Key:         exponent.String() + " " + modulus.String(),
		Fingerprint: hex.EncodeToString(fingerprint[:]),
	}, nil
}

func readSSH1Packet(reader io.Reader) (cryptobyte.String, error) {
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, errSSH1PublicKey
	}
	length := binary.BigEndian.Uint32(header[:])
	if length < 5 || length > ssh1MaxPacket {
		return nil, errSSH1PublicKey
	}
	padding := 8 - length%8
	packet := make([]byte, padding+length)
	if _, err := io.ReadFull(reader, packet); err != nil {
		return nil, errSSH1PublicKey
	}
	data, checksum := packet[:len(packet)-4], packet[len(packet)-4:]
	// SSH version 1 starts the CRC with zero and does not complement the result.
	if got := ^crc32.Update(^uint32(0), crc32.IEEETable, data); got != binary.BigEndian.Uint32(checksum) {
		return nil, errSSH1PublicKey
	}
	return cryptobyte.String(data[padding:]), nil
}

func readSSH1RSA(packet *cryptobyte.String) (modulus, exponent *big.Int) {
	var width uint32
	if !packet.ReadUint32(&width) {
		return nil, nil
	}
	exponent = readSSH1Integer(packet)
	modulus = readSSH1Integer(packet)
	if exponent == nil || modulus == nil || uint32(modulus.BitLen()) != width {
		return nil, nil
	}
	if exponent.BitLen() < 2 || exponent.Bit(0) == 0 || modulus.Bit(0) == 0 || exponent.Cmp(modulus) >= 0 {
		return nil, nil
	}
	return modulus, exponent
}

func readSSH1Integer(packet *cryptobyte.String) *big.Int {
	var width uint16
	var value []byte
	if !packet.ReadUint16(&width) || width == 0 || !packet.ReadBytes(&value, (int(width)+7)/8) {
		return nil
	}
	integer := new(big.Int).SetBytes(value)
	if integer.BitLen() != int(width) {
		return nil
	}
	return integer
}
