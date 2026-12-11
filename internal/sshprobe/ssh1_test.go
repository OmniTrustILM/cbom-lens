package sshprobe

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func TestScanSSH1CollectsAdvertisedRSAHostKey(t *testing.T) {
	packet, host := testSSH1PublicKeyPacket(t)
	for _, version := range []string{"1.3", "1.5"} {
		t.Run(version, func(t *testing.T) {
			var extraBytes, versionExchanges atomic.Int32
			endpoint, stop := runTCPServer(t, func(conn net.Conn) {
				reader := bufio.NewReader(conn)
				if !testSSH1Exchange(conn, reader, packet, version, version) {
					return
				}
				versionExchanges.Add(1)
				if _, err := reader.ReadByte(); err == nil {
					extraBytes.Add(1)
				}
			})

			keys, err := Scan(t.Context(), endpoint)
			require.NoError(t, err)
			require.Equal(t, []model.SSHHostKey{wantSSH1HostKey(host)}, keys)
			stop()
			require.EqualValues(t, 1, versionExchanges.Load())
			require.Zero(t, extraBytes.Load())
		})
	}
}

func TestScanSSH1CompatibilityKeepsVerifiedSSH2Evidence(t *testing.T) {
	packet, host := testSSH1PublicKeyPacket(t)
	_, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer := hostKeySigner(t, private)
	modern := wantHostKey(signer, "256")
	for _, test := range []struct {
		name        string
		version     string
		reply       []byte
		wantKeys    []model.SSHHostKey
		connections int32
	}{
		{"dual protocol", "1.99", packet, []model.SSHHostKey{modern, wantSSH1HostKey(host)}, 6},
		{"unavailable legacy packet", "1.99", packet[:4], []model.SSHHostKey{modern}, 6},
		{"pure SSH2", "2.0", nil, []model.SSHHostKey{modern}, 5},
	} {
		t.Run(test.name, func(t *testing.T) {
			var accepted, authAttempts atomic.Int32
			config := &ssh.ServerConfig{
				ServerVersion: "SSH-" + test.version + "-fixture",
				NoClientAuth:  true,
				NoClientAuthCallback: func(ssh.ConnMetadata) (*ssh.Permissions, error) {
					authAttempts.Add(1)
					return nil, errors.New("inventory fixture denies authentication")
				},
			}
			config.AddHostKey(signer)
			endpoint, stop := runTCPServer(t, func(conn net.Conn) {
				if accepted.Add(1) > 5 {
					testSSH1Exchange(conn, bufio.NewReader(conn), test.reply, test.version, "1.5")
					return
				}
				client, _, _, err := ssh.NewServerConn(conn, config)
				if err == nil {
					_ = client.Close()
				}
			})
			keys, err := Scan(t.Context(), endpoint)
			require.NoError(t, err)
			require.Equal(t, test.wantKeys, keys)
			stop()
			require.Equal(t, test.connections, accepted.Load())
			require.Zero(t, authAttempts.Load())
		})
	}
}

func TestScanSSH1RejectsMalformedPublicKeyMessages(t *testing.T) {
	valid, _ := testSSH1PublicKeyPacket(t)
	badChecksum := bytes.Clone(valid)
	badChecksum[len(badChecksum)-1] ^= 0x80
	for _, test := range []struct {
		name  string
		reply []byte
	}{
		{"bad checksum", badChecksum},
		{"incomplete packet", valid[:len(valid)-6]},
		{"oversized packet", binary.BigEndian.AppendUint32(nil, 1<<30)},
	} {
		t.Run(test.name, func(t *testing.T) {
			endpoint, _ := runTCPServer(t, func(conn net.Conn) {
				testSSH1Exchange(conn, bufio.NewReader(conn), test.reply, "1.5", "1.5")
			})
			keys, err := Scan(t.Context(), endpoint)
			require.Error(t, err)
			require.Empty(t, keys)
		})
	}
}

func testSSH1Exchange(conn net.Conn, reader *bufio.Reader, packet []byte, serverVersion, clientVersion string) bool {
	if _, err := io.WriteString(conn, "SSH-"+serverVersion+"-fixture\r\n"); err != nil {
		return false
	}
	line, err := reader.ReadSlice('\n')
	if err != nil || !bytes.HasPrefix(line, []byte("SSH-"+clientVersion+"-")) {
		return false
	}
	_, err = conn.Write(packet)
	return err == nil
}

func wantSSH1HostKey(host *rsa.PublicKey) model.SSHHostKey {
	fingerprint := md5.Sum(append(host.N.Bytes(), 1, 0, 1))
	return model.SSHHostKey{
		Type: "rsa1", Bits: strconv.Itoa(host.N.BitLen()), Key: "65537 " + host.N.String(), Fingerprint: hex.EncodeToString(fingerprint[:]),
	}
}

func testSSH1PublicKeyPacket(t *testing.T) ([]byte, *rsa.PublicKey) {
	t.Helper()
	server, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)
	host, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)
	body := []byte{2, 1, 2, 3, 4, 5, 6, 7, 8}
	for _, public := range []*rsa.PublicKey{&server.PublicKey, &host.PublicKey} {
		body = binary.BigEndian.AppendUint32(body, uint32(public.N.BitLen()))
		for _, n := range []*big.Int{big.NewInt(int64(public.E)), public.N} {
			body = binary.BigEndian.AppendUint16(body, uint16(n.BitLen()))
			body = append(body, n.Bytes()...)
		}
	}
	body = append(body, make([]byte, 12)...)
	length := len(body) + 4
	padded := append(make([]byte, 8-length%8), body...)
	packet := binary.BigEndian.AppendUint32(nil, uint32(length))
	packet = append(packet, padded...)
	return binary.BigEndian.AppendUint32(packet, testSSH1Checksum(padded)), &host.PublicKey
}

func testSSH1Checksum(data []byte) uint32 {
	var crc uint32
	for _, value := range data {
		crc ^= uint32(value)
		for range 8 {
			if crc&1 == 0 {
				crc >>= 1
			} else {
				crc = (crc >> 1) ^ 0xedb88320
			}
		}
	}
	return crc
}
