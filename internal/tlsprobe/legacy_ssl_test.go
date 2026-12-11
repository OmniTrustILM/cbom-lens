package tlsprobe

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestScanSSLReportsFreshServerHellos(t *testing.T) {
	der := legacySSLTestCertificate(t)
	address := legacySSLTestListener(t, func(conn net.Conn, request []byte) {
		switch request[0] {
		case 0x80:
			if request[2] == 1 && binary.BigEndian.Uint16(request[3:]) == 2 {
				_, _ = conn.Write(legacySSL2TestReply(der, []byte{1, 0, 0x80, 7, 0, 0xc0}))
			}
		case 22:
			_, _ = conn.Write(legacySSL3TestFlight(legacySSL3TestOffers(request), der))
		}
	})

	got := ScanSSL(t.Context(), address)
	require.Len(t, got, 2)
	require.Equal(t, "SSLv2", got[0].Name)
	require.Equal(t, []uint32{0x010080, 0x0700c0}, got[0].CipherIDs)
	require.NotNil(t, got[0].Certificate)
	require.Equal(t, der, got[0].Certificate.Raw)
	require.Equal(t, "SSLv3", got[1].Name)
	require.ElementsMatch(t, []uint32{0x002f, 0x0035}, got[1].CipherIDs)
	require.NotNil(t, got[1].Certificate)
	require.Equal(t, der, got[1].Certificate.Raw)
}

func TestScanSSLRejectsInvalidServerHellos(t *testing.T) {
	der := legacySSLTestCertificate(t)
	ssl2 := legacySSL2TestReply(der, []byte{1, 0, 0x80})
	ssl3 := legacySSL3TestRecord(legacySSL3TestHello(0x0300, 0x002f, 0))
	for _, test := range []struct {
		name string
		v2   []byte
		v3   []byte
	}{
		{name: "wrong version", v2: legacySSLTestReplace(ssl2, 6, 3), v3: legacySSL3TestRecord(legacySSL3TestHello(0x0301, 0x002f, 0))},
		{name: "truncated record", v2: ssl2[:len(ssl2)-1], v3: ssl3[:len(ssl3)-1]},
		{name: "invalid vector length", v2: legacySSLTestReplace(ssl2, 10, 4), v3: legacySSLTestReplace(ssl3, 43, 33)},
		{name: "invalid extension length", v3: legacySSL3TestRecord(legacySSL3TestMessage(2, append(slices.Clone(ssl3[9:]), 0, 3, 0xff, 1, 0)))},
		{name: "extra bytes after extensions", v3: legacySSL3TestRecord(legacySSL3TestMessage(2, append(slices.Clone(ssl3[9:]), 0, 0, 0)))},
		{name: "oversized handshake", v3: legacySSL3TestRecord([]byte{2, 1, 0, 1})},
		{name: "unoffered cipher", v3: legacySSL3TestRecord(legacySSL3TestHello(0x0300, 0x00ff, 0))},
		{name: "unoffered compression", v3: legacySSL3TestRecord(legacySSL3TestHello(0x0300, 0x002f, 1))},
		{name: "invalid connection ID", v2: legacySSLTestReplace(ssl2, 12, 15)},
		{name: "resumed SSL2 session", v2: legacySSLTestReplace(ssl2, 3, 1)},
		{name: "alerts", v2: []byte{0x80, 3, 0, 0, 1}, v3: []byte{21, 3, 0, 0, 2, 2, 40}},
		{name: "plaintext", v2: []byte("HTTP/1.1 400 Bad Request\r\n"), v3: []byte("SSH-2.0-test\r\n")},
	} {
		t.Run(test.name, func(t *testing.T) {
			address := legacySSLTestListener(t, func(conn net.Conn, request []byte) {
				reply := test.v3
				if request[0]&0x80 != 0 {
					reply = test.v2
				}
				_, _ = conn.Write(reply)
			})
			require.Empty(t, ScanSSL(t.Context(), address))
		})
	}
}

func TestScanSSLCollectsSSL2CipherInThreeByteRecord(t *testing.T) {
	der := legacySSLTestCertificate(t)
	address := legacySSLTestListener(t, func(conn net.Conn, request []byte) {
		if request[0]&0x80 == 0 {
			return
		}
		// A TLS ID in compatibility framing is not an SSLv2 cipher.
		body := legacySSL2TestReply(der, []byte{0, 0, 0x2f, 1, 0, 0x80})[2:]
		padded := binary.BigEndian.AppendUint16(nil, uint16(len(body)+1))
		_, _ = conn.Write(append(append(append(padded, 1), body...), 0))
	})
	got := ScanSSL(t.Context(), address)
	require.Len(t, got, 1)
	require.Equal(t, []uint32{0x010080}, got[0].CipherIDs)
	require.NotNil(t, got[0].Certificate)
	require.Equal(t, der, got[0].Certificate.Raw)
}

func TestScanSSLCancelsAnOpenProbe(t *testing.T) {
	arrived := make(chan struct{}, 2)
	address := legacySSLTestListener(t, func(conn net.Conn, _ []byte) {
		arrived <- struct{}{}
		_, _ = io.Copy(io.Discard, conn)
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan []SSLVersion, 1)
	go func() { result <- ScanSSL(ctx, address) }()
	select {
	case <-arrived:
	case <-time.After(time.Second):
		t.Fatal("scanner did not send a ClientHello")
	}
	cancel()
	select {
	case evidence := <-result:
		require.Empty(t, evidence)
	case <-time.After(time.Second):
		t.Fatal("scanner did not cancel its open probe")
	}
	require.Empty(t, ScanSSL(t.Context(), netip.MustParseAddrPort("192.0.2.1:443")))
	require.Empty(t, ScanSSL(t.Context(), netip.MustParseAddrPort("127.0.0.1:0")))
}

func TestScanSSLPreservesCipherWithoutCertificate(t *testing.T) {
	const suite = 0x0033 // TLS_DHE_RSA_WITH_AES_128_CBC_SHA
	address := legacySSLTestListener(t, func(conn net.Conn, request []byte) {
		if request[0] == 22 && slices.Contains(legacySSL3TestOffers(request), uint16(suite)) {
			_, _ = conn.Write(legacySSL3TestRecord(legacySSL3TestHello(0x0300, suite, 0)))
		}
	})
	require.Equal(t, []SSLVersion{{Name: "SSLv3", CipherIDs: []uint32{suite}}}, ScanSSL(t.Context(), address))
}

func legacySSLTestListener(t *testing.T, respond func(net.Conn, []byte)) netip.AddrPort {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(time.Second))
			if request := legacySSLTestReadRequest(conn); request != nil {
				respond(conn, request)
			}
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		<-finished
	})
	return listener.Addr().(*net.TCPAddr).AddrPort()
}

func legacySSLTestReadRequest(conn net.Conn) []byte {
	var head [5]byte
	if _, err := io.ReadFull(conn, head[:2]); err != nil {
		return nil
	}
	headerSize := 2
	size := int(binary.BigEndian.Uint16(head[:2]) & 0x7fff)
	if head[0]&0x80 == 0 {
		if _, err := io.ReadFull(conn, head[2:]); err != nil {
			return nil
		}
		headerSize = 5
		size = int(binary.BigEndian.Uint16(head[3:]))
	}
	if size < 4 || size > 4096 {
		return nil
	}
	body := make([]byte, size)
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil
	}
	return append(head[:headerSize], body...)
}

func legacySSLTestCertificate(t *testing.T) []byte {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, public, private)
	require.NoError(t, err)
	return der
}

func legacySSL2TestReply(der, ciphers []byte) []byte {
	message := binary.BigEndian.AppendUint16([]byte{4, 0, 1, 0, 2}, uint16(len(der)))
	message = binary.BigEndian.AppendUint16(message, uint16(len(ciphers)))
	message = binary.BigEndian.AppendUint16(message, 16)
	message = append(message, der...)
	message = append(message, ciphers...)
	message = append(message, make([]byte, 16)...)
	return append(binary.BigEndian.AppendUint16(nil, 0x8000|uint16(len(message))), message...)
}

func legacySSL3TestOffers(request []byte) []uint16 {
	if len(request) < 48 || request[5] != 1 || binary.BigEndian.Uint16(request[9:]) != 0x0300 || request[43] != 0 {
		return nil
	}
	length := int(binary.BigEndian.Uint16(request[44:]))
	if length%2 != 0 || 46+length > len(request) {
		return nil
	}
	var suites []uint16
	for i := 46; i < 46+length; i += 2 {
		suites = append(suites, binary.BigEndian.Uint16(request[i:]))
	}
	return suites
}

func legacySSL3TestHello(version, suite uint16, compression byte) []byte {
	body := make([]byte, 35)
	binary.BigEndian.PutUint16(body, version)
	body = binary.BigEndian.AppendUint16(body, suite)
	return legacySSL3TestMessage(2, append(body, compression))
}

func legacySSL3TestFlight(offers []uint16, der []byte) []byte {
	for _, suite := range []uint16{0x0035, 0x002f} {
		if !slices.Contains(offers, suite) {
			continue
		}
		hello := legacySSL3TestHello(0x0300, suite, 0)
		if suite == 0x0035 {
			body := append(hello[4:], 0, 5, 0xff, 1, 0, 1, 0) // RFC 5746 renegotiation_info.
			hello = legacySSL3TestMessage(2, body)
		}
		chain := append(legacySSLTestUint24(len(der)+3), legacySSLTestUint24(len(der))...)
		cert := legacySSL3TestMessage(11, append(chain, der...))
		flight := append(hello, cert...)
		// Split the ServerHello and coalesce the remainder with Certificate.
		return append(legacySSL3TestRecord(flight[:7]), legacySSL3TestRecord(flight[7:])...)
	}
	return nil
}

func legacySSLTestUint24(n int) []byte {
	return []byte{byte(n >> 16), byte(n >> 8), byte(n)}
}

func legacySSL3TestMessage(kind byte, body []byte) []byte {
	return append(append([]byte{kind}, legacySSLTestUint24(len(body))...), body...)
}

func legacySSL3TestRecord(body []byte) []byte {
	return append(binary.BigEndian.AppendUint16([]byte{22, 3, 0}, uint16(len(body))), body...)
}

func legacySSLTestReplace(data []byte, index int, value byte) []byte {
	modified := slices.Clone(data)
	modified[index] = value
	return modified
}
