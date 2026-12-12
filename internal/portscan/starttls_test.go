package portscan

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/starttls"
	"github.com/OmniTrustILM/cbom-lens/internal/tlsprobe"
	"github.com/stretchr/testify/require"
)

type startTLSTestProber func(netip.AddrPort, starttls.Protocol, uint16, []string) ([]tlsprobe.Suite, error)

func (startTLSTestProber) Scan(context.Context, netip.AddrPort, uint16, []string) ([]tlsprobe.Suite, error) {
	return nil, nil
}

func (p startTLSTestProber) ScanSTARTTLS(_ context.Context, address netip.AddrPort, protocol starttls.Protocol, version uint16, suites []string) ([]tlsprobe.Suite, error) {
	return p(address, protocol, version, suites)
}

func TestScanSTARTTLSRetainsCipherAndCertificateEvidence(t *testing.T) {
	cert := legacyTLSTestCertificate(t, 1)
	const tls12Cipher = tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
	endpoint := startSMTPSTARTTLSTestServer(t, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		CipherSuites: []uint16{tls12Cipher},
	})
	tls13Suite := tlsprobe.Suite{Name: tls.CipherSuiteName(tls.TLS_AES_128_GCM_SHA256)}
	tls12Suite := tlsprobe.Suite{Name: tls.CipherSuiteName(tls12Cipher), KexInfo: "x25519"}
	var probedVersions []uint16
	probe := startTLSTestProber(func(address netip.AddrPort, mode starttls.Protocol, version uint16, suites []string) ([]tlsprobe.Suite, error) {
		require.Equal(t, endpoint, address)
		require.Equal(t, starttls.SMTP, mode)
		require.Empty(t, suites)
		probedVersions = append(probedVersions, version)
		switch version {
		case tls.VersionTLS13:
			return []tlsprobe.Suite{tls13Suite}, nil
		case tls.VersionTLS12:
			return []tlsprobe.Suite{tls12Suite}, nil
		case tls.VersionTLS11:
			return nil, context.DeadlineExceeded
		default:
			return nil, nil
		}
	})

	var port model.NmapPort
	require.True(t, scanSTARTTLS(t.Context(), endpoint, &port, probe, ""))
	require.ElementsMatch(t, []uint16{tls.VersionTLS13, tls.VersionTLS12, tls.VersionTLS11, tls.VersionTLS10}, probedVersions)
	require.False(t, port.DirectTLS)
	require.Len(t, port.Ciphers, 2)

	tls13, tls12 := port.Ciphers[0], port.Ciphers[1]
	require.Equal(t, "TLSv1.3", tls13.Name)
	require.Equal(t, string(starttls.SMTP), tls13.STARTTLS)
	require.Equal(t, []model.SSLCipher{{Name: tls13Suite.Name, Detectors: []string{model.OpenSSLCipherDetector}}}, tls13.Ciphers)
	require.Nil(t, tls13.Certificate)

	require.Equal(t, "TLSv1.2", tls12.Name)
	require.Equal(t, string(starttls.SMTP), tls12.STARTTLS)
	require.Equal(t, []model.SSLCipher{{Name: tls12Suite.Name, KexInfo: tls12Suite.KexInfo, Detectors: []string{model.OpenSSLCipherDetector}}}, tls12.Ciphers)
	require.NotNil(t, tls12.Certificate)
	require.Equal(t, "TLS", tls12.Certificate.Source)
	require.Equal(t, endpoint.String(), tls12.Certificate.Location)
	require.NotNil(t, tls12.Certificate.Cert)
	require.Equal(t, cert.Certificate[0], tls12.Certificate.Cert.Raw)
}

func startSMTPSTARTTLSTestServer(t *testing.T, config *tls.Config) netip.AddrPort {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			serveSMTPSTARTTLSTestConnection(conn, config)
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		<-done
	})
	return listener.Addr().(*net.TCPAddr).AddrPort()
}

func serveSMTPSTARTTLSTestConnection(conn net.Conn, config *tls.Config) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	reader := bufio.NewReader(conn)
	for _, step := range []struct{ reply, command string }{
		{"220 localhost ESMTP\r\n", "EHLO localhost\r\n"},
		{"250-localhost\r\n250 STARTTLS\r\n", "STARTTLS\r\n"},
	} {
		if _, err := io.WriteString(conn, step.reply); err != nil {
			return
		}
		if command, err := reader.ReadString('\n'); err != nil || command != step.command {
			return
		}
	}
	if _, err := io.WriteString(conn, "220 Ready to start TLS\r\n"); err != nil {
		return
	}
	_ = tls.Server(conn, config).Handshake()
}
