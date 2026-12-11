package tlsprobe

import (
	"bufio"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/starttls"
	"github.com/stretchr/testify/require"
)

func TestOpenSSLProbeOnLoopback(t *testing.T) {
	path := os.Getenv("CBOM_LENS_TEST_OPENSSL")
	if path == "" {
		t.Skip("set CBOM_LENS_TEST_OPENSSL to an OpenSSL 3.5+ executable")
	}
	t.Setenv("PATH", "")
	t.Setenv("OPENSSL_CONF", t.TempDir()+"/missing.cnf")
	probe, err := New(t.Context(), path)
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pqKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)

	for _, tc := range []struct {
		name    string
		groups  []tls.CurveID
		want    []string
		version uint16
		suite   string
		key     crypto.Signer
		sig     tls.SignatureScheme
		scheme  string
	}{
		{"hybrid only with ML-DSA", []tls.CurveID{tls.X25519MLKEM768}, []string{mlkem}, tls.VersionTLS13, aes128, pqKey, tls.MLDSA65, "mldsa65"},
		{"hybrid and classical", []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, []string{mlkem, x25519}, tls.VersionTLS13, aes128, rsaKey, tls.PSSWithSHA256, rsa256},
		{"classical only", []tls.CurveID{tls.X25519}, []string{x25519}, tls.VersionTLS13, aes128, rsaKey, tls.PSSWithSHA256, rsa256},
		{"TLS 1.2 ECDHE", []tls.CurveID{tls.X25519}, []string{x25519}, tls.VersionTLS12, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", rsaKey, tls.PSSWithSHA256, rsa256},
	} {
		t.Run(tc.name, func(t *testing.T) {
			address := loopbackTLS(t, tc.version, tc.groups, tc.key, tc.sig)
			got, err := probe.Scan(t.Context(), address, tc.version, []string{tc.suite})
			require.NoError(t, err)
			want := Suite{Name: tc.suite, TLSGroups: tc.want, TLSSignatureSchemes: []string{tc.scheme}}
			if tc.version == tls.VersionTLS12 {
				want.KexInfo = x25519
			}
			require.Equal(t, []Suite{want}, got)
		})
	}

	t.Run("discover TLS 1.3 suites", func(t *testing.T) {
		address := loopbackTLS(t, tls.VersionTLS13, []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, rsaKey, tls.PSSWithSHA256)
		got, err := probe.Scan(t.Context(), address, tls.VersionTLS13, nil)
		require.NoError(t, err)
		require.Len(t, got, 3)
		for i, suite := range []string{aes128, aes256, "TLS_CHACHA20_POLY1305_SHA256"} {
			require.Equal(t, Suite{Name: suite, TLSGroups: []string{mlkem, x25519}, TLSSignatureSchemes: []string{rsa256}}, got[i])
		}
		got, err = probe.Scan(t.Context(), address, tls.VersionTLS12, nil)
		require.NoError(t, err)
		require.Empty(t, got)
	})
}

func TestOpenSSLProbeLegacyTLSOnLoopback(t *testing.T) {
	path := os.Getenv("CBOM_LENS_TEST_OPENSSL")
	if path == "" {
		t.Skip("set CBOM_LENS_TEST_OPENSSL to an OpenSSL 3.5+ executable")
	}
	t.Setenv("PATH", "")
	probe, err := New(t.Context(), path)
	require.NoError(t, err)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	for _, version := range []uint16{tls.VersionTLS10, tls.VersionTLS11} {
		t.Run(tls.VersionName(version), func(t *testing.T) {
			address := loopbackTLS(t, version, []tls.CurveID{tls.CurveP256}, key, 0,
				tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA)
			got, err := probe.Scan(t.Context(), address, version, nil)
			require.NoError(t, err)
			require.Equal(t, []Suite{
				{Name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"},
				{Name: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"},
			}, got)
			other := uint16(tls.VersionTLS10)
			if version == tls.VersionTLS10 {
				other = tls.VersionTLS11
			}
			got, err = probe.Scan(t.Context(), address, other, nil)
			require.NoError(t, err)
			require.Empty(t, got)
		})
	}
}

func TestOpenSSLProbeTLS12ECDSACertificateGroup(t *testing.T) {
	path := os.Getenv("CBOM_LENS_TEST_OPENSSL")
	if path == "" {
		t.Skip("set CBOM_LENS_TEST_OPENSSL to an OpenSSL 3.5+ executable")
	}
	probe, err := New(t.Context(), path)
	require.NoError(t, err)
	protocol := probe.protocols[tls.VersionTLS12]
	suites, err := selectCiphers(protocol.ciphers, []string{ecdheECDSA})
	require.NoError(t, err)

	for _, tc := range []struct {
		name         string
		serverGroups string
		serverPref   bool
		want         []string
		wantKex      string
	}{
		{"client preference", p256 + ":" + x25519, false, []string{p256, x25519}, p256},
		{"server prefers another exchange curve", p384 + ":" + x25519, true, []string{p384, x25519}, p384},
	} {
		t.Run(tc.name, func(t *testing.T) {
			address := opensslECDSAListener(t, path, tc.serverGroups, tc.serverPref)
			sole, err := probe.handshake(t.Context(), address, protocol, suites, x25519, ecdsa256)
			require.NoError(t, err)
			require.Empty(t, sole.cipher)
			withCertificateCurve, err := probe.handshake(t.Context(), address, protocol, suites, x25519+":"+p256, ecdsa256)
			require.NoError(t, err)
			require.Equal(t, x25519, withCertificateCurve.group)
			if tc.serverPref {
				withPreferredCurve, err := probe.handshake(t.Context(), address, protocol, suites, x25519+":"+p256+":"+p384, ecdsa256)
				require.NoError(t, err)
				require.Equal(t, p384, withPreferredCurve.group)
			}

			got, err := probe.Scan(t.Context(), address, tls.VersionTLS12, []string{ecdheECDSA})
			require.NoError(t, err)
			require.Equal(t, []Suite{{Name: ecdheECDSA, KexInfo: tc.wantKex, TLSGroups: tc.want, TLSSignatureSchemes: []string{ecdsa256}}}, got)
		})
	}
}

func TestOpenSSLProbeSMTPSTARTTLS(t *testing.T) {
	path := os.Getenv("CBOM_LENS_TEST_OPENSSL")
	if path == "" {
		t.Skip("set CBOM_LENS_TEST_OPENSSL to an OpenSSL 3.5+ executable")
	}
	t.Setenv("PATH", "")
	probe, err := New(t.Context(), path)
	require.NoError(t, err)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	for _, tc := range []struct {
		version uint16
		want    Suite
	}{
		{tls.VersionTLS13, Suite{Name: aes128}},
		{tls.VersionTLS12, Suite{Name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", KexInfo: p256}},
	} {
		t.Run(tls.VersionName(tc.version), func(t *testing.T) {
			config := &tls.Config{
				MinVersion:       tc.version,
				MaxVersion:       tc.version,
				Certificates:     []tls.Certificate{loopbackCertificate(t, key, tls.PSSWithSHA256)},
				CurvePreferences: []tls.CurveID{tls.CurveP256},
			}
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			require.NoError(t, err)
			t.Cleanup(func() { _ = listener.Close() })
			server := make(chan error, 1)
			go func() {
				conn, err := listener.Accept()
				if err == nil {
					err = serveTestSMTPUpgrade(conn, config)
				}
				server <- err
			}()

			address := listener.Addr().(*net.TCPAddr).AddrPort()
			got, err := probe.ScanSTARTTLS(t.Context(), address, starttls.SMTP, tc.version, []string{tc.want.Name})
			require.NoError(t, err)
			require.Equal(t, []Suite{tc.want}, got)
			require.NoError(t, <-server)
		})
	}
}

func serveTestSMTPUpgrade(conn net.Conn, config *tls.Config) error {
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		return err
	}
	reader := bufio.NewReader(conn)
	for _, exchange := range []struct{ reply, command string }{
		{"220 localhost ESMTP\r\n", "EHLO localhost\r\n"},
		{"250-localhost\r\n250 STARTTLS\r\n", "STARTTLS\r\n"},
	} {
		if _, err := io.WriteString(conn, exchange.reply); err != nil {
			return err
		}
		command, err := reader.ReadString('\n')
		if err != nil {
			return err
		}
		if command != exchange.command {
			return fmt.Errorf("unexpected SMTP command")
		}
	}
	if _, err := io.WriteString(conn, "220 Ready to start TLS\r\n"); err != nil {
		return err
	}
	secured := tls.Server(conn, config)
	defer func() { _ = secured.Close() }()
	return secured.Handshake()
}

func opensslECDSAListener(t *testing.T, path, groups string, serverPref bool) netip.AddrPort {
	t.Helper()
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	issue := exec.CommandContext(t.Context(), path, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
		"-noenc", "-subj", "/CN=localhost", "-out", cert, "-keyout", key)
	issue.Env = append(issue.Environ(), "OPENSSL_CONF="+os.DevNull)
	require.NoError(t, issue.Run())

	reservation, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	address := reservation.Addr().(*net.TCPAddr).AddrPort()
	require.NoError(t, reservation.Close())
	args := []string{"s_server", "-accept", address.String(), "-tls1_2", "-cert", cert, "-key", key,
		"-www", "-quiet", "-cipher", ecdheECDSASSL + ":@SECLEVEL=0", "-groups", groups, "-sigalgs", ecdsa256}
	if serverPref {
		args = append(args, "-serverpref")
	}
	server := exec.CommandContext(t.Context(), path, args...)
	server.Env = append(server.Environ(), "OPENSSL_CONF="+os.DevNull)
	require.NoError(t, server.Start())
	t.Cleanup(func() {
		_ = server.Process.Kill()
		_ = server.Wait()
	})
	require.Eventually(t, func() bool {
		conn, err := net.DialTimeout("tcp4", address.String(), 50*time.Millisecond)
		if err != nil {
			return false
		}
		_ = conn.Close()
		return true
	}, 2*time.Second, 10*time.Millisecond)
	return address
}

func loopbackCertificate(t *testing.T, key crypto.Signer, scheme tls.SignatureScheme) tls.Certificate {
	t.Helper()
	certTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, certTemplate, certTemplate, key.Public(), key)
	require.NoError(t, err)
	certificate := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	if scheme != 0 {
		certificate.SupportedSignatureAlgorithms = []tls.SignatureScheme{scheme}
	}
	return certificate
}

func loopbackTLS(t *testing.T, version uint16, groups []tls.CurveID, key crypto.Signer, scheme tls.SignatureScheme, suites ...uint16) netip.AddrPort {
	t.Helper()
	certificate := loopbackCertificate(t, key, scheme)
	listener, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{
		MinVersion:       version,
		MaxVersion:       version,
		CurvePreferences: groups,
		Certificates:     []tls.Certificate{certificate},
		CipherSuites:     suites,
	})
	require.NoError(t, err)
	done := make(chan struct{})
	t.Cleanup(func() {
		_ = listener.Close()
		<-done
	})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(time.Second))
			_ = conn.(*tls.Conn).HandshakeContext(t.Context())
			_ = conn.Close()
		}
	}()
	return listener.Addr().(*net.TCPAddr).AddrPort()
}
