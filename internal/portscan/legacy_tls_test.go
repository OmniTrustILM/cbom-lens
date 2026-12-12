package portscan

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/tlsprobe"
	"github.com/stretchr/testify/require"
)

func TestScanFindsGoLegacyTLSSuites(t *testing.T) {
	for _, tc := range []struct {
		name       string
		version    uint16
		suites     []uint16
		cipherRows []model.SSLCipher
	}{
		{"TLSv1.0", tls.VersionTLS10, []uint16{tls.TLS_RSA_WITH_RC4_128_SHA}, []model.SSLCipher{
			{Name: "TLS_RSA_WITH_RC4_128_SHA", Identifiers: []string{"0x00", "0x05"}, Detectors: []string{model.GoTLSCipherDetector}},
		}},
		{"TLSv1.1", tls.VersionTLS11, []uint16{tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA}, []model.SSLCipher{
			{Name: "TLS_RSA_WITH_3DES_EDE_CBC_SHA", Identifiers: []string{"0x00", "0x0A"}, Detectors: []string{model.GoTLSCipherDetector}},
		}},
		{"TLSv1.2", tls.VersionTLS12, []uint16{tls.TLS_RSA_WITH_RC4_128_SHA, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA}, []model.SSLCipher{
			{Name: "TLS_RSA_WITH_RC4_128_SHA", Identifiers: []string{"0x00", "0x05"}, Detectors: []string{model.GoTLSCipherDetector}},
			{Name: "TLS_RSA_WITH_3DES_EDE_CBC_SHA", Identifiers: []string{"0x00", "0x0A"}, Detectors: []string{model.GoTLSCipherDetector}},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := startLegacyTLSTestServer(t, &tls.Config{
				MinVersion: tc.version, MaxVersion: tc.version, CipherSuites: tc.suites,
			})
			probe := testProber(func(context.Context, netip.AddrPort, uint16, []string) ([]tlsprobe.Suite, error) {
				return nil, nil
			})
			row := scanLegacyTLSTestPort(t, server, probe)
			require.Equal(t, tc.name, row.Name)
			require.True(t, row.LegacyProbe)
			require.ElementsMatch(t, tc.cipherRows, row.Ciphers)
			require.NotNil(t, row.Certificate)
			require.Equal(t, server.Certificate().Raw, row.Certificate.Cert.Raw)
		})
	}
}

func TestScanPreservesModernVersionLeafWithGoLegacyTLS(t *testing.T) {
	strongLeaf := legacyTLSTestCertificate(t, 1)
	weakLeaf := legacyTLSTestCertificate(t, 2)
	config := &tls.Config{
		MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_RC4_128_SHA},
	}
	config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		selected := strongLeaf
		if slices.Contains(hello.CipherSuites, tls.TLS_RSA_WITH_RC4_128_SHA) {
			selected = weakLeaf
		}
		negotiated := config.Clone()
		negotiated.GetConfigForClient = nil
		negotiated.Certificates = []tls.Certificate{selected}
		return negotiated, nil
	}
	server := startLegacyTLSTestServer(t, config)
	modern := tlsprobe.Suite{Name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", TLSGroups: []string{"x25519"}}
	probe := testProber(func(_ context.Context, _ netip.AddrPort, version uint16, _ []string) ([]tlsprobe.Suite, error) {
		if version == tls.VersionTLS12 {
			return []tlsprobe.Suite{modern}, nil
		}
		return nil, nil
	})
	row := scanLegacyTLSTestPort(t, server, probe)
	require.Equal(t, "TLSv1.2", row.Name)
	require.False(t, row.LegacyProbe)
	require.NotNil(t, row.Certificate)
	require.Equal(t, strongLeaf.Certificate[0], row.Certificate.Cert.Raw)
	require.Len(t, row.Ciphers, 2)
	require.Equal(t, modern.Name, row.Ciphers[0].Name)
	require.Equal(t, modern.TLSGroups, row.Ciphers[0].TLSGroups)
	require.Equal(t, model.SSLCipher{Name: "TLS_RSA_WITH_RC4_128_SHA", Identifiers: []string{"0x00", "0x05"}, Detectors: []string{model.GoTLSCipherDetector}}, row.Ciphers[1])
}

func TestScanCollectsLeafFromTLS12RSASuite(t *testing.T) {
	t.Setenv("GODEBUG", "tlsrsakex=0")
	const suite = tls.TLS_RSA_WITH_AES_128_GCM_SHA256
	server := startLegacyTLSTestServer(t, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{suite},
	})
	probe := testProber(func(_ context.Context, _ netip.AddrPort, version uint16, _ []string) ([]tlsprobe.Suite, error) {
		if version == tls.VersionTLS12 {
			return []tlsprobe.Suite{{Name: tls.CipherSuiteName(suite)}}, nil
		}
		return nil, nil
	})

	row := scanLegacyTLSTestPort(t, server, probe)
	require.Equal(t, "TLSv1.2", row.Name)
	require.True(t, row.DirectProbe)
	require.NotNil(t, row.Certificate)
	require.Equal(t, server.Certificate().Raw, row.Certificate.Cert.Raw)
	require.Equal(t, suite, row.CertificateCipherSuite)
}

func TestGoLegacyTLSHonorsShorterCallerDeadline(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	started := time.Now()
	var port model.NmapPort
	scanGoLegacyTLS(ctx, listener.Addr().(*net.TCPAddr).AddrPort(), &port)
	require.ErrorIs(t, ctx.Err(), context.DeadlineExceeded)
	require.Less(t, time.Since(started), goLegacyTLSBudget)
	require.Empty(t, port.Ciphers)
}

func TestScanTargetsFindsGoLegacyTLSSuiteOnNonLoopbackListener(t *testing.T) {
	listener := nonLoopbackIPv4Listener(t)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	require.NoError(t, server.Listener.Close())
	server.Listener = listener
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA},
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	endpoint := listener.Addr().(*net.TCPAddr).AddrPort()
	probe := testProber(func(context.Context, netip.AddrPort, uint16, []string) ([]tlsprobe.Suite, error) {
		return nil, nil
	})
	var inventories []model.Nmap
	addresses := slices.Values([]netip.Addr{endpoint.Addr()})
	for inventory, err := range ScanTargets(t.Context(), addresses, strconv.Itoa(int(endpoint.Port())), probe) {
		require.NoError(t, err)
		inventories = append(inventories, inventory)
	}
	require.Len(t, inventories, 1)
	require.Equal(t, endpoint.Addr().String(), inventories[0].Address)
	require.Len(t, inventories[0].Ports, 1)
	port := inventories[0].Ports[0]
	require.Equal(t, int(endpoint.Port()), port.PortNumber)
	require.True(t, port.DirectTLS)
	require.Len(t, port.Ciphers, 1)
	require.Equal(t, "TLS_RSA_WITH_3DES_EDE_CBC_SHA", port.Ciphers[0].Ciphers[0].Name)
	require.NotNil(t, port.Ciphers[0].Certificate)
	require.Equal(t, endpoint.String(), port.Ciphers[0].Certificate.Location)
}

func nonLoopbackIPv4Listener(t *testing.T) net.Listener {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	require.NoError(t, err)
	for _, candidate := range addrs {
		addr, ok := candidate.(*net.IPNet)
		if !ok || addr.IP.To4() == nil || !addr.IP.IsGlobalUnicast() {
			continue
		}
		listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: addr.IP})
		require.NoError(t, err)
		t.Cleanup(func() { _ = listener.Close() })
		return listener
	}
	t.Skip("no non-loopback IPv4 address is available for a local listener")
	return nil
}

func scanLegacyTLSTestPort(t *testing.T, server *httptest.Server, probe prober) model.SSLEnumCiphers {
	t.Helper()
	endpoint := server.Listener.Addr().(*net.TCPAddr).AddrPort()
	inventory, err := Scan(t.Context(), endpoint.Addr(), strconv.Itoa(int(endpoint.Port())), probe)
	require.NoError(t, err)
	require.Len(t, inventory.Ports, 1)
	require.True(t, inventory.Ports[0].DirectTLS)
	require.Len(t, inventory.Ports[0].Ciphers, 1)
	return inventory.Ports[0].Ciphers[0]
}

func startLegacyTLSTestServer(t *testing.T, config *tls.Config) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func legacyTLSTestCertificate(t *testing.T, serial int64) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, key.Public(), key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
