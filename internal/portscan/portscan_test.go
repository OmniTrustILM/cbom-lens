package portscan

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/starttls"
	"github.com/OmniTrustILM/cbom-lens/internal/tlsprobe"
	"github.com/stretchr/testify/require"
)

type testProber func(context.Context, netip.AddrPort, uint16, []string) ([]tlsprobe.Suite, error)

func (p testProber) Scan(ctx context.Context, address netip.AddrPort, version uint16, suites []string) ([]tlsprobe.Suite, error) {
	return p(ctx, address, version, suites)
}

func (p testProber) ScanSTARTTLS(context.Context, netip.AddrPort, starttls.Protocol, uint16, []string) ([]tlsprobe.Suite, error) {
	return nil, nil
}

func TestScanFindsDirectTLSWithoutNmap(t *testing.T) {
	t.Setenv("PATH", "")
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(server.Close)
	address := server.Listener.Addr().(*net.TCPAddr).AddrPort()
	plain, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = plain.Close() })
	plainPort := plain.Addr().(*net.TCPAddr).Port
	probe := testProber(func(_ context.Context, addr netip.AddrPort, version uint16, _ []string) ([]tlsprobe.Suite, error) {
		if addr == address && version == tls.VersionTLS13 {
			return []tlsprobe.Suite{{Name: "TLS_AES_128_GCM_SHA256", TLSGroups: []string{"X25519MLKEM768"}}}, nil
		}
		return nil, nil
	})
	portList := strconv.Itoa(int(address.Port())) + "," + strconv.Itoa(plainPort)
	result, err := Scan(t.Context(), address.Addr(), portList, probe)
	require.NoError(t, err)
	require.Equal(t, address.Addr().String(), result.Address)
	require.Equal(t, model.NativeTCPScanSource, result.Source)
	require.Len(t, result.Ports, 1)
	port := result.Ports[0]
	require.Equal(t, int(address.Port()), port.PortNumber)
	require.True(t, port.DirectTLS)
	require.Len(t, port.Ciphers, 1)
	row := port.Ciphers[0]
	require.Equal(t, "TLSv1.3", row.Name)
	require.True(t, row.DirectProbe)
	require.Equal(t, []model.SSLCipher{{
		Name:      "TLS_AES_128_GCM_SHA256",
		TLSGroups: []string{"X25519MLKEM768"},
		Detectors: []string{model.OpenSSLCipherDetector},
	}}, row.Ciphers)
	require.NotNil(t, row.Certificate)
	require.NotNil(t, row.Certificate.Cert)
	require.NotZero(t, row.CertificateCipherSuite)
}

func TestScanTargetsBoundsActiveHostsDuringCancellation(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	endpoint := listener.Addr().(*net.TCPAddr).AddrPort()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	started := make(chan struct{}, 8)
	addresses := func(yield func(netip.Addr) bool) {
		for range cap(started) {
			if !yield(endpoint.Addr()) {
				return
			}
		}
	}
	probe := testProber(func(ctx context.Context, _ netip.AddrPort, version uint16, _ []string) ([]tlsprobe.Suite, error) {
		if version == tls.VersionTLS13 {
			started <- struct{}{}
			<-ctx.Done()
		}
		return nil, ctx.Err()
	})
	done := make(chan error, 1)
	go func() {
		var scanErr error
		for _, err := range ScanTargets(ctx, addresses, strconv.Itoa(int(endpoint.Port())), probe) {
			scanErr = err
		}
		done <- scanErr
	}()
	for range 2 {
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("two hosts did not reach TLS probing")
		}
	}
	select {
	case <-started:
		t.Fatal("more than two hosts started")
	case <-time.After(100 * time.Millisecond):
	}
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(time.Second):
		t.Fatal("target scan did not stop after cancellation")
	}
}

func TestScanTargetsRejectsInvalidPortSelectionBeforeConsumingAddresses(t *testing.T) {
	probe := testProber(func(context.Context, netip.AddrPort, uint16, []string) ([]tlsprobe.Suite, error) {
		return nil, nil
	})
	addresses := func(func(netip.Addr) bool) {
		t.Error("addresses were consumed before port selection was validated")
	}
	var scanErrors []error
	for _, err := range ScanTargets(t.Context(), addresses, "0", probe) {
		scanErrors = append(scanErrors, err)
	}
	require.Len(t, scanErrors, 1)
	require.ErrorContains(t, scanErrors[0], "invalid TCP port or range")
}

func TestScanTargetsDoesNotConsumeAddressesAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	probe := testProber(func(context.Context, netip.AddrPort, uint16, []string) ([]tlsprobe.Suite, error) {
		return nil, nil
	})
	addresses := func(func(netip.Addr) bool) {
		t.Error("addresses were consumed after cancellation")
	}
	var scanErrors []error
	for _, err := range ScanTargets(ctx, addresses, "443", probe) {
		scanErrors = append(scanErrors, err)
	}
	require.Len(t, scanErrors, 1)
	require.ErrorIs(t, scanErrors[0], context.Canceled)
}

func TestScanTargetResultsRetainsConfirmedInventoryAfterCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		address := netip.MustParseAddr("192.0.2.1")
		want := model.Nmap{
			Address: address.String(), Source: model.NativeTCPScanSource,
			Ports: []model.NmapPort{{PortNumber: 443, State: "open", Protocol: "tcp", DirectTLS: true}},
		}
		addresses := func(yield func(netip.Addr) bool) {
			if yield(address) {
				<-ctx.Done()
				yield(netip.MustParseAddr("192.0.2.2"))
			}
		}

		var results []model.Nmap
		var scanErrors []error
		scanTargetResults(ctx, addresses, func(ctx context.Context, addr netip.Addr) (model.Nmap, error) {
			if addr != address {
				t.Error("started another target after cancellation")
			}
			cancel()
			return want, ctx.Err()
		}, func(result model.Nmap, err error) bool {
			results = append(results, result)
			scanErrors = append(scanErrors, err)
			return true
		})

		require.Equal(t, []model.Nmap{want}, results)
		require.Len(t, scanErrors, 1)
		require.ErrorIs(t, scanErrors[0], context.Canceled)
	})
}

func TestScanTargetResultsCancelsWorkWhenConsumerStops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		first := netip.MustParseAddr("192.0.2.1")
		second := netip.MustParseAddr("192.0.2.2")
		secondStarted := make(chan struct{})
		secondDone := make(chan error, 1)

		scanTargetResults(t.Context(), slices.Values([]netip.Addr{first, second}), func(ctx context.Context, addr netip.Addr) (model.Nmap, error) {
			if addr == second {
				close(secondStarted)
				<-ctx.Done()
				secondDone <- ctx.Err()
				return model.Nmap{}, ctx.Err()
			}
			<-secondStarted
			return model.Nmap{Address: addr.String()}, nil
		}, func(result model.Nmap, err error) bool {
			require.NoError(t, err)
			require.Equal(t, first.String(), result.Address)
			return false
		})

		synctest.Wait()
		select {
		case err := <-secondDone:
			require.ErrorIs(t, err, context.Canceled)
		default:
			t.Fatal("outstanding work did not stop when the consumer returned")
		}
	})
}

func TestScanLinksDifferentLeavesByTLSVersion(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	leafForVersion := func(serial int64) tls.Certificate {
		template := &x509.Certificate{SerialNumber: big.NewInt(serial), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
		require.NoError(t, err)
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private}
	}
	leaf12, leaf13 := leafForVersion(12), leafForVersion(13)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		leaf := leaf12
		if slices.Contains(hello.SupportedVersions, tls.VersionTLS13) {
			leaf = leaf13
		}
		return &tls.Config{Certificates: []tls.Certificate{leaf}}, nil
	}}
	server.StartTLS()
	t.Cleanup(server.Close)
	endpoint := server.Listener.Addr().(*net.TCPAddr).AddrPort()
	probe := testProber(func(_ context.Context, _ netip.AddrPort, version uint16, _ []string) ([]tlsprobe.Suite, error) {
		switch version {
		case tls.VersionTLS12:
			return []tlsprobe.Suite{{Name: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}}, nil
		case tls.VersionTLS13:
			return []tlsprobe.Suite{{Name: "TLS_AES_128_GCM_SHA256"}}, nil
		default:
			return nil, nil
		}
	})

	inventory, err := Scan(t.Context(), endpoint.Addr(), strconv.Itoa(int(endpoint.Port())), probe)
	require.NoError(t, err)
	require.Len(t, inventory.Ports, 1)
	for _, endpointRefs := range []bool{false, true} {
		cv := cdxprops.NewConverter().WithTLSCapabilities(endpointRefs)
		detections := cv.Nmap(t.Context(), inventory)
		require.Len(t, detections, 1)
		want := map[string][]byte{"1.2": leaf12.Certificate[0], "1.3": leaf13.Certificate[0]}
		assertTLSLeafRefs(t, cv, detections[0].Components, want)
	}
}

func assertTLSLeafRefs(t *testing.T, cv cdxprops.Converter, components []cdx.Component, leaves map[string][]byte) {
	t.Helper()
	refs := make(map[string][]cdx.BOMReference)
	for _, component := range components {
		if cp := component.CryptoProperties; cp != nil && cp.ProtocolProperties != nil && cp.ProtocolProperties.CryptoRefArray != nil {
			refs[cp.ProtocolProperties.Version] = *cp.ProtocolProperties.CryptoRefArray
		}
	}
	for version, der := range leaves {
		leaf, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		components := cv.CertHit(t.Context(), model.CertHit{Cert: leaf}).Components
		index := slices.IndexFunc(components, func(component cdx.Component) bool {
			return component.CryptoProperties.AssetType == cdx.CryptoAssetTypeCertificate
		})
		require.GreaterOrEqual(t, index, 0)
		require.Equal(t, []cdx.BOMReference{cdx.BOMReference(components[index].BOMRef)}, refs[version], version)
	}
}

func TestEnrichRetainsNmapDataAndAddsNewSuites(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(server.Close)
	endpoint := server.Listener.Addr().(*net.TCPAddr).AddrPort()
	legacy := model.SSLCipher{Name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", KexInfo: "x25519"}
	result := model.Nmap{Address: endpoint.Addr().String(), Ports: []model.NmapPort{{
		PortNumber: int(endpoint.Port()),
		State:      "open",
		Protocol:   "tcp",
		Service:    model.NmapService{Name: "tcpwrapped"},
		TLSCerts:   []model.CertHit{{}},
		Ciphers: []model.SSLEnumCiphers{
			{Name: "TLSv1.2", Ciphers: []model.SSLCipher{legacy}},
			{Name: "TLSv1.3", Ciphers: []model.SSLCipher{{Name: "TLS_AKE_WITH_AES_128_GCM_SHA256", KexInfo: "x25519"}}},
		},
	}}}
	probe := testProber(func(_ context.Context, _ netip.AddrPort, version uint16, _ []string) ([]tlsprobe.Suite, error) {
		if version == tls.VersionTLS12 {
			return nil, context.DeadlineExceeded
		}
		if version != tls.VersionTLS13 {
			return nil, nil
		}
		return []tlsprobe.Suite{
			{Name: "TLS_AES_128_GCM_SHA256", TLSGroups: []string{"X25519MLKEM768", "x25519"}},
			{Name: "TLS_AES_128_CCM_SHA256", TLSGroups: []string{"x25519"}},
		}, nil
	})
	Enrich(t.Context(), endpoint.Addr(), &result, probe)
	require.True(t, result.Ports[0].DirectTLS)
	require.Len(t, result.Ports[0].Ciphers, 2)
	leaf := result.Ports[0].Ciphers[1].Certificate
	require.NotNil(t, leaf)
	require.Equal(t, server.Certificate().Raw, leaf.Cert.Raw)
	leafSuite := result.Ports[0].Ciphers[1].CertificateCipherSuite
	require.NotZero(t, leafSuite)
	require.Equal(t, []model.SSLEnumCiphers{
		{Name: "TLSv1.2", Ciphers: []model.SSLCipher{legacy}},
		{Name: "TLSv1.3", DirectProbe: true, Certificate: leaf, CertificateCipherSuite: leafSuite, Ciphers: []model.SSLCipher{
			{
				Name: "TLS_AKE_WITH_AES_128_GCM_SHA256", KexInfo: "x25519", TLSGroups: []string{"X25519MLKEM768", "x25519"},
				Detectors: []string{model.OpenSSLCipherDetector},
				Observations: []model.TLSCipherObservation{
					{KexInfo: "x25519"}, {Detector: model.OpenSSLCipherDetector},
				},
			},
			{Name: "TLS_AES_128_CCM_SHA256", TLSGroups: []string{"x25519"}, Detectors: []string{model.OpenSSLCipherDetector}},
		}},
	}, result.Ports[0].Ciphers)
}

func TestEnrichAllowsSlowWindowsEndpoint(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		address := netip.MustParseAddr("127.0.0.1")
		result := model.Nmap{Ports: []model.NmapPort{{
			PortNumber: 8443,
			State:      "open",
			Protocol:   "tcp",
			Service:    model.NmapService{Name: "https"},
			TLSCerts:   []model.CertHit{{}},
		}}}
		parent, cancel := context.WithCancel(t.Context())
		defer cancel()
		probe := testProber(func(ctx context.Context, _ netip.AddrPort, version uint16, _ []string) ([]tlsprobe.Suite, error) {
			if version != tls.VersionTLS13 {
				return nil, ctx.Err()
			}
			defer cancel()
			select {
			case <-time.After(46 * time.Second):
				return []tlsprobe.Suite{{Name: "TLS_AES_128_GCM_SHA256"}}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		})
		Enrich(parent, address, &result, probe)
		if runtime.GOOS == "windows" {
			require.True(t, result.Ports[0].DirectTLS)
			require.Equal(t, []model.SSLEnumCiphers{{Name: "TLSv1.3", DirectProbe: true, Ciphers: []model.SSLCipher{{Name: "TLS_AES_128_GCM_SHA256"}}}}, result.Ports[0].Ciphers)
		} else {
			require.Empty(t, result.Ports[0].Ciphers)
		}
	})
}

func TestConfiguredPorts(t *testing.T) {
	ports, err := configuredPorts(" 443, 442-444,65535")
	require.NoError(t, err)
	require.Equal(t, []uint16{442, 443, 444, 65535}, ports)
	for _, invalid := range []string{"0", "65536", "444-443", "https", "80,"} {
		_, err := configuredPorts(invalid)
		require.Error(t, err, "%q", invalid)
	}
}

func TestConfiguredPortsWithOmittedRangeBounds(t *testing.T) {
	ports, err := configuredPorts("-3, 65534-")
	require.NoError(t, err)
	require.Equal(t, []uint16{1, 2, 3, 65534, 65535}, ports)
	ports, err = configuredPorts("-")
	require.NoError(t, err)
	require.Len(t, ports, 65535)
	require.Equal(t, uint16(1), ports[0])
	require.Equal(t, uint16(65535), ports[len(ports)-1])
}

func TestVerifiedCiphersKeepsObservedKeyExchange(t *testing.T) {
	const first = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
	const second = "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
	known := []model.SSLCipher{{Name: first, KexInfo: "secp256r1", Detectors: []string{model.NmapCipherDetector}}}
	verified := []tlsprobe.Suite{{Name: first, KexInfo: "x25519"}, {Name: second, KexInfo: "x25519"}}
	merged, ok := verifiedCiphers(known, verified)
	require.True(t, ok)
	require.Equal(t, []model.SSLCipher{
		{
			Name: first, KexInfo: "secp256r1", Detectors: []string{model.NmapCipherDetector, model.OpenSSLCipherDetector},
			Observations: []model.TLSCipherObservation{
				{Detector: model.NmapCipherDetector, KexInfo: "secp256r1"},
				{Detector: model.OpenSSLCipherDetector, KexInfo: "x25519"},
			},
		},
		{Name: second, KexInfo: "x25519", Detectors: []string{model.OpenSSLCipherDetector}},
	}, merged)
}
