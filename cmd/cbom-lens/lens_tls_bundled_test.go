//go:build bundledopenssl && !sensor_minimal

package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/stretchr/testify/require"
)

func TestLensBundledTLSWithoutPATH(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	ports := bundledTLSFixture(t)
	output := bundledTLSOutput(t, ports, "1.7", "0")
	var document cdx.BOM
	require.NoError(t, json.Unmarshal([]byte(output), &document))
	var protocols []*cdx.CryptoProtocolProperties
	for _, component := range *document.Components {
		if cp := component.CryptoProperties; cp != nil && cp.ProtocolProperties != nil {
			protocols = append(protocols, cp.ProtocolProperties)
		}
	}
	require.Len(t, protocols, 1)
	require.Equal(t, "1.3", protocols[0].Version)
	require.NotNil(t, protocols[0].CipherSuites)
	require.NotEmpty(t, *protocols[0].CipherSuites)
	for _, suite := range *protocols[0].CipherSuites {
		require.NotNil(t, suite.TLSGroups, suite.Name)
		require.Equal(t, []string{"X25519MLKEM768", "x25519"}, *suite.TLSGroups, suite.Name)
		require.NotNil(t, suite.TLSSignatureSchemes, suite.Name)
		require.Contains(t, *suite.TLSSignatureSchemes, "rsa_pss_rsae_sha256", suite.Name)
	}

	legacy := bundledTLSOutput(t, ports, "1.6", "0")
	require.Contains(t, legacy, `"specVersion": "1.6"`)
	require.Contains(t, legacy, `"TLS_AES_128_GCM_SHA256"`)
	require.Contains(t, legacy, `"cryptoRefArray"`)
	require.NotContains(t, legacy, `"tlsGroups"`)
	require.NotContains(t, legacy, `"tlsSignatureSchemes"`)
	require.NotContains(t, legacy, `"relatedCryptographicAssets"`)
}

func TestLensBundledTLSTargetWithoutNmap(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	addresses, err := net.InterfaceAddrs()
	require.NoError(t, err)
	var addr netip.Addr
	for _, address := range addresses {
		prefix, err := netip.ParsePrefix(address.String())
		if err == nil && prefix.Addr().Is4() && prefix.Addr().IsPrivate() {
			addr = prefix.Addr()
			break
		}
	}
	if !addr.IsValid() {
		t.Skip("the remote TLS fixture needs a local private IPv4 interface")
	}

	listener, err := net.Listen("tcp4", net.JoinHostPort(addr.String(), "0"))
	require.NoError(t, err)
	server := &httptest.Server{
		Listener: listener,
		Config:   &http.Server{Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})},
		TLS:      &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13},
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	endpoint := listener.Addr().(*net.TCPAddr).AddrPort()
	ports := model.Ports{
		Enabled: true, IPv4: true, Ports: strconv.Itoa(int(endpoint.Port())),
		Targets: []string{netip.PrefixFrom(addr, addr.BitLen()).String()},
	}
	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			doc := targetScanBOM(t, ports, version, "0")
			require.NotNil(t, doc.Components)
			index := slices.IndexFunc(*doc.Components, func(component cdx.Component) bool {
				return component.CryptoProperties != nil && component.CryptoProperties.AssetType == cdx.CryptoAssetTypeCertificate
			})
			require.NotEqual(t, -1, index)
			requireTargetLocations(t, (*doc.Components)[index], "tcp://"+endpoint.String())
		})
	}
}

func TestLensBundledTLSTargetWithUnavailableProbe(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "missing")
	t.Setenv("TMPDIR", dir)
	t.Setenv("TEMP", dir)
	t.Setenv("TMP", dir)
	ports := model.Ports{Enabled: true, IPv4: true, Ports: "443", Targets: []string{"127.0.0.1"}}
	targetScanBOM(t, ports, "1.7", "1")
}

func TestLensBundledTLSLegacyWithoutPATH(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	for _, fixture := range []struct {
		version uint16
		want    string
	}{
		{tls.VersionTLS10, "1.0"},
		{tls.VersionTLS11, "1.1"},
	} {
		t.Run(fixture.want, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			server.TLS = &tls.Config{
				MinVersion:   fixture.version,
				MaxVersion:   fixture.version,
				CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA},
			}
			server.StartTLS()
			t.Cleanup(server.Close)
			port := strconv.Itoa(server.Listener.Addr().(*net.TCPAddr).Port)
			ports := model.Ports{Enabled: true, IPv4: true, Ports: port}
			output := bundledTLSOutput(t, ports, "1.7", "0")
			var document cdx.BOM
			require.NoError(t, json.Unmarshal([]byte(output), &document))
			require.NotNil(t, document.Components)
			components := *document.Components
			index := slices.IndexFunc(components, func(component cdx.Component) bool {
				return component.CryptoProperties != nil && component.CryptoProperties.ProtocolProperties != nil
			})
			require.NotEqual(t, -1, index)
			protocol := components[index].CryptoProperties.ProtocolProperties
			require.Equal(t, fixture.want, protocol.Version)
			require.NotNil(t, protocol.CipherSuites)
			require.Len(t, *protocol.CipherSuites, 1)
			require.Equal(t, "TLS_RSA_WITH_AES_128_CBC_SHA", (*protocol.CipherSuites)[0].Name)
			require.Nil(t, (*protocol.CipherSuites)[0].TLSSignatureSchemes)
			require.NotNil(t, protocol.RelatedCryptographicAssets)
			require.Len(t, *protocol.RelatedCryptographicAssets, 1)
			related := (*protocol.RelatedCryptographicAssets)[0]
			require.Equal(t, "certificate", related.Type)
			certificate := slices.IndexFunc(components, func(component cdx.Component) bool {
				return component.BOMRef == related.Ref
			})
			require.NotEqual(t, -1, certificate)
			require.NotNil(t, components[certificate].Hashes)
			require.Contains(t, *components[certificate].Hashes, cdx.Hash{
				Algorithm: cdx.HashAlgoSHA256, Value: fmt.Sprintf("%x", sha256.Sum256(server.Certificate().Raw)),
			})
		})
	}
}

func TestLensBundledTLSMigratesMissingNmap(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	ports := bundledTLSFixture(t)
	for _, binary := range []string{filepath.Join(dir, "missing-nmap"), "missing-nmap"} {
		ports.Binary = binary
		for _, version := range []string{"1.6", "1.7"} {
			output := bundledTLSOutput(t, ports, version, "0")
			require.Contains(t, output, `"TLS_AES_128_GCM_SHA256"`)
		}
	}
}

func TestLensBundledTLSPrefersNativeAndPreservesExplicitNmap(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the nmap fixture uses a POSIX shell")
	}
	dir := t.TempDir()
	fixture := filepath.Join(dir, "nmap")
	marker := filepath.Join(dir, "called")
	t.Setenv("PATH", dir)
	t.Setenv("CBOM_LENS_TEST_NMAP_MARKER", marker)
	t.Setenv("CBOM_LENS_TEST_NMAP_PORT", "")
	fail := "#!/bin/sh\nprintf called > \"$CBOM_LENS_TEST_NMAP_MARKER\"\nexit 1\n"
	require.NoError(t, os.WriteFile(fixture, []byte(fail), 0o700))
	ports := bundledTLSFixture(t)
	for _, version := range []string{"1.6", "1.7"} {
		require.Contains(t, bundledTLSOutput(t, ports, version, "0"), `"TLS_AES_128_GCM_SHA256"`)
		require.NoFileExists(t, marker)
	}

	ports.Binary = fixture
	for _, version := range []string{"1.6", "1.7"} {
		require.NotContains(t, bundledTLSOutput(t, ports, version, "1"), `"TLS_AES_128_GCM_SHA256"`)
		require.FileExists(t, marker)
	}

	// A compatible pinned scanner still runs. Return discovery with no cipher
	// rows so the final suites prove that both schema versions enrich its result.
	t.Setenv("CBOM_LENS_TEST_NMAP_PORT", ports.Ports)
	success := "#!/bin/sh\nprintf called > \"$CBOM_LENS_TEST_NMAP_MARKER\"\nprintf '%s' '<nmaprun><host><status state=\"up\"/><address addr=\"127.0.0.1\" addrtype=\"ipv4\"/><ports><port protocol=\"tcp\" portid=\"'\"$CBOM_LENS_TEST_NMAP_PORT\"'\"><state state=\"open\"/><service name=\"https\" tunnel=\"ssl\"/></port></ports></host></nmaprun>'\n"
	require.NoError(t, os.WriteFile(fixture, []byte(success), 0o700))
	for _, version := range []string{"1.6", "1.7"} {
		require.NoError(t, os.Remove(marker))
		require.Contains(t, bundledTLSOutput(t, ports, version, "0"), `"TLS_AES_128_GCM_SHA256"`)
		require.FileExists(t, marker)
	}
}

func TestLensBundledTLSDefaultConfigEnablesNativePorts(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	t.Setenv("DOCKER_HOST", "")
	t.Setenv("PODMAN_SOCKET", "")
	ports := model.DefaultConfig(t.Context()).Ports
	require.Equal(t, model.Ports{Enabled: true, IPv4: true, IPv6: true, Ports: "1-65535"}, ports)
}

func bundledTLSFixture(t *testing.T) model.Ports {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return model.Ports{Enabled: true, IPv4: true, Ports: strconv.Itoa(server.Listener.Addr().(*net.TCPAddr).Port)}
}

func bundledTLSOutput(t *testing.T, ports model.Ports, version, wantSourceErrors string) string {
	t.Helper()
	prefix := fmt.Sprintf("%s_%d", t.Name(), time.Now().UnixNano())
	counter := stats.New(prefix)
	lens, err := NewLens(t.Context(), counter, model.Scan{Ports: ports, CBOM: model.CBOM{Version: version}})
	require.NoError(t, err)
	var output bytes.Buffer
	require.NoError(t, lens.Do(t.Context(), &output))
	require.Equal(t, wantSourceErrors, maps.Collect(counter.Stats())[prefix+"_sources_errors"])
	return output.String()
}
