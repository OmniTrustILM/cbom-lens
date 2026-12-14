//go:build bundledopenssl && !sensor_minimal

package main

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/stretchr/testify/require"
)

func TestLensBundledTLSSTARTTLSWithoutPATH(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	certificateSource := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	certificate := certificateSource.TLS.Certificates[0]
	certificateSource.Close()
	endpoint := runSMTPSTARTTLSFixture(t, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{certificate},
		CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
	})
	closedUpgrade := runSMTPSTARTTLSFixture(t, nil)
	ports := model.Ports{Enabled: true, IPv4: true, Ports: fmt.Sprintf("%d,%d", endpoint.Port, closedUpgrade.Port)}
	output := bundledTLSOutput(t, ports, "1.7", "0")

	var document cdx.BOM
	require.NoError(t, json.Unmarshal([]byte(output), &document))
	require.NotNil(t, document.Components)
	components := *document.Components
	var protocols []cdx.Component
	for _, component := range components {
		if cp := component.CryptoProperties; cp != nil && cp.ProtocolProperties != nil {
			protocols = append(protocols, component)
		}
	}
	require.Len(t, protocols, 1)
	require.Equal(t, "SMTP STARTTLS", protocols[0].Description)
	require.NotNil(t, protocols[0].Evidence)
	requireTargetLocations(t, protocols[0], "tcp://"+endpoint.String())
	var details model.ObservationContext
	require.NoError(t, json.Unmarshal([]byte((*protocols[0].Evidence.Occurrences)[0].AdditionalContext), &details))
	require.Equal(t, "starttls-capability-probe", details.Method)
	require.Equal(t, "openssl", details.Detector)
	require.Equal(t, "smtp", details.Target.Service)
	require.Equal(t, "TLSv1.2", details.Protocol)
	require.Equal(t, model.EvidenceSuccessfulProbe, details.Role)
	require.False(t, details.ObservedAt.IsZero())
	protocol := protocols[0].CryptoProperties.ProtocolProperties
	require.Equal(t, cdx.CryptoProtocolTypeTLS, protocol.Type)
	require.Equal(t, "1.2", protocol.Version)
	require.NotNil(t, protocol.CipherSuites)
	require.Len(t, *protocol.CipherSuites, 1)
	require.Equal(t, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", (*protocol.CipherSuites)[0].Name)
	require.NotNil(t, protocol.RelatedCryptographicAssets)
	require.Len(t, *protocol.RelatedCryptographicAssets, 1)
	leaf := slices.IndexFunc(components, func(component cdx.Component) bool {
		return component.BOMRef == (*protocol.RelatedCryptographicAssets)[0].Ref
	})
	require.NotEqual(t, -1, leaf)
	require.NotNil(t, components[leaf].Hashes)
	require.Contains(t, *components[leaf].Hashes, cdx.Hash{
		Algorithm: cdx.HashAlgoSHA256, Value: fmt.Sprintf("%x", sha256.Sum256(certificate.Certificate[0])),
	})
}

func runSMTPSTARTTLSFixture(t *testing.T, config *tls.Config) *net.TCPAddr {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	var connections sync.WaitGroup
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			connections.Go(func() { serveSMTPSTARTTLSFixture(conn, config) })
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		<-done
		connections.Wait()
	})
	return listener.Addr().(*net.TCPAddr)
}

func serveSMTPSTARTTLSFixture(conn net.Conn, config *tls.Config) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	reader := bufio.NewReader(conn)
	for _, exchange := range []struct{ reply, command string }{
		{"220 localhost ESMTP\r\n", "EHLO localhost\r\n"},
		{"250-localhost\r\n250 STARTTLS\r\n", "STARTTLS\r\n"},
	} {
		if _, err := io.WriteString(conn, exchange.reply); err != nil {
			return
		}
		command, err := reader.ReadString('\n')
		if err != nil || command != exchange.command {
			return
		}
	}
	if _, err := io.WriteString(conn, "220 Ready to start TLS\r\n"); err != nil || config == nil {
		return
	}
	secured := tls.Server(conn, config)
	defer func() { _ = secured.Close() }()
	_ = secured.Handshake()
}
