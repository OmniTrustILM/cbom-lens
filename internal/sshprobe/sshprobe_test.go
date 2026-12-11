package sshprobe

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func TestScanVerifiesEachHostKeyWithoutAuthenticating(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	rsaSigner := hostKeySigner(t, rsaKey)
	rsaSignatures, err := ssh.NewSignerWithAlgorithms(rsaSigner.(ssh.AlgorithmSigner), []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256})
	require.NoError(t, err)
	_, ed25519Key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	ed25519Signer := hostKeySigner(t, ed25519Key)
	p256 := ecdsaHostKeySigner(t, elliptic.P256())
	p384 := ecdsaHostKeySigner(t, elliptic.P384())
	p521 := ecdsaHostKeySigner(t, elliptic.P521())
	var authAttempts atomic.Int32
	config := &ssh.ServerConfig{
		ServerVersion: "SSH-1.99-fixture",
		NoClientAuth:  true,
		NoClientAuthCallback: func(ssh.ConnMetadata) (*ssh.Permissions, error) {
			authAttempts.Add(1)
			return nil, nil
		},
	}
	for _, signer := range []ssh.Signer{rsaSignatures, ed25519Signer, p256, p384, p521} {
		config.AddHostKey(signer)
	}
	endpoint, stop := runTCPServer(t, func(conn net.Conn) {
		if _, err := io.WriteString(conn, "Notice before version\r\n"); err != nil {
			return
		}
		server, _, _, err := ssh.NewServerConn(conn, config)
		if err == nil {
			_ = server.Close()
		}
	})

	keys, err := Scan(t.Context(), endpoint)
	require.NoError(t, err)
	require.Equal(t, []model.SSHHostKey{
		wantHostKey(p256, "256"), wantHostKey(p384, "384"), wantHostKey(p521, "521"),
		wantHostKey(ed25519Signer, "256"), wantHostKey(rsaSigner, "2048"),
	}, keys)
	stop()
	require.Zero(t, authAttempts.Load())
}

func TestScanSendsNoSSHDataToUnrelatedListener(t *testing.T) {
	var bytesRead atomic.Int32
	endpoint, stop := runTCPServer(t, func(conn net.Conn) {
		if _, err := io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n"); err != nil {
			return
		}
		var input [128]byte
		n, _ := conn.Read(input[:])
		bytesRead.Add(int32(n))
	})

	keys, err := Scan(t.Context(), endpoint)
	require.NoError(t, err)
	require.Empty(t, keys)
	stop()
	require.Zero(t, bytesRead.Load())
}

func TestScanTreatsSilentListenerAsNoEvidence(t *testing.T) {
	endpoint, _ := runTCPServer(t, func(conn net.Conn) {
		var input [1]byte
		_, _ = conn.Read(input[:])
	})

	keys, err := Scan(t.Context(), endpoint)
	require.NoError(t, err)
	require.Empty(t, keys)
}

func TestScanRequiresAVerifiedHostSignature(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	config := &ssh.ServerConfig{NoClientAuth: true}
	config.AddHostKey(invalidSigner{Signer: hostKeySigner(t, key)})
	endpoint, _ := runTCPServer(t, func(conn net.Conn) {
		server, _, _, err := ssh.NewServerConn(conn, config)
		if err == nil {
			_ = server.Close()
		}
	})

	keys, err := Scan(t.Context(), endpoint)
	require.EqualError(t, err, "SSH handshake did not verify a host key")
	require.Empty(t, keys)
}

func TestScanRetainsEvidenceWhenALaterConnectionFails(t *testing.T) {
	signer := ecdsaHostKeySigner(t, elliptic.P256())
	config := &ssh.ServerConfig{NoClientAuth: true}
	config.AddHostKey(signer)
	var connections atomic.Int32
	endpoint, _ := runTCPServer(t, func(conn net.Conn) {
		if connections.Add(1) > 1 {
			return
		}
		server, _, _, err := ssh.NewServerConn(conn, config)
		if err == nil {
			_ = server.Close()
		}
	})

	keys, err := Scan(t.Context(), endpoint)
	require.ErrorIs(t, err, errNoGreeting)
	require.Equal(t, []model.SSHHostKey{wantHostKey(signer, "256")}, keys)
}

func TestScanCancelsAnInProgressHandshake(t *testing.T) {
	started := make(chan struct{}, 1)
	endpoint, _ := runTCPServer(t, func(conn net.Conn) {
		if _, err := io.WriteString(conn, "SSH-2.0-fixture\r\n"); err != nil {
			return
		}
		var input [1]byte
		if _, err := conn.Read(input[:]); err == nil {
			started <- struct{}{}
			<-t.Context().Done()
		}
	})

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := Scan(ctx, endpoint)
		result <- err
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("SSH handshake did not start")
	}
	cancel()
	select {
	case err := <-result:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(time.Second):
		t.Fatal("SSH handshake did not stop after cancellation")
	}
}

func TestScanRequiresConcreteEndpoint(t *testing.T) {
	for _, endpoint := range []string{"0.0.0.0:22", "[ff02::1]:22", "127.0.0.1:0"} {
		keys, err := Scan(t.Context(), netip.MustParseAddrPort(endpoint))
		require.ErrorContains(t, err, "requires a unicast address and nonzero port")
		require.Empty(t, keys)
	}
}

type invalidSigner struct {
	ssh.Signer
}

func (s invalidSigner) Sign(random io.Reader, data []byte) (*ssh.Signature, error) {
	signature, err := s.Signer.Sign(random, data)
	if err != nil {
		return nil, err
	}
	signature.Blob[0] ^= 1
	return signature, nil
}

func hostKeySigner(t *testing.T, key any) ssh.Signer {
	t.Helper()
	signer, err := ssh.NewSignerFromKey(key)
	require.NoError(t, err)
	return signer
}

func ecdsaHostKeySigner(t *testing.T, curve elliptic.Curve) ssh.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)
	return hostKeySigner(t, key)
}

func wantHostKey(signer ssh.Signer, bits string) model.SSHHostKey {
	key := signer.PublicKey()
	return model.SSHHostKey{
		Key:         base64.StdEncoding.EncodeToString(key.Marshal()),
		Type:        key.Type(),
		Bits:        bits,
		Fingerprint: strings.ReplaceAll(ssh.FingerprintLegacyMD5(key), ":", ""),
	}
}

func runTCPServer(t *testing.T, handle func(net.Conn)) (netip.AddrPort, func()) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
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
			connections.Add(1)
			go func() {
				defer connections.Done()
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
				handle(conn)
			}()
		}
	}()
	stop := sync.OnceFunc(func() {
		_ = listener.Close()
		<-done
		connections.Wait()
	})
	t.Cleanup(stop)
	return listener.Addr().(*net.TCPAddr).AddrPort(), stop
}
