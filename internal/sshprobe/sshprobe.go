// Package sshprobe inventories public SSH host keys on TCP endpoints.
package sshprobe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/netendpoint"
	"golang.org/x/crypto/ssh"
)

const (
	greetingTimeout  = 250 * time.Millisecond
	handshakeTimeout = 2 * time.Second
	scanTimeout      = 5 * time.Second
	maxGreetingLine  = 255
	maxGreetingBytes = 4096
	ssh2Version      = "SSH-2.0-"
	sshCompatVersion = "SSH-1.99-"
)

var (
	errKeyVerified = errors.New("SSH host key verified")
	errNoGreeting  = errors.New("supported SSH greeting was not observed")

	hostKeyProfiles = [][]string{
		{ssh.KeyAlgoECDSA256},
		{ssh.KeyAlgoECDSA384},
		{ssh.KeyAlgoECDSA521},
		{ssh.KeyAlgoED25519},
		{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA},
	}
)

// Scan verifies SSH version 2 host keys and inventories advertised SSH version
// 1 RSA keys. A later error preserves earlier evidence.
func Scan(ctx context.Context, endpoint netip.AddrPort) ([]model.SSHHostKey, error) {
	if !netendpoint.Valid(endpoint) {
		return nil, errors.New("SSH probe requires a unicast address and nonzero port")
	}
	address := endpoint.Addr().Unmap()
	ctx, cancel := context.WithTimeout(ctx, scanTimeout)
	defer cancel()
	target := netip.AddrPortFrom(address, endpoint.Port()).String()

	keys, compatibility, err := scanHostKeyProfiles(ctx, target)
	if compatibility && ctx.Err() == nil {
		// A compatibility greeting can advertise a separate SSH version 1 host key.
		if key, _, _ := probeHostKey(ctx, target, nil, true); key != nil {
			keys = append(keys, *key)
		}
	}
	if err != nil {
		return keys, err
	}
	return keys, ctx.Err()
}

func scanHostKeyProfiles(ctx context.Context, target string) ([]model.SSHHostKey, bool, error) {
	var keys []model.SSHHostKey
	var compatibility bool
	for i, algorithms := range hostKeyProfiles {
		key, version, err := probeHostKey(ctx, target, algorithms, false)
		compatibility = compatibility || version == sshCompatVersion
		if i == 0 && errors.Is(err, errNoGreeting) {
			return nil, false, nil
		}
		if err != nil {
			return keys, compatibility, err
		}
		if key == nil {
			continue
		}
		keys = append(keys, *key)
		if key.Type == "rsa1" {
			return keys, false, nil
		}
	}
	return keys, compatibility, nil
}

func probeHostKey(ctx context.Context, target string, algorithms []string, compatibility bool) (*model.SSHHostKey, string, error) {
	ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", target)
	if err != nil {
		return nil, "", fmt.Errorf("connecting for SSH host-key scan: %w", err)
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if err := conn.SetReadDeadline(time.Now().Add(greetingTimeout)); err != nil {
		return nil, "", err
	}
	reader := bufio.NewReaderSize(conn, maxGreetingBytes)
	greeting, version := readGreeting(reader)
	if err := ctx.Err(); err != nil {
		return nil, version, err
	}
	if greeting == nil {
		return nil, "", errNoGreeting
	}
	if compatibility && version != sshCompatVersion {
		return nil, version, nil
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, version, err
	}
	if compatibility || version == ssh1Version13 || version == ssh1Version15 {
		clientVersion := version
		if compatibility {
			clientVersion = ssh1Version15
		}
		key, err := collectSSH1HostKey(conn, reader, clientVersion)
		if ctx.Err() != nil {
			return nil, version, ctx.Err()
		}
		return key, version, err
	}
	stream := greetingConn{Conn: conn, reader: io.MultiReader(bytes.NewReader(greeting), reader)}
	key, err := verifySSH2HostKey(ctx, stream, target, algorithms)
	return key, version, err
}

func verifySSH2HostKey(ctx context.Context, conn net.Conn, target string, algorithms []string) (*model.SSHHostKey, error) {
	var key ssh.PublicKey
	config := &ssh.ClientConfig{
		HostKeyAlgorithms: algorithms,
		HostKeyCallback: func(_ string, _ net.Addr, verified ssh.PublicKey) error {
			key = verified
			return errKeyVerified // Stop after verifying the host signature, before authentication.
		},
	}
	client, _, _, err := ssh.NewClientConn(conn, target, config)
	if client != nil {
		_ = client.Close()
	}
	key, err = verifiedKeyResult(ctx, key, err)
	if key == nil {
		return nil, err
	}
	evidence := hostKeyEvidence(key)
	return &evidence, nil
}

func verifiedKeyResult(ctx context.Context, key ssh.PublicKey, err error) (ssh.PublicKey, error) {
	if errors.Is(err, errKeyVerified) {
		return key, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var negotiation *ssh.AlgorithmNegotiationError
	if errors.As(err, &negotiation) && negotiation.What == "host key" {
		return nil, nil
	}
	// Avoid returning SSH messages or algorithm names controlled by the listener.
	return nil, errors.New("SSH handshake did not verify a host key")
}

func readGreeting(reader *bufio.Reader) ([]byte, string) {
	for remaining := maxGreetingBytes; remaining > 0; {
		line, err := reader.ReadSlice('\n')
		remaining -= len(line)
		if err != nil || len(line) > maxGreetingLine || remaining < 0 {
			return nil, ""
		}
		if bytes.HasPrefix(line, []byte("SSH-")) {
			for _, version := range [...]string{ssh2Version, sshCompatVersion, ssh1Version15, ssh1Version13} {
				if bytes.HasPrefix(line, []byte(version)) {
					return bytes.Clone(line), version
				}
			}
			return nil, ""
		}
	}
	return nil, ""
}

type greetingConn struct {
	net.Conn
	reader io.Reader
}

func (c greetingConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func hostKeyEvidence(key ssh.PublicKey) model.SSHHostKey {
	var bits int
	if key, ok := key.(ssh.CryptoPublicKey); ok {
		switch public := key.CryptoPublicKey().(type) {
		case *rsa.PublicKey:
			bits = public.N.BitLen()
		case *ecdsa.PublicKey:
			bits = public.Params().BitSize
		case ed25519.PublicKey:
			bits = len(public) * 8
		}
	}
	return model.SSHHostKey{
		Type:        key.Type(),
		Bits:        strconv.Itoa(bits),
		Key:         base64.StdEncoding.EncodeToString(key.Marshal()),
		Fingerprint: strings.ReplaceAll(ssh.FingerprintLegacyMD5(key), ":", ""),
	}
}
