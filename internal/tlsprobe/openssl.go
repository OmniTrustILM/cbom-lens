package tlsprobe

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/starttls"
)

const (
	commandTimeout        = 2 * time.Second
	windowsProbeTimeout   = 8 * time.Second
	windowsCatalogTimeout = 30 * time.Second
	maxConcurrentCommands = 16
	maxOutputBytes        = 32 * 1024
	tls13Option           = "-tls1_3"
	tls13Candidates       = "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:" +
		"TLS_AES_128_CCM_SHA256:TLS_AES_128_CCM_8_SHA256:TLS_SM4_GCM_SM3:TLS_SM4_CCM_SM3"
)

type commandRunner func(ctx context.Context, args ...string) (output []byte, exitCode int, err error)

func opensslCommandBudget(platform, operation string) time.Duration {
	if platform == "windows" {
		switch operation {
		case "s_client":
			return windowsProbeTimeout
		case "list", "ciphers":
			return windowsCatalogTimeout
		}
	}
	return commandTimeout
}

func opensslCatalogContext(ctx context.Context, platform string) (context.Context, context.CancelFunc) {
	if platform == "windows" {
		return context.WithTimeout(ctx, windowsCatalogTimeout)
	}
	return ctx, func() { /* Initialization uses the caller's existing deadline. */ }
}

func opensslRunner(path, platform string) commandRunner {
	slots := make(chan struct{}, maxConcurrentCommands)
	return func(ctx context.Context, args ...string) ([]byte, int, error) {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		}
		defer func() { <-slots }()

		ctx, cancel := context.WithTimeout(ctx, opensslCommandBudget(platform, args[0]))
		defer cancel()
		cmd := exec.CommandContext(ctx, path, args...)
		cmd.Env = append(cmd.Environ(), "OPENSSL_CONF="+os.DevNull)
		cmd.WaitDelay = commandTimeout
		var capture boundedOutput
		if args[0] == "s_client" {
			// The summary is on stderr. Discard stdout, which can include data
			// sent by the peer after the handshake.
			cmd.Stderr = &capture
		} else {
			cmd.Stdout = &capture
		}
		err := cmd.Run()
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		if capture.overflow {
			return nil, 0, fmt.Errorf("OpenSSL output exceeded %d bytes", maxOutputBytes)
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return capture.data.Bytes(), exit.ExitCode(), nil
		}
		return capture.data.Bytes(), 0, err
	}
}

type boundedOutput struct {
	data     bytes.Buffer
	overflow bool
}

func (w *boundedOutput) Write(p []byte) (int, error) {
	remaining := maxOutputBytes - w.data.Len()
	w.overflow = w.overflow || len(p) > remaining
	_, _ = w.data.Write(p[:min(len(p), remaining)])
	return len(p), nil
}

func newProber(ctx context.Context, run commandRunner) (*Prober, error) {
	protocols := map[uint16]profile{
		tls.VersionTLS10: {name: "TLSv1", option: "-tls1"},
		tls.VersionTLS11: {name: "TLSv1.1", option: "-tls1_1"},
		tls.VersionTLS12: {name: "TLSv1.2", option: "-tls1_2"},
		tls.VersionTLS13: {name: "TLSv1.3", option: tls13Option},
	}
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		protocol := protocols[version]
		groups, err := opensslList(ctx, run, protocol.option, "-tls-groups")
		if err != nil {
			return nil, err
		}
		schemes, err := opensslList(ctx, run, protocol.option, "-tls-signature-algorithms")
		if err != nil {
			return nil, err
		}
		protocol.groups = groups
		protocol.schemes = slices.DeleteFunc(schemes, func(name string) bool { return !signatureAllowed(version, name) })
		protocol.ciphers, err = opensslCiphers(ctx, run, protocol)
		if err != nil {
			return nil, err
		}
		if len(protocol.schemes) == 0 {
			return nil, fmt.Errorf("OpenSSL returned no compatible %s signature schemes", protocol.name)
		}
		protocols[version] = protocol
	}
	for _, version := range []uint16{tls.VersionTLS10, tls.VersionTLS11} {
		protocol := protocols[version]
		// OpenSSL exposes the pre-1.3 group catalog through -tls1_2.
		protocol.groups = protocols[tls.VersionTLS12].groups
		var err error
		protocol.ciphers, err = opensslCiphers(ctx, run, protocol)
		if err != nil {
			return nil, err
		}
		protocols[version] = protocol
	}
	return &Prober{run: run, protocols: protocols}, nil
}

func opensslList(ctx context.Context, run commandRunner, version, what string) ([]string, error) {
	output, status, err := run(ctx, "list", version, what)
	if err != nil {
		return nil, fmt.Errorf("reading OpenSSL %s: %w", what, err)
	}
	if status != 0 {
		return nil, fmt.Errorf("OpenSSL could not list %s (exit %d); OpenSSL 3.5 or later is required", what, status)
	}
	names := strings.Split(strings.TrimSpace(string(output)), ":")
	for _, name := range names {
		if name == "" || strings.ContainsAny(name, " \r\n\t") {
			return nil, fmt.Errorf("unexpected output listing OpenSSL %s", what)
		}
	}
	slices.Sort(names)
	return slices.Compact(names), nil
}

func signatureAllowed(version uint16, name string) bool {
	// openssl list lists implemented signature schemes across both versions.
	if version == tls.VersionTLS12 {
		return !strings.Contains(name, "tls13") && !strings.HasPrefix(name, "mldsa") && !strings.HasPrefix(name, "slhdsa")
	}
	return !strings.HasPrefix(name, "rsa_pkcs1_") && !strings.HasPrefix(name, "dsa_") && !strings.HasPrefix(name, "ecdsa_sha")
}

func opensslCiphers(ctx context.Context, run commandRunner, protocol profile) ([]cipher, error) {
	args := []string{"ciphers", "-stdname", "-s", protocol.option}
	if protocol.option == tls13Option {
		args = append(args, "-ciphersuites", tls13Candidates)
	} else {
		args = append(args, "ALL:@SECLEVEL=0")
	}
	output, status, err := run(ctx, args...)
	if err != nil {
		return nil, fmt.Errorf("listing OpenSSL %s ciphers: %w", protocol.name, err)
	}
	if status != 0 {
		return nil, fmt.Errorf("OpenSSL could not list %s ciphers (exit %d)", protocol.name, status)
	}
	var ciphers []cipher
	for line := range strings.SplitSeq(string(output), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || !strings.HasPrefix(fields[0], "TLS_") || fields[1] != "-" {
			continue
		}
		suite := cipher{iana: fields[0], openssl: fields[2]}
		if len(fields) >= 6 {
			suite.auth, _ = strings.CutPrefix(fields[5], "Au=")
		}
		ciphers = append(ciphers, suite)
	}
	if len(ciphers) == 0 {
		return nil, fmt.Errorf("OpenSSL returned no %s ciphers", protocol.name)
	}
	return ciphers, nil
}

type handshakeResult struct {
	cipher       string
	group        string
	scheme       string
	unnamedFFDHE bool
}

func (p *Prober) handshake(ctx context.Context, address netip.AddrPort, protocol profile, suites []cipher, groups, schemes string) (handshakeResult, error) {
	args := []string{"s_client", "-connect", address.String(), protocol.option, "-noservername",
		"-brief", "-no_ign_eof", "-no-CAfile", "-no-CApath", "-no-CAstore", "-groups", groups}
	switch protocol.upgrade {
	case starttls.SMTP:
		args = append(args, "-starttls", string(protocol.upgrade), "-name", "localhost")
	case starttls.IMAP, starttls.POP3:
		args = append(args, "-starttls", string(protocol.upgrade))
	}
	if schemes != "" {
		args = append(args, "-sigalgs", schemes)
	}
	names := make([]string, len(suites))
	for i, suite := range suites {
		names[i] = suite.openssl
	}
	if protocol.option == tls13Option {
		args = append(args, "-ciphersuites", strings.Join(names, ":"), "-cipher", "DEFAULT:@SECLEVEL=0")
	} else {
		args = append(args, "-cipher", strings.Join(names, ":")+":@SECLEVEL=0")
	}
	output, status, err := p.run(ctx, args...)
	if err != nil {
		return handshakeResult{}, fmt.Errorf("running OpenSSL handshake: %w", err)
	}
	if status != 0 {
		report := strings.ToLower(string(output))
		if strings.Contains(report, "alert handshake failure") || strings.Contains(report, "alert protocol version") ||
			strings.Contains(report, "alert insufficient security") || strings.Contains(report, ":wrong version number") {
			return handshakeResult{}, nil
		}
		if len(protocol.schemes) == 0 && strings.Contains(report, ":ssl_choose_client_version:unsupported protocol:") {
			return handshakeResult{}, nil
		}
		return handshakeResult{}, fmt.Errorf("OpenSSL handshake did not finish (exit %d)", status)
	}
	if protocol.upgrade != "" {
		return parseSTARTTLSSummary(output, protocol, names)
	}
	return parseSummary(output, protocol, names)
}

func parseSTARTTLSSummary(output []byte, protocol profile, ciphers []string) (handshakeResult, error) {
	// OpenSSL appends the peer's plaintext reply after its summary on stderr.
	text := "\n" + strings.ReplaceAll(string(output), "\r\n", "\n")
	_, summary, _ := strings.Cut(text, "\nCONNECTION ESTABLISHED\n")
	versionLine, rest, _ := strings.Cut(summary, "\n")
	cipherLine, details, complete := strings.Cut(rest, "\n")
	cipher, labeled := strings.CutPrefix(cipherLine, "Ciphersuite: ")
	if !complete || !labeled || versionLine != "Protocol version: "+protocol.name || !slices.Contains(ciphers, cipher) {
		return handshakeResult{}, fmt.Errorf("OpenSSL did not verify the offered TLS version and cipher suite")
	}
	result := handshakeResult{cipher: cipher}
	if protocol.name == "TLSv1.2" && strings.HasPrefix(cipher, "ECDHE-") {
		result.group = startTLSExchangeGroup(details, protocol.groups)
	}
	return result, nil
}

func startTLSExchangeGroup(details string, groups []string) string {
	// The temporary key is the last line of the OpenSSL certificate summary.
	// Read a contiguous summary prefix and stop at the key or first unexpected line.
	var certificate, verification bool
	for line := range strings.SplitSeq(details, "\n") {
		field, value, labeled := strings.Cut(line, ": ")
		switch field {
		case "Peer certificate":
			certificate = labeled
		case "Verification", "Verification error":
			verification = certificate && value != ""
		case "Requested Signature Algorithms", "Hash used", "Signature type", "Supported Elliptic Curve Point Formats":
		case "Peer Temp Key":
			group := temporaryGroup(value)
			if verification && (strings.HasPrefix(value, "ECDH, ") || group == "X25519" || group == "X448") {
				return knownGroup(groups, group)
			}
			return ""
		default:
			return ""
		}
	}
	return ""
}

func parseSummary(output []byte, protocol profile, ciphers []string) (handshakeResult, error) {
	var result handshakeResult
	var connected bool
	var version, temporaryKey string
	for line := range strings.SplitSeq(string(output), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "CONNECTION ESTABLISHED" {
			connected = true
			continue
		}
		if !connected {
			continue
		}
		field, value, _ := strings.Cut(line, ": ")
		switch field {
		case "Protocol version":
			version = value
		case "Ciphersuite":
			result.cipher = value
		case "Signature type":
			result.scheme = value
		case "Negotiated TLS1.3 group":
			result.group = value
		case "Peer Temp Key", "Server Temp Key":
			temporaryKey = value
		}
	}
	if !connected || version != protocol.name || !slices.Contains(ciphers, result.cipher) {
		return handshakeResult{}, fmt.Errorf("OpenSSL did not verify the offered TLS version and cipher suite")
	}
	if result.group == "" {
		result.group = temporaryGroup(temporaryKey)
		result.unnamedFFDHE = protocol.name == "TLSv1.3" && result.group == "DH"
	}
	result.group = knownGroup(protocol.groups, result.group)
	if result.scheme != "" && len(protocol.schemes) != 0 && !slices.Contains(protocol.schemes, result.scheme) {
		return handshakeResult{}, fmt.Errorf("OpenSSL negotiated a signature scheme outside the tested catalog")
	}
	return result, nil
}

func temporaryGroup(key string) string {
	typeOrName, rest, _ := strings.Cut(key, ", ")
	if typeOrName == "ECDH" {
		name, _, _ := strings.Cut(rest, ", ")
		return name
	}
	return typeOrName
}

func knownGroup(catalog []string, name string) string {
	switch name {
	case "P-256", "prime256v1":
		name = "secp256r1"
	case "P-384":
		name = "secp384r1"
	case "P-521":
		name = "secp521r1"
	}
	for _, group := range catalog {
		if strings.EqualFold(name, group) || strings.HasPrefix(name, "brainpool") && group == name+"tls13" {
			return group
		}
	}
	return ""
}
