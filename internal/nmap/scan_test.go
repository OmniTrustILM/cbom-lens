package nmap

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	nmapv4 "github.com/Ullaakut/nmap/v4"
	"github.com/stretchr/testify/require"
)

// runFakeNmap is the fake-nmap side of the helper-process idiom: TestMain
// dispatches here when the test binary is re-executed with NMAP_FAKE_MODE=1,
// so the fake runs on every platform without writing shell scripts (which
// also made the tests prone to the ETXTBSY fork/exec race of
// golang.org/issue/22315). Driven by NMAP_FAKE_* environment variables, it
// records its argv (one arg per line) into NMAP_FAKE_ARGS_FILE, optionally
// sleeps NMAP_FAKE_SLEEP_MS, copies the NMAP_FAKE_FIXTURE file to stdout,
// optionally prints the NMAP_FAKE_STDERR line to stderr, and exits with
// NMAP_FAKE_EXIT.
func runFakeNmap() int {
	argsFile := os.Getenv("NMAP_FAKE_ARGS_FILE")
	exitCode := os.Getenv("NMAP_FAKE_EXIT")
	if slices.Contains(os.Args[1:], "-6") {
		if path := os.Getenv("NMAP_FAKE_IPV6_ARGS_FILE"); path != "" {
			argsFile = path
		}
		if code := os.Getenv("NMAP_FAKE_IPV6_EXIT"); code != "" {
			exitCode = code
		}
	}
	if argsFile != "" {
		var sb strings.Builder
		for _, arg := range os.Args[1:] {
			sb.WriteString(arg)
			sb.WriteByte('\n')
		}
		if err := os.WriteFile(argsFile, []byte(sb.String()), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "fake nmap: writing args file:", err)
			return 111
		}
	}

	if ms := os.Getenv("NMAP_FAKE_SLEEP_MS"); ms != "" {
		n, err := strconv.Atoi(ms)
		if err != nil {
			fmt.Fprintln(os.Stderr, "fake nmap: invalid NMAP_FAKE_SLEEP_MS:", err)
			return 111
		}
		time.Sleep(time.Duration(n) * time.Millisecond)
	}

	if fixture := os.Getenv("NMAP_FAKE_FIXTURE"); fixture != "" {
		data, err := os.ReadFile(fixture)
		if err != nil {
			fmt.Fprintln(os.Stderr, "fake nmap: reading fixture:", err)
			return 111
		}
		if _, err := os.Stdout.Write(data); err != nil {
			fmt.Fprintln(os.Stderr, "fake nmap: writing stdout:", err)
			return 111
		}
	}

	if line := os.Getenv("NMAP_FAKE_STDERR"); line != "" {
		fmt.Fprintln(os.Stderr, line)
	}

	code := 0
	if exitCode != "" {
		n, err := strconv.Atoi(exitCode)
		if err != nil {
			fmt.Fprintln(os.Stderr, "fake nmap: invalid NMAP_FAKE_EXIT:", err)
			return 111
		}
		code = n
	}
	return code
}

// fakeNmap configures the running test binary to act as a fake nmap (see
// runFakeNmap) that records its argv, prints the fixture to stdout, and
// optionally emits a stderr line before exiting with the given code. It
// returns the binary path to hand to the wrapper and the argv recording
// file. It uses t.Setenv for the NMAP_FAKE_* control variables, so calling
// tests must not be parallel.
func fakeNmap(t *testing.T, fixturePath string, stderrLine string, exitCode int) (binPath, argsFile string) {
	t.Helper()

	exe, err := os.Executable()
	require.NoError(t, err)

	absFixture, err := filepath.Abs(fixturePath)
	require.NoError(t, err)

	argsFile = filepath.Join(t.TempDir(), "args.txt")
	t.Setenv("NMAP_FAKE_MODE", "1")
	t.Setenv("NMAP_FAKE_ARGS_FILE", argsFile)
	t.Setenv("NMAP_FAKE_FIXTURE", absFixture)
	t.Setenv("NMAP_FAKE_STDERR", stderrLine)
	t.Setenv("NMAP_FAKE_EXIT", strconv.Itoa(exitCode))
	return exe, argsFile
}

// recordedArgs reads back the argv recorded by the fakeNmap script,
// one argument per line.
func recordedArgs(t *testing.T, argsFile string) []string {
	t.Helper()
	data, err := os.ReadFile(argsFile)
	require.NoError(t, err)
	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
}

func TestScan_EmitsExpectedArgsAndParsesTLS(t *testing.T) {
	// Not parallel: fakeNmap uses t.Setenv.
	bin, argsFile := fakeNmap(t, "testdata/nmaprun_tls.xml", "", 0)

	got, err := New().WithNmapBinary(bin).WithPorts("443").
		Scan(t.Context(), netip.MustParseAddr("127.0.0.1"))
	require.NoError(t, err)

	// The exact argv is an intentional parity lock on the nmap command line
	// the wrapper produces. A deliberate flag change in Scan() must update
	// this expectation.
	require.Equal(t, []string{
		"-T4",
		"-sV",
		"--script=ssl-enum-ciphers,ssl-cert,ssh-hostkey",
		"127.0.0.1",
		"-p",
		"443",
		"-oX",
		"-",
	}, recordedArgs(t, argsFile))

	require.Equal(t, "127.0.0.1", got.Address)
	require.Equal(t, "up", got.Status)

	require.Len(t, got.Ports, 1)
	port := got.Ports[0]
	require.Equal(t, 443, port.PortNumber)
	require.Equal(t, "open", port.State)
	require.Equal(t, "tcp", port.Protocol)
	require.Equal(t, model.NmapService{Name: "https", Tunnel: "ssl"}, port.Service)

	require.Equal(t, []model.SSLEnumCiphers{
		{
			Name: "TLSv1.3", NmapReported: true,
			Ciphers: []model.SSLCipher{
				{Name: "TLS_AKE_WITH_AES_128_GCM_SHA256", KexInfo: "ecdh_x25519", Detectors: []string{model.NmapCipherDetector}},
				{Name: "TLS_AKE_WITH_AES_256_GCM_SHA384", KexInfo: "ecdh_x25519", Detectors: []string{model.NmapCipherDetector}},
			},
		},
	}, port.Ciphers)

	require.Len(t, port.TLSCerts, 1)
	hit := port.TLSCerts[0]
	require.NotNil(t, hit.Cert)
	require.Equal(t, "127.0.0.1:443", hit.Location)
	require.Equal(t, "NMAP", hit.Source)

	require.Len(t, port.SSHHostKeys, 2)
	hk1 := port.SSHHostKeys[0]
	require.Equal(t, "ecdsa-sha2-nistp256", hk1.Type)
	require.Equal(t, "256", hk1.Bits)
	require.Equal(t, "17f9a4c3fbdcd558cce4c3a5147b4c38", hk1.Fingerprint)
	require.NotEmpty(t, hk1.Key)
	hk2 := port.SSHHostKeys[1]
	require.Equal(t, "ssh-ed25519", hk2.Type)
	require.Equal(t, "256", hk2.Bits)
	require.Equal(t, "e5c4e0ed917912ed385aef8514ac2781", hk2.Fingerprint)
	require.NotEmpty(t, hk2.Key)

	require.Empty(t, port.Scripts)
}

func TestScan_IPv6AddsDash6AndDefaultPorts(t *testing.T) {
	// Not parallel: fakeNmap uses t.Setenv.
	bin, argsFile := fakeNmap(t, "testdata/nmaprun_tls.xml", "", 0)

	_, err := New().WithNmapBinary(bin).
		Scan(t.Context(), netip.MustParseAddr("::1"))
	require.NoError(t, err)

	// The exact argv is an intentional parity lock on the nmap command line
	// the wrapper produces. A deliberate flag change in Scan() must update
	// this expectation.
	require.Equal(t, []string{
		"-T4",
		"-sV",
		"--script=ssl-enum-ciphers,ssl-cert,ssh-hostkey",
		"::1",
		"-6",
		"-p",
		"1-65535",
		"-oX",
		"-",
	}, recordedArgs(t, argsFile))
}

func TestScan_NoHostsReturnsZeroModel(t *testing.T) {
	// Not parallel: fakeNmap uses t.Setenv.
	bin, _ := fakeNmap(t, "testdata/nmaprun_empty.xml", "", 0)

	got, err := New().WithNmapBinary(bin).WithPorts("443").
		Scan(t.Context(), netip.MustParseAddr("127.0.0.1"))
	require.NoError(t, err)
	require.Equal(t, model.Nmap{}, got)
}

func TestScanTargetsBatchesFamiliesAndReadsAllHosts(t *testing.T) {
	fixture, err := os.ReadFile("testdata/nmaprun_tls.xml")
	require.NoError(t, err)
	_, afterHost, found := strings.Cut(string(fixture), "<host ")
	require.True(t, found)
	host, _, found := strings.Cut("<host "+afterHost, "</host>")
	require.True(t, found)
	const addr = `<address addr="127.0.0.1" addrtype="ipv4"/>`
	require.Contains(t, host, addr)
	var xml strings.Builder
	xml.WriteString("<nmaprun>")
	for _, replacement := range []string{
		`<address addr="02:00:00:00:00:01" addrtype="mac"/><address addr="192.0.2.1" addrtype="ipv4"/>`,
		`<address addr="192.0.2.4" addrtype="ipv4"/>`,
		`<address addr="2001:db8::1" addrtype="ipv6"/>`,
		`<address addr="02:00:00:00:00:02" addrtype="mac"/>`,
		`<address addr="192.0.2.250" addrtype="ipv4"/>`,
	} {
		xml.WriteString(strings.Replace(host, addr, replacement, 1))
		xml.WriteString("</host>")
	}
	xml.WriteString("</nmaprun>")
	fixturePath := filepath.Join(t.TempDir(), "hosts.xml")
	require.NoError(t, os.WriteFile(fixturePath, []byte(xml.String()), 0o600))
	bin, argsPath := fakeNmap(t, fixturePath, "", 0)
	ipv6ArgsPath := filepath.Join(t.TempDir(), "ipv6-args.txt")
	t.Setenv("NMAP_FAKE_IPV6_ARGS_FILE", ipv6ArgsPath)
	scanner := New().WithNmapBinary(bin).WithPorts("22,443")
	var addresses, certLocations []string
	for inventory, err := range scanner.ScanTargets(t.Context(), scanTargetPrefixes()) {
		require.NoError(t, err)
		require.True(t, inventory.ExplicitTarget)
		require.Len(t, inventory.Ports, 1)
		require.Len(t, inventory.Ports[0].TLSCerts, 1)
		addresses = append(addresses, inventory.Address)
		certLocations = append(certLocations, inventory.Ports[0].TLSCerts[0].Location)
	}
	require.Equal(t, []string{"192.0.2.1", "192.0.2.4", "2001:db8::1"}, addresses)
	require.Equal(t, []string{"192.0.2.1:443", "192.0.2.4:443", "[2001:db8::1]:443"}, certLocations)
	flags := []string{"-T4", "-sV", "--script=ssl-enum-ciphers,ssl-cert,ssh-hostkey", "-Pn", "-n"}
	require.Equal(t, append(slices.Clone(flags), "192.0.2.0/30", "192.0.2.4", "-p", "22,443", "-oX", "-"),
		recordedArgs(t, argsPath))
	require.Equal(t, append(flags, "-6", "2001:db8::1", "-p", "22,443", "-oX", "-"), recordedArgs(t, ipv6ArgsPath))
}

func TestScanTargetsContinuesAfterFamilyError(t *testing.T) {
	bin, _ := fakeNmap(t, "testdata/nmaprun_empty.xml", "", 23)
	t.Setenv("NMAP_FAKE_IPV6_EXIT", "0")
	ipv6ArgsPath := filepath.Join(t.TempDir(), "ipv6-args.txt")
	t.Setenv("NMAP_FAKE_IPV6_ARGS_FILE", ipv6ArgsPath)
	var errors []error
	for inventory, err := range New().WithNmapBinary(bin).ScanTargets(t.Context(), scanTargetPrefixes()) {
		require.Equal(t, model.Nmap{}, inventory)
		errors = append(errors, err)
	}
	require.Len(t, errors, 1)
	require.ErrorContains(t, errors[0], "IPv4 targets")
	require.Contains(t, recordedArgs(t, ipv6ArgsPath), "-6")
}

func TestScanTargetsStopsOnCancellation(t *testing.T) {
	bin, _ := fakeNmap(t, "testdata/nmaprun_empty.xml", "", 0)
	t.Setenv("NMAP_FAKE_SLEEP_MS", "10000")
	ipv6ArgsPath := filepath.Join(t.TempDir(), "ipv6-args.txt")
	t.Setenv("NMAP_FAKE_IPV6_ARGS_FILE", ipv6ArgsPath)
	ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancel()
	var errors []error
	for _, err := range New().WithNmapBinary(bin).ScanTargets(ctx, scanTargetPrefixes()) {
		errors = append(errors, err)
	}
	require.Len(t, errors, 1)
	require.ErrorIs(t, errors[0], nmapv4.ErrScanTimeout)
	require.NoFileExists(t, ipv6ArgsPath)
}

func scanTargetPrefixes() []netip.Prefix {
	return []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/30"),
		netip.MustParsePrefix("2001:db8::1/128"),
		netip.MustParsePrefix("192.0.2.4/32"),
	}
}

func TestScan_WarningsLoggedOnlyForNonEmptyRuns(t *testing.T) {
	// Not parallel: swaps the process-wide default slog logger (and fakeNmap
	// uses t.Setenv). Parallel siblings are paused for the whole sequential
	// pass, so nothing else writes to the captured logger while this test
	// runs.
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })
	var buf bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))

	// A run with >= 1 host must log the nmap stderr warning.
	bin, _ := fakeNmap(t, "testdata/nmaprun_tls.xml", "Warning: fake warning", 0)
	got, err := New().WithNmapBinary(bin).WithPorts("443").
		Scan(t.Context(), netip.MustParseAddr("127.0.0.1"))
	require.NoError(t, err)
	require.Len(t, got.Ports, 1)
	require.Contains(t, buf.String(), "fake warning")

	// Quirk lock: an empty run returns the zero-value model before the
	// warnings loop is reached, so the very same stderr warning must NOT
	// be logged.
	buf.Reset()
	bin, _ = fakeNmap(t, "testdata/nmaprun_empty.xml", "Warning: fake warning", 0)
	got, err = New().WithNmapBinary(bin).WithPorts("443").
		Scan(t.Context(), netip.MustParseAddr("127.0.0.1"))
	require.NoError(t, err)
	require.Equal(t, model.Nmap{}, got)
	require.NotContains(t, buf.String(), "fake warning")
}

func TestScan_BinaryExitErrorWrapped(t *testing.T) {
	// Not parallel: fakeNmap uses t.Setenv.
	garbage := filepath.Join(t.TempDir(), "garbage.txt")
	require.NoError(t, os.WriteFile(garbage, []byte("this is not nmap XML output\n"), 0o644))
	bin, _ := fakeNmap(t, garbage, "", 1)

	got, err := New().WithNmapBinary(bin).WithPorts("443").
		Scan(t.Context(), netip.MustParseAddr("127.0.0.1"))
	require.Error(t, err)
	require.ErrorContains(t, err, "nmap scan services:")
	// The exit status must win over the (equally broken) stdout: v4 maps a
	// non-zero exit to the run error and never reaches XML parsing.
	require.ErrorContains(t, err, "exit status 1")
	require.Equal(t, model.Nmap{}, got)
}

func TestScan_GarbageOutputIsParseError(t *testing.T) {
	// Not parallel: fakeNmap uses t.Setenv.
	garbage := filepath.Join(t.TempDir(), "garbage.txt")
	require.NoError(t, os.WriteFile(garbage, []byte("this is not nmap XML output\n"), 0o644))
	bin, _ := fakeNmap(t, garbage, "", 0)

	got, err := New().WithNmapBinary(bin).WithPorts("443").
		Scan(t.Context(), netip.MustParseAddr("127.0.0.1"))
	require.Error(t, err)
	require.ErrorContains(t, err, "nmap scan services:")
	// A clean exit with unparseable stdout must surface v4's XML parse
	// error identity, pinning the run-error-over-parse-error precedence
	// from the other direction.
	require.ErrorContains(t, err, "parsing nmap XML output")
	require.Equal(t, model.Nmap{}, got)
}

func TestScan_ContextDeadlineReturnsScanTimeout(t *testing.T) {
	// Not parallel: fakeNmap uses t.Setenv.
	bin, _ := fakeNmap(t, "testdata/nmaprun_tls.xml", "", 0)
	// The fake sleeps well past the context deadline, so the scan can only
	// finish early by the context killing it.
	t.Setenv("NMAP_FAKE_SLEEP_MS", "10000")

	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()

	start := time.Now()
	got, err := New().WithNmapBinary(bin).WithPorts("443").
		Scan(ctx, netip.MustParseAddr("127.0.0.1"))
	require.Less(t, time.Since(start), 5*time.Second,
		"Scan must return promptly after the deadline instead of waiting out the fake's sleep")
	require.Error(t, err)
	require.ErrorIs(t, err, nmapv4.ErrScanTimeout)
	require.Equal(t, model.Nmap{}, got)
}

func TestScan_ContextCancelReturnsScanInterrupt(t *testing.T) {
	// Not parallel: fakeNmap uses t.Setenv.
	bin, _ := fakeNmap(t, "testdata/nmaprun_tls.xml", "", 0)
	t.Setenv("NMAP_FAKE_SLEEP_MS", "10000")

	ctx, cancel := context.WithCancel(t.Context())
	timer := time.AfterFunc(100*time.Millisecond, cancel)
	defer timer.Stop()

	start := time.Now()
	got, err := New().WithNmapBinary(bin).WithPorts("443").
		Scan(ctx, netip.MustParseAddr("127.0.0.1"))
	require.Less(t, time.Since(start), 5*time.Second,
		"Scan must return promptly after cancellation instead of waiting out the fake's sleep")
	require.Error(t, err)
	require.ErrorIs(t, err, nmapv4.ErrScanInterrupt)
	require.Equal(t, model.Nmap{}, got)
}

func TestScan_NmapMissingFromPath(t *testing.T) {
	// Not parallel: t.Setenv manipulates process-wide state.
	t.Setenv("PATH", t.TempDir())

	got, err := New().Scan(t.Context(), netip.MustParseAddr("127.0.0.1"))
	require.Error(t, err)
	require.Contains(t, err.Error(), "creating nmap scanner")
	require.Equal(t, model.Nmap{}, got)
}

func TestScannerBuilders(t *testing.T) {
	t.Parallel()

	base := New()

	// WithNmapBinary returns a modified copy; the receiver stays untouched.
	withBin := base.WithNmapBinary("/opt/nmap/bin/nmap")
	require.Empty(t, base.nmap)
	require.Equal(t, "/opt/nmap/bin/nmap", withBin.nmap)

	// WithRawPath returns a modified copy; the receiver stays untouched.
	withRaw := base.WithRawPath("/tmp/raw.xml")
	require.Empty(t, base.rawPath)
	require.Equal(t, "/tmp/raw.xml", withRaw.rawPath)

	// WithPorts accumulates ports without mutating the receiver, including
	// its backing array: deriving two scanners from the same parent must not
	// let one derivation leak into the other.
	s1 := base.WithPorts("443")
	require.Nil(t, base.ports)
	require.Equal(t, []string{"443"}, s1.ports)

	s2 := s1.WithPorts("8443")
	s3 := s1.WithPorts("9443")
	require.Equal(t, []string{"443"}, s1.ports)
	require.Equal(t, []string{"443", "8443"}, s2.ports)
	require.Equal(t, []string{"443", "9443"}, s3.ports)
}

func TestParseScripts_UnknownScriptGoesToScripts(t *testing.T) {
	t.Parallel()

	var out model.NmapPort
	parseScripts(t.Context(), []nmapv4.Script{
		{ID: "http-title", Output: "Some title"},
	}, &out)

	require.Equal(t, []model.NmapScript{
		{ID: "http-title", Value: "Some title"},
	}, out.Scripts)
	require.Empty(t, out.Ciphers)
	require.Empty(t, out.TLSCerts)
	require.Empty(t, out.SSHHostKeys)
}

func TestCipherSuites_IgnoresNonCipherTables(t *testing.T) {
	t.Parallel()

	got := cipherSuites(t.Context(), []nmapv4.Table{
		{Key: "compressors"},
		{
			Key: "ciphers",
			Tables: []nmapv4.Table{
				{
					Elements: []nmapv4.Element{
						{Key: "name", Value: "X"},
						{Key: "kex_info", Value: "Y"},
					},
				},
			},
		},
	})

	require.Equal(t, []model.SSLCipher{{Name: "X", KexInfo: "Y"}}, got)
}

func TestSSLCerts_SkipsUnparseablePEM(t *testing.T) {
	t.Parallel()

	got := sslCerts(t.Context(), nmapv4.Script{
		ID: "ssl-cert",
		Elements: []nmapv4.Element{
			{Key: "pem", Value: "no pem here"},
		},
	})

	require.Empty(t, got)
}
