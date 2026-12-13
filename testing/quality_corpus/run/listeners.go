package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	listenerProfile = "live-ports"
	mixedProfile    = "mixed-filesystem-ports"
	loopback        = "127.0.0.1"
	certificateName = "direct.fixture.test"
	scenarioSHA256  = "38eceba68261ae31f52bff129913426409106bbc51ed7b8dda04271f0f5fc264"
)

type listenerSpec struct {
	ID      string `json:"id"`
	Suite   string `json:"suite"`
	SuiteID uint16 `json:"suiteID"`
}

type listenerScenario struct {
	Version     int    `json:"version"`
	Address     string `json:"address"`
	Protocol    string `json:"protocol"`
	Certificate struct {
		Name      string `json:"name"`
		Key       string `json:"key"`
		Signature string `json:"signature"`
	} `json:"certificate"`
	Listeners []listenerSpec `json:"listeners"`
}

type preflightResult struct {
	Path    string `json:"path"`
	Version string `json:"version,omitempty"`
	Status  string `json:"status"`
	Reason  string `json:"reason,omitempty"`
}

type handshake struct {
	OfferedSuite      string    `json:"offeredSuite"`
	Outcome           string    `json:"outcome"`
	Version           string    `json:"negotiatedVersion,omitempty"`
	Suite             string    `json:"negotiatedSuite,omitempty"`
	CertificateSHA256 string    `json:"peerCertificateSha256,omitempty"`
	ObservedAt        time.Time `json:"observedAt"`
}

type listenerObservation struct {
	ID               string         `json:"id"`
	Target           string         `json:"target"`
	ConfiguredSuite  string         `json:"configuredSuite"`
	Address          netip.AddrPort `json:"-"`
	ClientHandshakes [2]handshake   `json:"clientHandshakes"`
}

type listenerEvidence struct {
	Version           int                    `json:"version"`
	Source            string                 `json:"source"`
	Method            string                 `json:"method"`
	ConnectionSide    string                 `json:"connectionSide"`
	Generator         string                 `json:"generator"`
	GeneratorVersion  string                 `json:"generatorVersion"`
	License           string                 `json:"license"`
	ScenarioSHA256    string                 `json:"scenarioSha256"`
	CertificateSHA256 string                 `json:"certificateSha256"`
	PublicKeySHA256   string                 `json:"publicKeySpkiSha256"`
	Listeners         [2]listenerObservation `json:"listeners"`
}

type liveListeners struct {
	servers  []*httptest.Server
	evidence listenerEvidence
}

func portsEnabled(profile string) bool {
	return profile == listenerProfile || profile == mixedProfile
}

func runLiveProfile(repo, out string, r *runResult, opts options, selected profile) error {
	var live liveListeners
	defer live.close()
	manifest := filepath.Join(repo, corpusDir, "testdata", selected.root, selected.manifest)
	skip, err := prepareLiveProfile(opts, r, &live, manifest, out)
	if skip || err != nil {
		return err
	}
	return buildAndScanVersions(repo, out, r, opts, manifest, func(result *versionResult, run scanRun) {
		run.liveVersion(result, live, opts, r.FilesystemRoot)
	})
}

func prepareLiveProfile(opts options, r *runResult, live *liveListeners, scenarioPath, out string) (bool, error) {
	raw, err := os.ReadFile(scenarioPath)
	if err != nil {
		return false, fmt.Errorf("read direct TLS fixture specification: %w", err)
	}
	scenario, err := readListenerScenario(raw)
	if err != nil {
		return false, err
	}
	filename := filepath.Base(scenarioPath)
	checksum := digest(raw)
	if checksum != scenarioSHA256 {
		return false, fmt.Errorf("direct TLS fixture specification checksum mismatch")
	}
	r.Fixtures = append(r.Fixtures, fixture{Path: filename, SHA256: checksum})
	if err := os.WriteFile(filepath.Join(out, filename), raw, 0600); err != nil {
		return false, fmt.Errorf("retain direct TLS fixture specification: %w", err)
	}

	preflight := preflightNmap(opts.nmap, out)
	r.BackendPreflight = &preflight
	if preflight.Status == environmentSkip {
		markPortsSkip(r, preflight.Reason)
		return true, nil
	}
	skip, err := startListeners(scenario, checksum, out, live)
	if skip {
		markPortsSkip(r, err.Error())
		return true, nil
	}
	if err != nil {
		return false, err
	}
	r.ListenerEvidence = "listener-observations.json"
	r.Fixtures = append(r.Fixtures, fixture{Path: "shared.der", SHA256: live.evidence.CertificateSHA256})
	var filesystemTruth string
	if opts.profile == mixedProfile {
		filesystemTruth, err = prepareMixedFilesystem(r, filepath.Dir(scenarioPath), out, live.evidence.CertificateSHA256)
		if err != nil {
			return false, err
		}
	}
	for i := range r.Runs {
		result := &r.Runs[i]
		result.Truth, result.TruthSHA256, err = live.writeTruth(result.Version, filepath.Dir(scenarioPath), out, filesystemTruth)
		if err != nil {
			return false, fmt.Errorf("bind listener truth before scanning: %w", err)
		}
	}
	return false, nil
}

func markPortsSkip(r *runResult, reason string) {
	for i := range r.Runs {
		source := &r.Runs[i].Sources[1]
		source.Outcome, source.Reason = environmentSkip, reason
	}
}

func (run scanRun) liveVersion(result *versionResult, live liveListeners, opts options, root string) {
	source := &result.Sources[1]
	source.Outcome, source.Reason = "", ""
	source.Scope = loopback + " TCP ports " + live.ports()
	source.Prepared = true
	for _, entry := range live.evidence.Listeners {
		source.Sentinels = append(source.Sentinels, sentinel{Location: entry.Target, SHA256: live.evidence.CertificateSHA256})
	}
	sources := []*sourceResult{source}
	profile, dir := "ports", run.out
	mixed := opts.profile == mixedProfile
	if mixed {
		filesystem := &result.Sources[0]
		filesystem.Outcome, filesystem.Reason, filesystem.Scope = "", "", root
		filesystem.Prepared = true
		filesystem.Sentinels = []sentinel{{
			Location: "filesystem://" + filepath.Join(root, mixedCertificate),
			SHA256:   live.evidence.CertificateSHA256,
		}}
		sources = append(sources, filesystem)
		profile, dir = mixedProfile, root
	} else {
		source.ExpectedCounters = &counters{SourcesTotal: 1}
	}
	conf := fmt.Sprintf(portsConfig, mixed, strconv.Quote(opts.nmap), live.ports(), result.Version)
	run.scanVersion(result, sources, dir, conf, filepath.Join(run.out, result.Truth), profile)
}

func (l *liveListeners) close() {
	for _, server := range l.servers {
		server.Close()
	}
}

func readListenerScenario(raw []byte) (listenerScenario, error) {
	var s listenerScenario
	err := json.Unmarshal(raw, &s)
	if err != nil || s.Version != 1 || s.Address != loopback || s.Protocol != "TLS 1.2" ||
		s.Certificate.Name != certificateName || s.Certificate.Key != "ECDSA P-256" || s.Certificate.Signature != "ECDSA-SHA256" ||
		len(s.Listeners) != 2 || s.Listeners[0].ID != "listener-a" || s.Listeners[1].ID != "listener-b" ||
		s.Listeners[0].SuiteID != tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 ||
		s.Listeners[1].SuiteID != tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 {
		return s, fmt.Errorf("invalid direct TLS fixture specification")
	}
	for _, spec := range s.Listeners {
		if tls.CipherSuiteName(spec.SuiteID) != spec.Suite {
			return s, fmt.Errorf("direct TLS fixture suite ID and name disagree")
		}
	}
	return s, nil
}

var nmapVersion = regexp.MustCompile(`(?m)^Nmap version ([0-9]+\.[0-9]+(?:\.[0-9]+)?)\b`)

func preflightNmap(path, dir string) preflightResult {
	r := preflightResult{Path: path, Status: environmentSkip}
	run := func(args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, path, args...)
		cmd.Dir, cmd.Env = dir, scannerEnv("")
		return cmd.Output()
	}
	output, err := run("--version")
	version := nmapVersion.FindSubmatch(output)
	if err != nil || len(version) != 2 {
		r.Reason = "selected Nmap executable could not report its version at preflight"
		return r
	}
	r.Version = string(version[1])
	output, err = run("--script-help", "ssl-enum-ciphers,ssl-cert,ssh-hostkey")
	help := "\n" + strings.ReplaceAll(string(output), "\r\n", "\n")
	if err != nil || !strings.Contains(help, "\nssl-enum-ciphers\n") ||
		!strings.Contains(help, "\nssl-cert\n") || !strings.Contains(help, "\nssh-hostkey\n") {
		r.Reason = "selected Nmap cannot load the scanner's required NSE scripts at preflight"
		return r
	}
	r.Status = "passed"
	return r
}

func localBindUnavailable(err error) bool {
	return errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) ||
		errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EADDRNOTAVAIL)
}

func startListeners(s listenerScenario, checksum, out string, live *liveListeners) (bool, error) {
	cert, err := newListenerCertificate()
	if err != nil {
		return false, fmt.Errorf("create synthetic listener certificate: %w", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert.Leaf)
	evidence := listenerEvidence{
		Version: 1, Source: "ports", ConnectionSide: "fixture-client",
		Method:    "Go crypto/tls client with a single TLS 1.2 suite and a pinned synthetic trust root",
		Generator: "Go crypto/ecdsa and crypto/x509", GeneratorVersion: runtime.Version(),
		License: "Apache-2.0", ScenarioSHA256: checksum,
		CertificateSHA256: digest(cert.Leaf.Raw), PublicKeySHA256: digest(cert.Leaf.RawSubjectPublicKeyInfo),
	}
	for i, spec := range s.Listeners {
		listener, err := net.Listen("tcp4", loopback+":0")
		if err != nil {
			return localBindUnavailable(err), fmt.Errorf("bind IPv4 loopback listener: %w", err)
		}
		server := &httptest.Server{
			Listener: listener,
			Config: &http.Server{
				Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusNoContent)
				}),
				ErrorLog: log.New(io.Discard, "", 0), ReadHeaderTimeout: 5 * time.Second,
			},
			TLS: singleSuiteTLS(spec.SuiteID),
		}
		server.TLS.Certificates = []tls.Certificate{cert}
		server.StartTLS()
		live.servers = append(live.servers, server)
		addr := listener.Addr().(*net.TCPAddr).AddrPort()
		evidence.Listeners[i] = listenerObservation{
			ID: spec.ID, Target: "tcp://" + addr.String(), Address: addr, ConfiguredSuite: spec.Suite,
		}
	}
	for i, observed := range evidence.Listeners {
		allowed, err := probeListener(observed.Address, roots, s.Listeners[i], true)
		if err != nil || allowed.CertificateSHA256 != evidence.CertificateSHA256 {
			return false, fmt.Errorf("verify configured TLS 1.2 suite and shared certificate on %s", observed.ID)
		}
		rejected, err := probeListener(observed.Address, roots, s.Listeners[1-i], false)
		if err != nil {
			return false, fmt.Errorf("verify disjoint suite rejection on %s: %w", observed.ID, err)
		}
		evidence.Listeners[i].ClientHandshakes = [2]handshake{allowed, rejected}
	}
	if err := os.WriteFile(filepath.Join(out, "shared.der"), cert.Leaf.Raw, 0600); err != nil {
		return false, fmt.Errorf("write public listener certificate: %w", err)
	}
	if err := writeJSON(filepath.Join(out, "listener-observations.json"), evidence); err != nil {
		return false, fmt.Errorf("write pre-scan listener observations: %w", err)
	}
	live.evidence = evidence
	return false, nil
}

func newListenerCertificate() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: certificateName},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		SignatureAlgorithm: x509.ECDSAWithSHA256, DNSNames: []string{certificateName},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

func singleSuiteTLS(suite uint16) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
		CipherSuites: []uint16{suite}, CurvePreferences: []tls.CurveID{tls.CurveP256},
	}
}

func probeListener(addr netip.AddrPort, roots *x509.CertPool, offer listenerSpec, wantSuccess bool) (handshake, error) {
	conf := singleSuiteTLS(offer.SuiteID)
	conf.RootCAs, conf.ServerName = roots, certificateName
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp4", addr.String(), conf)
	evidence := handshake{OfferedSuite: offer.Suite, ObservedAt: time.Now().UTC()}
	if err != nil {
		if !wantSuccess && strings.Contains(err.Error(), "remote error: tls: handshake failure") {
			evidence.Outcome = "rejected-with-handshake-alert"
			return evidence, nil
		}
		return evidence, err
	}
	defer func() { _ = conn.Close() }()
	state := conn.ConnectionState()
	if !wantSuccess || state.Version != tls.VersionTLS12 || state.CipherSuite != offer.SuiteID || len(state.PeerCertificates) != 1 {
		return evidence, fmt.Errorf("unexpected client handshake")
	}
	evidence.Outcome, evidence.Version, evidence.Suite = "negotiated", tls.VersionName(state.Version), tls.CipherSuiteName(state.CipherSuite)
	evidence.CertificateSHA256 = digest(state.PeerCertificates[0].Raw)
	return evidence, nil
}

const portsConfig = `version: 0
service:
  mode: manual
  log: stderr
filesystem:
  enabled: %t
  paths: []
containers:
  enabled: false
ports:
  enabled: true
  ipv4: true
  ipv6: false
  binary: %s
  ports: "%s"
  targets: ["127.0.0.1"]
registry:
  enabled: false
cbom:
  version: "%s"
  extensions: []
`

func (l liveListeners) ports() string {
	a, b := l.evidence.Listeners[0].Address.Port(), l.evidence.Listeners[1].Address.Port()
	return strconv.Itoa(int(a)) + "," + strconv.Itoa(int(b))
}

func (l liveListeners) writeTruth(version, fixtureDir, out, filesystemTruth string) (string, string, error) {
	template, err := os.ReadFile(filepath.Join(fixtureDir, "live-"+version+".json"))
	if err != nil {
		return "", "", fmt.Errorf("read listener truth template: %w", err)
	}
	truth := strings.NewReplacer(
		"@scenario-sha256@", l.evidence.ScenarioSHA256,
		"@certificate-sha256@", l.evidence.CertificateSHA256,
		"@spki-sha256@", l.evidence.PublicKeySHA256,
		"@listener-a@", l.evidence.Listeners[0].Target,
		"@listener-b@", l.evidence.Listeners[1].Target,
	).Replace(string(template))
	if filesystemTruth != "" {
		truth, err = combineMixedTruth(truth, filesystemTruth)
		if err != nil {
			return "", "", err
		}
	}
	filename := version + ".truth.json"
	return filename, digest([]byte(truth)), os.WriteFile(filepath.Join(out, filename), []byte(truth), 0600)
}
