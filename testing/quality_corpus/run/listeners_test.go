package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func listenerInputs(t *testing.T) (string, []byte, listenerScenario) {
	t.Helper()
	path := filepath.Join("..", "testdata", "listeners", "scenario.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	scenario, err := readListenerScenario(raw)
	if err != nil {
		t.Fatal(err)
	}
	return path, raw, scenario
}

func TestLiveListenerScenario(t *testing.T) {
	_, raw, _ := listenerInputs(t)
	for _, invalid := range [][]byte{
		[]byte("malformed"),
		bytes.ReplaceAll(raw, []byte("127.0.0.1"), []byte("0.0.0.0")),
		bytes.ReplaceAll(raw, []byte("49196"), []byte("49195")),
		bytes.ReplaceAll(raw, []byte("GCM_SHA256"), []byte("GCM_SHA384")),
	} {
		if _, err := readListenerScenario(invalid); err == nil {
			t.Fatalf("invalid scenario accepted: %s", invalid)
		}
	}
}

func TestListenerSetup(t *testing.T) {
	_, raw, scenario := listenerInputs(t)
	out := t.TempDir()
	var live liveListeners
	defer live.close()
	if skip, err := startListeners(scenario, digest(raw), out, &live); err != nil {
		if skip {
			t.Skipf("loopback bind unavailable: %v", err)
		}
		t.Fatal(err)
	}
	retained, err := os.ReadFile(filepath.Join(out, "listener-observations.json"))
	if err != nil {
		t.Fatal(err)
	}
	var evidence listenerEvidence
	if err := json.Unmarshal(retained, &evidence); err != nil {
		t.Fatal(err)
	}
	if evidence.Listeners[0].Target == evidence.Listeners[1].Target || evidence.ScenarioSHA256 != digest(raw) {
		t.Fatalf("invalid independent evidence: %s", retained)
	}
	for i, entry := range evidence.Listeners {
		addr, err := netip.ParseAddrPort(strings.TrimPrefix(entry.Target, "tcp://"))
		if err != nil || addr.Addr().String() != loopback || addr.Port() == 0 {
			t.Fatalf("non-fixture endpoint: %s", entry.Target)
		}
		positive, negative := entry.ClientHandshakes[0], entry.ClientHandshakes[1]
		if positive.Outcome != "negotiated" || positive.Suite != scenario.Listeners[i].Suite ||
			positive.Version != "TLS 1.2" || positive.CertificateSHA256 != evidence.CertificateSHA256 ||
			negative.OfferedSuite != scenario.Listeners[1-i].Suite || negative.Outcome != "rejected-with-handshake-alert" {
			t.Fatalf("wrong measured handshake for %s", entry.ID)
		}
	}
}

func TestLiveRunnerMissingBackend(t *testing.T) {
	path, _, _ := listenerInputs(t)
	out := t.TempDir()
	opts := options{profile: listenerProfile, nmap: filepath.Join(out, "missing-nmap")}
	r := newResult(opts)
	skip, err := prepareLiveProfile(opts, &r, &liveListeners{}, path, out)
	if err != nil || !skip || r.BackendPreflight.Status != environmentSkip || r.BackendPreflight.Reason == "" {
		t.Fatalf("missing backend: %+v, %v", r.BackendPreflight, err)
	}
	for _, version := range r.Runs {
		if version.Sources[1].Outcome != environmentSkip || !version.Sources[1].Required ||
			version.Scanner.State != "not-started" || statusCode(version.Sources) != 2 {
			t.Fatalf("required skipped source did not leave a coverage gap: %+v", version)
		}
	}
	if !localBindUnavailable(syscall.EPERM) || localBindUnavailable(errors.New("other setup failure")) {
		t.Fatal("only environment errors may skip loopback setup")
	}
}
