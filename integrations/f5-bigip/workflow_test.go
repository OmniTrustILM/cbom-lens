//go:build darwin || linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/stretchr/testify/require"
)

const (
	testUser    = "synthetic-f5-user"
	testPass    = "synthetic-f5-password"
	testKey     = "synthetic-private-key"
	testLensLog = "synthetic-lens-diagnostic"
)

type testRig struct {
	args      []string
	path      string
	lens      string
	control   string
	lensCalls string
	cipher    atomic.Value
	failAPI   atomic.Bool
	apiCalls  atomic.Int32
}

func newTestRig(t *testing.T, beforeVirtual func()) *testRig {
	t.Helper()
	root := t.TempDir()
	rig := &testRig{
		path:      filepath.Join(root, "state", "test-edge.cbom.json"),
		control:   filepath.Join(root, "mode"),
		lensCalls: filepath.Join(root, "calls"),
	}
	rig.cipher.Store("DEFAULT")
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rig.apiCalls.Add(1)
		user, password, ok := r.BasicAuth()
		if r.Method != http.MethodGet || !ok || user != testUser || password != testPass {
			t.Error("unexpected management request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if rig.failAPI.Load() {
			http.Error(w, testPass+" "+testKey, http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/mgmt/tm/ltm/virtual/~Tenant~edge":
			if beforeVirtual != nil {
				beforeVirtual()
			}
			_, _ = io.WriteString(w, "{\"fullPath\":\"/Tenant/edge\",\"selfLink\":\"https://synthetic-management.example\"}")
		case "/mgmt/tm/ltm/virtual/~Tenant~edge/profiles":
			_, _ = io.WriteString(w, "{\"items\":[{\"fullPath\":\"/Tenant/tls\",\"context\":\"clientside\"}]}")
		case "/mgmt/tm/ltm/profile/client-ssl/~Tenant~tls":
			_, _ = fmt.Fprintf(w, "{\"fullPath\":\"/Tenant/tls\",\"ciphers\":%q,\"cert\":\"/Tenant/site.crt\",\"key\":%q}", rig.cipher.Load(), testKey)
		case "/mgmt/tm/ltm/profile/server-ssl/~Tenant~tls":
			w.WriteHeader(http.StatusNotFound)
		case "/mgmt/tm/sys/file/ssl-cert/~Tenant~site.crt":
			_, _ = io.WriteString(w, "{\"fullPath\":\"/Tenant/site.crt\"}")
		default:
			t.Error("request outside the approved fixture")
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(server.Close)

	ca := filepath.Join(root, "ca.pem")
	require.NoError(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: server.Certificate().Raw,
	}), 0600))
	t.Setenv("CBOM_F5_MANAGEMENT_URL", server.URL)
	t.Setenv("CBOM_F5_USERNAME", testUser)
	t.Setenv("CBOM_F5_PASSWORD", testPass)
	t.Setenv("CBOMLENSCONFIG", "synthetic-config-override")

	binary, err := os.Executable()
	require.NoError(t, err)
	rig.lens = filepath.Join(root, "lens")
	script := fmt.Sprintf("#!/bin/sh\nexec %s -test.run=^TestLensProcess$ -- cbom-f5-helper %s %s %s %s \"$@\"\n",
		shellQuote(binary), shellQuote(rig.control), shellQuote(rig.lensCalls), shellQuote(os.Getenv("HOME")), shellQuote(os.Getenv("XDG_CONFIG_HOME")))
	require.NoError(t, os.WriteFile(rig.lens, []byte(script), 0700))

	rig.args = []string{
		"--alias", "test-edge", "--revision", "r7", "--state-dir", filepath.Dir(rig.path),
		"--virtual", "/Tenant/edge", "--cbom-lens", rig.lens, "--ca-file", ca,
	}
	return rig
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

func TestWorkflowLifecycle(t *testing.T) {
	rig := newTestRig(t, nil)
	invoke := func(trigger string, extra ...string) (exit int, output, diagnostic string) {
		args := slices.Concat(rig.args, []string{"--trigger", trigger}, extra)
		return invokeWorkflow(args)
	}

	exit, output, diagnostic := invoke("deployment")
	require.Zero(t, exit, diagnostic)
	require.Equal(t, "updated\n", output)
	original, err := os.ReadFile(rig.path)
	require.NoError(t, err)
	require.Contains(t, string(original), "\"specVersion\":\"1.7\"")
	for _, value := range []string{"DEFAULT", "r7", "/Tenant/site.crt"} {
		require.Contains(t, string(original), value)
	}

	for _, trigger := range []string{"deployment", "scheduled"} {
		exit, output, diagnostic = invoke(trigger)
		require.Zero(t, exit, diagnostic)
		require.Equal(t, "unchanged\n", output)
	}
	calls, err := os.ReadFile(rig.lensCalls)
	require.NoError(t, err)
	require.Equal(t, "called\n", string(calls))

	rig.cipher.Store("ECDHE")
	exit, output, diagnostic = invoke("scheduled")
	require.Zero(t, exit, diagnostic)
	require.Equal(t, "updated\n", output)
	prior, err := os.ReadFile(rig.path)
	require.NoError(t, err)
	require.Contains(t, string(prior), "ECDHE")
	require.NotEqual(t, original, prior)

	assertPrior := func(diagnostic string) {
		t.Helper()
		actual, err := os.ReadFile(rig.path)
		require.NoError(t, err)
		require.Equal(t, prior, actual)
		for _, secret := range []string{testUser, testPass, testKey, testLensLog, os.Getenv("CBOM_F5_MANAGEMENT_URL"), "synthetic-management.example"} {
			require.NotContains(t, string(actual)+diagnostic, secret)
		}
		remaining, err := filepath.Glob(filepath.Join(filepath.Dir(rig.path), ".f5-*"))
		require.NoError(t, err)
		require.Empty(t, remaining)
	}

	rig.failAPI.Store(true)
	before := rig.apiCalls.Load()
	exit, output, diagnostic = invoke("scheduled")
	require.Equal(t, 1, exit)
	require.Empty(t, output)
	require.Contains(t, diagnostic, "F5 collection failed")
	require.Equal(t, int32(3), rig.apiCalls.Load()-before)
	assertPrior(diagnostic)

	rig.failAPI.Store(false)
	rig.cipher.Store("AES")
	for _, mode := range []string{"failure", "invalid"} {
		require.NoError(t, os.WriteFile(rig.control, []byte(mode), 0600))
		exit, output, diagnostic = invoke("deployment")
		require.Equal(t, 1, exit)
		require.Empty(t, output)
		require.Contains(t, diagnostic, "CBOM Lens")
		assertPrior(diagnostic)
	}

	require.NoError(t, os.Remove(rig.control))
	exit, output, diagnostic = invoke("deployment")
	require.Zero(t, exit, diagnostic)
	require.Equal(t, "updated\n", output)
	recovered, err := os.ReadFile(rig.path)
	require.NoError(t, err)
	require.Contains(t, string(recovered), "AES")

	exit, output, diagnostic = invoke("scheduled", "--version", "1.6")
	require.Zero(t, exit, diagnostic)
	require.Equal(t, "updated\n", output)
	version16, err := os.ReadFile(rig.path)
	require.NoError(t, err)
	require.Contains(t, string(version16), "\"specVersion\":\"1.6\"")
	exit, output, diagnostic = invoke("scheduled", "--version", "1.6")
	require.Zero(t, exit, diagnostic)
	require.Equal(t, "unchanged\n", output)
}

func TestOverlappingTriggersCoalesce(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	rig := newTestRig(t, func() {
		close(entered)
		<-release
	})
	// Release the handler before httptest closes its listener on an assertion failure.
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})

	type result struct {
		exit   int
		output string
		diag   string
	}
	finished := make(chan result, 1)
	go func() {
		exit, output, diag := invokeWorkflow(slices.Concat(rig.args, []string{"--trigger", "deployment"}))
		finished <- result{exit: exit, output: output, diag: diag}
	}()
	select {
	case <-entered:
	case first := <-finished:
		t.Fatalf("deployment stopped before collecting (status %d)", first.exit)
	case <-time.After(5 * time.Second):
		t.Fatal("deployment did not reach the test endpoint")
	}

	exit, output, diag := invokeWorkflow(slices.Concat(rig.args, []string{"--trigger", "scheduled"}))
	require.Zero(t, exit, diag)
	require.Equal(t, "coalesced\n", output)
	require.Equal(t, int32(1), rig.apiCalls.Load())

	close(release)
	select {
	case first := <-finished:
		require.Zero(t, first.exit, first.diag)
		require.Equal(t, "updated\n", first.output)
	case <-time.After(10 * time.Second):
		t.Fatal("deployment did not complete")
	}
}

func TestWorkflowFlagsAndLocalFailures(t *testing.T) {
	exit, output, diagnostic := invokeWorkflow([]string{"--help"})
	require.Zero(t, exit)
	require.Contains(t, output, "cbom-lens-f5")
	require.Empty(t, diagnostic)
	exit, output, diagnostic = invokeWorkflow([]string{"--" + testPass})
	require.Equal(t, 2, exit)
	require.Empty(t, output)
	require.NotContains(t, diagnostic, testPass)

	rig := newTestRig(t, nil)
	require.NoError(t, os.Mkdir(filepath.Dir(rig.path), 0700))
	require.NoError(t, os.Chmod(filepath.Dir(rig.path), 0755))
	args := slices.Concat(rig.args, []string{"--trigger", "deployment"})
	exit, _, diagnostic = invokeWorkflow(args)
	require.Equal(t, 1, exit)
	require.Contains(t, diagnostic, "private directory")
	require.Zero(t, rig.apiCalls.Load())

	require.NoError(t, os.Chmod(filepath.Dir(rig.path), 0700))
	exit, _, diagnostic = invokeWorkflow(slices.Concat(args, []string{"--cbom-lens", testPass}))
	require.Equal(t, 1, exit)
	require.Contains(t, diagnostic, "cannot find")
	require.NotContains(t, diagnostic, testPass)
	require.NoFileExists(t, rig.path)
}

func TestCBOMOutputLimit(t *testing.T) {
	var output cbomOutput
	_, err := output.Write(make([]byte, maxCBOMBytes))
	require.NoError(t, err)
	_, err = output.Write([]byte("x"))
	require.Error(t, err)
}

func invokeWorkflow(args []string) (int, string, string) {
	var output, diagnostic bytes.Buffer
	exit := run(context.Background(), args, &output, &diagnostic)
	return exit, output.String(), diagnostic.String()
}

func TestLensProcess(t *testing.T) {
	index := slices.Index(os.Args, "cbom-f5-helper")
	if index < 0 {
		return
	}
	args := os.Args[index+1:]
	if len(args) != 7 || !slices.Equal(args[4:], []string{"run", "--config", "-"}) ||
		os.Getenv("HOME") != args[2] || os.Getenv("XDG_CONFIG_HOME") != args[3] {
		os.Exit(11)
	}
	mode, _ := os.ReadFile(args[0])
	if string(mode) == "failure" {
		_, _ = fmt.Fprintln(os.Stdout, testLensLog)
		_, _ = fmt.Fprintln(os.Stderr, testLensLog)
		os.Exit(12)
	}
	if string(mode) == "invalid" {
		_, _ = fmt.Fprintln(os.Stdout, testLensLog)
		os.Exit(0)
	}

	version, claim := loadLensHelperInput()
	if err := writeTestBOM(version, claim); err != nil {
		os.Exit(18)
	}
	file, err := os.OpenFile(args[1], os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0600)
	if err != nil {
		os.Exit(19)
	}
	_, _ = io.WriteString(file, "called\n")
	_ = file.Close()
	os.Exit(0)
}

func loadLensHelperInput() (string, string) {
	for _, name := range []string{"CBOM_F5_MANAGEMENT_URL", "CBOM_F5_USERNAME", "CBOM_F5_PASSWORD", "CBOMLENSCONFIG"} {
		if _, ok := os.LookupEnv(name); ok {
			os.Exit(13)
		}
	}
	config, err := model.LoadConfig(os.Stdin)
	if err != nil || config.Service.Mode != "manual" || config.Service.Dir != "" || config.Service.Repository != nil ||
		config.ExternalObservations == nil || !slices.Equal(config.ExternalObservations.Paths, []string{snapshotName}) {
		os.Exit(14)
	}
	snapshot, err := os.ReadFile(snapshotName)
	if err != nil || len(snapshot) == 0 {
		os.Exit(15)
	}
	for _, secret := range []string{testUser, testPass, testKey, "https://", "synthetic-management.example"} {
		if bytes.Contains(snapshot, []byte(secret)) {
			os.Exit(16)
		}
	}
	claim, err := snapshotClaim(snapshot)
	if err != nil {
		os.Exit(17)
	}
	return config.CBOM.Version, claim
}

func writeTestBOM(version, claim string) error {
	document := map[string]any{
		"bomFormat":   "CycloneDX",
		"specVersion": version,
		"version":     1,
		"metadata": map[string]any{
			"properties": []map[string]string{
				{"name": model.ExternalObservationTLSConfigurationProperty, "value": claim},
			},
		},
	}
	return json.NewEncoder(os.Stdout).Encode(document)
}
