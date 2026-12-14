//go:build darwin || linux

package main

import (
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/stretchr/testify/require"
)

func TestWorkflowWithOfflineLens(t *testing.T) {
	lens, enabled := os.LookupEnv("CBOM_F5_TEST_LENS")
	if !enabled {
		t.Skip("set CBOM_F5_TEST_LENS to a built cbom-lens binary")
	}
	require.NotEmpty(t, lens, "CBOM_F5_TEST_LENS must name a built cbom-lens binary")
	lens, err := filepath.Abs(lens)
	require.NoError(t, err)
	lens, err = exec.LookPath(lens)
	require.NoError(t, err)

	python := "/usr/bin/python3"
	if runtime.GOOS == "darwin" {
		python, err = exec.LookPath("python3")
		require.NoError(t, err)
	}
	harness, err := filepath.Abs("testdata/offline_lens.py")
	require.NoError(t, err)
	schemas, err := filepath.Abs("../../internal/bom/schemas")
	require.NoError(t, err)

	// Keep a reachable TCP listener in the collector's network. The wrapper
	// makes the same connection attempt before replacing itself with Lens.
	canary, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = canary.Close() })
	address := canary.Addr().String()
	connection, err := net.DialTimeout("tcp4", address, time.Second)
	require.NoError(t, err)
	require.NoError(t, connection.Close())

	rig := newTestRig(t, nil)
	receipts := filepath.Join(t.TempDir(), "network-denied")
	guard := []string{python, harness, "run", address, strconv.Itoa(os.Getuid()), receipts, lens}
	require.NoError(t, os.WriteFile(rig.lens, offlineLensLauncher(t, guard), 0700))

	for i, scan := range []struct{ trigger, version, cipher string }{
		{"deployment", "1.7", "DEFAULT"},
		{"scheduled", "1.6", "ECDHE"},
	} {
		t.Run(scan.trigger, func(t *testing.T) {
			rig.cipher.Store(scan.cipher)
			exit, output, diagnostic := invokeWorkflow(slices.Concat(rig.args, []string{
				"--trigger", scan.trigger, "--version", scan.version,
			}))
			require.Zero(t, exit, diagnostic)
			require.Equal(t, "updated\n", output)
			require.Empty(t, diagnostic)

			proof, err := os.ReadFile(receipts)
			require.NoError(t, err)
			require.Equal(t, strings.Repeat("blocked\n", i+1), string(proof))

			validation := exec.CommandContext(t.Context(), python, harness, "validate", schemas, rig.path, scan.version)
			report, err := validation.CombinedOutput()
			require.NoError(t, err, "%s", report)

			raw, err := os.ReadFile(rig.path)
			require.NoError(t, err)
			for _, secret := range []string{testUser, testPass, testKey, os.Getenv("CBOM_F5_MANAGEMENT_URL"), "synthetic-management.example"} {
				require.NotContains(t, string(raw), secret)
			}
			assertOfflineLensEvidence(t, raw, scan.cipher)
		})
	}
}

func offlineLensLauncher(t *testing.T, guard []string) []byte {
	t.Helper()
	var prefix []string
	var environment string
	if runtime.GOOS == "darwin" {
		prefix = []string{"/usr/bin/sandbox-exec", "-p", "(version 1) (allow default) (deny network*)"}
	} else {
		// Elevate only to create the network namespace. The Python guard and
		// Lens execute as the runner inside it with supplementary groups cleared.
		require.NotZero(t, os.Getuid(), "run the Linux offline Lens test as a non-root user with passwordless sudo")
		prefix = []string{
			"/usr/bin/sudo", "-n", "--", "/usr/bin/unshare", "--net", "--",
			"/usr/bin/setpriv", "--reuid", strconv.Itoa(os.Getuid()), "--regid", strconv.Itoa(os.Getgid()),
			"--clear-groups", "--no-new-privs", "--", "/usr/bin/env", "-i",
		}
		// Forward only the workflow-provided CLI environment through sudo.
		environment = " \"PATH=${PATH-}\" \"HOME=${HOME-}\" \"XDG_CONFIG_HOME=${XDG_CONFIG_HOME-}\""
	}
	commands := func(args []string) string {
		quoted := make([]string, len(args))
		for i, arg := range args {
			quoted[i] = shellQuote(arg)
		}
		return strings.Join(quoted, " ")
	}
	return []byte("#!/bin/sh\nexec " + commands(prefix) + environment + " " + commands(guard) + " \"$@\"\n")
}

func assertOfflineLensEvidence(t *testing.T, raw []byte, cipher string) {
	t.Helper()
	var document struct {
		Metadata struct {
			Properties []struct{ Name, Value string }
		}
	}
	require.NoError(t, json.Unmarshal(raw, &document))
	var claims []string
	for _, property := range document.Metadata.Properties {
		if property.Name == model.ExternalObservationTLSConfigurationProperty {
			claims = append(claims, property.Value)
		}
	}
	require.Len(t, claims, 1)
	var claim struct {
		Source           struct{ ID string }
		TLSConfiguration model.TLSConfiguration
	}
	require.NoError(t, json.Unmarshal([]byte(claims[0]), &claim))
	require.Equal(t, "test-edge", claim.Source.ID)
	evidence := claim.TLSConfiguration
	require.Equal(t, model.SourceID("r7"), evidence.Revision)
	require.Len(t, evidence.Listeners, 1)
	require.Len(t, evidence.Listeners[0].Bindings, 1)
	binding := evidence.Listeners[0].Bindings[0]
	require.Equal(t, "/Tenant/tls", binding.Profile)
	require.Equal(t, model.ConnectionClientFacing, binding.Side)
	require.Len(t, evidence.Profiles, 1)
	require.Equal(t, cipher, evidence.Profiles[0].Settings["ciphers"].Value)
	require.Len(t, evidence.Certificates, 1)
	require.Equal(t, "/Tenant/site.crt", evidence.Certificates[0].Ref)
}
