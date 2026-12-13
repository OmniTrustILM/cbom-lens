package main

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

func TestPassiveOptions(t *testing.T) {
	for _, version := range versions {
		for _, tc := range []struct {
			profile string
			config  string
		}{
			{passiveFilesystem, fmt.Sprintf(config, version)},
			{passiveImage, fmt.Sprintf(containerConfig, containerName, `"unix:///run/offline-fixture.sock"`, `"localhost/test:fixture"`, version)},
			{passiveRegistry, fmt.Sprintf(registryConfig, `Software\CBOMLensCorpus-fixture`, version)},
		} {
			t.Run(version+"/"+tc.profile, func(t *testing.T) {
				raw := passiveOptions(tc.config)
				decoded, err := model.LoadConfig(strings.NewReader(raw))
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(raw, "\nports:") || decoded.Ports.Enabled || decoded.Service.Mode != model.ServiceModeManual ||
					decoded.Service.Repository != nil || decoded.Service.Server != nil || decoded.Service.Core != nil ||
					decoded.CBOM.Version != version || len(decoded.CBOM.Extensions) != 0 {
					t.Fatal("passive scan included unexpected options")
				}
				if decoded.Filesystem.Enabled != (tc.profile == passiveFilesystem) || decoded.Containers.Enabled != (tc.profile == passiveImage) ||
					decoded.Registry.Enabled != (tc.profile == passiveRegistry) {
					t.Fatal("passive scan did not select the expected source")
				}
			})
		}
	}
}

func TestOfflineAttemptStatus(t *testing.T) {
	for _, tc := range []struct {
		status string
		code   int
	}{{"passed", 0}, {"failed", 1}, {"unverified", 2}, {incomplete, 2}} {
		if got := (&offlineAttemptResult{Status: tc.status}).exitCode(); got != tc.code {
			t.Errorf("%s got exit %d, want %d", tc.status, got, tc.code)
		}
	}
	zero := 0
	exit := processResult{State: "exited", Exit: &zero}
	path := filepath.Join(t.TempDir(), "trace.json")
	if proc, got := readOfflineTrace(path, exit); proc.succeeded() || got.Status != incomplete {
		t.Fatal("missing post-preflight trace did not stay incomplete")
	}
	if err := writeJSON(path, traceEnvelope{Attempts: offlineAttemptResult{Status: "failed", Attempts: 1, FailedAttempts: 1, Unexpected: 1}, Scanner: exit}); err != nil {
		t.Fatal(err)
	}
	if proc, got := readOfflineTrace(path, exit); !proc.succeeded() || got.Status != "failed" || got.FailedAttempts != 1 {
		t.Fatal("failed attempt did not fail a completed offline proof")
	}
	if proc, got := readOfflineTrace(path, processResult{State: "timed-out"}); proc.succeeded() || got.Status != incomplete {
		t.Fatal("failed tracer with a summary did not stay incomplete")
	}
}
