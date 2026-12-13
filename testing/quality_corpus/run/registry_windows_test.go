package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows/registry"
)

func TestNativeRegistryFixtureCleanup(t *testing.T) {
	truthPath := filepath.Join("..", "testdata", "registry", "truth.json")
	for _, tc := range []struct {
		name    string
		failure error
	}{
		{name: "success"},
		{name: "post-create failure", failure: errors.New("injected scan failure")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newResult(options{profile: registryProfile})
			var sampledKey string
			err := withRegistryFixture(&r, truthPath, t.TempDir(), func(sample *registryEvidence, _, plantedTruth string) error {
				sampledKey = sample.Key
				if sample.Location != r.Registry.Location || plantedTruth == "" {
					t.Error("scanner received an unexpected scope")
				}
				handle, err := registry.OpenKey(registry.CURRENT_USER, sampledKey, registry.QUERY_VALUE|registry.WOW64_64KEY)
				if err != nil {
					return err
				}
				data, kind, err := handle.GetBinaryValue(registryValue)
				if err := errors.Join(err, handle.Close()); err != nil {
					return err
				}
				if kind != registry.BINARY || digest(data) != r.Fixtures[0].SHA256 || digest(data) != r.Registry.ReadbackSHA256 {
					t.Error("native readback did not match the pinned REG_BINARY fixture")
				}
				return tc.failure
			})
			if r.BackendPreflight != nil && (r.BackendPreflight.Status == environmentSkip || r.BackendPreflight.Status == unsupported) {
				t.Skip(r.BackendPreflight.Reason)
			}
			if err != tc.failure || sampledKey == "" || r.Registry.ReadbackType != "REG_BINARY" || r.Registry.CleanupStatus != "verified-absent" {
				t.Fatalf("Registry cleanup after %s = %+v, %v", tc.name, r.Registry, err)
			}
			handle, err := registry.OpenKey(registry.CURRENT_USER, sampledKey, registry.QUERY_VALUE|registry.WOW64_64KEY)
			if err == nil {
				_ = handle.Close()
			}
			if !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("reopen of owned Registry key after %s = %v", tc.name, err)
			}
		})
	}
}
