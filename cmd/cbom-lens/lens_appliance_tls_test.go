package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/stretchr/testify/require"
)

const applianceTLSExportProperty = "cbom-lens:appliance-tls:export:v1"

type applianceTLSWire struct {
	Format       string
	Source       string
	Revision     string
	Role         string
	Listeners    []applianceTLSWireListener
	Profiles     []applianceTLSWireProfile
	Certificates []struct {
		Ref, Scope, Position string
	}
	Issues []struct {
		Code, Owner, Reference, Position string
	}
}

type applianceTLSWireListener struct {
	Ref, Scope, Mode, Backend, Position string
	Bindings                            []struct {
		Side, Profile, Position string
	}
}

type applianceTLSWireProfile struct {
	Ref, Scope, Side, Parent, Position string
	Settings                           map[string]struct {
		Value, Profile, Position string
	}
	Certificates []struct {
		Ref, Profile, Position string
	}
}

func TestApplianceTLSStandaloneBindings(t *testing.T) {
	fixture := filepath.Join("..", "..", "internal", "scanner", "appliancetls", "testdata", "f5-tls.json")
	input, err := os.ReadFile(fixture)
	require.NoError(t, err)
	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			output := scanApplianceTLSFixture(t, version, input)
			for _, secret := range []string{
				"192.0.2.250", "192.0.2.11", "private-rule-marker", "private-management-marker",
				"private-key-marker", "synthetic-passphrase-marker", "synthetic-certificate-data-marker",
			} {
				require.NotContains(t, string(output), secret)
			}
			wire := readApplianceTLSWire(t, version, output)
			require.Equal(t, "f5-bigip-icontrol-rest-v1", wire.Format)
			require.Equal(t, "synthetic-edge", wire.Source)
			require.Equal(t, "demo-r17", wire.Revision)
			require.Equal(t, "configuration", wire.Role)
			assertApplianceTLSBindings(t, wire)
			assertApplianceTLSProfiles(t, wire)
		})
	}
}

func assertApplianceTLSBindings(t *testing.T, wire applianceTLSWire) {
	t.Helper()
	listeners := make(map[string]applianceTLSWireListener)
	for _, listener := range wire.Listeners {
		require.NotContains(t, listeners, listener.Ref)
		listeners[listener.Ref] = listener
	}
	for i, ref := range []string{"/TenantA/web-one", "/TenantA/web-two"} {
		listener := listeners[ref]
		require.Equal(t, "TenantA", listener.Scope)
		require.Equal(t, "termination", listener.Mode)
		require.Equal(t, "/TenantA/app", listener.Backend)
		require.Len(t, listener.Bindings, 1)
		binding := listener.Bindings[0]
		require.Equal(t, "client-facing", binding.Side)
		require.Equal(t, "/TenantA/shared", binding.Profile)
		require.Equal(t, fmt.Sprintf("/virtuals/items/%d", i), listener.Position)
		require.Equal(t, fmt.Sprintf("/virtuals/items/%d/profilesReference/items/%d", i, 1-i), binding.Position)
	}

	pinned := listeners["/TenantA/web-pinned"]
	require.Equal(t, "re-encryption", pinned.Mode)
	require.Equal(t, "/TenantA/secure-app", pinned.Backend)
	bySide := make(map[string]string)
	for _, binding := range pinned.Bindings {
		bySide[binding.Side] = binding.Profile
	}
	require.Equal(t, map[string]string{
		"client-facing": "/TenantA/local",
		"server-facing": "/TenantA/shared",
	}, bySide)

	require.Equal(t, "TenantB", listeners["/TenantB/web-one"].Scope)
	require.Len(t, listeners["/TenantB/web-one"].Bindings, 1)
	require.Equal(t, "/TenantB/shared", listeners["/TenantB/web-one"].Bindings[0].Profile)

	require.Equal(t, "passthrough", listeners["/TenantA/relay"].Mode)
	require.Empty(t, listeners["/TenantA/relay"].Bindings)
	for _, ref := range []string{"/TenantA/unproven-relay", "/TenantA/layer-four", "/TenantB/missing", "/TenantA/ambiguous"} {
		require.Equal(t, "unknown", listeners[ref].Mode)
		require.Empty(t, listeners[ref].Bindings)
	}
}

func assertApplianceTLSProfiles(t *testing.T, wire applianceTLSWire) {
	t.Helper()
	profiles := make(map[[2]string]applianceTLSWireProfile)
	for _, profile := range wire.Profiles {
		key := [2]string{profile.Side, profile.Ref}
		require.NotContains(t, profiles, key)
		profiles[key] = profile
	}

	shared := profiles[[2]string{"client-facing", "/TenantA/shared"}]
	require.Equal(t, "TenantA", shared.Scope)
	require.Equal(t, "DEFAULT", shared.Settings["ciphers"].Value)
	require.Len(t, shared.Certificates, 1)
	require.Equal(t, "/TenantA/web.crt", shared.Certificates[0].Ref)
	require.Equal(t, "/clientSSLProfiles/items/0/certKeyChain/0/cert", shared.Certificates[0].Position)
	local := profiles[[2]string{"client-facing", "/TenantA/local"}]
	require.Equal(t, shared.Ref, local.Parent)
	require.Equal(t, "ECDHE", local.Settings["ciphers"].Value)
	require.Equal(t, local.Ref, local.Settings["ciphers"].Profile)
	require.Equal(t, "/clientSSLProfiles/items/1/ciphers", local.Settings["ciphers"].Position)
	require.Equal(t, shared.Ref, local.Settings["mode"].Profile)
	require.Equal(t, "/clientSSLProfiles/items/0/mode", local.Settings["mode"].Position)
	require.Equal(t, shared.Certificates, local.Certificates)

	backend := profiles[[2]string{"server-facing", "/TenantA/shared"}]
	require.Equal(t, "DEFAULT", backend.Settings["ciphers"].Value)
	require.Len(t, backend.Certificates, 1)
	require.Equal(t, "/TenantA/backend.crt", backend.Certificates[0].Ref)
	require.Equal(t, "/serverSSLProfiles/items/0/cert", backend.Certificates[0].Position)

	otherTenant := profiles[[2]string{"client-facing", "/TenantB/shared"}]
	require.Equal(t, shared.Settings["ciphers"].Value, otherTenant.Settings["ciphers"].Value)
	require.Empty(t, otherTenant.Certificates)
	require.NotContains(t, profiles, [2]string{"client-facing", "/TenantA/duplicate"})
	for _, ref := range []string{"/TenantA/cycle-a", "/TenantA/cycle-b"} {
		profile, ok := profiles[[2]string{"client-facing", ref}]
		require.True(t, ok)
		require.Empty(t, profile.Parent)
	}
	require.Len(t, wire.Certificates, 2)
	refs := make(map[string]string)
	for _, cert := range wire.Certificates {
		require.NotContains(t, refs, cert.Ref)
		require.Equal(t, "TenantA", cert.Scope)
		refs[cert.Ref] = cert.Position
	}
	require.Equal(t, map[string]string{
		"/TenantA/web.crt":     "/certificates/items/0",
		"/TenantA/backend.crt": "/certificates/items/1",
	}, refs)
	type issueLocation struct{ owner, code, position string }
	issues := make([]issueLocation, 0, len(wire.Issues))
	for _, issue := range wire.Issues {
		require.NotEmpty(t, issue.Position)
		issues = append(issues, issueLocation{issue.Owner, issue.Code, issue.Position})
	}
	require.Subset(t, issues, []issueLocation{
		{"/TenantB/missing", "missing-profile", "/virtuals/items/7/profilesReference/items/0"},
		{"/TenantA/ambiguous", "conflicting-profile", "/virtuals/items/8/profilesReference/items/0"},
		{"/TenantA/duplicate", "conflicting-profile", "/clientSSLProfiles/items/3"},
		{"/TenantA/duplicate", "conflicting-profile", "/clientSSLProfiles/items/4"},
		{"/TenantA/cycle-a", "cyclic-inheritance", "/clientSSLProfiles/items/6/defaultsFrom"},
		{"/TenantA/cycle-b", "cyclic-inheritance", "/clientSSLProfiles/items/5/defaultsFrom"},
		{"/TenantB/shared", "missing-certificate", "/clientSSLProfiles/items/2/certKeyChain/0/cert"},
		{"/TenantA/unproven-relay", "incomplete-profiles", "/virtuals/items/5/profilesReference/items"},
	})
}

func readApplianceTLSWire(t *testing.T, version string, output []byte) applianceTLSWire {
	t.Helper()
	var document struct {
		SpecVersion string
		Components  []json.RawMessage
		Services    []json.RawMessage
		Metadata    struct {
			Properties []struct{ Name, Value string }
		}
	}
	require.NoError(t, json.Unmarshal(output, &document))
	require.Equal(t, version, document.SpecVersion)
	require.Empty(t, document.Services)
	require.Empty(t, document.Components)
	var records []applianceTLSWire
	for _, property := range document.Metadata.Properties {
		if property.Name == applianceTLSExportProperty {
			var wire applianceTLSWire
			require.NoError(t, json.Unmarshal([]byte(property.Value), &wire))
			records = append(records, wire)
		}
	}
	require.Len(t, records, 1)
	return records[0]
}

func scanApplianceTLSFixture(t *testing.T, version string, input []byte) []byte {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "scan.yaml")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "export.json"), input, 0o600))
	config := fmt.Sprintf("appliance_tls:\n  path: export.json\ncbom:\n  version: %q\n", version)
	require.NoError(t, os.WriteFile(path, []byte(config), 0o600))
	cfg, err := model.LoadScanConfigFromPath(path)
	require.NoError(t, err)
	lens, err := NewLens(t.Context(), stats.New(t.Name()+" "+dir), cfg)
	require.NoError(t, err)
	var output bytes.Buffer
	require.NoError(t, lens.Do(t.Context(), &output))
	return output.Bytes()
}
