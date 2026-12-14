//go:build !sensor_minimal

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/stretchr/testify/require"
)

const tlsConfigPrefix = "cbom-lens:tls-config:"
const tlsConfigSourceID = "prod-server-a"

type tlsConfigWirePosition struct {
	File    string `json:"file"`
	Section string `json:"section"`
	Line    int    `json:"line"`
}

type tlsConfigWireSource struct {
	Root      string                 `json:"root"`
	Entry     string                 `json:"entry"`
	Profile   string                 `json:"profile,omitempty"`
	Reference *tlsConfigWirePosition `json:"reference,omitempty"`
}

type tlsConfigWireKey struct {
	entry, profile, scope string
}

type tlsConfigWireWant struct {
	key        tlsConfigWireKey
	reference  *tlsConfigWirePosition
	protocol   string
	settings   []string
	issues     []string
	incomplete bool
}

func TestLensDo_TLSConfigurationWire(t *testing.T) {
	configDir := t.TempDir()
	root := filepath.Join(configDir, "scan")
	require.NoError(t, os.Mkdir(root, 0o700))
	fixtures := filepath.Join("..", "..", "internal", "scanner", "tlsconfig", "testdata")
	for _, name := range []string{"profiles.cnf", "profiles-extra.cnf", "group-override.cnf"} {
		input, err := os.ReadFile(filepath.Join(fixtures, name))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(root, name), input, 0o600))
	}

	require.NoError(t, os.WriteFile(filepath.Join(root, "incomplete.conf"), []byte(`openssl_conf = init
[init]
ssl_conf = profiles
[profiles]
fallback = main
[main]
CipherString = DEFAULT:!AES128-SHA
Ciphersuites = TLS_AES_128_GCM_SHA256:synthetic-unsupported-marker
MaxProtocol = TLSv1.3
.include missing.inc
.include cycle.inc
`), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(root, "cycle.inc"), []byte(".include incomplete.conf\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(root, "no-profile.CONF"), []byte("openssl_conf=init\n[init]\nssl_conf=profiles\n"), 0o600))

	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			output := scanTLSConfigYAML(t, configDir, version, "  tls_config: true\n", true)
			var wire struct {
				Version    string `json:"specVersion"`
				Services   []json.RawMessage
				Components []struct {
					Ref              string `json:"bom-ref"`
					Type             string
					Properties       []cdx.Property
					CryptoProperties json.RawMessage
					Evidence         cdx.Evidence
				}
			}
			require.NoError(t, json.Unmarshal(output, &wire))
			require.Equal(t, version, wire.Version)
			require.Empty(t, wire.Services)
			expected := expectedTLSConfigWire(t)
			require.Len(t, wire.Components, len(expected))
			seenRefs := make(map[string]bool)
			for _, component := range wire.Components {
				require.NotEmpty(t, component.Ref)
				require.False(t, seenRefs[component.Ref], component.Ref)
				seenRefs[component.Ref] = true
				require.Equal(t, "cryptographic-asset", component.Type)

				properties := make(map[string][]string)
				for _, property := range component.Properties {
					suffix, ok := strings.CutPrefix(property.Name, tlsConfigPrefix)
					require.True(t, ok, property.Name)
					properties[suffix] = append(properties[suffix], property.Value)
				}
				require.Equal(t, []string{"configured"}, properties["evidence"])
				delete(properties, "evidence")
				require.Len(t, properties["source"], 1)
				var source tlsConfigWireSource
				require.NoError(t, json.Unmarshal([]byte(properties["source"][0]), &source))
				var scope string
				if values := properties["scope"]; len(values) != 0 {
					require.Len(t, values, 1)
					require.NotEmpty(t, values[0])
					scope = values[0]
				}
				key := tlsConfigWireKey{source.Entry, source.Profile, scope}
				want, ok := expected[key]
				require.True(t, ok, "unexpected TLS configuration component %+v", key)
				delete(expected, key)

				require.JSONEq(t, tlsConfigJSON(t, tlsConfigWireSource{
					Root: root, Entry: key.entry, Profile: key.profile, Reference: want.reference,
				}), properties["source"][0])
				delete(properties, "source")
				delete(properties, "scope")
				require.JSONEq(t, tlsConfigJSONArray(want.settings), tlsConfigJSONArray(properties["setting"]), key)
				delete(properties, "setting")
				require.JSONEq(t, tlsConfigJSONArray(want.issues), tlsConfigJSONArray(properties["issue"]), key)
				delete(properties, "issue")
				if want.incomplete {
					require.Equal(t, []string{"true"}, properties["incomplete"], key)
					delete(properties, "incomplete")
				}
				require.Empty(t, properties, key)
				require.JSONEq(t, `{"assetType":"protocol","protocolProperties":`+want.protocol+`}`, string(component.CryptoProperties), key)
				require.NotNil(t, component.Evidence.Occurrences, key)
				require.ElementsMatch(t, expectedTLSConfigOccurrences(t, root, want), *component.Evidence.Occurrences, key)
			}
			require.Empty(t, expected)
			for _, raw := range []string{
				"synthetic-credential-marker", "synthetic-unsupported-marker", "DEFAULT:!AES128-SHA", "PrivateKey", ".include",
			} {
				require.NotContains(t, string(output), raw)
			}
		})
	}

	t.Run("discovery disabled", func(t *testing.T) {
		for _, option := range []struct {
			name    string
			setting string
			enabled bool
		}{
			{name: "omitted", enabled: true},
			{name: "explicit false", setting: "  tls_config: false\n", enabled: true},
			{name: "filesystem off", setting: "  tls_config: true\n"},
		} {
			t.Run(option.name, func(t *testing.T) {
				output := scanTLSConfigYAML(t, configDir, "1.7", option.setting, option.enabled)
				require.NotContains(t, string(output), tlsConfigPrefix)
			})
		}
	})
}

func expectedTLSConfigWire(t *testing.T) map[tlsConfigWireKey]tlsConfigWireWant {
	t.Helper()
	const (
		profiles  = "profiles.cnf"
		partial   = "incomplete.conf"
		noProfile = "no-profile.CONF"
		tls       = `{"type":"tls"}`
	)
	position := func(file, section string, line int) *tlsConfigWirePosition {
		return &tlsConfigWirePosition{file, section, line}
	}
	setting := func(kind, status string, source *tlsConfigWirePosition, values ...string) string {
		return tlsConfigJSON(t, struct {
			Kind   string                 `json:"kind"`
			Status string                 `json:"status"`
			Source *tlsConfigWirePosition `json:"source"`
			Values []string               `json:"values,omitempty"`
		}{kind, status, source, values})
	}
	issue := func(code string, source *tlsConfigWirePosition) string {
		return tlsConfigJSON(t, struct {
			Code   string                 `json:"code"`
			Source *tlsConfigWirePosition `json:"source"`
		}{code, source})
	}

	system := position(profiles, "profiles.registry", 5)
	app := position(profiles, "profiles.registry", 8)
	fallback := position(partial, "profiles", 5)
	components := []tlsConfigWireWant{
		{
			key: tlsConfigWireKey{profiles, "system_default", ""}, reference: system, protocol: tls,
			settings: []string{
				setting("MinProtocol", "resolved", position(profiles, "baseline", 10), "TLSv1.2"),
				setting("MaxProtocol", "resolved", position(profiles, "baseline", 12), "TLSv1.3"),
				setting("Groups", "resolved", position("group-override.cnf", "baseline", 1), "X25519MLKEM768", "secp256r1", "SecP384r1MLKEM1024"),
			},
		},
		{
			key: tlsConfigWireKey{profiles, "system_default", "tls-1.2-and-earlier"}, reference: system,
			protocol: `{"type":"tls","cipherSuites":[{"name":"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}]}`,
			settings: []string{setting("CipherString", "resolved", position(profiles, "baseline", 14))},
		},
		{
			key: tlsConfigWireKey{profiles, "system_default", "tls-1.3"}, reference: system,
			protocol: `{"type":"tls","version":"1.3","cipherSuites":[{"name":"TLS_AES_128_GCM_SHA256"},{"name":"TLS_CHACHA20_POLY1305_SHA256"}]}`,
			settings: []string{setting("Ciphersuites", "resolved", position(profiles, "baseline", 15))},
		},
		{
			key: tlsConfigWireKey{profiles, "separate", ""}, reference: position("profiles-extra.cnf", "profiles.registry", 1), protocol: tls,
			settings: []string{setting("Groups", "resolved", position(profiles, "separate_settings", 28), "ffdhe3072")},
		},
		{
			key: tlsConfigWireKey{profiles, "application", ""}, reference: app, protocol: tls,
			settings: []string{setting("MaxProtocol", "resolved", position(profiles, "narrow.tls", 21), "None")},
		},
		{
			key: tlsConfigWireKey{profiles, "application", "tls-1.3"}, reference: app,
			protocol: `{"type":"tls","version":"1.3","cipherSuites":[]}`,
			settings: []string{setting("Ciphersuites", "resolved", position(profiles, "narrow.tls", 22))},
		},
		{
			key: tlsConfigWireKey{partial, "fallback", ""}, reference: fallback, protocol: tls, incomplete: true,
			settings: []string{setting("MaxProtocol", "resolved", position(partial, "main", 9), "TLSv1.3")},
		},
		{
			key: tlsConfigWireKey{partial, "fallback", "tls-1.2-and-earlier"}, reference: fallback, protocol: tls, incomplete: true,
			settings: []string{setting("CipherString", "unresolved", position(partial, "main", 7))},
		},
		{
			key: tlsConfigWireKey{partial, "fallback", "tls-1.3"}, reference: fallback, incomplete: true,
			protocol: `{"type":"tls","version":"1.3"}`,
			settings: []string{setting("Ciphersuites", "unresolved", position(partial, "main", 8))},
		},
		{
			key: tlsConfigWireKey{partial, "", ""}, protocol: tls, incomplete: true,
			issues: []string{
				issue("include-unavailable", position(partial, "main", 10)),
				issue("include-cycle", position("cycle.inc", "main", 1)),
			},
		},
		{
			key: tlsConfigWireKey{noProfile, "", ""}, protocol: tls, incomplete: true,
			issues: []string{issue("unresolved-section", position(noProfile, "init", 3))},
		},
	}
	expected := make(map[tlsConfigWireKey]tlsConfigWireWant, len(components))
	for _, component := range components {
		expected[component.key] = component
	}
	return expected
}

func expectedTLSConfigOccurrences(t *testing.T, root string, want tlsConfigWireWant) []cdx.EvidenceOccurrence {
	t.Helper()
	target := want.key.entry
	if want.key.profile != "" {
		target += "#" + want.key.profile
	}
	context := tlsConfigJSON(t, model.ObservationContext{
		Origin: model.ObservationOrigin{Kind: model.OriginFile, Scope: filepath.ToSlash(root), Source: tlsConfigSourceID},
		Method: "file-parse", Detector: "tls-config", Role: model.EvidenceConfiguration,
		Target: model.ObservationTarget{Ref: target},
	})
	var positions []tlsConfigWirePosition
	if want.reference != nil && want.key.scope == "" {
		positions = append(positions, *want.reference)
	}
	for _, record := range append(want.settings, want.issues...) {
		var wire struct{ Source tlsConfigWirePosition }
		require.NoError(t, json.Unmarshal([]byte(record), &wire))
		positions = append(positions, wire.Source)
	}
	occurrences := make([]cdx.EvidenceOccurrence, 0, len(positions))
	for _, position := range positions {
		path := filepath.ToSlash(filepath.Join(root, position.File))
		location := url.URL{Scheme: "filesystem", Path: "/" + strings.TrimPrefix(path, "/")}
		occurrences = append(occurrences, cdx.EvidenceOccurrence{
			Location: location.String(), Line: new(position.Line), Symbol: position.Section, AdditionalContext: context,
		})
	}
	return occurrences
}

func tlsConfigJSONArray(records []string) string {
	return "[" + strings.Join(records, ",") + "]"
}

func tlsConfigJSON(t *testing.T, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	require.NoError(t, err)
	return string(encoded)
}

func scanTLSConfigYAML(t *testing.T, dir, version, setting string, enabled bool) []byte {
	t.Helper()
	path := filepath.Join(dir, "scan.yaml")
	input := fmt.Sprintf("filesystem:\n  enabled: %t\n  paths: [scan]\n%scbom:\n  version: %q\n  source_id: %q\n", enabled, setting, version, tlsConfigSourceID)
	require.NoError(t, os.WriteFile(path, []byte(input), 0o600))
	cfg, err := model.LoadScanConfigFromPath(path)
	require.NoError(t, err)
	lens, err := NewLens(t.Context(), stats.New(t.Name()+" "+dir), cfg)
	require.NoError(t, err)
	var output bytes.Buffer
	// Lens.Do validates the encoded JSON against the chosen offline schema.
	require.NoError(t, lens.Do(t.Context(), &output))
	return output.Bytes()
}

func TestManualConfig_TLSDiscoveryDefault(t *testing.T) {
	path := filepath.Join("..", "..", "docs", "manual-config.yaml")
	documented, err := model.LoadConfigFromPath(path)
	require.NoError(t, err)
	omitted, err := model.LoadConfig(strings.NewReader("filesystem:\n  enabled: true\n  paths: []\n"))
	require.NoError(t, err)
	require.Equal(t, omitted.Filesystem, documented.Filesystem)
	require.False(t, documented.Filesystem.TLSConfig)
}
