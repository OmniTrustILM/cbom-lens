//go:build !sensor_minimal

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/observations"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/stretchr/testify/require"
)

const nativeTLSConfigurationFixture = `{
  "format": "f5-bigip-icontrol-rest-v1",
  "source": "synthetic-edge",
  "revision": "demo-r17",
  "declaredProfileFields": true,
  "virtuals": { "items": [
    { "fullPath": "/Other/front", "profilesReference": { "items": [
      { "fullPath": "/Other/shared", "context": "clientside" }
    ] } },
    { "fullPath": "/Tenant/front", "pool": "/Tenant/pool", "profilesReference": { "items": [
      { "fullPath": "/Tenant/shared", "context": "clientside" },
      { "fullPath": "/Tenant/shared", "context": "serverside" },
      { "fullPath": "/Tenant/missing", "context": "clientside" }
    ] } }
  ] },
  "clientSSLProfiles": { "items": [
    { "fullPath": "/Common/base", "ciphers": "DEFAULT", "cert": "/Common/public.crt" },
    { "fullPath": "/Other/shared" },
    { "fullPath": "/Tenant/shared", "defaultsFrom": "/Common/base" }
  ] },
  "serverSSLProfiles": { "items": [
    { "fullPath": "/Tenant/shared", "cert": "/Tenant/unavailable.crt" }
  ] },
  "certificates": { "items": [
    { "fullPath": "/Common/public.crt", "key": "private-key-canary" }
  ] }
}`

func TestConfiguredExternalObservationsPreserveNativeTLSConfigurationEvidence(t *testing.T) {
	externalInput, err := os.ReadFile(filepath.Join(observationExamples, "tls-configuration.json"))
	require.NoError(t, err)
	externalAssets, err := filepath.Abs(filepath.Join(observationExamples, "filesystem.json"))
	require.NoError(t, err)
	const configPattern = `external_observations:
  paths:
    - external.json
    - external.json
    - %q
appliance_tls:
  path: native.json
cbom:
  version: %q
`
	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			dir := t.TempDir()
			configPath := filepath.Join(dir, "scan.yaml")
			require.NoError(t, os.WriteFile(configPath, fmt.Appendf(nil, configPattern, externalAssets, version), 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "native.json"), []byte(nativeTLSConfigurationFixture), 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "external.json"), externalInput, 0o600))

			config, err := model.LoadScanConfigFromPath(configPath)
			require.NoError(t, err)
			lens, err := NewLens(t.Context(), stats.New(t.Name()), config)
			require.NoError(t, err)
			var output bytes.Buffer
			require.NoError(t, lens.Do(t.Context(), &output))
			require.NotContains(t, output.String(), "private-key-canary")
			document := decodeObservationBOM(t, output.Bytes())
			require.Equal(t, version, document.SpecVersion.String())
			require.Equal(t, "CycloneDX", document.BOMFormat)
			observationComponent(t, document, "shared.fixture.test")

			var native []model.TLSConfiguration
			type configurationClaim struct {
				Collector        model.ExternalCollector
				Source           struct{ ID string }
				TLSConfiguration model.TLSConfiguration
			}
			var imported []configurationClaim
			for _, property := range *document.Metadata.Properties {
				switch property.Name {
				case applianceTLSExportProperty:
					var evidence model.TLSConfiguration
					require.NoError(t, json.Unmarshal([]byte(property.Value), &evidence))
					native = append(native, evidence)
				case model.ExternalObservationTLSConfigurationProperty:
					var evidence configurationClaim
					require.NoError(t, json.Unmarshal([]byte(property.Value), &evidence))
					imported = append(imported, evidence)
				}
			}
			require.Len(t, native, 1)
			require.Len(t, imported, 1)
			require.Equal(t, "synthetic-edge", imported[0].Source.ID)
			require.Equal(t, "sample-adapter", imported[0].Collector.ID)
			require.Equal(t, native[0], imported[0].TLSConfiguration)
			require.Equal(t, model.SourceID("demo-r17"), imported[0].TLSConfiguration.Revision)

			var produced bytes.Buffer
			require.NoError(t, observations.WriteTLSConfiguration(&produced, imported[0].Collector,
				"synthetic-edge", "approved-listeners", native[0]))
			require.JSONEq(t, string(externalInput), produced.String())
		})
	}
}

func TestConfiguredExternalObservationsRejectNonLocalPaths(t *testing.T) {
	for name, input := range map[string]string{
		"empty":    `[]`,
		"blank":    `[""]`,
		"stdin":    `["-"]`,
		"url":      `["https://example.test/private-canary"]`,
		"unc":      `["//example.test/private-canary"]`,
		"too many": "[" + strings.Repeat("test.json, ", model.MaxObservationInputs) + "test.json]",
	} {
		t.Run(name, func(t *testing.T) {
			payload := "external_observations:\n  paths: " + input + "\n"
			_, err := model.LoadConfig(strings.NewReader(payload))
			require.ErrorContains(t, err, "external_observations.paths")
			require.NotContains(t, err.Error(), "private-canary")
		})
	}
}

func TestImportedTLSConfigurationRejectsUnsafeOrDanglingEvidence(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(observationExamples, "tls-configuration.json"))
	require.NoError(t, err)
	for name, change := range map[string][2]string{
		"management URL":                {`"/Other/front"`, `"https://example.test/private-canary"`},
		"raw key field":                 {`"revision"`, `"private-canary"`},
		"scope mismatch":                {`"scope": "Other"`, `"scope": "private-canary"`},
		"wrong side":                    {`"side": "client-facing", "profile": "/Other/shared"`, `"side": "server-facing", "profile": "/Other/shared"`},
		"missing parent":                {`"parent": "/Common/base"`, `"parent": "/Common/private-canary"`},
		"cyclic parent":                 {`"parent": "/Common/base"`, `"parent": "/Tenant/shared"`},
		"unrelated profile declaration": {`"ciphers": { "value": "DEFAULT", "profile": "/Common/base"`, `"ciphers": { "value": "DEFAULT", "profile": "/Other/shared"`},
		"unspecified appliance alias":   {`"id": "synthetic-edge"`, `"unexpected": "private-canary"`},
		"missing certificate":           {`"ref": "/Common/public.crt", "profile"`, `"ref": "/Common/private-canary", "profile"`},
	} {
		t.Run(name, func(t *testing.T) {
			broken := strings.Replace(string(raw), change[0], change[1], 1)
			require.NotEqual(t, string(raw), broken)
			_, err := observations.Read(strings.NewReader(broken))
			require.Error(t, err)
			require.NotContains(t, err.Error(), "private-canary")
		})
	}
}
