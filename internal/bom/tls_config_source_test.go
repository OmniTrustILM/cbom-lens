package bom

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/scanner/tlsconfig"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/OmniTrustILM/cbom-lens/internal/walk"
	"github.com/stretchr/testify/require"
)

func TestConfiguredTLSReferencesDistinguishSourceNamespaces(t *testing.T) {
	const input = `openssl_conf = init
[init]
ssl_conf = profiles
[profiles]
default = settings
[settings]
MinProtocol = %s
Ciphersuites = %s
`
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, root.Close()) })
	var detections []model.Detection
	for _, fixture := range []struct{ source, minProtocol, suite string }{
		{"host-a", "TLSv1.2", "TLS_AES_128_GCM_SHA256"},
		{"host-b", "TLSv1.3", "TLS_AES_256_GCM_SHA384"},
	} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, "tls.cnf"), []byte(fmt.Sprintf(input, fixture.minProtocol, fixture.suite)), 0o600))
		detect := tlsconfig.EntryDetector(fixture.source)
		for entry, err := range walk.Roots(t.Context(), stats.New(t.Name()+fixture.source), root) {
			require.NoError(t, err)
			detected := detect(t.Context(), entry)
			require.Len(t, detected, 1)
			require.Len(t, detected[0].Components, 2)
			detections = append(detections, detected...)
		}
	}
	require.Len(t, detections, 2)
	require.Equal(t, detections[0].Location, detections[1].Location)
	require.NotEqual(t, detections[0].Components[0].Properties, detections[1].Components[0].Properties)
	require.NotEqual(t, detections[0].Components[1].CryptoProperties.ProtocolProperties.CipherSuites,
		detections[1].Components[1].CryptoProperties.ProtocolProperties.CipherSuites)
	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			output := renderDependsOnBOM(t, version, detections...)
			require.Equal(t, output, renderDependsOnBOM(t, version, detections[1], detections[0]))
			components := configuredTLSWireComponents(t, output)
			require.Len(t, components, 4)
			assertConfiguredTLSSource(t, components, detections[0], "host-a")
			assertConfiguredTLSSource(t, components, detections[1], "host-b")
		})
	}
}

func assertConfiguredTLSSource(t *testing.T, components map[string]json.RawMessage, detection model.Detection, source string) {
	t.Helper()
	for _, expected := range detection.Components {
		ref := safeRef(expected.BOMRef)
		require.Contains(t, components, ref)
		var wire cdx.Component
		require.NoError(t, json.Unmarshal(components[ref], &wire))
		require.Equal(t, expected.Properties, wire.Properties)
		require.Equal(t, expected.CryptoProperties.ProtocolProperties.CipherSuites, wire.CryptoProperties.ProtocolProperties.CipherSuites)
		require.NotEmpty(t, *wire.Evidence.Occurrences)
		for _, occurrence := range *wire.Evidence.Occurrences {
			var details model.ObservationContext
			require.NoError(t, json.Unmarshal([]byte(occurrence.AdditionalContext), &details))
			require.Equal(t, source, details.Origin.Source)
			require.Equal(t, model.EvidenceConfiguration, details.Role)
		}
	}
}
