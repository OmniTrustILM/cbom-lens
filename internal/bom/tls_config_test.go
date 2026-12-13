package bom

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/scanner/tlsconfig"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/OmniTrustILM/cbom-lens/internal/walk"
	"github.com/stretchr/testify/require"
)

func TestConfiguredTLSWithLiveObservations(t *testing.T) {
	const input = `openssl_conf = init
[init]
ssl_conf = profiles
[profiles]
ordered = preferred
empty = disabled
unresolved = policy
[preferred]
CipherString = ECDHE-RSA-AES128-GCM-SHA256
Ciphersuites = TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256
[disabled]
Ciphersuites =
[policy]
CipherString = DEFAULT
`
	dir := t.TempDir()
	filename := filepath.Join(dir, "tls.cnf")
	require.NoError(t, os.WriteFile(filename, []byte(input), 0o600))
	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, root.Close()) })
	var configured []model.Detection
	for entry, err := range walk.Roots(t.Context(), stats.New(t.Name()), root) {
		require.NoError(t, err)
		configured = append(configured, tlsconfig.DetectEntry(t.Context(), entry)...)
	}
	require.Len(t, configured, 1)
	require.Len(t, configured[0].Components, 7)
	require.Equal(t, "filesystem://"+filename, configured[0].Location)

	scan := model.Nmap{
		Address: "192.0.2.10", ExplicitTarget: true,
		Ports: []model.NmapPort{{
			PortNumber: 443, Protocol: "tcp", DirectTLS: true,
			Ciphers: []model.SSLEnumCiphers{{Name: "TLSv1.3", Ciphers: []model.SSLCipher{
				{Name: "TLS_AES_128_GCM_SHA256", TLSGroups: []string{"x25519"}},
				{Name: "TLS_AES_256_GCM_SHA384"},
			}}},
		}},
	}

	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			live := cdxprops.NewConverter().WithTLSCapabilities(version == "1.7").Nmap(t.Context(), scan)
			require.Len(t, live, 1)
			liveRef := safeRef(live[0].Components[0].BOMRef)
			observed := configuredTLSWireComponents(t, renderDependsOnBOM(t, version, live[0]))
			require.Contains(t, observed, liveRef)

			staticFirst := renderDependsOnBOM(t, version, configured[0], live[0])
			liveFirst := renderDependsOnBOM(t, version, live[0], configured[0])
			require.Equal(t, staticFirst, liveFirst)
			merged := configuredTLSWireComponents(t, staticFirst)
			require.Len(t, merged, len(observed)+len(configured[0].Components))
			require.JSONEq(t, string(observed[liveRef]), string(merged[liveRef]))
			require.Contains(t, string(merged[liveRef]), "TLS_AES_256_GCM_SHA384")
			require.NotContains(t, string(merged[liveRef]), "TLS_CHACHA20_POLY1305_SHA256")
			if version == "1.7" {
				require.Contains(t, string(merged[liveRef]), `"tlsGroups"`)
			}

			for _, component := range configured[0].Components {
				ref := safeRef(component.BOMRef)
				require.NotEqual(t, liveRef, ref)
				require.Contains(t, merged, ref)
				var actual struct {
					Properties       []cdx.Property `json:"properties"`
					Evidence         cdx.Evidence   `json:"evidence"`
					CryptoProperties struct {
						Protocol json.RawMessage `json:"protocolProperties"`
					} `json:"cryptoProperties"`
				}
				require.NoError(t, json.Unmarshal(merged[ref], &actual))
				require.Equal(t, *component.Properties, actual.Properties)
				require.NotNil(t, actual.Evidence.Occurrences)
				require.NotEmpty(t, *actual.Evidence.Occurrences)
				for _, occurrence := range *actual.Evidence.Occurrences {
					require.Equal(t, configured[0].Location, occurrence.Location)
					var details model.ObservationContext
					require.NoError(t, json.Unmarshal([]byte(occurrence.AdditionalContext), &details))
					require.Equal(t, model.EvidenceConfiguration, details.Role)
					require.Empty(t, details.Target.Endpoint)
				}
				protocol, err := json.Marshal(component.CryptoProperties.ProtocolProperties)
				require.NoError(t, err)
				require.JSONEq(t, string(protocol), string(actual.CryptoProperties.Protocol))
			}
		})
	}
}

func configuredTLSWireComponents(t *testing.T, document string) map[string]json.RawMessage {
	t.Helper()
	var wire struct {
		Components []json.RawMessage `json:"components"`
	}
	require.NoError(t, json.Unmarshal([]byte(document), &wire))
	components := make(map[string]json.RawMessage)
	for _, raw := range wire.Components {
		var component struct {
			Ref string `json:"bom-ref"`
		}
		require.NoError(t, json.Unmarshal(raw, &component))
		require.NotContains(t, components, component.Ref)
		components[component.Ref] = raw
	}
	return components
}
