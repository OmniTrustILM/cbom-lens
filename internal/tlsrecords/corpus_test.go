package tlsrecords

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/stretchr/testify/require"
)

func TestSyntheticProxyCorpus(t *testing.T) {
	const front = "tcp://192.0.2.10:24443"
	const back = "tcp://192.0.2.20:25443"
	for _, tc := range []struct {
		scenario string
		targets  map[string]string
		replays  int
	}{
		{"complete", map[string]string{front: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", back: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"}, 1},
		{"partial", map[string]string{front: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}, 0},
	} {
		t.Run(tc.scenario, func(t *testing.T) {
			detections, report := Import(corpusConnectionRecords(t, tc.scenario))
			require.Equal(t, new(len(tc.targets)), report.Connections)
			require.Equal(t, tc.replays, report.DuplicateObservations)
			require.Empty(t, report.Issues)

			for _, version := range []string{"1.6", "1.7"} {
				t.Run(version, func(t *testing.T) {
					components, _ := standalone(t, version, detections)
					require.Len(t, components, len(tc.targets))
					for target, suite := range tc.targets {
						component, ctx := componentAt(t, components, target)
						side := model.ConnectionClientFacing
						if target == back {
							side = model.ConnectionServerFacing
						}
						require.Equal(t, side, ctx.Side)
						require.Equal(t, negotiation{
							Outcome: "success", TLSVersion: "1.2", Cipher: suite, ServerCertificate: "shared-public-cert",
						}, details(t, component))
						nativeSuites := component.CryptoProperties.ProtocolProperties.CipherSuites
						require.Len(t, *nativeSuites, 1)
						require.Equal(t, suite, (*nativeSuites)[0].Name)
					}
				})
			}
		})
	}
}

// Adapt the independent corpus events to connection rows. Configuration events
// describe settings, so the adapter emits connection rows only for handshakes.
func corpusConnectionRecords(t *testing.T, scenario string) *bytes.Buffer {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "testing", "quality_corpus", "testdata", "proxy", scenario+"-events.json"))
	require.NoError(t, err)
	var records struct {
		Events []struct {
			Kind, Side, Target, ObservedAt, ProtocolVersion, Suite, CertificateSHA256 string
		}
	}
	require.NoError(t, json.Unmarshal(raw, &records))
	var lines bytes.Buffer
	encoder := json.NewEncoder(&lines)
	for _, event := range records.Events {
		if event.Kind != "handshake" {
			continue
		}
		require.NotEmpty(t, event.CertificateSHA256)
		require.NoError(t, encoder.Encode(struct {
			Version    int               `json:"version"`
			Kind       string            `json:"kind"`
			Source     string            `json:"source"`
			Scope      string            `json:"scope"`
			Side       string            `json:"side"`
			Connection map[string]string `json:"connection"`
		}{
			Version: 1, Kind: "connection", Source: "synthetic-proxy", Scope: scenario,
			Side: event.Side,
			Connection: map[string]string{
				"listener": event.Target, "id": "fixture-" + event.Side, "observedAt": event.ObservedAt,
				"outcome": "success", "tlsVersion": event.ProtocolVersion, "cipher": event.Suite,
				"serverCertificate": "shared-public-cert",
			},
		}))
	}
	return &lines
}
