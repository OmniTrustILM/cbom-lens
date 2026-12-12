package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops/cdxtest"
	"github.com/OmniTrustILM/cbom-lens/internal/dockertest"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"

	"github.com/stretchr/testify/require"
)

func TestLensDo_ZIPMetaINFCertificate(t *testing.T) {
	t.Parallel()
	cert, err := cdxtest.GenSelfSignedCert()
	require.NoError(t, err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Der})

	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	for name, data := range map[string][]byte{
		"META-INF/CERT.RSA":    certPEM,
		"META-INF/DER.DSA":     cert.Der,
		"META-INF/ignored.txt": certPEM,
	} {
		member, err := zw.Create(name)
		require.NoError(t, err)
		_, err = member.Write(data)
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	root := t.TempDir()
	filename := filepath.Join(root, "signed.jar")
	require.NoError(t, os.WriteFile(filename, archive.Bytes(), 0o600))

	cfg := model.Scan{
		Filesystem: model.Filesystem{Enabled: true, Paths: []string{root}},
		CBOM:       model.CBOM{Version: "1.7"},
	}
	lens, err := NewLens(t.Context(), stats.New(t.Name()), cfg)
	require.NoError(t, err)

	var output bytes.Buffer
	require.NoError(t, lens.Do(t.Context(), &output))
	var document cdx.BOM
	require.NoError(t, json.Unmarshal(output.Bytes(), &document))
	require.NotNil(t, document.Components, "the archive should contribute a certificate")
	components := *document.Components
	index := slices.IndexFunc(components, func(component cdx.Component) bool {
		return component.CryptoProperties != nil && component.CryptoProperties.CertificateProperties != nil
	})
	require.NotEqual(t, -1, index, "the archive should contribute a certificate")
	certificate := components[index]
	require.NotNil(t, certificate.Evidence)
	require.NotNil(t, certificate.Evidence.Occurrences)
	require.ElementsMatch(t, []cdx.EvidenceOccurrence{
		{Location: "filesystem://" + filename + "!/META-INF/CERT.RSA"},
		{Location: "filesystem://" + filename + "!/META-INF/DER.DSA"},
	}, *certificate.Evidence.Occurrences)
}

func TestLensDo_TLSConfigDiscoveryOptIn(t *testing.T) {
	dir := t.TempDir()
	// This fits the general scanner's size limit but exceeds the TLS parser's limit.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "large.CNF"), bytes.Repeat([]byte{'x'}, 300<<10), 0o600))
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })

	tests := []struct {
		name        string
		setting     string
		enabled     bool
		wantAttempt bool
	}{
		{name: "omitted", enabled: true},
		{name: "explicit false", enabled: true, setting: "  tls_config: false\n"},
		{name: "explicit true", enabled: true, setting: "  tls_config: true\n", wantAttempt: true},
		{name: "disabled filesystem", setting: "  tls_config: true\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := fmt.Sprintf("version: 0\nfilesystem:\n  enabled: %t\n  paths: [%q]\n%s", tt.enabled, dir, tt.setting)
			cfg, err := model.LoadScanConfig(strings.NewReader(config))
			require.NoError(t, err)
			var logs bytes.Buffer
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
			lens, err := NewLens(t.Context(), stats.New(t.Name()), cfg)
			require.NoError(t, err)
			var output bytes.Buffer
			require.NoError(t, lens.Do(t.Context(), &output))
			require.Equal(t, tt.wantAttempt, strings.Contains(logs.String(), "code=input-limit"))
		})
	}
}

// TestLensDo_BrokenContainerSourceIsReported drives a container host that
// cannot be listed through the whole pipeline — walk.Images, parallel.Map and
// goScan — and asserts the failure is visible to an operator afterwards: as a
// warning in the log and as cbom_lens_sources_errors in the emitted BOM.
// Before the fix the run was indistinguishable from a healthy scan of a host
// with no images.
func TestLensDo_BrokenContainerSourceIsReported(t *testing.T) {
	daemon := dockertest.New(t, dockertest.WithImages(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "image list failed", http.StatusInternalServerError)
	}))

	var logBuf bytes.Buffer
	restore := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(restore) })

	cfg := model.Scan{
		Filesystem: model.Filesystem{Enabled: false},
		Containers: model.Containers{
			Enabled: true,
			Config: model.ContainersConfig{{
				Name: "broken",
				Type: model.ContainerTypeDocker,
				Host: daemon.Host,
			}},
		},
		Ports: model.Ports{Enabled: false},
		CBOM:  model.CBOM{Version: "1.6"},
	}

	counter := stats.New("cbom_lens")
	lens, err := NewLens(t.Context(), counter, cfg)
	require.NoError(t, err)

	var out bytes.Buffer
	require.NoError(t, lens.Do(t.Context(), &out))

	var doc struct {
		Metadata struct {
			Properties []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"properties"`
		} `json:"metadata"`
		Components []json.RawMessage `json:"components"`
	}
	require.NoError(t, json.Unmarshal(out.Bytes(), &doc))

	props := make(map[string]string, len(doc.Metadata.Properties))
	for _, p := range doc.Metadata.Properties {
		props[p.Name] = p.Value
	}
	require.Equal(t, "1", props["cbom_lens_sources_total"], "properties: %v", props)
	require.Equal(t, "1", props["cbom_lens_sources_errors"],
		"a container host that cannot be listed must be reported in the BOM: %v", props)
	require.Empty(t, doc.Components, "the broken source cannot contribute components")

	require.Contains(t, logBuf.String(), "can't list images on container host",
		"the failure must also be visible in the log at warn level")
}
