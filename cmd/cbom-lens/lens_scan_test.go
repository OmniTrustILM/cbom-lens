package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/bom"
	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops/cdxtest"
	"github.com/OmniTrustILM/cbom-lens/internal/dockertest"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	keystore "github.com/pavlo-v-chernykh/keystore-go/v4"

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
		"META-INF/CERT #1.RSA": bytes.Repeat(certPEM, 2),
		"META-INF/DER.DSA":     cert.Der,
		"META-INF/ignored.txt": certPEM,
	} {
		member, err := zw.Create(name)
		require.NoError(t, err)
		_, err = member.Write(data)
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())

	roots := []string{t.TempDir(), t.TempDir()}
	for _, root := range roots {
		require.NoError(t, os.WriteFile(filepath.Join(root, "signed.jar"), archive.Bytes(), 0o600))
	}
	for _, spec := range []cdx.SpecVersion{cdx.SpecVersion1_6, cdx.SpecVersion1_7} {
		t.Run(spec.String(), func(t *testing.T) {
			occurrences := scanCertificateOccurrences(t, roots, spec)
			require.Len(t, occurrences, 6)
			for _, root := range roots {
				requireZIPCertificateOccurrences(t, occurrences, root, certPEM)
			}
		})
	}
}

func requireZIPCertificateOccurrences(t *testing.T, occurrences []cdx.EvidenceOccurrence, root string, certPEM []byte) {
	t.Helper()
	secondLine := 1 + bytes.Count(certPEM, []byte{'\n'})
	archiveLocation := url.URL{Scheme: "filesystem", Path: "/" + strings.TrimPrefix(filepath.ToSlash(filepath.Join(root, "signed.jar")), "/")}
	pemLocation := archiveLocation.String() + "!/META-INF/CERT%20%231.RSA"
	derLocation := archiveLocation.String() + "!/META-INF/DER.DSA"
	var positions []cdx.EvidenceOccurrence
	for _, occurrence := range occurrences {
		if occurrence.Location != pemLocation && occurrence.Location != derLocation {
			continue
		}
		var details model.ObservationContext
		require.NoError(t, json.Unmarshal([]byte(occurrence.AdditionalContext), &details))
		require.Equal(t, "artifact-parse", details.Method)
		require.Equal(t, model.EvidenceStoredArtifact, details.Role)
		require.Equal(t, model.OriginArchive, details.Origin.Kind)
		require.Equal(t, filepath.ToSlash(filepath.Clean(root)), details.Origin.Scope)
		require.Empty(t, details.Target)
		require.True(t, details.ObservedAt.IsZero())
		if occurrence.Location == pemLocation {
			require.Equal(t, "META-INF/CERT #1.RSA", details.Origin.Member)
			require.Equal(t, "pem", details.Detector)
		} else {
			require.Equal(t, "META-INF/DER.DSA", details.Origin.Member)
			require.Equal(t, "der", details.Detector)
		}
		occurrence.AdditionalContext = ""
		positions = append(positions, occurrence)
	}
	require.ElementsMatch(t, []cdx.EvidenceOccurrence{
		{Location: pemLocation, Line: new(1), Offset: new(0)},
		{Location: pemLocation, Line: new(secondLine), Offset: new(len(certPEM))},
		{Location: derLocation, Offset: new(0)},
	}, positions)
}

func TestLensDo_KeepsKeystoreEntryAliases(t *testing.T) {
	t.Parallel()
	cert, err := cdxtest.GenSelfSignedCert()
	require.NoError(t, err)
	store := keystore.New()
	aliases := []string{"root-a", "root-b"}
	for _, alias := range aliases {
		require.NoError(t, store.SetTrustedCertificateEntry(alias, keystore.TrustedCertificateEntry{
			CreationTime: time.Now(),
			Certificate:  keystore.Certificate{Type: "X509", Content: cert.Der},
		}))
	}
	var data bytes.Buffer
	require.NoError(t, store.Store(&data, []byte("changeit")))
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "trust.jks"), data.Bytes(), 0o600))
	for _, spec := range []cdx.SpecVersion{cdx.SpecVersion1_6, cdx.SpecVersion1_7} {
		t.Run(spec.String(), func(t *testing.T) {
			occurrences := scanCertificateOccurrences(t, []string{root}, spec)
			var found []string
			for _, occurrence := range occurrences {
				var details model.ObservationContext
				require.NoError(t, json.Unmarshal([]byte(occurrence.AdditionalContext), &details))
				require.Equal(t, model.OriginKeystore, details.Origin.Kind)
				require.Equal(t, filepath.ToSlash(filepath.Clean(root)), details.Origin.Scope)
				require.Equal(t, "jks", details.Detector)
				require.Nil(t, occurrence.Line)
				require.Nil(t, occurrence.Offset)
				found = append(found, details.Origin.Member)
			}
			require.ElementsMatch(t, aliases, found)
		})
	}
}

func scanCertificateOccurrences(t *testing.T, roots []string, spec cdx.SpecVersion) []cdx.EvidenceOccurrence {
	t.Helper()
	cfg := model.Scan{
		Filesystem: model.Filesystem{Enabled: true, Paths: roots},
		CBOM:       model.CBOM{Version: spec.String()},
	}
	lens, err := NewLens(t.Context(), stats.New(t.Name()), cfg)
	require.NoError(t, err)

	var output bytes.Buffer
	require.NoError(t, lens.Do(t.Context(), &output))
	validator, err := bom.NewValidator(spec)
	require.NoError(t, err)
	require.NoError(t, validator.ValidateBytes(output.Bytes()))

	var document cdx.BOM
	require.NoError(t, json.Unmarshal(output.Bytes(), &document))
	require.NotNil(t, document.Components)
	components := *document.Components
	index := slices.IndexFunc(components, func(component cdx.Component) bool {
		return component.CryptoProperties != nil && component.CryptoProperties.CertificateProperties != nil
	})
	require.NotEqual(t, -1, index)
	certificate := components[index]
	require.NotNil(t, certificate.Evidence)
	require.NotNil(t, certificate.Evidence.Occurrences)
	return *certificate.Evidence.Occurrences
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
