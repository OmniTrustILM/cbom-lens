//go:build !sensor_minimal

package main

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops/cdxtest"
	"github.com/OmniTrustILM/cbom-lens/internal/dockertest"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/stretchr/testify/require"
)

func TestLensContainerCoverage(t *testing.T) {
	const repository = "example.invalid/private/image"
	const present, missing = repository + ":ok", repository + ":missing"
	host := coverageImageEngine(t, repository, present)
	emptyEngine := dockertest.New(t)
	failedList := dockertest.New(t, dockertest.WithImages(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "private engine failure", http.StatusInternalServerError)
	}))

	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			config := model.Scan{
				Containers: model.Containers{
					Enabled: true, Detectors: &model.DetectorSelection{model.DetectorX509},
					Config: model.ContainersConfig{
						{Type: "docker", Host: host, Images: []string{present, missing}},
						{Type: "docker", Host: emptyEngine.Host},
						{Type: "docker", Host: failedList.Host},
						{Type: "docker", Host: "://private-daemon", Images: []string{present, missing}},
					},
				},
				CBOM: model.CBOM{Version: version, Extensions: []string{}},
			}
			counter := stats.New(t.Name())
			lens, err := NewLens(t.Context(), counter, config)
			require.NoError(t, err)
			document := doCoverageScan(t, t.Context(), lens)
			require.Len(t, detectorCertificates(document), 1)
			report, property := sourceCoverageProperty(t, document)
			for _, detail := range []string{repository, host, "private-daemon", "private engine failure", "private-cert.der"} {
				require.NotContains(t, property, detail)
			}
			require.Len(t, report.Sources, 8)
			zero, one, two := new(uint64(0)), new(uint64(1)), new(uint64(2))
			require.Equal(t, stats.CoverageRecord{
				ID: "source-1", Unit: "images",
				CoverageEvent: stats.CoverageEvent{
					Kind: stats.SourceContainerEngine, Scope: stats.ScopeExplicitImages, Outcome: stats.OutcomePartial,
					Selection: stats.SelectionUnknown, Reasons: []stats.CoverageReason{stats.ReasonUnavailable},
					Counts: stats.CoverageCounts{Considered: two, Inspected: one, Excluded: zero, Failed: one},
				},
			}, report.Sources[0])
			loaded := report.Sources[1]
			require.Equal(t, stats.SourceContainerImage, loaded.Kind)
			require.Equal(t, stats.OutcomeComplete, loaded.Outcome)
			require.Equal(t, stats.CoverageCounts{Considered: one, Inspected: one, Excluded: zero, Failed: zero}, loaded.Counts)
			require.Equal(t, stats.AnalysisEvidence{
				Name: stats.AnalysisX509, Requested: stats.StateYes, Enabled: stats.StateYes, Executed: stats.StateYes, Findings: one,
			}, loaded.Analyses[0])

			require.Equal(t, stats.ScopeDiscoveredImages, report.Sources[3].Scope)
			require.Equal(t, stats.OutcomeComplete, report.Sources[3].Outcome)
			require.Equal(t, stats.CoverageCounts{Considered: zero, Inspected: zero, Excluded: zero, Failed: zero}, report.Sources[3].Counts)
			require.Equal(t, stats.OutcomeFailed, report.Sources[4].Outcome)
			require.Equal(t, stats.CoverageCounts{Inspected: zero, Excluded: zero}, report.Sources[4].Counts)
			require.Equal(t, stats.OutcomeFailed, report.Sources[5].Outcome)
			require.Equal(t, stats.CoverageCounts{Considered: two, Inspected: zero, Excluded: zero, Failed: two}, report.Sources[5].Counts)

			for _, i := range []int{2, 6, 7} {
				failed := report.Sources[i]
				require.Equal(t, stats.SourceContainerImage, failed.Kind)
				require.Equal(t, stats.OutcomeFailed, failed.Outcome)
				reasons := []stats.CoverageReason{stats.ReasonUnavailable}
				if i == 2 {
					reasons = []stats.CoverageReason{stats.ReasonImageUnreadable, stats.ReasonUnavailable}
				}
				require.Equal(t, reasons, failed.Reasons)
				require.Equal(t, stats.CoverageCounts{Inspected: zero, Excluded: zero}, failed.Counts)
				require.Equal(t, stats.StateNo, failed.Analyses[0].Executed)
				require.Nil(t, failed.Analyses[0].Findings)
			}
			require.Equal(t, map[string]string{
				t.Name() + "_sources_total": "4", t.Name() + "_sources_errors": "2",
				t.Name() + "_files_total": "2", t.Name() + "_files_errors": "1", t.Name() + "_files_excluded": "1",
			}, maps.Collect(counter.Stats()))
		})
	}
}

func coverageImageEngine(t *testing.T, repository, reference string) string {
	t.Helper()
	cert, err := cdxtest.GenSelfSignedCert()
	require.NoError(t, err)
	var buffer bytes.Buffer
	layerTar := tar.NewWriter(&buffer)
	require.NoError(t, layerTar.WriteHeader(&tar.Header{Name: "private-cert.der", Mode: 0o644, Size: int64(len(cert.Der))}))
	_, err = layerTar.Write(cert.Der)
	require.NoError(t, err)
	require.NoError(t, layerTar.Close())
	layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(buffer.Bytes())), nil
	})
	require.NoError(t, err)
	container, err := mutate.AppendLayers(empty.Image, layer)
	require.NoError(t, err)
	tag, err := name.NewTag(reference)
	require.NoError(t, err)
	archive := filepath.Join(t.TempDir(), "image.tar")
	require.NoError(t, tarball.WriteToFile(archive, tag, container))
	info, err := os.Stat(archive)
	require.NoError(t, err)
	configID, err := container.ConfigName()
	require.NoError(t, err)
	digest, err := container.Digest()
	require.NoError(t, err)

	inspect, err := json.Marshal(map[string]any{
		"Id": configID.String(), "Size": info.Size(),
		"RepoTags": []string{reference}, "RepoDigests": []string{repository + "@" + digest.String()},
	})
	require.NoError(t, err)
	engine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/_ping"):
			w.Header().Set("Api-Version", dockertest.APIVersion)
		case strings.Contains(r.URL.Path, reference) && strings.HasSuffix(r.URL.Path, "/json"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(inspect)
		case strings.HasSuffix(r.URL.Path, "/images/get") && r.URL.Query().Get("names") == reference:
			http.ServeFile(w, r, archive)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(engine.Close)
	return "tcp://" + engine.Listener.Addr().String()
}

func TestLensRegistryUnavailableCoverage(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires a platform without a Registry scanner")
	}
	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			counter := stats.New(t.Name())
			lens, err := NewLens(t.Context(), counter, model.Scan{
				Registry: model.Registry{
					Enabled: true, WOW64: true, Detectors: &model.DetectorSelection{model.DetectorX509},
					Paths: []model.RegistryPath{{Hive: "HKLM", Key: "private-root"}, {Hive: "HKCU", Key: "private-other"}},
				},
				CBOM: model.CBOM{Version: version, Extensions: []string{}},
			})
			require.NoError(t, err)
			report, property := sourceCoverageProperty(t, doCoverageScan(t, t.Context(), lens))
			require.NotContains(t, property, "private-")
			require.Len(t, report.Sources, 4)
			for _, source := range report.Sources {
				require.Equal(t, stats.SourceRegistry, source.Kind)
				require.Equal(t, stats.ScopeRegistrySubtree, source.Scope)
				require.Equal(t, stats.OutcomeFailed, source.Outcome)
				require.Equal(t, []stats.CoverageReason{stats.ReasonCapabilityUnavailable}, source.Reasons)
				require.Nil(t, source.Counts.Considered)
				require.Nil(t, source.Counts.Failed)
				require.Equal(t, stats.StateNo, source.Analyses[0].Executed)
			}
			for _, count := range counter.Stats() {
				require.Equal(t, "0", count)
			}
		})
	}
}
