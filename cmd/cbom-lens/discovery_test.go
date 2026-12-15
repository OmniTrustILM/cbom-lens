//go:build !sensor_minimal

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	dscvrv2 "github.com/OmniTrustILM/cbom-lens/internal/dscvr/v2"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/go-sdk/connector/shared"
	"github.com/google/uuid"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

const (
	discoveryTestProcess    = "discovery-cancellation-test-process"
	discoveryTestDescendant = "discovery-cancellation-test-descendant"
)

// A discovery scan launches the same executable in scanner mode. Let the
// test executable exercise that entry point when invoked as the scan child.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "_scan":
			main()
			return
		case discoveryTestProcess:
			if err := enterDiscoveryScanJob(); err != nil {
				os.Exit(1)
			}
			child := exec.Command(os.Args[0], discoveryTestDescendant)
			child.Stdout = os.Stdout
			if err := child.Run(); err != nil {
				os.Exit(1)
			}
			return
		case discoveryTestDescendant:
			_, _ = fmt.Fprintln(os.Stdout, os.Getpid())
			time.Sleep(30 * time.Second)
			return
		}
	}
	os.Exit(m.Run())
}

func TestDiscoveryCancellationStopsDescendant(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		t.Skip("process tree cancellation is tested on supported release platforms")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	read, write, err := os.Pipe()
	require.NoError(t, err)
	defer func() { _ = read.Close() }()

	cmd := exec.CommandContext(ctx, os.Args[0], discoveryTestProcess)
	cmd.Stdout = write
	done := make(chan error, 1)
	go func() {
		err := runDiscoveryScanProcess(cmd)
		// Close the writer on the same goroutine that starts the process.
		_ = write.Close()
		done <- err
	}()

	reader := bufio.NewReader(read)
	started := make(chan string, 1)
	exited := make(chan error, 1)
	go func() {
		line, _ := reader.ReadString('\n')
		started <- line
		_, err := reader.ReadByte()
		exited <- err
	}()

	timeout := time.NewTimer(10 * time.Second)
	defer timeout.Stop()
	select {
	case line := <-started:
		pid, err := strconv.Atoi(strings.TrimSpace(line))
		require.NoError(t, err)
		require.Positive(t, pid)
		child, err := os.FindProcess(pid)
		require.NoError(t, err)
		defer func() {
			if t.Failed() {
				_ = child.Kill()
			}
			_ = child.Release()
		}()
	case err := <-done:
		t.Fatalf("scan process exited before starting the descendant: %v", err)
	case <-timeout.C:
		t.Fatal("descendant did not start")
	}

	cancel()
	select {
	case err := <-done:
		require.Error(t, err)
	case <-timeout.C:
		t.Fatal("scan driver did not exit after cancellation")
	}
	// The driver may exit before its descendant, which holds this pipe open.
	// EOF proves the descendant's descriptor also closed after cancellation.
	select {
	case err := <-exited:
		require.ErrorIs(t, err, io.EOF)
	case <-timeout.C:
		t.Fatal("descendant survived scan cancellation")
	}
}

func TestDiscoveryRunRegistersAndPublishesUsingV2(t *testing.T) {
	previousLogger, previousPath := slog.Default(), configPath
	t.Cleanup(func() {
		slog.SetDefault(previousLogger)
		configPath = previousPath
	})
	for _, spec := range []string{"1.6", "1.7"} {
		t.Run(spec, func(t *testing.T) {
			t.Setenv(discoveryCheckpointKeyEnv, base64.StdEncoding.EncodeToString(make([]byte, 32)))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			dir := t.TempDir()
			filename := writeDiscoveryFixture(t, dir)
			var repository discoveryRepositoryFixture
			repo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				repository.serve(t, w, r)
			}))
			defer repo.Close()

			listener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			address := listener.Addr().String()
			require.NoError(t, listener.Close())
			advertised := "http://" + address + "/lens"
			registered := make(chan error, 1)
			core := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				err := validateDiscoveryRegistration(r, advertised)
				registered <- err
				if err != nil {
					w.WriteHeader(http.StatusBadRequest)
				}
			}))
			defer core.Close()

			configFile := filepath.Join(dir, "lens.yaml")
			legacyFile := filepath.Join(dir, "missing-directory", "legacy.sqlite")
			configuration := fmt.Sprintf(`version: 0
service:
  mode: discovery
  dir: %q
  repository:
    base_url: %q
  server:
    addr: %q
    base_url: %q
    state_file: %q
  core:
    base_url: %q
external_observations:
  paths: [%q]
cbom:
  version: %q
`, dir, repo.URL+"/repository", address, advertised, legacyFile, core.URL+"/core/api", filename, spec)
			require.NoError(t, os.WriteFile(configFile, []byte(configuration), 0600))
			t.Setenv("CBOMLENSCONFIG", configFile)
			cmd := &cobra.Command{}
			cmd.SetContext(ctx)
			runErrors := make(chan error, 1)
			go func() { runErrors <- doRun(cmd, nil) }()
			select {
			case err := <-registered:
				require.NoError(t, err)
			case err := <-runErrors:
				t.Fatalf("discovery failed to start: %v", err)
			case <-time.After(5 * time.Second):
				t.Fatal("discovery did not register")
			}

			unprefixed, err := http.Get("http://" + address + "/v2/info")
			require.NoError(t, err)
			require.Equal(t, http.StatusNotFound, unprefixed.StatusCode)
			require.NoError(t, unprefixed.Body.Close())
			base := advertised + "/v2/discoveryProvider/discoveries"
			request := map[string]any{
				"runId": uuid.NewString(), "resources": []string{"certificates"}, "deliveryModes": []string{"checkpointed"},
			}
			request["discoverSince"] = "2026-01-15T12:00:00Z"
			initiated := discoveryTestPost(t, base+"/initiate", request, http.StatusAccepted)
			delete(request, "discoverSince")
			request["checkpoint"] = initiated["checkpoint"]
			require.Equal(t, "checkpointed", initiated["deliveryMode"])
			for _, more := range []bool{true, false} {
				results := discoveryTestPost(t, base+"/results", request, http.StatusOK)
				require.Equal(t, []any{}, results["items"])
				require.EqualValues(t, 0, results["highestSequence"])
				require.Equal(t, more, results["more"])
				request["checkpoint"] = results["checkpoint"]
			}
			status := discoveryTestPost(t, base+"/status", request, http.StatusOK)
			require.Equal(t, "completed", status["state"])
			metadata := status["meta"].([]any)[0].(map[string]any)
			require.Equal(t, true, metadata["properties"].(map[string]any)["visible"])
			revision := metadata["content"].([]any)[0].(map[string]any)["data"].(string)
			res, err := http.Get(revision)
			require.NoError(t, err)
			defer func() { _ = res.Body.Close() }()
			require.Equal(t, http.StatusOK, res.StatusCode)
			raw, err := io.ReadAll(res.Body)
			require.NoError(t, err)
			require.Contains(t, string(raw), `"type":"cryptographic-asset"`)
			require.Contains(t, string(raw), `"assetType":"protocol"`)
			require.Contains(t, string(raw), `"specVersion":"`+spec+`"`)
			_, err = os.Stat(legacyFile)
			require.ErrorIs(t, err, os.ErrNotExist)
			count, uploadedSerial := repository.publication()
			require.Equal(t, 1, count)
			copyPath := filepath.Join(dir, "cbom-lens-"+strings.TrimPrefix(uploadedSerial, "urn:uuid:")+"-1.json")
			local, err := os.ReadFile(copyPath)
			require.NoError(t, err)
			require.Equal(t, raw, local)
			cancel()
			require.NoError(t, <-runErrors)
		})
	}
}

type discoveryRepositoryFixture struct {
	mu       sync.Mutex
	document []byte
	serial   string
	posts    int
}

func (repo *discoveryRepositoryFixture) publication() (int, string) {
	repo.mu.Lock()
	defer repo.mu.Unlock()
	return repo.posts, repo.serial
}

func (repo *discoveryRepositoryFixture) serve(t *testing.T, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	repo.mu.Lock()
	defer repo.mu.Unlock()
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/repository/api/v1/bom":
		repo.posts++
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error("cannot read uploaded CBOM")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		repo.document = raw
		var bom struct {
			Serial string `json:"serialNumber"`
		}
		if json.Unmarshal(raw, &bom) != nil {
			t.Error("invalid CBOM")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		repo.serial = bom.Serial
		w.WriteHeader(http.StatusCreated)
	case r.Method == http.MethodGet && repo.serial != "" &&
		r.URL.Path == "/repository/api/v1/bom/"+repo.serial && r.URL.Query().Get("version") == "1":
		_, _ = w.Write(repo.document)
	default:
		http.NotFound(w, r)
	}
}

func validateDiscoveryRegistration(request *http.Request, advertised string) error {
	if request.Method != http.MethodPost || request.URL.Path != "/core/api/v2/connector/register" {
		return fmt.Errorf("unexpected registration route %s %s", request.Method, request.URL.Path)
	}
	var registration discoveryRegistration
	if err := json.NewDecoder(request.Body).Decode(&registration); err != nil {
		return err
	}
	if os.Getenv(discoveryCheckpointKeyEnv) != "" {
		return fmt.Errorf("discovery signing key remained in the scan environment")
	}
	if registration.URL != advertised || registration.Version != "v2" || registration.AuthType != "none" ||
		!strings.HasPrefix(registration.Name, "cbom-lens-v2-") || registration.AuthAttributes == nil || registration.CustomAttributes == nil {
		return fmt.Errorf("unexpected registration body: %+v", registration)
	}
	return validateDiscoveryEndpoints(request.Context(), registration.URL)
}

func validateDiscoveryEndpoints(ctx context.Context, address string) error {
	probe := func(path string) ([]byte, error) {
		probeRequest, err := http.NewRequestWithContext(ctx, http.MethodGet, address+path, nil)
		if err != nil {
			return nil, err
		}
		response, err := http.DefaultClient.Do(probeRequest)
		if err != nil {
			return nil, err
		}
		defer func() { _ = response.Body.Close() }()
		if response.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("advertised %s returned HTTP %d", path, response.StatusCode)
		}
		return io.ReadAll(response.Body)
	}
	raw, err := probe("/v2/info")
	if err != nil {
		return err
	}
	if err := validateDiscoveryInfo(raw); err != nil {
		return err
	}
	if _, err := probe("/v2/health"); err != nil {
		return err
	}
	metrics, err := probe("/v1/metrics")
	if err != nil {
		return err
	}
	if !bytes.Contains(metrics, []byte("# TYPE app_build_info gauge")) ||
		!bytes.Contains(metrics, []byte("# TYPE go_goroutines gauge")) {
		return fmt.Errorf("advertised metrics did not expose application and Go runtime collectors")
	}
	return nil
}

func validateDiscoveryInfo(raw []byte) error {
	var info shared.V2InfoResponse
	if err := json.Unmarshal(raw, &info); err != nil {
		return err
	}
	interfaces := make(map[string]shared.InterfaceInfo, len(info.Interfaces))
	for _, iface := range info.Interfaces {
		interfaces[iface.Code] = iface
	}
	for code, version := range map[string]string{
		shared.InterfaceCodeInfo: shared.VersionV2, shared.InterfaceCodeHealth: shared.VersionV2,
		shared.InterfaceCodeMetrics: shared.VersionV1,
	} {
		if interfaces[code].Version != version {
			return fmt.Errorf("advertised v2 info is missing the mandatory %s %s interface", code, version)
		}
	}
	discovery := interfaces[shared.InterfaceCodeDiscovery]
	if discovery.Version != shared.VersionV2 || !slices.Contains(discovery.Features, "discoveryIncremental") {
		return fmt.Errorf("advertised v2 info did not report incremental discovery support")
	}
	return nil
}

func discoveryTestPost(t *testing.T, url string, attributes map[string]any, code int) map[string]any {
	t.Helper()
	raw, err := json.Marshal(attributes)
	require.NoError(t, err)
	response, err := http.Post(url, "application/json", bytes.NewReader(raw))
	require.NoError(t, err)
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	require.Equal(t, code, response.StatusCode, "%s", body)
	var parsed map[string]any
	require.NoError(t, json.Unmarshal(body, &parsed))
	return parsed
}

func writeDiscoveryFixture(t *testing.T, dir string) string {
	t.Helper()
	raw, err := os.ReadFile("../../docs/examples/observations/tls.json")
	require.NoError(t, err)
	var file map[string]any
	require.NoError(t, json.Unmarshal(raw, &file))
	file["coverage"] = map[string]string{"outcome": "complete"}
	raw, err = json.Marshal(file)
	require.NoError(t, err)
	filename := filepath.Join(dir, "observed.json")
	require.NoError(t, os.WriteFile(filename, raw, 0600))
	return filename
}

func TestDiscoveryScanCoverageAndSourceIdentity(t *testing.T) {
	filename := writeDiscoveryFixture(t, t.TempDir())
	scan := model.Scan{CBOM: model.CBOM{Version: "1.7"}, ExternalObservations: &model.ExternalObservations{Paths: []string{filename}}}
	ctx := t.Context()
	require.True(t, discoveryWindowAvailable(ctx, scan))
	old, err := discoverySourceIdentity(ctx, scan)
	require.NoError(t, err)
	require.NotEmpty(t, old)
	since := time.Date(2026, 1, 15, 12, 0, 0, 100000000, time.UTC)
	result, err := executeDiscoveryScan(ctx, scan, dscvrv2.Window{Since: &since, Until: since.Add(time.Second)})
	require.NoError(t, err)
	require.Equal(t, dscvrv2.OutcomeNoChanges, result.Outcome)
	require.Empty(t, result.Document)
	raw, err := os.ReadFile(filename)
	require.NoError(t, err)
	raw = bytes.ReplaceAll(raw, []byte(`"complete"`), []byte(`"partial"`))
	require.NoError(t, os.WriteFile(filename, raw, 0600))
	revised, err := discoverySourceIdentity(ctx, scan)
	require.NoError(t, err)
	require.NotEqual(t, old, revised)
	require.False(t, discoveryWindowAvailable(ctx, scan))
	result, err = executeDiscoveryScan(ctx, scan, dscvrv2.Window{Since: &since, Until: since.Add(time.Second)})
	require.NoError(t, err)
	require.Equal(t, dscvrv2.OutcomePartial, result.Outcome)
	scan.Filesystem.Enabled = true
	_, err = executeDiscoveryScan(ctx, scan, dscvrv2.Window{Since: &since, Until: since.Add(time.Second)})
	require.Error(t, err)
}

func TestDiscoveryRegistrationAcceptsKnownConflicts(t *testing.T) {
	advertised, err := url.Parse("http://lens.example.invalid/lens")
	require.NoError(t, err)
	for _, test := range []struct {
		name      string
		selector  func(discoveryRegistration) string
		duplicate bool
	}{
		{"same name", func(r discoveryRegistration) string { return r.Name }, true},
		{"same route", func(r discoveryRegistration) string { return "URL " + r.URL + " with version v2" }, true},
		{"other conflict", func(discoveryRegistration) string { return "other" }, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			core := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var data discoveryRegistration
				if err := json.NewDecoder(r.Body).Decode(&data); err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				message := fmt.Sprintf("Object of type 'Connector' identified by %s already exists.", test.selector(data))
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string]string{"message": message})
			}))
			defer core.Close()
			base, err := url.Parse(core.URL)
			require.NoError(t, err)
			err = registerDiscovery(t.Context(), base, advertised)
			if test.duplicate {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, "HTTP 409")
				require.NotContains(t, err.Error(), "other")
			}
		})
	}
}

func TestDiscoveryFullOutcomes(t *testing.T) {
	for _, test := range []struct {
		coverage string
		found    bool
		outcome  dscvrv2.Outcome
	}{
		{"complete", true, dscvrv2.OutcomeComplete},
		{"complete", false, dscvrv2.OutcomeEmpty},
		{"partial", true, dscvrv2.OutcomePartial},
		{"failed", false, ""},
	} {
		t.Run(test.coverage, func(t *testing.T) {
			coverage := fmt.Sprintf(`{"sources":[{"outcome":%q}]}`, test.coverage)
			components := "[]"
			if test.found {
				components = "[{}]"
			}
			data := fmt.Sprintf(`{"metadata":{"properties":[{"name":"cbom-lens:scan:coverage:v1","value":%q}]},"components":%s}`, coverage, components)
			outcome, err := fullDiscoveryOutcome([]byte(data))
			if test.outcome == "" {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				require.Equal(t, test.outcome, outcome)
			}
		})
	}
}

func TestDiscoveryFullScanner(t *testing.T) {
	filename := writeDiscoveryFixture(t, t.TempDir())
	scan := model.Scan{CBOM: model.CBOM{Version: "1.7"}, ExternalObservations: &model.ExternalObservations{Paths: []string{filename}}}
	result, err := executeDiscoveryScan(t.Context(), scan, dscvrv2.Window{})
	require.NoError(t, err)
	require.Equal(t, dscvrv2.OutcomeComplete, result.Outcome)
	require.Contains(t, string(result.Document), `"assetType": "protocol"`)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = executeDiscoveryScan(ctx, scan, dscvrv2.Window{})
	require.ErrorIs(t, err, context.Canceled)

	require.NoError(t, os.WriteFile(filename, []byte(`{"invalid":"private fixture"}`), 0600))
	_, err = executeDiscoveryScan(t.Context(), scan, dscvrv2.Window{})
	require.EqualError(t, err, "scan subprocess failed")
}

func TestDiscoveryFullScannerPreservesResolvedPath(t *testing.T) {
	root := filepath.Join(t.TempDir(), "source-$CBOM_LENS_TEST_LITERAL")
	require.NoError(t, os.Mkdir(root, 0700))
	fixture, err := os.ReadFile("../../testing/quality_corpus/testdata/filesystem/shared.pem")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(root, "fixture.pem"), fixture, 0600))
	t.Setenv("CBOM_LENS_TEST_SOURCE", root)
	t.Setenv("CBOM_LENS_TEST_LITERAL", "different-directory")
	scan, err := model.LoadScanConfig(strings.NewReader(`version: 0
filesystem:
  enabled: true
  paths: ["${CBOM_LENS_TEST_SOURCE}"]
  detectors: [pem]
`))
	require.NoError(t, err)
	require.Equal(t, []string{root}, scan.Filesystem.Paths)

	result, err := executeDiscoveryScan(t.Context(), scan, dscvrv2.Window{})
	require.NoError(t, err)
	require.Equal(t, dscvrv2.OutcomeComplete, result.Outcome)
	require.Contains(t, string(result.Document), `"assetType": "certificate"`)
}

func TestDiscoverySourceScopes(t *testing.T) {
	absolute, err := filepath.Abs("fixture")
	require.NoError(t, err)
	for _, test := range []struct {
		name      string
		scan      model.Scan
		local     bool
		directory bool
		invalid   bool
	}{
		{name: "default filesystem", scan: model.Scan{Filesystem: model.Filesystem{Enabled: true}}, local: true, directory: true},
		{name: "shared filesystem", scan: model.Scan{Filesystem: model.Filesystem{Enabled: true, Paths: []string{absolute}}, CBOM: model.CBOM{SourceID: "snapshot"}}},
		{name: "relative filesystem root", scan: model.Scan{Filesystem: model.Filesystem{Enabled: true, Roots: []model.FilesystemRoot{{Path: "fixtures"}}}}, local: true, directory: true},
		{name: "local engine", scan: model.Scan{Containers: model.Containers{Enabled: true, Config: model.ContainersConfig{{Type: model.ContainerTypeDocker, Host: "unix:///fixtures.sock"}}}}, local: true},
		{name: "relative archive", scan: model.Scan{Containers: model.Containers{Enabled: true, Config: model.ContainersConfig{{Type: model.ContainerTypeLocal, LocalImageConfig: model.LocalImageConfig{Path: "fixture.tar"}}}}}, local: true, directory: true},
		{name: "invalid network", scan: model.Scan{Ports: model.Ports{Enabled: true, Targets: []string{"invalid"}}}, invalid: true},
		{name: "local network", scan: model.Scan{Ports: model.Ports{Enabled: true}}, local: true},
		{name: "remote network", scan: model.Scan{Ports: model.Ports{Enabled: true, IPv4: true, Targets: []string{"192.0.2.1/32"}, NetworkID: "snapshot"}}},
		{name: "invalid IKE target", scan: model.Scan{IKEv2: &model.IKEv2{Targets: []string{"invalid"}}}, invalid: true},
		{name: "host scoped IKE", scan: model.Scan{IKEv2: &model.IKEv2{Targets: []string{"127.0.0.1"}, NetworkID: "snapshot"}}, local: true},
		{name: "named IKE network", scan: model.Scan{IKEv2: &model.IKEv2{Targets: []string{"192.0.2.1"}, NetworkID: "snapshot"}}},
		{name: "relative observations", scan: model.Scan{ExternalObservations: &model.ExternalObservations{Paths: []string{"not-an-input.json"}}}, directory: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := discoveryUsesLocalSources(test.scan)
			if test.invalid {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, test.local, got)
			require.Equal(t, test.directory, discoveryUsesWorkingDirectory(test.scan))
		})
	}
	_, err = discoverySourceIdentity(t.Context(), model.Scan{Filesystem: model.Filesystem{Enabled: true}})
	require.NoError(t, err)
	_, err = discoverySourceIdentity(t.Context(), model.Scan{ExternalObservations: &model.ExternalObservations{Paths: []string{absolute}}})
	require.Error(t, err)
}

func TestDiscoveryURLAndSetupValidation(t *testing.T) {
	parse := func(value string) *url.URL {
		u, err := url.Parse(value)
		require.NoError(t, err)
		return u
	}
	for _, raw := range []string{"ftp://example.invalid", "http://secret@example.invalid", "http://example.invalid?secret", "http://example.invalid/../lens"} {
		_, err := canonicalDiscoveryURL(parse(raw))
		require.Error(t, err)
	}
	have, err := canonicalDiscoveryURL(parse("https://example.invalid/lens/"))
	require.NoError(t, err)
	require.Equal(t, "https://example.invalid/lens", have.String())
	require.ErrorContains(t, runDiscovery(t.Context(), model.Service{}, model.Scan{}), "requires a listen address")
	cfg := model.Service{
		Repository: &model.Repository{URL: model.URL{URL: parse("https://example.invalid")}},
		Server:     &model.LensServer{Addr: model.TCPAddr{TCPAddr: &net.TCPAddr{}}, BaseURL: model.URL{URL: have}},
		Core:       &model.Core{BaseURL: model.URL{URL: parse("http://core.example.invalid")}},
	}
	t.Setenv(discoveryCheckpointKeyEnv, "")
	require.ErrorContains(t, runDiscovery(t.Context(), cfg, model.Scan{}), discoveryCheckpointKeyEnv)
	t.Setenv(discoveryCheckpointKeyEnv, base64.StdEncoding.EncodeToString(make([]byte, 32)))
	cfg.Dir = filepath.Join(t.TempDir(), "missing")
	require.ErrorContains(t, runDiscovery(t.Context(), cfg, model.Scan{}), "output directory")
}
