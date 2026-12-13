package imagesource

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	helpercreds "github.com/docker/docker-credential-helpers/credentials"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/stretchr/testify/require"
)

const helperModeEnv = "CBOM_LENS_TEST_REGISTRY_HELPER"
const helperReadyEnv = "CBOM_LENS_TEST_REGISTRY_HELPER_READY"
const helperMarker = "synthetic-private-diagnostic"

func TestMain(m *testing.M) {
	if mode := os.Getenv(helperModeEnv); mode != "" && len(os.Args) == 2 && os.Args[1] == "get" {
		os.Exit(testRegistryHelperProcess(mode))
	}
	os.Exit(m.Run())
}

func testRegistryHelperProcess(mode string) int {
	key, err := io.ReadAll(os.Stdin)
	if err != nil {
		return 2
	}
	if ready := os.Getenv(helperReadyEnv); ready != "" {
		if err := os.WriteFile(ready, nil, 0o600); err != nil {
			return 2
		}
	}
	switch mode {
	case "fail":
		_, _ = fmt.Fprintln(os.Stderr, helperMarker)
		_, _ = fmt.Fprintln(os.Stdout, helperMarker)
		return 1
	case "stall":
		time.Sleep(8 * time.Second)
		return 1
	case "credentials":
		if string(key) == "registry.example" {
			err := json.NewEncoder(os.Stdout).Encode(helpercreds.Credentials{
				Username: "test-user", Secret: "test-password",
			})
			if err != nil {
				return 2
			}
			return 0
		}
	case "identity-token":
		if string(key) == "registry.example/team/image" {
			err := json.NewEncoder(os.Stdout).Encode(helpercreds.Credentials{
				Username: "<token>", Secret: "test-token",
			})
			if err != nil {
				return 2
			}
			return 0
		}
	}
	_, _ = fmt.Fprintln(os.Stdout, helpercreds.NewErrCredentialsNotFound())
	return 1
}

// Install the test executable as a credential helper so the same fixture
// exercises command execution on Unix and Windows.
func installRegistryCredentialFixture(t *testing.T) string {
	t.Helper()
	executable, err := os.Executable()
	require.NoError(t, err)
	dir := t.TempDir()
	path := filepath.Join(dir, "docker-credential-test-registry")
	if runtime.GOOS == "windows" {
		path += ".exe"
	}
	if err := os.Link(executable, path); err != nil {
		contents, err := os.ReadFile(executable)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path, contents, 0o700))
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return "test-registry"
}

func registryCredentialTestEnv(t *testing.T) (name.Repository, string, string, string) {
	t.Helper()
	home := t.TempDir()
	runtimeDir, configDir := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("DOCKER_CONFIG", "")
	t.Setenv("DOCKER_AUTH_CONFIG", "")
	t.Setenv("REGISTRY_AUTH_FILE", "")
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)
	t.Setenv("XDG_CONFIG_HOME", configDir)
	repository, err := name.NewRepository("registry.example/team/image", name.StrictValidation)
	require.NoError(t, err)
	return repository, home, runtimeDir, configDir
}

func writeRegistryCredentialFixture(t *testing.T, path, contents string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, []byte(contents), 0o600))
}

func captureRegistryCredentialStderr(t *testing.T) *os.File {
	t.Helper()
	file, err := os.Create(filepath.Join(t.TempDir(), "stderr"))
	require.NoError(t, err)
	original := os.Stderr
	os.Stderr = file
	t.Cleanup(func() {
		os.Stderr = original
		require.NoError(t, file.Close())
	})
	return file
}

type registryCredentialNoNetwork struct{ t *testing.T }

func (transport registryCredentialNoNetwork) RoundTrip(*http.Request) (*http.Response, error) {
	transport.t.Error("registry contacted after a credential lookup failure")
	return nil, errors.New("unexpected registry request")
}

func TestRegistryCredentialHelperFailureRedacted(t *testing.T) {
	repository, home, _, _ := registryCredentialTestEnv(t)
	helper := installRegistryCredentialFixture(t)
	writeRegistryCredentialFixture(t, filepath.Join(home, ".docker", "config.json"), fmt.Sprintf(`{"credsStore":%q}`, helper))
	t.Setenv(helperModeEnv, "fail")
	ready := filepath.Join(t.TempDir(), "helper-started")
	t.Setenv(helperReadyEnv, ready)
	t.Setenv("DOCKER_AUTH_CONFIG", fmt.Sprintf(`{"auths":{%q:{}}}`, helperMarker))
	diagnostics := captureRegistryCredentialStderr(t)
	_, err := newRegistryReader(t.Context(), repository, registryCredentialNoNetwork{t})
	require.ErrorContains(t, err, "load registry credentials")
	require.FileExists(t, ready)
	require.NotContains(t, err.Error(), helperMarker)
	logged, err := os.ReadFile(diagnostics.Name())
	require.NoError(t, err)
	require.Empty(t, logged)
}

func TestRegistryCredentialHelperDeadline(t *testing.T) {
	repository, home, _, _ := registryCredentialTestEnv(t)
	helper := installRegistryCredentialFixture(t)
	writeRegistryCredentialFixture(t, filepath.Join(home, ".docker", "config.json"), fmt.Sprintf(`{"credsStore":%q}`, helper))
	t.Setenv(helperModeEnv, "stall")
	ready := filepath.Join(t.TempDir(), "helper-started")
	t.Setenv(helperReadyEnv, ready)
	started := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	_, err := newRegistryReader(ctx, repository, registryCredentialNoNetwork{t})
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.FileExists(t, ready)
	require.Less(t, time.Since(started), 4*time.Second)
}

func TestRegistryCredentialHelperLookup(t *testing.T) {
	repository, home, _, _ := registryCredentialTestEnv(t)
	helper := installRegistryCredentialFixture(t)
	path := filepath.Join(home, ".docker", "config.json")
	writeRegistryCredentialFixture(t, path, fmt.Sprintf(`{
		"credsStore":"unused",
		"credHelpers":{"registry.example/team/image":%q,"registry.example":%q},
		"auths":{"registry.example":{"auth":"aW5saW5lOnByaXZhdGU="}}
	}`, helper, helper))

	for _, test := range []struct {
		mode string
		want authn.AuthConfig
	}{
		{"identity-token", authn.AuthConfig{IdentityToken: "test-token"}},
		{"credentials", authn.AuthConfig{Username: "test-user", Password: "test-password"}},
		{"missing", authn.AuthConfig{}},
	} {
		t.Run(test.mode, func(t *testing.T) {
			t.Setenv(helperModeEnv, test.mode)
			creds, err := registryCredentials(t.Context(), repository)
			require.NoError(t, err)
			config, err := authn.Authorization(t.Context(), creds)
			require.NoError(t, err)
			require.Equal(t, test.want, *config)
		})
	}

	t.Setenv(helperModeEnv, "fail")
	t.Setenv("DOCKER_AUTH_CONFIG", `{"auths":{"registry.example/team/image":{"auth":"ZW52OnByaXZhdGU="}}}`)
	creds, err := registryCredentials(t.Context(), repository)
	require.NoError(t, err)
	config, err := authn.Authorization(t.Context(), creds)
	require.NoError(t, err)
	require.Equal(t, "env", config.Username)
	require.Equal(t, "private", config.Password)
}

func TestRegistryCredentialEnvOnly(t *testing.T) {
	repository, _, _, _ := registryCredentialTestEnv(t)
	t.Setenv("DOCKER_AUTH_CONFIG", `{"auths":{"registry.example":{"auth":"ZW52OnByaXZhdGU="}}}`)

	creds, err := registryCredentials(t.Context(), repository)
	require.NoError(t, err)
	config, err := authn.Authorization(t.Context(), creds)
	require.NoError(t, err)
	require.Equal(t, "env", config.Username)
	require.Equal(t, "private", config.Password)
}

func TestRegistryCredentialFileOrder(t *testing.T) {
	repository, home, runtimeDir, configDir := registryCredentialTestEnv(t)
	requireUsername := func(want string) {
		t.Helper()
		creds, err := registryCredentials(t.Context(), repository)
		require.NoError(t, err)
		config, err := authn.Authorization(t.Context(), creds)
		require.NoError(t, err)
		require.Equal(t, want, config.Username)
	}
	dockerDir := t.TempDir()
	authFile := filepath.Join(t.TempDir(), "auth.json")
	t.Setenv("DOCKER_CONFIG", dockerDir)
	t.Setenv("REGISTRY_AUTH_FILE", authFile)
	requireUsername("")
	for _, file := range []struct{ path, user string }{
		{filepath.Join(configDir, "containers", "auth.json"), "xdg-config"},
		{filepath.Join(runtimeDir, "containers", "auth.json"), "xdg-runtime"},
		{authFile, "podman"},
		{filepath.Join(dockerDir, "config.json"), "docker-override"},
	} {
		encoded, err := json.Marshal(authn.AuthConfig{Username: file.user, Password: "test"})
		require.NoError(t, err)
		writeRegistryCredentialFixture(t, file.path, `{"auths":{"registry.example":`+string(encoded)+"}}")
		requireUsername(file.user)
	}
	t.Setenv("DOCKER_CONFIG", "")
	writeRegistryCredentialFixture(t, filepath.Join(home, ".docker", "config.json"), `{"auths":{"registry.example":{"auth":"aG9tZTp0ZXN0"}}}`)
	requireUsername("home")
}
