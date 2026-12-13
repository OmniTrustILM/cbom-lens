package imagesource

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	dockerconfig "github.com/docker/cli/cli/config"
	"github.com/docker/cli/cli/config/configfile"
	dockerstore "github.com/docker/cli/cli/config/credentials"
	dockertypes "github.com/docker/cli/cli/config/types"
	helperclient "github.com/docker/docker-credential-helpers/client"
	helpercreds "github.com/docker/docker-credential-helpers/credentials"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
)

// registryCredentials follows the Docker/Podman keychain lookup while owning
// helper execution so registry credentials stay within the retrieval context.
func registryCredentials(ctx context.Context, repository name.Repository) (authn.Authenticator, error) {
	file, err := readRegistryAuthFile()
	if err != nil {
		return nil, err
	}
	if file == nil {
		return authn.Anonymous, nil
	}

	env := registryEnvAuth()
	for _, key := range []string{repository.Name(), repository.RegistryStr()} {
		if key == name.DefaultRegistry {
			key = authn.DefaultAuthKey
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		cfg, ok := env[key]
		if !ok {
			cfg, err = storedRegistryAuth(ctx, file, key)
			if err != nil {
				return nil, err
			}
		}

		cfg.ServerAddress = ""
		if cfg != (dockertypes.AuthConfig{}) {
			return authn.FromConfig(authn.AuthConfig{
				Username: cfg.Username, Password: cfg.Password, Auth: cfg.Auth,
				IdentityToken: cfg.IdentityToken, RegistryToken: cfg.RegistryToken,
			}), nil
		}
	}
	return authn.Anonymous, nil
}

func storedRegistryAuth(ctx context.Context, file *configfile.ConfigFile, key string) (dockertypes.AuthConfig, error) {
	cfg, err := dockerstore.NewFileStore(file).Get(key)
	if err != nil {
		return cfg, err
	}
	helper, configured := file.CredentialHelpers[key]
	if !configured {
		helper = file.CredentialsStore
	}
	if helper == "" {
		return cfg, nil
	}
	return registryHelperAuth(ctx, helper, key, cfg)
}

func readRegistryAuthFile() (*configfile.ConfigFile, error) {
	home, _ := os.UserHomeDir()
	defaultDockerDir := homeConfigDir(home, ".docker")
	dockerDir := os.Getenv("DOCKER_CONFIG")
	if dockerDir == "" {
		dockerDir = defaultDockerDir
	}
	if dockerAuthFileExists(defaultDockerDir) || dockerAuthFileExists(dockerDir) {
		return dockerconfig.Load(dockerDir)
	}

	configDir := os.Getenv("XDG_CONFIG_HOME")
	if configDir == "" {
		configDir = homeConfigDir(home, ".config")
	}
	for _, path := range []string{
		os.Getenv("REGISTRY_AUTH_FILE"),
		containersAuthPath(os.Getenv("XDG_RUNTIME_DIR")),
		containersAuthPath(configDir),
	} {
		if authFileExists(path) {
			file, err := os.Open(path)
			if err != nil {
				return nil, err
			}
			defer func() { _ = file.Close() }()
			return dockerconfig.LoadFromReader(file)
		}
	}
	return nil, nil
}

func homeConfigDir(home, dir string) string {
	if home == "" {
		return ""
	}
	return filepath.Join(home, dir)
}

func containersAuthPath(dir string) string {
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "containers", "auth.json")
}

func dockerAuthFileExists(dir string) bool {
	return dir != "" && authFileExists(filepath.Join(dir, dockerconfig.ConfigFileName))
}

func authFileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

func registryEnvAuth() map[string]dockertypes.AuthConfig {
	encoded := os.Getenv(configfile.DockerEnvConfigKey)
	var env struct {
		Auths map[string]struct {
			Auth string `json:"auth"`
		} `json:"auths"`
	}
	decoder := json.NewDecoder(strings.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&env) != nil || decoder.Decode(new(any)) != io.EOF {
		return nil
	}
	for _, entry := range env.Auths {
		if entry.Auth == "" {
			return nil
		}
	}
	config, err := dockerconfig.LoadFromReader(strings.NewReader(encoded))
	if err != nil {
		return nil
	}
	return config.AuthConfigs
}

// registryHelperAuth uses the Docker helper protocol but discards diagnostics
// and keeps execution and inherited pipe teardown within bounded waits.
func registryHelperAuth(ctx context.Context, helper, key string, cfg dockertypes.AuthConfig) (dockertypes.AuthConfig, error) {
	program := func(args ...string) helperclient.Program {
		cmd := exec.CommandContext(ctx, "docker-credential-"+helper, args...)
		cmd.Stderr = io.Discard
		cmd.WaitDelay = time.Second
		return registryHelperProgram{cmd}
	}
	credentials, err := helperclient.Get(program, key)
	if ctx.Err() != nil {
		return dockertypes.AuthConfig{}, ctx.Err()
	}
	if err != nil && !helpercreds.IsErrCredentialsNotFound(err) {
		return dockertypes.AuthConfig{}, errors.New("registry credential helper failed")
	}

	// A configured helper owns these fields, even when it reports no entry.
	cfg.Username, cfg.Password, cfg.IdentityToken = "", "", ""
	if credentials != nil {
		if credentials.Username == "<token>" {
			cfg.IdentityToken = credentials.Secret
		} else {
			cfg.Username, cfg.Password = credentials.Username, credentials.Secret
		}
	}
	return cfg, nil
}

type registryHelperProgram struct{ *exec.Cmd }

func (p registryHelperProgram) Input(in io.Reader) { p.Stdin = in }
