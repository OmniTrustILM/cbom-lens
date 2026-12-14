//go:build !sensor_minimal

package model

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/bundledopenssl"
	"github.com/OmniTrustILM/cbom-lens/internal/log"

	"cuelang.org/go/cue"
	"github.com/creasty/defaults"
	"github.com/moby/moby/client"
)

// DefaultConfig returns a default configuration for cbom-lens
// It tries to discover and ping docker/podman sockets, so those
// scans can be added to the list
// NOT SAFE for multiple goroutines
func DefaultConfig(ctx context.Context) Config {
	portsEnabled := true
	var nmap string
	if !bundledopenssl.Available() {
		var err error
		nmap, err = exec.LookPath("nmap")
		if err != nil {
			portsEnabled = false
			slog.WarnContext(ctx, "nmap binary not found")
		}
	}

	var cfg = Config{
		Version: 0,
		Filesystem: Filesystem{
			Enabled: true,
			Paths:   []string{},
		},
		Ports: Ports{
			Enabled: portsEnabled,
			Binary:  nmap,
			Ports:   "1-65535",
			IPv4:    true,
			IPv6:    true,
		},
		Service: Service{
			ServiceFields: ServiceFields{
				Verbose: true,
				Log:     "stderr",
			},
			Mode: ServiceModeManual,
			Dir:  ".",
		},
	}

	var containers ContainersConfig
	slog.DebugContext(ctx, "probing docker/podman sockets")
	for _, path := range []string{"${DOCKER_HOST}", "/run/docker.sock", "/var/run/docker.sock"} {
		ctx = log.ContextAttrs(ctx, slog.String("path", path))
		cc, err := containerConfig(ctx, ContainerTypeDocker, path)
		if err != nil {
			slog.DebugContext(ctx, "probe failed", "error", err)
			continue
		}
		containers = append(containers, cc)
	}
	for _, path := range []string{"${PODMAN_SOCKET}", "/run/podman/podman.sock", "/var/run/podman/podman.sock"} {
		ctx = log.ContextAttrs(ctx, slog.String("path", path))
		cc, err := containerConfig(ctx, ContainerTypePodman, path)
		if err != nil {
			slog.DebugContext(ctx, "probe failed", "error", err)
			continue
		}
		containers = append(containers, cc)
	}

	if len(containers) > 0 {
		cfg.Containers.Enabled = true
		cfg.Containers.Config = containers
	}

	if err := defaults.Set(&cfg); err != nil {
		slog.ErrorContext(ctx, "can't set default values in config: continuing with empty values", "error", err)
	}

	cfg.CBOM.Extensions = append(cfg.CBOM.Extensions, "ilm")
	return cfg
}

func containerConfig(ctx context.Context, typ string, sockPath string) (ContainerConfig, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	sockPath = os.ExpandEnv(sockPath)
	realHost, err := probeDockerLikeSocket(ctx, sockPath)
	if err != nil {
		return ContainerConfig{}, err
	}
	return ContainerConfig{
		Name:   typ,
		Type:   typ,
		Host:   realHost,
		Images: []string{},
	}, nil
}

func probeDockerLikeSocket(ctx context.Context, sockPath string) (string, error) {
	var host = fixDockerHost(sockPath)

	cli, err := client.New(client.WithHost(host))
	if err != nil {
		return "", fmt.Errorf("new client: %w", err)
	}
	defer func() { _ = cli.Close() }()

	if _, err = cli.Ping(ctx, client.PingOptions{}); err != nil {
		// Distinguish a host that is silent from one that refuses: the
		// client passes context errors through undecorated, and the
		// resulting *url.Error is a net.Error reporting Timeout, while a
		// refused dial is replaced by its own error type.
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return "", fmt.Errorf("ping timeout: %w", err)
		}
		return "", fmt.Errorf("ping failed: %w", err)
	}

	return host, nil
}
func validateProfileConfig(cue.Value) error { return nil }
