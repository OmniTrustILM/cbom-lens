//go:build !sensor_minimal

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path"
	"strings"
	"syscall"
	"time"

	dscvrv2 "github.com/OmniTrustILM/cbom-lens/internal/dscvr/v2"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/google/uuid"
)

const discoveryCheckpointKeyEnv = "CBOM_LENS_DISCOVERY_CHECKPOINT_KEY"

func runDiscovery(ctx context.Context, cfg model.Service, scan model.Scan) error {
	if cfg.Server == nil || cfg.Server.Addr.AsTCPAddr() == nil || cfg.Core == nil || cfg.Repository == nil {
		return errors.New("discovery mode requires a listen address, Core and the CBOM Repository")
	}
	core, err := canonicalDiscoveryURL(cfg.Core.BaseURL.AsURL())
	if err != nil {
		return fmt.Errorf("discovery Core URL: %w", err)
	}
	advertised, err := canonicalDiscoveryURL(cfg.Server.BaseURL.AsURL())
	if err != nil {
		return fmt.Errorf("discovery server URL: %w", err)
	}
	key, err := base64.StdEncoding.DecodeString(os.Getenv(discoveryCheckpointKeyEnv))
	if err != nil || len(key) < 32 {
		return fmt.Errorf("%s must contain a base64-encoded key of at least 32 bytes", discoveryCheckpointKeyEnv)
	}
	// Job YAML supports environment expansion. Keep the signing key out of
	// that expansion and out of any subprocess started after initialization.
	if err := os.Unsetenv(discoveryCheckpointKeyEnv); err != nil {
		return errors.New("cannot protect the discovery checkpoint key from scan configuration expansion")
	}

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	options := dscvrv2.Config{
		DefaultScan:      scan,
		RepositoryURL:    cfg.Repository.URL.AsURL(),
		CheckpointKey:    key,
		ConnectorVersion: version,
		SourceIdentity:   discoverySourceIdentity,
		Scan:             executeDiscoveryScan,
	}
	if discoveryWindowAvailable(ctx, scan) {
		options.Incremental = externalObservationsOnly
	}
	if cfg.Dir != "" {
		root, err := os.OpenRoot(cfg.Dir)
		if err != nil {
			return errors.New("cannot open the discovery CBOM output directory")
		}
		defer func() { _ = root.Close() }()
		options.CopyPublished = func(ctx context.Context, serial string, document []byte) error {
			return copyDiscoveryRevision(ctx, root, serial, document)
		}
	}
	provider, err := dscvrv2.New(options)
	if err != nil {
		return err
	}
	handler, err := provider.Handler()
	if err != nil {
		return err
	}
	return serveDiscovery(ctx, cfg.Server.Addr.String(), core, advertised, discoveryAtPrefix(advertised.Path, handler))
}

func discoveryAtPrefix(prefix string, handler http.Handler) http.Handler {
	if prefix == "" {
		return handler
	}
	prefixed := http.StripPrefix(prefix, handler)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, prefix+"/") {
			http.NotFound(w, r)
			return
		}
		prefixed.ServeHTTP(w, r)
	})
}

func serveDiscovery(ctx context.Context, address string, core, advertised *url.URL, handler http.Handler) error {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return fmt.Errorf("binding discovery server: %w", err)
	}
	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	defer func() {
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			_ = server.Close()
		}
	}()
	serverErrors := make(chan error, 1)
	go func() { serverErrors <- server.Serve(listener) }()

	if err := registerDiscovery(ctx, core, advertised); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	slog.InfoContext(ctx, "Discovery Provider v2 is ready")
	select {
	case <-ctx.Done():
		return nil
	case err := <-serverErrors:
		return err
	}
}

func canonicalDiscoveryURL(base *url.URL) (*url.URL, error) {
	if base == nil || (base.Scheme != "http" && base.Scheme != "https") || base.Hostname() == "" ||
		base.User != nil || base.Opaque != "" || base.ForceQuery || base.RawQuery != "" ||
		base.Fragment != "" || base.RawPath != "" || strings.ContainsAny(base.Path, "\\{}") {
		return nil, errors.New("expected an HTTP(S) base URL without credentials, query, fragment or escaped path")
	}
	result := *base
	result.Path = strings.TrimRight(result.Path, "/")
	if result.Path != "" && path.Clean(result.Path) != result.Path {
		return nil, errors.New("expected a clean base URL path")
	}
	return &result, nil
}

type discoveryRegistration struct {
	Name             string   `json:"name"`
	Version          string   `json:"version"`
	URL              string   `json:"url"`
	AuthType         string   `json:"authType"`
	AuthAttributes   []string `json:"authAttributes"`
	CustomAttributes []string `json:"customAttributes"`
}

func registerDiscovery(ctx context.Context, core, advertised *url.URL) error {
	address := advertised.String()
	digest := sha256.Sum256([]byte(address))
	data := discoveryRegistration{
		Name: fmt.Sprintf("cbom-lens-v2-%x", digest[:12]), Version: "v2", URL: address,
		AuthType: "none", AuthAttributes: []string{}, CustomAttributes: []string{},
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return errors.New("cannot encode discovery registration")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, core.JoinPath("v2", "connector", "register").String(), bytes.NewReader(raw))
	if err != nil {
		return errors.New("cannot prepare discovery registration")
	}
	request.Header.Set("Content-Type", "application/json")
	client := &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	response, err := client.Do(request)
	if err != nil {
		return errors.New("cannot reach Core for discovery registration")
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode == http.StatusOK {
		return nil
	}
	if response.StatusCode == http.StatusConflict && alreadyRegisteredDiscovery(response.Body, data) {
		return nil
	}
	return fmt.Errorf("discovery registration rejected by Core (HTTP %d)", response.StatusCode)
}

func alreadyRegisteredDiscovery(body io.Reader, data discoveryRegistration) bool {
	var info struct {
		Message string `json:"message"`
	}
	if json.NewDecoder(io.LimitReader(body, 4096)).Decode(&info) != nil {
		return false
	}
	const duplicate = "Object of type 'Connector' identified by %s already exists."
	return info.Message == fmt.Sprintf(duplicate, data.Name) ||
		info.Message == fmt.Sprintf(duplicate, "URL "+data.URL+" with version "+data.Version)
}

func copyDiscoveryRevision(ctx context.Context, root *os.Root, serial string, document []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	target := "cbom-lens-" + strings.TrimPrefix(serial, "urn:uuid:") + "-1.json"
	temporary := ".cbom-lens-" + uuid.NewString()
	defer func() { _ = root.Remove(temporary) }()
	if err := root.WriteFile(temporary, document, 0600); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return root.Rename(temporary, target)
}
