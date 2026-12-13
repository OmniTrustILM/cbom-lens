package imagesource

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
)

const registryManifestTypes = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"

var errRegistryHTTPS = errors.New("registry requests require HTTPS URLs without embedded credentials")

type registryReader struct {
	repository name.Repository
	client     http.Client
}

func newRegistryReader(ctx context.Context, repository name.Repository, base http.RoundTripper) (registryReader, error) {
	credentials, err := authn.Resolve(ctx, authn.DefaultKeychain, repository)
	if err != nil {
		return registryReader{}, errors.New("load registry credentials")
	}
	secure := registryHTTPS{base: base}
	authenticated, err := transport.NewWithContext(ctx, repository.Registry, credentials, secure, []string{repository.Scope("pull")})
	if err != nil {
		return registryReader{}, registryRequestError(ctx, "authenticate to registry", err)
	}
	return registryReader{
		repository: repository,
		client:     http.Client{Transport: authenticated, CheckRedirect: registryRedirect},
	}, nil
}

func registryRedirect(request *http.Request, previous []*http.Request) error {
	if len(previous) >= 10 {
		return errors.New("registry redirect limit exceeded")
	}
	request.Header.Del("Referer")
	if request.URL.Host != previous[0].URL.Host {
		request.Header.Del("Authorization")
		request.Header.Del("Cookie")
	}
	return nil
}

// registryHTTPS also covers the registry library's probe and token requests.
type registryHTTPS struct{ base http.RoundTripper }

func (t registryHTTPS) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Scheme != "https" || request.URL.User != nil {
		return nil, errRegistryHTTPS
	}
	response, err := t.base.RoundTrip(request)
	if err == nil {
		response.Body = registryBody{ReadCloser: response.Body, ctx: request.Context()}
	}
	return response, err
}

type registryBody struct {
	io.ReadCloser
	ctx context.Context
}

func (b registryBody) Read(buffer []byte) (int, error) {
	n, err := b.ReadCloser.Read(buffer)
	if err == nil || err == io.EOF {
		return n, err
	}
	return n, registryRequestError(b.ctx, "read registry response body", err)
}

func (r registryReader) get(ctx context.Context, kind, identifier string) (*http.Response, error) {
	endpoint := url.URL{Scheme: "https", Host: r.repository.RegistryStr(),
		Path: "/v2/" + r.repository.RepositoryStr() + "/" + kind + "/" + identifier}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, registryRequestError(ctx, "create registry request", err)
	}
	if kind == "manifests" {
		request.Header.Set("Accept", registryManifestTypes)
	}
	request.Header.Set("Accept-Encoding", "identity")
	response, err := r.client.Do(request)
	if err != nil {
		return nil, registryRequestError(ctx, "fetch registry "+kind, err)
	}
	if response.StatusCode != http.StatusOK {
		_ = response.Body.Close()
		return nil, registryStatusError("fetch registry "+kind, response.StatusCode)
	}
	return response, nil
}

// Only expose fixed operation names and status codes. Registry error bodies,
// authentication challenges and redirect URLs can contain credentials.
func registryRequestError(ctx context.Context, operation string, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var response *transport.Error
	var certificate *tls.CertificateVerificationError
	switch {
	case errors.As(err, &response):
		return registryStatusError(operation, response.StatusCode)
	case errors.As(err, &certificate):
		return fmt.Errorf("%s: TLS certificate verification failed", operation)
	case errors.Is(err, errRegistryHTTPS):
		return fmt.Errorf("%s: %w", operation, errRegistryHTTPS)
	default:
		return errors.New(operation + " failed")
	}
}

func registryStatusError(operation string, status int) error {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("%s: registry authorization failed (HTTP %d): %w", operation, status, fs.ErrPermission)
	case http.StatusNotFound:
		return fmt.Errorf("%s: registry content unavailable (HTTP %d): %w", operation, status, fs.ErrNotExist)
	default:
		return fmt.Errorf("%s: unexpected HTTP status %d", operation, status)
	}
}
