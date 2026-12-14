package f5

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	requestTimeout     = 8 * time.Second
	maxAttempts        = 3
	maxRequests        = 4096
	maxResponse        = 256 << 10
	maxCollectionBytes = 8 << 20
	maxCAFile          = 1 << 20
)

var (
	errTLSVerification = errors.New("BIG-IP management TLS verification failed")
	errRequest         = errors.New("BIG-IP management request failed")
	errResponse        = errors.New("invalid BIG-IP management response")
	errLimit           = errors.New("BIG-IP collection exceeded a limit")
	errIdentity        = errors.New("BIG-IP returned an unexpected object identity")
)

type managementClient struct {
	client         *http.Client
	origin         url.URL
	username       string
	password       string
	remaining      int
	remainingBytes int64
}

func newManagementClient(cfg Config) (*managementClient, error) {
	origin, err := url.Parse(cfg.ManagementURL)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil ||
		(origin.Path != "" && origin.Path != "/") || origin.RawPath != "" || origin.ForceQuery ||
		origin.RawQuery != "" || strings.Contains(cfg.ManagementURL, "#") {
		return nil, errors.New("BIG-IP management endpoint must be an HTTPS origin")
	}
	if cfg.Username == "" || strings.Contains(cfg.Username, ":") || cfg.Password == "" {
		return nil, errors.New("BIG-IP management credentials are missing or invalid")
	}
	roots, err := managementRoots(cfg.CAFile)
	if err != nil {
		return nil, err
	}
	client := &http.Client{
		Timeout: requestTimeout,
		Transport: &http.Transport{
			TLSClientConfig:        &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			MaxResponseHeaderBytes: 64 << 10,
			IdleConnTimeout:        15 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &managementClient{
		client: client, origin: *origin, username: cfg.Username, password: cfg.Password,
		remaining: maxRequests, remainingBytes: maxCollectionBytes,
	}, nil
}

func managementRoots(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, nil
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxCAFile {
		return nil, errors.New("cannot read BIG-IP management CA file")
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) > maxCAFile {
		return nil, errors.New("cannot read BIG-IP management CA file")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, errors.New("BIG-IP management CA file has no PEM certificate")
	}
	return pool, nil
}

func (c *managementClient) get(ctx context.Context, path string, query url.Values, target any) (bool, error) {
	if c.remaining == 0 || c.remainingBytes == 0 {
		return false, errLimit
	}
	c.remaining--
	endpoint := c.origin
	endpoint.Path, endpoint.RawQuery = path, query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return false, errRequest
	}
	req.SetBasicAuth(c.username, c.password)
	req.Header.Set("Accept", "application/json")

	for attempt := 1; ; attempt++ {
		found, retry, err := c.getOnce(req, target)
		if !retry || attempt == maxAttempts {
			return found, err
		}
		timer := time.NewTimer(time.Duration(attempt) * 100 * time.Millisecond)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return false, errRequest
		}
	}
}

func (c *managementClient) getOnce(req *http.Request, target any) (found, retry bool, err error) {
	response, err := c.client.Do(req)
	if err != nil {
		var verification *tls.CertificateVerificationError
		if errors.As(err, &verification) {
			return false, false, errTLSVerification
		}
		return false, req.Context().Err() == nil, errRequest
	}
	defer func() { _ = response.Body.Close() }()
	switch response.StatusCode {
	case http.StatusNotFound:
		return false, false, nil
	case http.StatusOK:
	default:
		code := response.StatusCode
		return false, code == http.StatusTooManyRequests || code/100 == 5,
			fmt.Errorf("BIG-IP management request returned HTTP %d", code)
	}
	limit := min(maxResponse, c.remainingBytes)
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if int64(len(body)) > limit {
		return false, false, errLimit
	}
	c.remainingBytes -= int64(len(body))
	if err != nil {
		return false, c.remainingBytes > 0 && req.Context().Err() == nil, errRequest
	}
	if jsonv2.Unmarshal(body, target) != nil {
		return false, false, errResponse
	}
	return true, false, nil
}
