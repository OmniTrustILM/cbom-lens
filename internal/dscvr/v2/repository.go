//go:build !sensor_minimal

package dscvrv2

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	maxDocumentBytes         = 64 << 20
	publicationProperty      = "cbom-lens:discovery:publication"
	repositoryRequestTimeout = 5 * time.Second
)

var (
	errRevisionMissing     = errors.New("repository revision not found")
	errRepositoryRetry     = errors.New("repository request can be retried")
	errPublicationConflict = errors.New("repository revision content differs")
	errPublicationFailed   = errors.New("repository rejected discovery publication")
	errInvalidDocument     = errors.New("invalid discovery CBOM")
)

type repository struct {
	uploadURL *url.URL
	client    http.Client
}

func newRepository(u *url.URL) (repository, error) {
	if !validRepositoryURL(u) {
		return repository{}, errors.New("discovery repository base URL must be an HTTP(S) URL without credentials, query or fragment")
	}
	return repository{
		uploadURL: u.JoinPath("api", "v1", "bom"),
		client: http.Client{
			Timeout:       repositoryRequestTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func (r *repository) revision(serial string) *url.URL {
	u := r.uploadURL.JoinPath(serial)
	u.RawQuery = "version=1"
	return u
}

func (r *repository) get(ctx context.Context, serial string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.revision(serial).String(), nil)
	if err != nil {
		return nil, errPublicationFailed
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, errRepositoryRetry
	}
	defer func() { _ = resp.Body.Close() }()

	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, errRevisionMissing
	case retryStatus(resp.StatusCode):
		return nil, errRepositoryRetry
	case resp.StatusCode != http.StatusOK:
		return nil, errPublicationFailed
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxDocumentBytes+1))
	if err != nil {
		return nil, errRepositoryRetry
	}
	if len(raw) > maxDocumentBytes {
		return nil, errPublicationConflict
	}
	return raw, nil
}

func (r *repository) publish(ctx context.Context, serial string, specVersion string, document []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.uploadURL.String(), bytes.NewReader(document))
	if err != nil {
		return errPublicationFailed
	}
	req.Header.Set("Content-Type", "application/vnd.cyclonedx+json; version="+specVersion)
	resp, err := r.client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusConflict && !retryStatus(resp.StatusCode) {
			return errPublicationFailed
		}
	}

	// A conflict or a lost HTTP acknowledgment can both mean that the exact
	// revision was published. Only accept the bytes sent for this attempt.
	saved, err := r.get(ctx, serial)
	switch {
	case errors.Is(err, errRevisionMissing):
		return errRepositoryRetry
	case err != nil:
		return err
	case !bytes.Equal(saved, document):
		return errPublicationConflict
	default:
		return nil
	}
}

func retryStatus(code int) bool {
	return code == http.StatusRequestTimeout || code == http.StatusTooManyRequests || code >= http.StatusInternalServerError
}

type documentFields map[string]json.RawMessage

type publicationDocument struct {
	fields     documentFields
	metadata   documentFields
	properties []json.RawMessage
}

type documentProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func parsePublication(raw []byte, expectedVersion string) (publicationDocument, error) {
	var doc publicationDocument
	if len(raw) > maxDocumentBytes || json.Unmarshal(raw, &doc.fields) != nil || doc.fields == nil {
		return doc, errInvalidDocument
	}
	var format, version string
	if json.Unmarshal(doc.fields["bomFormat"], &format) != nil || format != "CycloneDX" ||
		json.Unmarshal(doc.fields["specVersion"], &version) != nil || version != expectedVersion ||
		(version != "1.6" && version != "1.7") {
		return doc, errInvalidDocument
	}
	if meta := doc.fields["metadata"]; meta != nil && json.Unmarshal(meta, &doc.metadata) != nil {
		return doc, errInvalidDocument
	}
	if doc.metadata == nil {
		doc.metadata = make(documentFields)
	}
	if properties := doc.metadata["properties"]; properties != nil && json.Unmarshal(properties, &doc.properties) != nil {
		return doc, errInvalidDocument
	}
	if doc.properties == nil {
		doc.properties = []json.RawMessage{}
	}
	return doc, nil
}

func (doc *publicationDocument) marshal() ([]byte, error) {
	properties, err := json.Marshal(doc.properties)
	if err != nil {
		return nil, err
	}
	doc.metadata["properties"] = properties
	metadata, err := json.Marshal(doc.metadata)
	if err != nil {
		return nil, err
	}
	doc.fields["metadata"] = metadata
	return json.Marshal(doc.fields)
}

func (p *Provider) sealPublication(cp checkpoint, result ScanResult, specVersion string) ([]byte, error) {
	if !result.Outcome.published() {
		return nil, errInvalidDocument
	}
	doc, err := parsePublication(result.Document, specVersion)
	if err != nil {
		return nil, err
	}
	for _, raw := range doc.properties {
		var prop documentProperty
		if err := json.Unmarshal(raw, &prop); err != nil || prop.Name == publicationProperty {
			return nil, errInvalidDocument
		}
	}
	doc.fields["serialNumber"], _ = json.Marshal(cp.serial())
	doc.fields["version"] = json.RawMessage("1")
	doc.metadata["timestamp"], _ = json.Marshal(cp.Until)
	unsigned, err := doc.marshal()
	if err != nil {
		return nil, err
	}
	signature := p.publicationSignature(cp, result.Outcome, unsigned)
	proof, err := json.Marshal(documentProperty{
		Name:  publicationProperty,
		Value: string(result.Outcome) + "." + base64.RawURLEncoding.EncodeToString(signature),
	})
	if err != nil {
		return nil, err
	}
	doc.properties = append(doc.properties, proof)
	raw, err := doc.marshal()
	if len(raw) > maxDocumentBytes {
		return nil, errInvalidDocument
	}
	return raw, err
}

func (p *Provider) verifyPublication(cp checkpoint, raw []byte, specVersion string) (Outcome, bool) {
	doc, err := parsePublication(raw, specVersion)
	if err != nil || len(doc.properties) == 0 {
		return "", false
	}
	var serial string
	var revision int
	if json.Unmarshal(doc.fields["serialNumber"], &serial) != nil || serial != cp.serial() ||
		json.Unmarshal(doc.fields["version"], &revision) != nil || revision != 1 {
		return "", false
	}
	last := len(doc.properties) - 1
	var proof documentProperty
	if json.Unmarshal(doc.properties[last], &proof) != nil || proof.Name != publicationProperty {
		return "", false
	}
	value, encoded, ok := strings.Cut(proof.Value, ".")
	outcome := Outcome(value)
	if !ok || !outcome.published() {
		return "", false
	}
	doc.properties = doc.properties[:last]
	unsigned, err := doc.marshal()
	signature, invalidEncoding := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || invalidEncoding != nil || !hmac.Equal(signature, p.publicationSignature(cp, outcome, unsigned)) {
		return "", false
	}
	return outcome, true
}

func (p *Provider) publicationSignature(cp checkpoint, outcome Outcome, document []byte) []byte {
	// This binds the successfully published bytes to the signed work
	// checkpoint so a replica can recover without repeating the scan.
	raw, _ := json.Marshal(cp)
	return p.sign("publication", raw, []byte(outcome), document)
}
