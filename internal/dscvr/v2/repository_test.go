//go:build !sensor_minimal

package dscvrv2

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/stretchr/testify/require"
)

func TestRepositoryRetriesUnconfirmedRevision(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost:
			w.WriteHeader(http.StatusCreated)
		case strings.HasSuffix(r.URL.Path, otherRun):
			w.Header().Set("Content-Length", "8")
			_, _ = io.WriteString(w, `{}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	base, err := url.Parse(server.URL)
	require.NoError(t, err)
	repo, err := newRepository(base)
	require.NoError(t, err)

	// A successful acknowledgement alone does not establish a retrievable revision.
	err = repo.publish(t.Context(), "urn:uuid:"+runID, "1.7", document("1.7", "synthetic"))
	require.ErrorIs(t, err, errRepositoryRetry)

	data, err := repo.get(t.Context(), "urn:uuid:"+otherRun)
	require.ErrorIs(t, err, errRepositoryRetry)
	require.Nil(t, data)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	data, err = repo.get(ctx, "urn:uuid:"+otherRun)
	require.ErrorIs(t, err, errRepositoryRetry)
	require.Nil(t, data)
}

func TestSealPublicationRejectsInvalidDocument(t *testing.T) {
	p := new(Provider)
	cp := checkpoint{Run: runID, Until: epoch}
	const prefix = `{"bomFormat":"CycloneDX","specVersion":"1.7","metadata":`
	tests := []struct {
		name    string
		raw     string
		outcome Outcome
	}{
		{"nonpublishable outcome", string(document("1.7", "synthetic")), OutcomeNoChanges},
		{"wrong format", `{"bomFormat":"SPDX","specVersion":"1.7"}`, OutcomeComplete},
		{"wrong version", string(document("1.6", "synthetic")), OutcomeComplete},
		{"invalid metadata", prefix + `[]}`, OutcomeComplete},
		{"invalid properties", prefix + `{"properties":{}}}`, OutcomeComplete},
		{"reserved publication property", prefix + `{"properties":[{"name":"` + publicationProperty + `","value":"invalid"}]}}`, OutcomeComplete},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sealed, err := p.sealPublication(cp, ScanResult{Document: []byte(tc.raw), Outcome: tc.outcome}, "1.7")
			require.ErrorIs(t, err, errInvalidDocument)
			require.Nil(t, sealed)
		})
	}
}

func TestVerifyPublicationRejectsInvalidProof(t *testing.T) {
	p := testProvider(t, &repoFixture{}, func(context.Context, model.Scan, Window) (ScanResult, error) {
		return ScanResult{}, nil
	})
	cp := checkpoint{Run: runID, Until: epoch}
	raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.7","components":[]}`)
	sealed, err := p.sealPublication(cp, ScanResult{Document: raw, Outcome: OutcomeComplete}, "1.7")
	require.NoError(t, err)
	outcome, valid := p.verifyPublication(cp, sealed, "1.7")
	require.True(t, valid)
	require.Equal(t, OutcomeComplete, outcome)

	tests := []struct {
		name string
		raw  []byte
	}{
		{"missing proof", raw},
		{"unrecognized proof", bytes.Replace(sealed, []byte(publicationProperty), []byte("other-property"), 1)},
		{"invalid proof outcome", bytes.Replace(sealed, []byte(string(OutcomeComplete)+"."), []byte("unknown."), 1)},
		{"tampered document", bytes.Replace(sealed, []byte(`"components":[]`), []byte(`"components":[{"type":"application","name":"changed"}]`), 1)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			outcome, valid := p.verifyPublication(cp, tc.raw, "1.7")
			require.False(t, valid)
			require.Empty(t, outcome)
		})
	}
}
