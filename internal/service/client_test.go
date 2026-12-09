package service

import (
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/OmniTrustILM/cbom-lens/internal/model"

	pd "github.com/kodeart/go-problem/v2"
	"github.com/stretchr/testify/require"
)

func TestNewBOMRepoUploaderFunc(t *testing.T) {
	testCases := map[string]struct {
		serverURL string
		wantErr   bool
	}{
		"success http no trailing slash":        {serverURL: "http://some-server.com", wantErr: false},
		"success http trailing slash":           {serverURL: "http://some-server.com/", wantErr: false},
		"success http port no trailing slash":   {serverURL: "http://some-server.com:8080", wantErr: false},
		"success http port trailing slash":      {serverURL: "http://some-server.com:8080/", wantErr: false},
		"success http port path":                {serverURL: "http://some-server.com:8080/cbom", wantErr: false},
		"success http port path trailing slash": {serverURL: "http://some-server.com:8080/cbom/else/", wantErr: false},

		"success https no trailing slash":        {serverURL: "https://some-server.com", wantErr: false},
		"success https trailing slash":           {serverURL: "https://some-server.com/", wantErr: false},
		"success https port no trailing slash":   {serverURL: "https://some-server.com:8080", wantErr: false},
		"success https port trailing slash":      {serverURL: "https://some-server-com:8090/", wantErr: false},
		"success https port path":                {serverURL: "https://some-server.com:8080/cbom", wantErr: false},
		"success https port path trailing slash": {serverURL: "https://some-server.com:8080/cbom/else/", wantErr: false},
	}

	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {

			mu := parseURL(t, tc.serverURL)
			u, err := NewBOMRepoUploader(mu, "1.6")
			if tc.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				require.NotNil(t, u)
			}
		})
	}
}

func TestDecodeUploadResponse(t *testing.T) {
	var mu model.URL
	err := mu.UnmarshalText([]byte("http://some-server.com"))
	require.NoError(t, err)

	u, err := NewBOMRepoUploader(mu, "1.6")
	require.NoError(t, err)
	require.NotNil(t, u)

	testCases := map[string]struct {
		resp     func() *http.Response
		wantErr  bool
		expected string
	}{
		"201 application/json expected body": {
			resp: func() *http.Response {
				resp := &http.Response{
					StatusCode: http.StatusCreated,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(`{"version":1,"serialNumber":"urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79"}`)),
				}
				resp.Header.Set("Content-Type", "application/json")
				return resp
			},
			wantErr:  false,
			expected: `{"version":1,"serialNumber":"urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79"}`,
		},
		"201 application/json unexpected body": {
			resp: func() *http.Response {
				resp := &http.Response{
					StatusCode: http.StatusCreated,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(`{"return":{"version":1,"serialNumber":"urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79"}}`)),
				}
				resp.Header.Set("Content-Type", "application/json")
				return resp
			},
			wantErr:  false,
			expected: `{"return":{"version":1,"serialNumber":"urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79"}}`,
		},
		"201 application/json unexpected body #2": {
			resp: func() *http.Response {
				resp := &http.Response{
					StatusCode: http.StatusCreated,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(`just some string`)),
				}
				resp.Header.Set("Content-Type", "application/json")
				return resp
			},
			wantErr:  false,
			expected: `just some string`,
		},
		"201 unexpected content type": {
			resp: func() *http.Response {
				resp := &http.Response{
					StatusCode: http.StatusCreated,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(`{"response":"version, urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79"}`)),
				}
				resp.Header.Set("Content-Type", "plain/text")
				return resp
			},
			wantErr: true,
		},
		// 400
		"400 application/problem+json expected body": {
			resp: func() *http.Response {
				b, err := json.Marshal(pd.Problem{
					Status: http.StatusBadRequest,
					Detail: "some detail",
				})
				if err != nil {
					t.Fatalf("`json.Marshal()` failed: %s", err)
				}

				resp := &http.Response{
					StatusCode: http.StatusBadRequest,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(string(b))),
				}
				resp.Header.Set("Content-Type", "application/problem+json")
				return resp
			},
			wantErr: true,
		},
		"400 bad content-type expected body": {
			resp: func() *http.Response {
				b, err := json.Marshal(pd.Problem{
					Status: http.StatusBadRequest,
					Detail: "some detail",
				})
				if err != nil {
					t.Fatalf("`json.Marshal()` failed: %s", err)
				}

				resp := &http.Response{
					StatusCode: http.StatusBadRequest,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(string(b))),
				}
				resp.Header.Set("Content-Type", "application/json")
				return resp
			},
			wantErr: true,
		},
		"400 application/problem+json unexpected body": {
			resp: func() *http.Response {
				resp := &http.Response{
					StatusCode: http.StatusBadRequest,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(`abrakadabra`)),
				}
				resp.Header.Set("Content-Type", "application/problem+json")
				return resp
			},
			wantErr: true,
		},
		// 409
		"409 application/problem+json expected body": {
			resp: func() *http.Response {
				b, err := json.Marshal(pd.Problem{
					Status: http.StatusConflict,
					Detail: "some detail",
				})
				if err != nil {
					t.Fatalf("`json.Marshal()` failed: %s", err)
				}

				resp := &http.Response{
					StatusCode: http.StatusConflict,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(string(b))),
				}
				resp.Header.Set("Content-Type", "application/problem+json")
				return resp
			},
			wantErr: true,
		},
		"409 bad content-type expected body": {
			resp: func() *http.Response {
				b, err := json.Marshal(pd.Problem{
					Status: http.StatusConflict,
					Detail: "some detail",
				})
				if err != nil {
					t.Fatalf("`json.Marshal()` failed: %s", err)
				}

				resp := &http.Response{
					StatusCode: http.StatusConflict,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(string(b))),
				}
				resp.Header.Set("Content-Type", "application/json")
				return resp
			},
			wantErr: true,
		},
		"409 application/problem+json unexpected body": {
			resp: func() *http.Response {
				resp := &http.Response{
					StatusCode: http.StatusConflict,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(`abrakadabra`)),
				}
				resp.Header.Set("Content-Type", "application/problem+json")
				return resp
			},
			wantErr: true,
		},
		// 415
		"415 application/problem+json expected body": {
			resp: func() *http.Response {
				b, err := json.Marshal(pd.Problem{
					Status: http.StatusUnsupportedMediaType,
					Detail: "some detail",
				})
				if err != nil {
					t.Fatalf("`json.Marshal()` failed: %s", err)
				}

				resp := &http.Response{
					StatusCode: http.StatusUnsupportedMediaType,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(string(b))),
				}
				resp.Header.Set("Content-Type", "application/problem+json")
				return resp
			},
			wantErr: true,
		},
		"415 bad content-type expected body": {
			resp: func() *http.Response {
				b, err := json.Marshal(pd.Problem{
					Status: http.StatusUnsupportedMediaType,
					Detail: "some detail",
				})
				if err != nil {
					t.Fatalf("`json.Marshal()` failed: %s", err)
				}

				resp := &http.Response{
					StatusCode: http.StatusUnsupportedMediaType,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(string(b))),
				}
				resp.Header.Set("Content-Type", "application/json")
				return resp
			},
			wantErr: true,
		},
		"415 application/problem+json unexpected body": {
			resp: func() *http.Response {
				resp := &http.Response{
					StatusCode: http.StatusUnsupportedMediaType,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(`abrakadabra`)),
				}
				resp.Header.Set("Content-Type", "application/problem+json")
				return resp
			},
			wantErr: true,
		},
		"unexpected status code": {
			resp: func() *http.Response {
				resp := &http.Response{
					StatusCode: http.StatusTeapot,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(`simsalabim`)),
				}
				resp.Header.Set("Content-Type", "application/octet-stream")
				return resp
			},
			wantErr: true,
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {

			r, err := u.decodeUploadResponse(tc.resp())
			if tc.wantErr {
				require.Error(t, err)
				t.Log(err)
			} else {
				require.NoError(t, err)
				require.EqualValues(t, tc.expected, r)
			}
		})
	}
}

func TestBOMRepoUploadNetworkError(t *testing.T) {
	var mu model.URL
	err := mu.UnmarshalText([]byte("http://some-server.com"))
	require.NoError(t, err)

	u, err := NewBOMRepoUploader(mu, "1.6")
	require.NoError(t, err)
	require.NotNil(t, u)

	err = u.Upload(context.Background(), "cbom-lens.yaml", []byte(`abcd`))
	require.Error(t, err)
}

func TestBOMRepoUploadFunc(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
	}))
	defer ts.Close()

	testCases := map[string]struct {
		setup   func() (*httptest.Server, func())
		wantErr bool
	}{
		"201 application/json expected body": {
			setup: func() (*httptest.Server, func()) {
				ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusCreated)
					_, _ = w.Write([]byte(`{"version":1,"serialNumber":"urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79"}`))
				}))
				return ts, ts.Close
			},
			wantErr: false,
		},
		"201 application/json unexpected body": {
			setup: func() (*httptest.Server, func()) {
				ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusCreated)
					_, _ = w.Write([]byte(`{"return":{"version":1,"serialNumber":"urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79"}}`))
				}))
				return ts, ts.Close
			},
			wantErr: false,
		},
		"201 application/json unexpected body #2": {
			setup: func() (*httptest.Server, func()) {
				ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusCreated)
					_, _ = w.Write([]byte(`string that is definitely not json`))
				}))
				return ts, ts.Close
			},
			wantErr: false,
		},
		"201 unexpected content type": {
			setup: func() (*httptest.Server, func()) {
				ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "plain/text")
					w.WriteHeader(http.StatusCreated)
					_, _ = w.Write([]byte(`{"version":1,"urn":"urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79"}`))
				}))
				return ts, ts.Close
			},

			wantErr: true,
		},

		"400 application/problem+json expected body": {
			setup: func() (*httptest.Server, func()) {
				ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					p := pd.Problem{
						Status: http.StatusBadRequest,
						Detail: "some detail",
					}
					p.JSON(w)
				}))
				return ts, ts.Close
			},
			wantErr: true,
		},
		"400 bad content-type expected body": {
			setup: func() (*httptest.Server, func()) {
				ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					b, err := json.Marshal(pd.Problem{
						Status: http.StatusBadRequest,
						Detail: "some detail",
					})
					if err != nil {
						t.Fatalf("`json.Marshal()` failed: %s", err)
					}
					w.Header().Set("Content-Type", "plain/text")
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write(b)
				}))
				return ts, ts.Close
			},
			wantErr: true,
		},
		"400 application/problem+json unexpected body": {
			setup: func() (*httptest.Server, func()) {
				ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/problem+json")
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`not a json string`))
				}))
				return ts, ts.Close
			},
			wantErr: true,
		},
		"409 application/problem+json expected body": {
			setup: func() (*httptest.Server, func()) {
				ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					p := pd.Problem{
						Status: http.StatusConflict,
						Detail: "some detail",
					}
					p.JSON(w)
				}))
				return ts, ts.Close
			},
			wantErr: true,
		},
		"409 bad content-type expected body": {
			setup: func() (*httptest.Server, func()) {
				ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					b, err := json.Marshal(pd.Problem{
						Status: http.StatusConflict,
						Detail: "some detail",
					})
					if err != nil {
						t.Fatalf("`json.Marshal()` failed: %s", err)
					}
					w.Header().Set("Content-Type", "plain/text")
					w.WriteHeader(http.StatusConflict)
					_, _ = w.Write(b)
				}))
				return ts, ts.Close
			},
			wantErr: true,
		},
		"409 application/problem+json unexpected body": {
			setup: func() (*httptest.Server, func()) {
				ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/problem+json")
					w.WriteHeader(http.StatusConflict)
					_, _ = w.Write([]byte(`not a json string`))
				}))
				return ts, ts.Close
			},
			wantErr: true,
		},
		"415 application/problem+json expected body": {
			setup: func() (*httptest.Server, func()) {
				ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					p := pd.Problem{
						Status: http.StatusUnsupportedMediaType,
						Detail: "some detail",
					}
					p.JSON(w)
				}))
				return ts, ts.Close
			},
			wantErr: true,
		},
		"415 bad content-type expected body": {
			setup: func() (*httptest.Server, func()) {
				ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					b, err := json.Marshal(pd.Problem{
						Status: http.StatusUnsupportedMediaType,
						Detail: "some detail",
					})
					if err != nil {
						t.Fatalf("`json.Marshal()` failed: %s", err)
					}
					w.Header().Set("Content-Type", "plain/text")
					w.WriteHeader(http.StatusUnsupportedMediaType)
					_, _ = w.Write(b)
				}))
				return ts, ts.Close
			},
			wantErr: true,
		},
		"415 application/problem+json unexpected body": {
			setup: func() (*httptest.Server, func()) {
				ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/problem+json")
					w.WriteHeader(http.StatusUnsupportedMediaType)
					_, _ = w.Write([]byte(`not a json string`))
				}))
				return ts, ts.Close
			},
			wantErr: true,
		},
	}

	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {

			s, closeFunc := tc.setup()
			defer closeFunc()

			mu := parseURL(t, s.URL)
			u, err := NewBOMRepoUploader(mu, "1.6")
			require.NoError(t, err)
			require.NotNil(t, u)

			err = u.Upload(context.Background(), "cbom-lens.yaml", []byte(`abcd`))
			if tc.wantErr {
				require.Error(t, err)
				t.Log(err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

type helper struct {
	count int
}

func (h *helper) C(e error, j, i string) {
	h.count = h.count + 1
}

func TestBOMRepoUploadFuncWithCallbackSuccess(t *testing.T) {

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"version":1,"serialNumber":"urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79"}`))
	}))
	defer ts.Close()

	mu := parseURL(t, ts.URL)
	u, err := NewBOMRepoUploader(mu, "1.6")
	require.NoError(t, err)
	require.NotNil(t, u)

	x := &helper{count: 0}
	u = u.WithUploadCallback(x.C)
	err = u.Upload(context.Background(), "cbom-lens.yaml", []byte(`abcd`))
	require.NoError(t, err)
	require.Equal(t, 1, x.count)
}

func TestBOMRepoUploadFuncWithCallbackFail(t *testing.T) {

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"Message":"something failed"}`))
	}))
	defer ts.Close()

	mu := parseURL(t, ts.URL)
	u, err := NewBOMRepoUploader(mu, "1.6")
	require.NoError(t, err)
	require.NotNil(t, u)

	x := &helper{count: 0}
	u = u.WithUploadCallback(x.C)
	err = u.Upload(context.Background(), "cbom-lens.yaml", []byte(`abcd`))
	require.Error(t, err)
	require.Equal(t, 1, x.count)
}

func parseURL(t *testing.T, s string) model.URL {
	t.Helper()
	var u model.URL
	err := u.UnmarshalText([]byte(s))
	require.NoError(t, err)
	return u
}

func TestContentTypeForVersion(t *testing.T) {
	// RFC 7231 canonical form: no whitespace around the parameter's '='.
	require.Equal(t, "application/vnd.cyclonedx+json; version=1.6", contentTypeForVersion("1.6"))
	require.Equal(t, "application/vnd.cyclonedx+json; version=1.7", contentTypeForVersion(""))
	require.Equal(t, "application/vnd.cyclonedx+json; version=1.7", contentTypeForVersion("1.7"))
}

// TestUpload_ContentTypeFollowsDocument pins that the uploaded document decides
// the media-type version parameter, not the startup configuration.
//
// The uploader is built once from cfg.CBOM.Version at supervisor start, but the
// emitted specVersion is per-job: ConfigureJob replaces the whole model.Scan,
// which carries its own CBOM section, so a Core-supplied cbom.version can
// differ from the one the uploader was constructed with. cbom-repository
// rejects any mismatch between the declared version and the document's own
// specVersion with 400, so a stale label breaks every upload.
func TestUpload_ContentTypeFollowsDocument(t *testing.T) {
	tests := []struct {
		name        string
		configured  string
		payload     string
		wantVersion string
	}{
		{
			name:        "job overrides the configured version",
			configured:  "1.6",
			payload:     `{"bomFormat":"CycloneDX","specVersion":"1.7","version":1}`,
			wantVersion: "1.7",
		},
		{
			name:        "job downgrades the configured version",
			configured:  "1.7",
			payload:     `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1}`,
			wantVersion: "1.6",
		},
		{
			name:        "no specVersion in the payload falls back to the configuration",
			configured:  "1.7",
			payload:     `{"bomFormat":"CycloneDX","version":1}`,
			wantVersion: "1.7",
		},
		{
			name:        "no version in the payload or configuration uses the default",
			payload:     `{"bomFormat":"CycloneDX","version":1}`,
			wantVersion: "1.7",
		},
		{
			name:        "unparseable payload falls back to the configuration",
			configured:  "1.6",
			payload:     `not json`,
			wantVersion: "1.6",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got string
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = r.Header.Get("Content-Type")
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{}`))
			}))
			defer ts.Close()

			u, err := NewBOMRepoUploader(parseURL(t, ts.URL), tt.configured)
			require.NoError(t, err)
			require.NoError(t, u.Upload(t.Context(), "job", []byte(tt.payload)))

			_, params, err := mime.ParseMediaType(got)
			require.NoError(t, err)
			require.Equal(t, tt.wantVersion, params["version"],
				"declared version must match the document, header was %q", got)
		})
	}
}

// TestSpecVersionFromPayload_RejectsUnknownVersions pins that only a version
// cbom-lens emits can reach the Content-Type header. Upload takes raw bytes
// across a subprocess boundary, so a document naming something else must not
// have its value concatenated into a media type.
func TestSpecVersionFromPayload_RejectsUnknownVersions(t *testing.T) {
	for _, tt := range []struct {
		name, payload, want string
	}{
		{"1.6", `{"specVersion":"1.6"}`, "1.6"},
		{"1.7", `{"specVersion":"1.7"}`, "1.7"},
		{"unsupported version", `{"specVersion":"1.5"}`, ""},
		{"future version", `{"specVersion":"2.0"}`, ""},
		{"parameter injection", `{"specVersion":"1.6; charset=x"}`, ""},
		{"absent", `{"bomFormat":"CycloneDX"}`, ""},
		{"not json", `nope`, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, specVersionFromPayload([]byte(tt.payload)))
		})
	}
}

// TestContentTypeForVersion_ClampsUnknownValues pins that no caller can put an
// arbitrary string into the header. The two call sites have different
// provenance -- startup configuration and the encoded document -- and both are
// checked elsewhere, but the clamp means the function does not depend on that.
func TestContentTypeForVersion_ClampsUnknownValues(t *testing.T) {
	for _, tt := range []struct{ in, want string }{
		{"1.6", "application/vnd.cyclonedx+json; version=1.6"},
		{"1.7", "application/vnd.cyclonedx+json; version=1.7"},
		{"", "application/vnd.cyclonedx+json; version=1.7"},
		{"1.5", "application/vnd.cyclonedx+json; version=1.7"},
		{"2.0", "application/vnd.cyclonedx+json; version=1.7"},
		{"1.6; charset=x", "application/vnd.cyclonedx+json; version=1.7"},
		{"1.6\r\nX-Injected: y", "application/vnd.cyclonedx+json; version=1.7"},
	} {
		t.Run(tt.in, func(t *testing.T) {
			require.Equal(t, tt.want, contentTypeForVersion(tt.in))
		})
	}
}
