package f5

import (
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	mockUser         = "fixture-user"
	mockPass         = "fixture-secret"
	keyMarker        = "fixture-private-material"
	managementMarker = "https://management.example.test/private-marker"
	edgePath         = virtualEndpoint + "~App~sites~edge"
)

func TestCollectScopedConfiguration(t *testing.T) {
	var reverse atomic.Bool
	certReads := new(atomic.Int32)
	srv, cfg := mockBIGIP(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case edgePath:
			reply(t, w, map[string]any{
				"fullPath": "edge", "partition": "App", "subPath": "sites",
				"pool": "/App/pool", "selfLink": managementMarker, "destination": "192.0.2.1:443",
			})
		case edgePath + "/profiles":
			assert.Equal(t, "100", r.URL.Query().Get("$top"))
			client := map[string]string{"fullPath": "shared", "name": "shared", "partition": "App", "subPath": "sites", "context": "clientside"}
			server := map[string]string{"fullPath": "/App/sites/shared", "context": "serverside"}
			forbidden := map[string]string{"fullPath": "/Other/restricted", "context": "clientside"}
			mismatch := map[string]string{"fullPath": "/App/mismatch", "context": "clientside"}
			unsafe := map[string]string{"fullPath": managementMarker, "context": "all"}
			items := []map[string]string{client, server, forbidden, mismatch, unsafe}
			if reverse.Load() {
				items = []map[string]string{unsafe, mismatch, forbidden, server, client}
			}
			switch r.URL.Query().Get("$skip") {
			case "0":
				reply(t, w, map[string]any{"items": items[:2], "totalItems": 5, "nextLink": managementMarker})
			case "2":
				reply(t, w, map[string]any{"items": items[2:], "totalItems": 5})
			default:
				t.Errorf("unexpected pagination offset")
				w.WriteHeader(http.StatusBadRequest)
			}
		case clientProfile + "~App~sites~shared":
			reply(t, w, map[string]any{
				"fullPath": "/App/sites/shared", "defaultsFrom": "/Common/clientssl", "ciphers": "DEFAULT",
				"mode": "enabled", "proxySsl": "disabled", "proxySslPassthrough": "disabled",
				"sslForwardProxy": "disabled", "sslForwardProxyBypass": "disabled",
				"certKeyChain": []map[string]string{
					{"cert": "/App/web.crt", "key": keyMarker, "passphrase": mockPass},
					{"cert": "/App/missing.crt"},
				},
			})
		case clientProfile + "~Common~clientssl":
			reply(t, w, map[string]string{"fullPath": "/Common/clientssl", "defaultsFrom": "/Forbidden/parent"})
		case serverProfile + "~App~sites~shared":
			reply(t, w, map[string]string{"fullPath": "/App/sites/shared", "cert": "/Other/restricted.crt"})
		case serverProfile + "~App~mismatch":
			reply(t, w, map[string]string{"fullPath": "/App/mismatch"})
		case clientProfile + "~App~mismatch", certificate + "~App~missing.crt":
			w.WriteHeader(http.StatusNotFound)
		case certificate + "~App~web.crt":
			certReads.Add(1)
			assert.Equal(t, "fullPath", r.URL.Query().Get("$select"))
			reply(t, w, map[string]string{"fullPath": "/App/web.crt", "certificate": keyMarker, "selfLink": managementMarker})
		default:
			t.Error("collector requested an unexpected or unapproved object")
			w.WriteHeader(http.StatusForbidden)
		}
	})
	cfg.AdditionalPartitions = []string{"Common"}
	cfg.Revision = "demo-r17"

	data, err := Collect(t.Context(), cfg)
	require.NoError(t, err)
	for _, marker := range []string{srv.URL, mockUser, mockPass, keyMarker, managementMarker, "192.0.2.1"} {
		require.NotContains(t, string(data), marker)
	}
	var observation struct {
		Source           struct{ Kind, ID, Scope string }
		TLSConfiguration model.TLSConfiguration
	}
	require.NoError(t, json.Unmarshal(data, &observation))
	require.Equal(t, "synthetic-edge", observation.Source.ID)
	require.Equal(t, "network", observation.Source.Kind)
	require.Equal(t, "ltm", observation.Source.Scope)
	evidence := observation.TLSConfiguration
	require.Equal(t, model.SourceID("demo-r17"), evidence.Revision)
	require.Equal(t, model.EvidenceConfiguration, evidence.Role)
	require.False(t, evidence.DeclaredProfileFields)
	require.Len(t, evidence.Listeners, 1)
	listener := evidence.Listeners[0]
	require.Equal(t, "/App/sites/edge", listener.Ref)
	require.Equal(t, "App", listener.Scope)
	require.Equal(t, "/App/pool", listener.Backend)
	require.Equal(t, "unknown", listener.Mode)
	require.Len(t, listener.Bindings, 2)
	require.Equal(t, "/App/sites/shared", listener.Bindings[0].Profile)
	require.Equal(t, "/App/sites/shared", listener.Bindings[1].Profile)
	require.Equal(t, model.ConnectionClientFacing, listener.Bindings[0].Side)
	require.Equal(t, model.ConnectionServerFacing, listener.Bindings[1].Side)
	require.Len(t, evidence.Profiles, 4)
	require.Len(t, evidence.Certificates, 1)
	require.Equal(t, "/App/web.crt", evidence.Certificates[0].Ref)
	require.Equal(t, int32(1), certReads.Load())

	for _, profile := range evidence.Profiles {
		if profile.Side == model.ConnectionClientFacing && profile.Ref == "/App/sites/shared" {
			// The ancestor's unresolved own parent makes its full chain incomplete.
			require.True(t, profile.Incomplete)
			require.Equal(t, "DEFAULT", profile.Settings["ciphers"].Value)
			require.Empty(t, profile.Settings["ciphers"].Profile)
			require.Len(t, profile.Certificates, 1)
		}
	}
	var issues []string
	for _, issue := range evidence.Issues {
		issues = append(issues, issue.Code+":"+issue.Reference)
	}
	require.Contains(t, issues, "missing-profile:/Other/restricted")
	require.Contains(t, issues, "missing-parent:/Forbidden/parent")
	require.Contains(t, issues, "missing-certificate:/App/missing.crt")
	require.Contains(t, issues, "missing-certificate:/Other/restricted.crt")
	require.Contains(t, issues, "profile-side-mismatch:/App/mismatch")
	require.Contains(t, issues, "invalid-profile-reference:")

	reverse.Store(true)
	reordered, err := Collect(t.Context(), cfg)
	require.NoError(t, err)
	require.Equal(t, data, reordered)
}

func TestCollectVerifiesNonTLSBindings(t *testing.T) {
	const otherPath = virtualEndpoint + "~App~sites~other"
	_, cfg := mockBIGIP(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case edgePath:
			reply(t, w, map[string]string{"fullPath": "/App/sites/edge"})
		case otherPath:
			reply(t, w, map[string]string{"fullPath": "/App/sites/other"})
		case edgePath + "/profiles":
			reply(t, w, map[string]any{"items": []map[string]string{
				{"fullPath": "/App/site-tls", "context": "clientside"},
				{"fullPath": "/Common/tcp", "context": "all"},
			}})
		case otherPath + "/profiles":
			reply(t, w, map[string]any{"items": []map[string]string{
				{"fullPath": "/App/site-tls", "context": "clientside"},
				{"fullPath": "/App/tcp", "context": "clientside"},
				{"fullPath": "/Other/tcp", "context": "clientside"},
			}})
		case clientProfile + "~App~site-tls":
			reply(t, w, map[string]string{
				"fullPath": "/App/site-tls", "mode": "enabled",
				"proxySsl": "disabled", "proxySslPassthrough": "disabled",
				"sslForwardProxy": "disabled", "sslForwardProxyBypass": "disabled",
			})
		case profileEndpoint + "tcp/~Common~tcp":
			assert.Equal(t, selectIdentity, r.URL.Query().Get("$select"))
			reply(t, w, map[string]string{"fullPath": "tcp", "partition": "Common"})
		case clientProfile + "~Common~tcp", serverProfile + "~Common~tcp",
			serverProfile + "~App~site-tls", clientProfile + "~App~tcp", serverProfile + "~App~tcp",
			profileEndpoint + "tcp/~App~tcp", profileEndpoint + "http/~App~tcp",
			profileEndpoint + "udp/~App~tcp", profileEndpoint + "fastl4/~App~tcp",
			profileEndpoint + "fasthttp/~App~tcp", profileEndpoint + "http2/~App~tcp",
			profileEndpoint + "one-connect/~App~tcp":
			w.WriteHeader(http.StatusNotFound)
		default:
			t.Error("collector requested an unexpected or unapproved object")
			w.WriteHeader(http.StatusForbidden)
		}
	})
	cfg.VirtualServers = append(cfg.VirtualServers, "/App/sites/other")
	cfg.AdditionalPartitions = []string{"Common"}

	data, err := Collect(t.Context(), cfg)
	require.NoError(t, err)
	var observation struct{ TLSConfiguration model.TLSConfiguration }
	require.NoError(t, json.Unmarshal(data, &observation))
	evidence := observation.TLSConfiguration
	require.Len(t, evidence.Listeners, 2)
	require.Equal(t, "/App/sites/edge", evidence.Listeners[0].Ref)
	require.Equal(t, "termination", evidence.Listeners[0].Mode)
	require.Len(t, evidence.Listeners[0].Bindings, 1)
	require.Equal(t, "/App/site-tls", evidence.Listeners[0].Bindings[0].Profile)
	require.Equal(t, "/App/sites/other", evidence.Listeners[1].Ref)
	require.Equal(t, "unknown", evidence.Listeners[1].Mode)
	require.Len(t, evidence.Issues, 2)
	for _, issue := range evidence.Issues {
		require.Equal(t, "missing-profile", issue.Code)
		require.Equal(t, "/App/sites/other", issue.Owner)
	}
	require.Equal(t, "/App/tcp", evidence.Issues[0].Reference)
	require.Equal(t, "/Other/tcp", evidence.Issues[1].Reference)
}

func TestCollectResolvesProfileAncestors(t *testing.T) {
	_, cfg := mockBIGIP(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case edgePath:
			reply(t, w, map[string]string{"fullPath": "/App/sites/edge"})
		case edgePath + "/profiles":
			reply(t, w, map[string]any{"items": []map[string]string{{"fullPath": "/App/child", "context": "clientside"}}})
		case clientProfile + "~App~child":
			reply(t, w, map[string]string{"fullPath": "/App/child", "defaultsFrom": "/Common/parent"})
		case clientProfile + "~Common~parent":
			reply(t, w, map[string]string{"fullPath": "/Common/parent", "defaultsFrom": "/Common/root"})
		case clientProfile + "~Common~root":
			reply(t, w, map[string]string{"fullPath": "/Common/root", "cert": "/Common/root.crt"})
		case serverProfile + "~App~child":
			w.WriteHeader(http.StatusNotFound)
		case certificate + "~Common~root.crt":
			reply(t, w, map[string]string{"fullPath": "/Common/root.crt"})
		default:
			t.Error("unexpected BIG-IP management request")
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	cfg.AdditionalPartitions = []string{"Common"}
	data, err := Collect(t.Context(), cfg)
	require.NoError(t, err)
	var observation struct{ TLSConfiguration model.TLSConfiguration }
	require.NoError(t, json.Unmarshal(data, &observation))
	profiles := observation.TLSConfiguration.Profiles
	require.Len(t, profiles, 3)
	require.Equal(t, "/Common/parent", profiles[0].Parent)
	require.Equal(t, "/Common/root", profiles[1].Parent)
	require.Empty(t, profiles[2].Parent)
	require.Equal(t, "/Common/root.crt", profiles[2].Certificates[0].Ref)
	require.Empty(t, observation.TLSConfiguration.Issues)
}

func TestBindingsProbeFullPageWithoutPaginationMetadata(t *testing.T) {
	first := make([]map[string]string, pageSize)
	for i := range first {
		first[i] = map[string]string{"fullPath": "/App/profile" + strconv.Itoa(i), "context": "clientside"}
	}

	for _, withTail := range []bool{false, true} {
		t.Run(strconv.FormatBool(withTail), func(t *testing.T) {
			last := make([]map[string]string, 0)
			if withTail {
				last = append(last, map[string]string{"fullPath": "/App/scoped/extra", "context": "serverside"})
			}
			_, cfg := mockBIGIP(t, func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, edgePath+"/profiles", r.URL.Path)
				assert.Equal(t, strconv.Itoa(pageSize), r.URL.Query().Get("$top"))
				switch r.URL.Query().Get("$skip") {
				case "0":
					reply(t, w, map[string]any{"items": first})
				case strconv.Itoa(pageSize):
					reply(t, w, map[string]any{"items": last})
				default:
					t.Error("unexpected pagination offset")
					w.WriteHeader(http.StatusBadRequest)
				}
			})
			client, err := newManagementClient(cfg)
			require.NoError(t, err)
			t.Cleanup(client.client.CloseIdleConnections)
			bindings, err := client.bindings(t.Context(), edgePath+"/profiles")
			require.NoError(t, err)
			require.Len(t, bindings, pageSize+len(last))
			require.Equal(t, maxRequests-2, client.remaining)
			if withTail {
				require.Equal(t, "/App/scoped/extra", bindings[pageSize].FullPath)
				require.Equal(t, "serverside", bindings[pageSize].Context)
			}
		})
	}
}

func TestCollectLimitsBothProfileSidesBeforeReadingCertificates(t *testing.T) {
	items := make([]map[string]string, maxEntries/2+1)
	for i := range items {
		items[i] = map[string]string{"fullPath": "/App/profile" + strconv.Itoa(i), "context": "clientside"}
	}

	_, cfg := mockBIGIP(t, func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		switch {
		case path == edgePath:
			reply(t, w, map[string]string{"fullPath": "/App/sites/edge"})
		case path == edgePath+"/profiles":
			start, err := strconv.Atoi(r.URL.Query().Get("$skip"))
			if !assert.NoError(t, err) || !assert.Less(t, start, len(items)) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			reply(t, w, map[string]any{"items": items[start:min(start+pageSize, len(items))]})
		case strings.HasPrefix(path, clientProfile+"~App~profile"), strings.HasPrefix(path, serverProfile+"~App~profile"):
			ref := strings.ReplaceAll(path[strings.LastIndex(path, "/")+1:], "~", "/")
			reply(t, w, map[string]string{"fullPath": ref, "cert": "/App/site.crt"})
		default:
			t.Error("collector requested an unexpected resource before applying the profile limit")
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	data, err := Collect(t.Context(), cfg)
	require.ErrorIs(t, err, errLimit)
	require.Empty(t, data)
}

func TestCollectManagementFailurePolicy(t *testing.T) {
	for _, tc := range []struct {
		name      string
		responses []int
		requests  int32
		wantError string
	}{
		{"retry rate limit", []int{429, 200}, 2, ""},
		{"retry service failure", []int{502, 503, 200}, 3, ""},
		{"bounded failure", []int{503}, 3, "HTTP 503"},
		{"auth failure", []int{401}, 1, "HTTP 401"},
		{"forbidden", []int{403}, 1, "HTTP 403"},
		{"redirect", []int{302}, 1, "HTTP 302"},
		{"missing virtual", []int{404}, 1, "was not found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, attempts := mockBIGIPResponses(t, tc.responses)
			data, err := Collect(t.Context(), cfg)
			require.Equal(t, tc.requests, attempts.Load())
			if tc.wantError == "" {
				require.NoError(t, err)
				require.NotEmpty(t, data)
				return
			}
			require.ErrorContains(t, err, tc.wantError)
			require.Empty(t, data)
			for _, secret := range []string{managementMarker, cfg.ManagementURL, mockPass, keyMarker} {
				require.NotContains(t, err.Error(), secret)
			}
		})
	}
}

func mockBIGIPResponses(t *testing.T, responses []int) (Config, *atomic.Int32) {
	t.Helper()
	attempts := new(atomic.Int32)
	_, cfg := mockBIGIP(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case edgePath:
			attempt := int(attempts.Add(1)) - 1
			code := responses[min(attempt, len(responses)-1)]
			if code == http.StatusOK {
				reply(t, w, map[string]string{"fullPath": "/App/sites/edge"})
				return
			}
			w.Header().Set("Location", "/untrusted")
			http.Error(w, managementMarker+" "+mockPass+" "+keyMarker, code)
		case edgePath + "/profiles":
			reply(t, w, map[string]any{"totalItems": 0})
		default:
			t.Error("collector followed a redirect")
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	return cfg, attempts
}

func TestCollectRejectsInvalidManagementTLS(t *testing.T) {
	_, cfg := mockBIGIP(t, func(w http.ResponseWriter, _ *http.Request) {
		t.Error("management request reached HTTP without valid TLS")
		w.WriteHeader(http.StatusBadRequest)
	})
	t.Run("unknown certificate authority", func(t *testing.T) {
		untrusted := cfg
		untrusted.CAFile = ""
		_, err := Collect(t.Context(), untrusted)
		require.ErrorIs(t, err, errTLSVerification)
	})
	t.Run("wrong host", func(t *testing.T) {
		wrongHost := cfg
		wrongHost.ManagementURL = strings.Replace(wrongHost.ManagementURL, "127.0.0.1", "localhost", 1)
		_, err := Collect(t.Context(), wrongHost)
		require.ErrorIs(t, err, errTLSVerification)
	})
	t.Run("plaintext", func(t *testing.T) {
		plain := cfg
		plain.ManagementURL = strings.Replace(plain.ManagementURL, "https:", "http:", 1)
		_, err := Collect(t.Context(), plain)
		require.ErrorContains(t, err, "HTTPS origin")
	})
}

func TestCollectRejectsIncompleteOrMismatchedObjects(t *testing.T) {
	for _, tc := range []struct {
		name    string
		path    string
		body    string
		message string
	}{
		{"wrong identity", edgePath, `{"fullPath":"/Other/edge"}`, "unexpected object identity"},
		{"conflicting partition", edgePath, `{"fullPath":"/App/sites/edge","partition":"Other"}`, "unexpected object identity"},
		{"bad JSON", edgePath, `{"marker":"fixture-secret"`, "invalid BIG-IP management response"},
		{"response size", edgePath, strings.Repeat("x", maxResponse+1), "exceeded a limit"},
		{"missing bindings", edgePath + "/profiles", `{}`, "incomplete"},
		{"truncated bindings", edgePath + "/profiles", `{"items":[],"totalItems":2}`, "incomplete"},
		{"empty page with successor", edgePath + "/profiles", `{"items":[],"nextLink":"https://other.invalid"}`, "incomplete"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, cfg := mockBIGIP(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == tc.path {
					_, _ = io.WriteString(w, tc.body)
					return
				}
				reply(t, w, map[string]string{"fullPath": "/App/sites/edge"})
			})
			data, err := Collect(t.Context(), cfg)
			require.ErrorContains(t, err, tc.message)
			require.NotContains(t, err.Error(), mockPass)
			require.Empty(t, data)
		})
	}
}

func TestCollectBoundsAggregateResponseBytes(t *testing.T) {
	const payload = `{"fullPath":"/App/sites/edge"}`
	_, cfg := mockBIGIP(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, payload)
	})
	client, err := newManagementClient(cfg)
	require.NoError(t, err)
	t.Cleanup(client.client.CloseIdleConnections)
	client.remainingBytes = int64(2*len(payload) - 1)
	var object struct {
		FullPath string `json:"fullPath"`
	}
	found, err := client.get(t.Context(), edgePath, nil, &object)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, "/App/sites/edge", object.FullPath)
	found, err = client.get(t.Context(), edgePath, nil, &object)
	require.ErrorIs(t, err, errLimit)
	require.False(t, found)
}

func mockBIGIP(t *testing.T, handler http.HandlerFunc) (*httptest.Server, Config) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodGet, r.Method)
		assert.Equal(t, "application/json", r.Header.Get("Accept"))
		user, pass, ok := r.BasicAuth()
		assert.True(t, ok && user == mockUser && pass == mockPass)
		handler.ServeHTTP(w, r)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	ca := filepath.Join(t.TempDir(), "synthetic-ca.pem")
	require.NoError(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: srv.Certificate().Raw,
	}), 0600))
	return srv, Config{
		ManagementURL:  srv.URL,
		CAFile:         ca,
		Username:       mockUser,
		Password:       mockPass,
		Alias:          "synthetic-edge",
		VirtualServers: []string{"/App/sites/edge"},
	}
}

func reply(t *testing.T, w http.ResponseWriter, body any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	assert.NoError(t, json.NewEncoder(w).Encode(body))
}
