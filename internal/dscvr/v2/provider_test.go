//go:build !sensor_minimal

package dscvrv2

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	mdl "github.com/OmniTrustILM/go-sdk/connector/model/discovery/v2"
	discovery "github.com/OmniTrustILM/go-sdk/connector/provider/discovery/v2"
	"github.com/stretchr/testify/require"
)

const (
	runID    = "b11c9be1-b619-4ef5-be1b-a1cd9ef265b7"
	otherRun = "54049b13-e72d-4cdb-9904-2651a4c02c1a"
	apiPath  = "/v2/discoveryProvider/discoveries/"
)

var epoch = time.Date(2026, 12, 14, 14, 0, 0, 0, time.UTC)

type repoFixture struct {
	mu         sync.Mutex
	documents  map[string][]byte
	posts      int
	dropAck    bool
	getStatus  int
	postStatus int
}

func (f *repoFixture) RoundTrip(req *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var raw []byte
	status := http.StatusNotFound
	switch req.Method {
	case http.MethodGet:
		if f.getStatus != 0 {
			status = f.getStatus
		} else if out, ok := f.documents[req.URL.RequestURI()]; ok {
			raw, status = out, http.StatusOK
		}
	case http.MethodPost:
		if f.postStatus != 0 {
			status = f.postStatus
			break
		}
		raw, _ = io.ReadAll(req.Body)
		var doc struct {
			Serial  string `json:"serialNumber"`
			Version int    `json:"version"`
			Spec    string `json:"specVersion"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, err
		}
		if req.Header.Get("Content-Type") != "application/vnd.cyclonedx+json; version="+doc.Spec {
			return nil, errors.New("wrong content type")
		}
		key := fmt.Sprintf("%s/%s?version=%d", req.URL.Path, doc.Serial, doc.Version)
		if _, exists := f.documents[key]; exists {
			status = http.StatusConflict
			break
		}
		f.documents[key] = raw
		f.posts++
		if f.dropAck {
			f.dropAck = false
			f.getStatus = http.StatusServiceUnavailable
			return nil, errors.New("acknowledgment lost after storing")
		}
		status = http.StatusCreated
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(raw))}, nil
}

func document(version string, subject string) []byte {
	return []byte(fmt.Sprintf(`{
  "bomFormat":"CycloneDX",
  "specVersion":%q,
  "version":4,
  "metadata":{"timestamp":"2026-09-10T00:00:00Z","properties":[{"name":"existing","value":%q}]},
  "components":[]
}
`, version, subject))
}

func testProvider(t *testing.T, f *repoFixture, scan func(context.Context, model.Scan, Window) (ScanResult, error)) *Provider {
	t.Helper()
	p, err := New(Config{
		RepositoryURL: &url.URL{Scheme: "https", Host: "repository.example", Path: "/lens-prefix/"},
		CheckpointKey: []byte(strings.Repeat("K", 32)),
		DefaultScan:   model.Scan{CBOM: model.CBOM{Version: "1.7"}},
		Incremental:   func(model.Scan) bool { return true },
		Scan:          scan,
	})
	require.NoError(t, err)
	p.now = func() time.Time { return epoch }
	p.repo.client.Transport = f
	return p
}

func initiateRequest(id string) *mdl.DiscoveryInitiateRequestDto {
	return &mdl.DiscoveryInitiateRequestDto{
		RunId: id, Resources: []mdl.Resource{mdl.RESOURCE_CERTIFICATES},
		DeliveryModes: []string{"buffered", "checkpointed"},
	}
}

func runRequest(init *mdl.DiscoveryInitiateRequestDto, cp []mdl.MetadataAttribute) *mdl.DiscoveryRunRequestDto {
	return &mdl.DiscoveryRunRequestDto{
		RunId: init.RunId, Resources: init.Resources, Checkpoint: cp, Attributes: init.Attributes,
		ResourceAttributes: init.ResourceAttributes, DeliveryModes: init.DeliveryModes,
	}
}

func drain(req *mdl.DiscoveryRunRequestDto) *mdl.DiscoveryDrainRequestDto {
	return &mdl.DiscoveryDrainRequestDto{
		RunId: req.RunId, Resources: req.Resources, Checkpoint: req.Checkpoint, Attributes: req.Attributes,
		ResourceAttributes: req.ResourceAttributes, DeliveryModes: req.DeliveryModes, MaxItems: new(int32(1)),
		MaxBytes: new(int64(128)), AfterSequence: new(int64(0)),
	}
}

func request(t *testing.T, h http.Handler, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	if body == nil {
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		return w
	}
	payload, err := json.Marshal(body)
	require.NoError(t, err)
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(payload)))
	return w
}

func decodeResponse[T any](t *testing.T, w *httptest.ResponseRecorder, status int) T {
	t.Helper()
	require.Equal(t, status, w.Code, w.Body.String())
	var value T
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &value))
	return value
}

func prepare(t *testing.T, p *Provider, init *mdl.DiscoveryInitiateRequestDto) *mdl.DiscoveryRunRequestDto {
	t.Helper()
	initial, err := p.Initiate(t.Context(), init)
	require.NoError(t, err)
	req := runRequest(init, initial.Checkpoint)
	page, err := p.Results(t.Context(), drain(req))
	require.NoError(t, err)
	require.True(t, page.More)
	require.Empty(t, page.Items)
	require.Zero(t, page.HighestSequence)
	req.Checkpoint = page.Checkpoint
	return req
}

func cfgAttribute(yaml string) mdl.RequestAttribute {
	attr := mdl.NewRequestAttributeV3(configUUID, configName, mdl.ATTRIBUTECONTENTTYPE_CODEBLOCK, mdl.ATTRIBUTEVERSION_V3)
	content := mdl.NewCodeBlockAttributeContentV3(
		*mdl.NewCodeBlockAttributeContentData(mdl.PROGRAMMINGLANGUAGEENUM_YAML, base64.StdEncoding.EncodeToString([]byte(yaml))),
		mdl.ATTRIBUTECONTENTTYPE_CODEBLOCK,
	)
	attr.Content = []mdl.BaseAttributeContentDtoV3{mdl.CodeBlockAttributeContentV3AsBaseAttributeContentDtoV3(content)}
	return mdl.RequestAttributeV3AsRequestAttribute(attr)
}

func TestWireCheckpointAndPublicationRecovery(t *testing.T) {
	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			f := &repoFixture{documents: make(map[string][]byte), dropAck: true}
			scans := 0
			scan := func(_ context.Context, cfg model.Scan, w Window) (ScanResult, error) {
				scans++
				require.Equal(t, version, cfg.CBOM.Version)
				require.Equal(t, epoch.Add(-time.Hour), *w.Since)
				require.Equal(t, epoch, w.Until)
				return ScanResult{Document: document(version, "synthetic"), Outcome: OutcomeComplete}, nil
			}
			first := testProvider(t, f, scan)
			second := testProvider(t, f, scan)
			first.cfg.SourceIdentity = func(context.Context, model.Scan) (string, error) { return "source", nil }
			second.cfg.SourceIdentity = first.cfg.SourceIdentity
			second.now = func() time.Time { return epoch.Add(10 * time.Hour) }
			h1, err := first.Handler()
			require.NoError(t, err)
			h2, err := second.Handler()
			require.NoError(t, err)
			require.Contains(t, request(t, h1, "/v2/info", nil).Body.String(), "discoveryIncremental")
			require.Contains(t, request(t, h1, "/v2/attributes", nil).Body.String(), configName)
			require.Contains(t, request(t, h2, "/v2/discoveryProvider/resources", nil).Body.String(), "certificates")
			require.Equal(t, "[]\n", request(t, h2, "/v2/discoveryProvider/certificates/attributes", nil).Body.String())
			require.Equal(t, http.StatusNotFound, request(t, h2, "/v2/discoveryProvider/keys/attributes", nil).Code)

			init := initiateRequest(runID)
			init.Attributes = []mdl.RequestAttribute{cfgAttribute("version: 0\ncbom:\n  version: \"" + version + "\"\n")}
			init.DiscoverSince = new(epoch.Add(-time.Hour))
			w := request(t, h1, apiPath+"initiate", init)
			initial := decodeResponse[mdl.DiscoveryInitiateResponseDto](t, w, http.StatusAccepted)
			require.Equal(t, checkpointed, *initial.DeliveryMode)
			require.Equal(t, w.Body.String(), request(t, h2, apiPath+"initiate", init).Body.String())
			require.Less(t, w.Body.Len(), 1024)

			req := runRequest(init, initial.Checkpoint)
			status := decodeResponse[mdl.DiscoveryStatusResponseDto](t, request(t, h1, apiPath+"status", req), http.StatusOK)
			require.Equal(t, mdl.DISCOVERYRUNSTATE_RUNNING, status.State)
			require.Empty(t, status.Meta)
			w = request(t, h1, apiPath+"results", drain(req))
			require.Contains(t, w.Body.String(), `"items":[]`)
			require.Contains(t, w.Body.String(), `"highestSequence":0`)
			pending := decodeResponse[mdl.DiscoveryResultsResponseDto](t, w, http.StatusOK)
			require.Zero(t, pending.HighestSequence)
			require.True(t, pending.More)
			require.Zero(t, scans)
			req.Checkpoint = pending.Checkpoint

			stopped := decodeResponse[mdl.DiscoveryStopResponseDto](t, request(t, h2, apiPath+"stop", req), http.StatusOK)
			require.Empty(t, stopped.Checkpoint)
			resumed := decodeResponse[mdl.DiscoveryInitiateResponseDto](t, request(t, h1, apiPath+"resume", req), http.StatusAccepted)
			require.Empty(t, resumed.Checkpoint)
			require.Equal(t, checkpointed, *resumed.DeliveryMode)
			cancelReq := runRequest(initiateRequest(otherRun), nil)
			other, err := first.Initiate(t.Context(), initiateRequest(otherRun))
			require.NoError(t, err)
			cancelReq.Checkpoint = other.Checkpoint
			require.Equal(t, http.StatusNoContent, request(t, h2, apiPath+"cancel", cancelReq).Code)

			require.Equal(t, http.StatusServiceUnavailable, request(t, h1, apiPath+"results", drain(req)).Code)
			f.getStatus = 0
			second.cfg.SourceIdentity = func(context.Context, model.Scan) (string, error) {
				t.Fatal("repo recovery should not need access to the original source")
				return "", errors.New("source no longer available")
			}
			require.Equal(t, http.StatusUnprocessableEntity, request(t, h2, apiPath+"stop", req).Code)
			w = request(t, h2, apiPath+"results", drain(req))
			require.Contains(t, w.Body.String(), `"items":[]`)
			require.Contains(t, w.Body.String(), `"highestSequence":0`)
			res := decodeResponse[mdl.DiscoveryResultsResponseDto](t, w, http.StatusOK)
			require.Zero(t, res.HighestSequence)
			require.False(t, res.More)
			require.Equal(t, 1, scans)
			require.Equal(t, 1, f.posts)
			require.Equal(t, w.Body.String(), request(t, h1, apiPath+"results", drain(req)).Body.String())
			req.Checkpoint = res.Checkpoint
			status = decodeResponse[mdl.DiscoveryStatusResponseDto](t, request(t, h1, apiPath+"status", req), http.StatusOK)
			require.Equal(t, mdl.DISCOVERYRUNSTATE_COMPLETED, status.State)
			require.Zero(t, status.HighestSequence)
			meta := status.Meta[0].MetadataAttributeV3
			require.True(t, meta.Properties.Visible)
			require.Equal(t, linkUUID, meta.Uuid)
			link, err := url.Parse(meta.Content[0].StringAttributeContentV3.Data)
			require.NoError(t, err)
			require.Equal(t, "version=1", link.RawQuery)
			require.Contains(t, link.Path, "/lens-prefix/api/v1/bom/urn:uuid:")
			f.documents[link.Path+"?version=2"] = document(version, "later")
			resp, err := second.repo.client.Get(link.String())
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()
			saved, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.Contains(t, string(saved), "synthetic")
			require.Contains(t, string(saved), `"specVersion":"`+version+`"`)
		})
	}
}

func TestWireInterruptionRequiresKnownRepositoryState(t *testing.T) {
	for _, action := range []struct {
		name    string
		success int
	}{
		{"stop", http.StatusOK},
		{"cancel", http.StatusNoContent},
	} {
		t.Run(action.name, func(t *testing.T) {
			f := &repoFixture{documents: make(map[string][]byte), dropAck: true}
			p := testProvider(t, f, func(context.Context, model.Scan, Window) (ScanResult, error) {
				return ScanResult{Document: document("1.7", "synthetic"), Outcome: OutcomeComplete}, nil
			})
			h, err := p.Handler()
			require.NoError(t, err)
			init := initiateRequest(runID)
			initial, err := p.Initiate(t.Context(), init)
			require.NoError(t, err)
			req := runRequest(init, initial.Checkpoint)
			interrupt := func(status int) *httptest.ResponseRecorder {
				t.Helper()
				w := request(t, h, apiPath+action.name, req)
				require.Equal(t, status, w.Code, w.Body.String())
				return w
			}

			// An initial checkpoint cannot have published a revision.
			f.getStatus = http.StatusServiceUnavailable
			interrupt(action.success)
			pending := decodeResponse[mdl.DiscoveryResultsResponseDto](t, request(t, h, apiPath+"results", drain(req)), http.StatusOK)
			req.Checkpoint = pending.Checkpoint
			f.getStatus = 0
			interrupt(action.success)

			// The repository commits the revision and then loses the acknowledgment.
			require.Equal(t, http.StatusServiceUnavailable, request(t, h, apiPath+"results", drain(req)).Code)
			require.Equal(t, 1, f.posts)
			interrupt(http.StatusServiceUnavailable)
			f.getStatus = http.StatusForbidden
			interrupt(http.StatusServiceUnavailable)
			f.getStatus = 0
			w := interrupt(http.StatusUnprocessableEntity)
			require.Contains(t, w.Body.String(), discovery.ErrPastPointOfNoReturn.ErrorCode)

			for key := range f.documents {
				f.documents[key] = document("1.7", "unauthenticated revision")
			}
			w = interrupt(http.StatusUnprocessableEntity)
			require.Contains(t, w.Body.String(), revisionConflictMessage)
			require.NotContains(t, w.Body.String(), discovery.ErrPastPointOfNoReturn.ErrorCode)
		})
	}
}

func TestDiscoveryRejectsNonReplayableRequests(t *testing.T) {
	f := &repoFixture{documents: make(map[string][]byte)}
	p := testProvider(t, f, func(context.Context, model.Scan, Window) (ScanResult, error) {
		t.Fatal("invalid request reached the scanner")
		return ScanResult{}, nil
	})
	value := "replica-one"
	p.cfg.SourceIdentity = func(context.Context, model.Scan) (string, error) { return value, nil }
	init := initiateRequest(runID)
	for name, modify := range map[string]func(*mdl.DiscoveryInitiateRequestDto){
		"unsupported mode": func(req *mdl.DiscoveryInitiateRequestDto) { req.DeliveryModes = []string{"buffered"} },
		"wrong resource":   func(req *mdl.DiscoveryInitiateRequestDto) { req.Resources = []mdl.Resource{mdl.RESOURCE_KEYS} },
		"invalid YAML": func(req *mdl.DiscoveryInitiateRequestDto) {
			req.Attributes = []mdl.RequestAttribute{cfgAttribute("version: [secret!")}
		},
		"unexpected resource attribute": func(req *mdl.DiscoveryInitiateRequestDto) {
			req.ResourceAttributes = map[string][]mdl.RequestAttribute{"certificates": {cfgAttribute("version: 0")}}
		},
		"future bound": func(req *mdl.DiscoveryInitiateRequestDto) { req.DiscoverSince = new(epoch.Add(time.Hour)) },
	} {
		t.Run(name, func(t *testing.T) {
			req := *init
			modify(&req)
			_, err := p.Initiate(t.Context(), &req)
			require.Error(t, err)
			require.NotContains(t, err.Error(), "secret")
		})
	}
	req := prepare(t, p, init)
	stale := drain(req)
	stale.AfterSequence = new(int64(1))
	_, err := p.Results(t.Context(), stale)
	require.ErrorContains(t, err, "not tracked")
	stale = drain(req)
	stale.DeliveryModes = nil
	_, err = p.Results(t.Context(), stale)
	require.ErrorContains(t, err, "does not offer checkpointed")
	value = "replica-two"
	_, err = p.Results(t.Context(), drain(req))
	require.ErrorContains(t, err, "source identity changed")
	value = "replica-one"
	stale = drain(req)
	stale.Attributes = []mdl.RequestAttribute{cfgAttribute("version: 0\ncbom: {version: \"1.6\"}\n")}
	_, err = p.Results(t.Context(), stale)
	require.ErrorContains(t, err, "source configuration changed")
	stale = drain(req)
	stale.RunId = otherRun
	_, err = p.Results(t.Context(), stale)
	require.ErrorContains(t, err, "invalid discovery checkpoint")
	content := req.Checkpoint[0].MetadataAttributeV3.Content[0].StringAttributeContentV3
	content.Data += "x"
	_, err = p.Results(t.Context(), drain(req))
	require.ErrorContains(t, err, "invalid discovery checkpoint")
}

func TestDiscoveryOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name     string
		result   ScanResult
		scanErr  error
		since    bool
		rejected bool
		want     Outcome
	}{
		{name: "empty full scan", result: ScanResult{document("1.7", ""), OutcomeEmpty}, want: OutcomeEmpty},
		{name: "no incremental changes", result: ScanResult{Outcome: OutcomeNoChanges}, since: true, want: OutcomeNoChanges},
		{name: "full partial coverage", result: ScanResult{document("1.7", ""), OutcomePartial}, want: OutcomePartial},
		{name: "incomplete incremental", result: ScanResult{document("1.7", ""), OutcomePartial}, since: true, want: incompleteWindow},
		{name: "scan error", scanErr: errors.New("private source detail"), want: scanFailed},
		{name: "repository rejected upload", result: ScanResult{document("1.7", ""), OutcomeComplete}, rejected: true, want: uploadFailed},
		{name: "invalid CBOM", result: ScanResult{[]byte("invalid"), OutcomeComplete}, want: scanFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &repoFixture{documents: make(map[string][]byte)}
			if tc.rejected {
				f.postStatus = http.StatusBadRequest
			}
			p := testProvider(t, f, func(context.Context, model.Scan, Window) (ScanResult, error) {
				return tc.result, tc.scanErr
			})
			init := initiateRequest(runID)
			if tc.since {
				init.DiscoverSince = new(epoch.Add(-time.Hour))
			}
			req := prepare(t, p, init)
			res, err := p.Results(t.Context(), drain(req))
			require.NoError(t, err)
			require.False(t, res.More)
			req.Checkpoint = res.Checkpoint
			status, err := p.Status(t.Context(), req)
			require.NoError(t, err)
			require.EqualValues(t, tc.want, status.Progress.GetPhase())
			if tc.want.published() {
				require.Len(t, status.Meta, 1)
			} else {
				require.Zero(t, f.posts)
				require.Empty(t, status.Meta)
			}
			if tc.want.failed() {
				require.Equal(t, mdl.DISCOVERYRUNSTATE_FAILED, status.State)
			}
		})
	}
}

func TestConflictingConcurrentPublication(t *testing.T) {
	f := &repoFixture{documents: make(map[string][]byte)}
	var scans atomic.Int32
	start := make(chan struct{})
	scan := func(ctx context.Context, _ model.Scan, _ Window) (ScanResult, error) {
		n := scans.Add(1)
		if n == 2 {
			close(start)
		}
		select {
		case <-start:
			return ScanResult{document("1.7", fmt.Sprint(n)), OutcomeComplete}, nil
		case <-ctx.Done():
			return ScanResult{}, ctx.Err()
		}
	}
	first := testProvider(t, f, scan)
	second := testProvider(t, f, scan)
	req := prepare(t, first, initiateRequest(runID))
	result := make(chan error, 2)
	for _, p := range []*Provider{first, second} {
		go func() {
			_, err := p.Results(t.Context(), drain(req))
			result <- err
		}()
	}
	a, b := <-result, <-result
	if a == nil {
		a, b = b, a
	}
	require.ErrorContains(t, a, "revision conflicts")
	require.NoError(t, b)
	require.Equal(t, 1, f.posts)
}

func TestResultsBoundCancelsScanner(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &repoFixture{documents: make(map[string][]byte)}
		p := testProvider(t, f, func(ctx context.Context, _ model.Scan, _ Window) (ScanResult, error) {
			<-ctx.Done()
			return ScanResult{}, ctx.Err()
		})
		req := prepare(t, p, initiateRequest(runID))
		start := time.Now()
		res, err := p.Results(t.Context(), drain(req))
		require.NoError(t, err)
		require.Equal(t, resultsTimeout-publicationReserve, time.Since(start))
		require.False(t, res.More)
		require.Zero(t, f.posts)
		req.Checkpoint = res.Checkpoint
		status, err := p.Status(t.Context(), req)
		require.NoError(t, err)
		require.Equal(t, mdl.DISCOVERYRUNSTATE_FAILED, status.State)
		require.Empty(t, status.Meta)
	})
}

func TestCallerDeadlineLeavesResultsReplayable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &repoFixture{documents: make(map[string][]byte)}
		p := testProvider(t, f, func(ctx context.Context, _ model.Scan, _ Window) (ScanResult, error) {
			<-ctx.Done()
			return ScanResult{}, ctx.Err()
		})
		req := prepare(t, p, initiateRequest(runID))
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		res, err := p.Results(ctx, drain(req))
		require.ErrorIs(t, err, discovery.ErrBusy)
		require.Nil(t, res)
		require.Zero(t, f.posts)
		status, err := p.Status(t.Context(), req)
		require.NoError(t, err)
		require.Equal(t, mdl.DISCOVERYRUNSTATE_RUNNING, status.State)
	})
}

func TestResultsSourceCancellationAndChange(t *testing.T) {
	for _, fault := range []struct {
		name      string
		check     int
		interrupt bool
	}{
		{name: "request canceled during source preparation", check: 1, interrupt: true},
		{name: "request canceled during post-scan source check", check: 2, interrupt: true},
		{name: "source changed during scan", check: 2},
	} {
		t.Run(fault.name, func(t *testing.T) {
			f := &repoFixture{documents: make(map[string][]byte)}
			p := testProvider(t, f, func(context.Context, model.Scan, Window) (ScanResult, error) {
				return ScanResult{Document: document("1.7", ""), Outcome: OutcomeComplete}, nil
			})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			checks := -1 // Initiate captures the original source identity.
			p.cfg.SourceIdentity = func(context.Context, model.Scan) (string, error) {
				checks++
				if checks == fault.check {
					if fault.interrupt {
						cancel()
						return "", errors.New("source preparation was interrupted")
					}
					return "different", nil
				}
				return "same", nil
			}
			req := prepare(t, p, initiateRequest(runID))
			res, err := p.Results(ctx, drain(req))
			require.Nil(t, res)
			if fault.interrupt {
				require.ErrorIs(t, err, discovery.ErrBusy)
				res, err = p.Results(t.Context(), drain(req))
				require.NoError(t, err)
				require.False(t, res.More)
				require.Equal(t, 1, f.posts)
			} else {
				require.ErrorContains(t, err, "source identity changed")
				require.Zero(t, f.posts)
			}
		})
	}
}

func TestReplicaLoggingOptionsDoNotChangeScope(t *testing.T) {
	f := &repoFixture{documents: make(map[string][]byte)}
	logging := model.ServiceFields{Verbose: true, Log: "discard"}
	scan := func(_ context.Context, cfg model.Scan, _ Window) (ScanResult, error) {
		require.Equal(t, logging, cfg.Service)
		return ScanResult{Document: document("1.7", ""), Outcome: OutcomeComplete}, nil
	}
	first := testProvider(t, f, scan)
	second := testProvider(t, f, scan)
	second.cfg.DefaultScan.Service = logging
	req := prepare(t, first, initiateRequest(runID))
	page, err := second.Results(t.Context(), drain(req))
	require.NoError(t, err)
	require.False(t, page.More)
	require.Equal(t, 1, f.posts)
}

func TestCompatibilityAttributesAndResume(t *testing.T) {
	f := &repoFixture{documents: make(map[string][]byte)}
	p := testProvider(t, f, func(_ context.Context, cfg model.Scan, _ Window) (ScanResult, error) {
		require.Equal(t, "1.6", cfg.CBOM.Version)
		return ScanResult{Document: document("1.6", "legacy"), Outcome: OutcomeComplete}, nil
	})
	p.cfg.Incremental = nil
	h, err := p.Handler()
	require.NoError(t, err)
	require.NotContains(t, request(t, h, "/v2/info", nil).Body.String(), "discoveryIncremental")
	require.Contains(t, request(t, h, "/v2/discoveryProvider/attributes", nil).Body.String(), configName)

	init := initiateRequest(runID)
	init.Attributes = []mdl.RequestAttribute{cfgAttribute("version: 0\ncbom: {version: \"1.6\"}\n")}
	init.DiscoverSince = new(epoch.Add(-time.Hour))
	require.Equal(t, http.StatusUnprocessableEntity, request(t, h, apiPath+"initiate", init).Code)
	init.DiscoverSince = nil
	resp := decodeResponse[mdl.DiscoveryInitiateResponseDto](t, request(t, h, apiPath+"initiate", init), http.StatusAccepted)
	require.NotEmpty(t, resp.Checkpoint)
	missing := request(t, h, apiPath+"resume", runRequest(init, nil))
	require.Equal(t, http.StatusGone, missing.Code)

	req := prepare(t, p, init)
	work, ok := p.decode(req.Checkpoint)
	require.True(t, ok)
	f.documents[p.repo.revision(work.serial()).RequestURI()] = document("1.6", "unrelated")
	_, err = p.Results(t.Context(), drain(req))
	require.ErrorContains(t, err, "repository revision conflicts")
	require.Zero(t, f.posts)
}

func TestUnsafeRepositoryURLAndMissingKey(t *testing.T) {
	for _, raw := range []string{"https://user:pass@repository.example", "https://repository.example?key=secret", "file:///local"} {
		url, err := url.Parse(raw)
		require.NoError(t, err)
		_, err = newRepository(url)
		require.ErrorContains(t, err, "repository base URL")
		require.NotContains(t, err.Error(), raw)
	}
	_, err := New(Config{CheckpointKey: []byte("short")})
	require.ErrorContains(t, err, "at least 32 bytes")
}
