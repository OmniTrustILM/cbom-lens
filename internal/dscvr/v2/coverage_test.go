//go:build !sensor_minimal

package dscvrv2

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	mdl "github.com/OmniTrustILM/go-sdk/connector/model/discovery/v2"
	"github.com/stretchr/testify/require"
)

func TestWireDiscoveryCoverage(t *testing.T) {
	const (
		completeRoot = `{"kind":"filesystem","scope":"filesystem_root","outcome":"complete","counts":{"considered":2,"inspected":2,"excluded":0,"failed":0}}`
		failedRoot   = `{"kind":"filesystem","scope":"filesystem_root","outcome":"failed","counts":{"considered":null,"inspected":0,"excluded":0,"failed":null},"reasons":["root_unreadable","unavailable"]}`
		nestedDenied = `{"kind":"filesystem","scope":"filesystem_root","outcome":"failed","counts":{"considered":null,"inspected":0,"excluded":0,"failed":null},"reasons":["permission_denied"]}`
		someFiles    = `{"kind":"filesystem","scope":"filesystem_root","outcome":"partial","counts":{"considered":3,"inspected":2,"excluded":0,"failed":1},"reasons":["read_error"]}`
		unknownTCP   = `{"kind":"network","scope":"network_target","outcome":"unknown","counts":{"failed":null}}`
		failedIKEv2  = `{"kind":"ikev2","scope":"network_target","outcome":"unknown","counts":{"considered":1,"inspected":0,"failed":1},"reasons":["timeout"]}`
		unknownIKEv2 = `{"kind":"ikev2","scope":"network_target","outcome":"unknown","counts":{"considered":1,"inspected":0,"failed":null}}`
		missingTLS   = `{"kind":"observation","scope":"observation_window","outcome":"failed","reasons":["unavailable","input_unreadable"]}`
		malformedTLS = `{"kind":"observation","scope":"observation_window","outcome":"failed","reasons":["read_error"]}`
		listeners    = `[{"name":"listener-one","endpoints":["tls://127.0.0.1:60522"]},{"name":"listener-two","endpoints":["tls://127.0.0.1:60523"]}]`
	)
	missingRoot, err := filepath.Abs("missing")
	require.NoError(t, err)
	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			for _, tc := range []struct {
				name       string
				sources    []string
				outcome    Outcome
				services   string
				failed     int64
				incomplete bool
			}{
				{"unknown TCP with two listeners", []string{unknownTCP, completeRoot}, OutcomePartial, listeners, 0, true},
				{"one unreadable root selected twice", []string{completeRoot, failedRoot, failedRoot}, OutcomePartial, "[]", 1, false},
				{"configured root with an unreadable child", []string{completeRoot, nestedDenied}, OutcomePartial, "[]", 0, true},
				{"two retained results with a failed entry", []string{someFiles}, OutcomePartial, "[]", 0, true},
				{"known failure and unknown TCP", []string{completeRoot, failedRoot, failedRoot, unknownTCP}, OutcomePartial, listeners, 1, true},
				{"known failed IKEv2 target", []string{completeRoot, failedIKEv2}, OutcomePartial, "[]", 1, false},
				{"unknown IKEv2 coverage", []string{completeRoot, unknownIKEv2}, OutcomePartial, "[]", 0, true},
				{"configured TLS record input unavailable", []string{completeRoot, missingTLS}, OutcomePartial, "[]", 1, false},
				{"readable TLS record input with malformed content", []string{completeRoot, malformedTLS}, OutcomePartial, "[]", 0, true},
				{"complete file-only", []string{completeRoot}, OutcomeComplete, "[]", 0, false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					report := fmt.Sprintf(`{"sources":[%s]}`, strings.Join(tc.sources, ","))
					document := fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":%q,"services":%s,"metadata":{"properties":[{"name":"cbom-lens:scan:coverage:v1","value":%q}]}}`, version, tc.services, report)
					f := &repoFixture{documents: make(map[string][]byte)}
					scans := 0
					p := testProvider(t, f, func(context.Context, model.Scan, Window) (ScanResult, error) {
						scans++
						return ScanResult{Document: []byte(document), Outcome: tc.outcome}, nil
					})
					p.cfg.DefaultScan.CBOM.Version = version
					p.cfg.DefaultScan.Filesystem = model.Filesystem{
						Enabled: true,
						Roots:   []model.FilesystemRoot{{Path: "valid"}, {Path: "missing"}, {Path: missingRoot}},
					}
					p.cfg.DefaultScan.TLSRecords = &model.TLSRecords{Path: "records"}
					p.cfg.DefaultScan.IKEv2 = &model.IKEv2{Targets: []string{"192.0.2.1", "192.0.2.1:500"}}
					req := prepare(t, p, initiateRequest(runID))
					h, err := p.Handler()
					require.NoError(t, err)
					page := request(t, h, apiPath+"results", drain(req))
					res := decodeResponse[mdl.DiscoveryResultsResponseDto](t, page, http.StatusOK)
					require.Contains(t, page.Body.String(), `"items":[]`)
					require.Zero(t, res.HighestSequence)
					require.False(t, res.More)
					replay := request(t, h, apiPath+"results", drain(req))
					require.Equal(t, page.Body.String(), replay.Body.String(), "replaying the authenticated revision recovers the same progress")
					require.Equal(t, 1, scans)
					require.Equal(t, 1, f.posts)

					req.Checkpoint = res.Checkpoint
					w := request(t, h, apiPath+"status", req)
					status := decodeResponse[mdl.DiscoveryStatusResponseDto](t, w, http.StatusOK)
					require.Equal(t, mdl.DISCOVERYRUNSTATE_COMPLETED, status.State)
					require.EqualValues(t, tc.outcome, status.Progress.GetPhase())
					require.Nil(t, status.Progress.TargetsProcessed)
					require.Nil(t, status.Progress.TargetsTotal)
					require.Equal(t, tc.failed, status.Progress.GetTargetsFailed())
					require.Equal(t, tc.failed > 0, status.Progress.TargetsFailed != nil)
					flag, reported := status.Progress.AdditionalProperties[coverageIncompleteProperty]
					require.Equal(t, tc.incomplete, reported)
					require.Equal(t, tc.incomplete, flag == true)
					require.Len(t, status.Meta, 1)
					content := status.Meta[0].MetadataAttributeV3.Content[0].StringAttributeContentV3
					link, err := url.Parse(content.Data)
					require.NoError(t, err)
					require.Equal(t, "version=1", link.RawQuery)
					require.Contains(t, link.Path, "/lens-prefix/api/v1/bom/urn:uuid:")
					saved := f.documents[link.RequestURI()]
					require.Contains(t, string(saved), fmt.Sprintf(`"specVersion":%q`, version))
					require.Contains(t, string(saved), `"services":`+tc.services)
					require.Contains(t, string(saved), fmt.Sprintf(`"value":%q`, report))
				})
			}
		})
	}
}

func TestPublishedCompletionPreservesExternalCoverageGap(t *testing.T) {
	const report = `{"sources":[{"kind":"filesystem","scope":"filesystem_root","outcome":"failed","reasons":["root_unreadable","unavailable"]}]}`
	const claim = `{"coverage":{"outcome":"unknown"}}`
	document := fmt.Sprintf(`{"metadata":{"properties":[{"name":"cbom-lens:scan:coverage:v1","value":%q},{"name":%q,"value":%q}]}}`,
		report, model.ExternalObservationCoverageProperty, claim)
	scan := model.Scan{Filesystem: model.Filesystem{Enabled: true, Paths: []string{"missing"}}}

	result := publishedCompletion(OutcomePartial, []byte(document), scan)

	require.Equal(t, completion{Outcome: OutcomePartial, TargetsFailed: 1, CoverageIncomplete: true}, result)
}

func TestPublishedCompletionCountsImplicitRoot(t *testing.T) {
	const coverage = `{"sources":[{"kind":"filesystem","scope":"filesystem_root","outcome":"failed","reasons":["root_unreadable","permission_denied"]}]}`
	document := fmt.Sprintf(`{"metadata":{"properties":[{"name":"cbom-lens:scan:coverage:v1","value":%q}]}}`, coverage)

	implicit := model.Scan{Filesystem: model.Filesystem{Enabled: true}}
	require.Equal(t, completion{Outcome: OutcomePartial, TargetsFailed: 1}, publishedCompletion(OutcomePartial, []byte(document), implicit))
	explicitEmpty := model.Scan{Filesystem: model.Filesystem{Enabled: true, Roots: []model.FilesystemRoot{}}}
	require.Equal(t, completion{Outcome: OutcomePartial, CoverageIncomplete: true}, publishedCompletion(OutcomePartial, []byte(document), explicitEmpty))
}
