//go:build !sensor_minimal

package main

import (
	"bytes"
	"crypto/sha1" //nolint:staticcheck // Java keystore format requires this digest.
	"encoding/binary"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops/cdxtest"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	keystore "github.com/pavlo-v-chernykh/keystore-go/v4"
	"github.com/stretchr/testify/require"
)

func TestLensFilesystemKeystoreFailureCoverage(t *testing.T) {
	valid, err := os.ReadFile(filepath.Join("..", "..", "testing", "jks", "testdata", "trust.jks"))
	require.NoError(t, err)
	malformed, err := os.ReadFile(filepath.Join("..", "..", "testing", "jks", "testdata", "trust.jceks"))
	require.NoError(t, err)
	const marker = "synthetic-store-bytes"
	malformed = append(malformed[:12:12], marker...)

	failed, mixed := t.TempDir(), t.TempDir()
	for _, root := range []string{failed, mixed} {
		require.NoError(t, os.WriteFile(filepath.Join(root, "broken.jceks"), malformed, 0o600))
	}
	require.NoError(t, os.WriteFile(filepath.Join(mixed, "trust.jks"), valid, 0o600))

	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			lens, err := NewLens(t.Context(), stats.New(t.Name()), model.Scan{
				Filesystem: model.Filesystem{
					Enabled: true, Paths: []string{failed, mixed},
					Detectors: &model.DetectorSelection{model.DetectorX509},
				},
				CBOM: model.CBOM{Version: version},
			})
			require.NoError(t, err)
			doc := doCoverageScan(t, t.Context(), lens)
			require.Equal(t, version, doc.SpecVersion.String())
			certificates := detectorCertificates(doc)
			require.Len(t, certificates, 1)
			require.NotNil(t, certificates[0].Evidence)
			require.NotNil(t, certificates[0].Evidence.Occurrences)
			require.Len(t, *certificates[0].Evidence.Occurrences, 1)
			path := filepath.ToSlash(filepath.Join(mixed, "trust.jks"))
			location := url.URL{Scheme: "filesystem", Path: "/" + strings.TrimPrefix(path, "/")}
			require.Equal(t, location.String(), (*certificates[0].Evidence.Occurrences)[0].Location)

			report, property := sourceCoverageProperty(t, doc)
			require.Len(t, report.Sources, 2)
			require.NotContains(t, property, marker)
			require.NotContains(t, property, "broken.jceks")
			for _, source := range report.Sources {
				require.Equal(t, []stats.CoverageReason{stats.ReasonReadError}, source.Reasons)
				require.Equal(t, stats.AnalysisEvidence{
					Name: stats.AnalysisX509, Requested: stats.StateYes, Enabled: stats.StateYes, Executed: stats.StateYes,
				}, source.Analyses[0])
			}
			zero, one, two := new(uint64(0)), new(uint64(1)), new(uint64(2))
			require.Equal(t, stats.OutcomeFailed, report.Sources[0].Outcome)
			require.Equal(t, stats.CoverageCounts{Considered: one, Inspected: zero, Excluded: zero, Failed: one}, report.Sources[0].Counts)
			require.Equal(t, stats.OutcomePartial, report.Sources[1].Outcome)
			require.Equal(t, stats.CoverageCounts{Considered: two, Inspected: one, Excluded: zero, Failed: one}, report.Sources[1].Counts)
		})
	}
}

func TestLensLegacyKeystoreFailureDespitePEMMatch(t *testing.T) {
	cert, err := cdxtest.GenSelfSignedCert()
	require.NoError(t, err)
	pem, err := cert.CertPEM()
	require.NoError(t, err)

	root := t.TempDir()
	data := append([]byte{0xce, 0xce, 0xce, 0xce, 0, 0, 0, 2, '\n'}, pem...)
	require.NoError(t, os.WriteFile(filepath.Join(root, "broken.jceks"), data, 0o600))
	lens, err := NewLens(t.Context(), stats.New(t.Name()), model.Scan{
		Filesystem: model.Filesystem{Enabled: true, Paths: []string{root}},
		CBOM:       model.CBOM{Version: "1.7"},
	})
	require.NoError(t, err)
	doc := doCoverageScan(t, t.Context(), lens)
	require.Len(t, detectorCertificates(doc), 1)
	report, _ := sourceCoverageProperty(t, doc)
	require.Len(t, report.Sources, 1)
	source := report.Sources[0]
	require.Equal(t, stats.SelectionLegacy, source.Selection)
	require.Equal(t, stats.OutcomePartial, source.Outcome)
	require.Equal(t, []stats.CoverageReason{stats.ReasonReadError}, source.Reasons)
	require.Equal(t, stats.CoverageCounts{
		Considered: new(uint64(1)), Inspected: new(uint64(1)), Excluded: new(uint64(0)), Failed: new(uint64(1)),
	}, source.Counts)
	require.Subset(t, source.Analyses, []stats.AnalysisEvidence{
		{Name: stats.AnalysisX509, Requested: stats.StateYes, Enabled: stats.StateYes, Executed: stats.StateYes},
		{Name: stats.AnalysisPEM, Requested: stats.StateYes, Enabled: stats.StateYes, Executed: stats.StateYes, Findings: new(uint64(1))},
	})
}

func TestLensMixedJavaKeystoreRetainsReadableCertificate(t *testing.T) {
	cert, err := cdxtest.GenSelfSignedCert()
	require.NoError(t, err)
	store := keystore.New()
	for alias, der := range map[string][]byte{"readable": cert.Der, "unreadable": []byte("not a public certificate")} {
		require.NoError(t, store.SetTrustedCertificateEntry(alias, keystore.TrustedCertificateEntry{
			Certificate: keystore.Certificate{Type: "X509", Content: der},
		}))
	}
	var data bytes.Buffer
	require.NoError(t, store.Store(&data, []byte("changeit")))
	jks := data.Bytes()
	jceks := bytes.Clone(jks)
	binary.BigEndian.PutUint32(jceks, 0xcececece)
	body := jceks[:len(jceks)-sha1.Size]
	const digestPrefix = "\x00c\x00h\x00a\x00n\x00g\x00e\x00i\x00tMighty Aphrodite"
	digest := sha1.Sum(append([]byte(digestPrefix), body...))
	copy(jceks[len(body):], digest[:])

	for format, content := range map[string][]byte{"jks": jks, "jceks": jceks} {
		root := t.TempDir()
		filename := filepath.Join(root, "mixed."+format)
		require.NoError(t, os.WriteFile(filename, content, 0o600))
		for selection, detectors := range map[string]*model.DetectorSelection{
			"legacy":   nil,
			"explicit": {model.DetectorX509},
		} {
			t.Run(format+"/"+selection, func(t *testing.T) {
				lens, err := NewLens(t.Context(), stats.New(t.Name()), model.Scan{
					Filesystem: model.Filesystem{Enabled: true, Paths: []string{root}, Detectors: detectors},
					CBOM:       model.CBOM{Version: "1.7"},
				})
				require.NoError(t, err)
				doc := doCoverageScan(t, t.Context(), lens)
				certificates := detectorCertificates(doc)
				require.Len(t, certificates, 1)
				require.NotNil(t, certificates[0].Evidence)
				require.NotNil(t, certificates[0].Evidence.Occurrences)
				occurrences := *certificates[0].Evidence.Occurrences
				require.Len(t, occurrences, 1)
				location := url.URL{Scheme: "filesystem", Path: "/" + strings.TrimPrefix(filepath.ToSlash(filename), "/")}
				require.Equal(t, location.String(), occurrences[0].Location)
				var context model.ObservationContext
				require.NoError(t, json.Unmarshal([]byte(occurrences[0].AdditionalContext), &context))
				require.Equal(t, format, context.Detector)
				require.Equal(t, model.OriginKeystore, context.Origin.Kind)
				require.Equal(t, "readable", context.Origin.Member)

				report, _ := sourceCoverageProperty(t, doc)
				require.Len(t, report.Sources, 1)
				source := report.Sources[0]
				require.Equal(t, stats.OutcomePartial, source.Outcome)
				require.Equal(t, []stats.CoverageReason{stats.ReasonReadError}, source.Reasons)
				require.Equal(t, stats.CoverageCounts{
					Considered: new(uint64(1)), Inspected: new(uint64(1)), Excluded: new(uint64(0)), Failed: new(uint64(1)),
				}, source.Counts)
				require.Contains(t, source.Analyses, stats.AnalysisEvidence{
					Name: stats.AnalysisX509, Requested: stats.StateYes, Enabled: stats.StateYes, Executed: stats.StateYes,
				})
			})
		}
	}
}
