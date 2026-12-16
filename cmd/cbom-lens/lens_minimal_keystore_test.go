//go:build sensor_minimal

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/stretchr/testify/require"
)

func TestMinimalJavaKeystoreCoverage(t *testing.T) {
	fixtures := filepath.Join("..", "..", "testing", "jks", "testdata")
	jks, err := os.ReadFile(filepath.Join(fixtures, "trust.jks"))
	require.NoError(t, err)
	jceks, err := os.ReadFile(filepath.Join(fixtures, "trust.jceks"))
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(jceks), 12)
	// Java generated this store with the same trusted certificate and a public all-zero AES-128 placeholder.
	secretEntry, err := os.ReadFile(filepath.Join(fixtures, "public-placeholder.jceks"))
	require.NoError(t, err)
	fixtureDigest := sha256.Sum256(secretEntry)
	require.Equal(t, "6843b8176639b113f4a2235be0f6013e635c23885dcfe0faf4412710356a3f45", hex.EncodeToString(fixtureDigest[:]))

	unicodeAlias, err := os.ReadFile(filepath.Join(fixtures, "unicode-alias.jceks"))
	require.NoError(t, err)

	const truncated = "truncated.jceks"
	cases := []struct {
		name      string
		files     map[string][]byte
		certFile  string
		certAlias string
		outcome   stats.CoverageOutcome
		inspected uint64
		failed    uint64
		findings  *uint64
	}{
		{"jks", map[string][]byte{"trust.jks": jks}, "trust.jks", "corpus", stats.OutcomeComplete, 1, 0, new(uint64(1))},
		{"jceks", map[string][]byte{"trust.jceks": jceks}, "trust.jceks", "corpus", stats.OutcomeComplete, 1, 0, new(uint64(1))},
		{"modified UTF-8 alias", map[string][]byte{"unicode-alias.jceks": unicodeAlias}, "unicode-alias.jceks", "cert-é-😀-\x00-end", stats.OutcomeComplete, 1, 0, new(uint64(1))},
		{"truncated", map[string][]byte{truncated: jceks[:12]}, "", "", stats.OutcomeFailed, 0, 1, nil},
		{"mixed", map[string][]byte{"trust.jceks": jceks, truncated: jceks[:12]}, "trust.jceks", "corpus", stats.OutcomePartial, 1, 1, nil},
		{"secret entry", map[string][]byte{"public-placeholder.jceks": secretEntry}, "", "", stats.OutcomeFailed, 0, 1, nil},
	}
	for _, version := range []string{"1.6", "1.7"} {
		for _, tc := range cases {
			t.Run(version+"/"+tc.name, func(t *testing.T) {
				dir := t.TempDir()
				root := filepath.Join(dir, "stores")
				require.NoError(t, os.Mkdir(root, 0o700))
				for name, data := range tc.files {
					require.NoError(t, os.WriteFile(filepath.Join(root, name), data, 0o600))
				}
				config := writeSensorFixtureConfig(t, dir, "  mode: manual\n", "filesystem: {enabled: true, paths: [stores], detectors: [x509]}\ncbom: {version: '"+version+"'}\n")
				output, err := executeSensor(t, "run", "--config", config)
				require.NoError(t, err)
				require.NotContains(t, string(output), "public-zero-test-key")
				var doc cdx.BOM
				require.NoError(t, json.Unmarshal(output, &doc))
				require.Equal(t, version, doc.SpecVersion.String())
				assertMinimalKeystoreCertificate(t, doc, root, tc.certFile, tc.certAlias)

				source := minimalKeystoreCoverage(t, doc)
				require.Equal(t, tc.outcome, source.Outcome)
				var reasons []stats.CoverageReason
				if tc.failed > 0 {
					reasons = []stats.CoverageReason{stats.ReasonReadError}
				}
				require.Equal(t, reasons, source.Reasons)
				require.Equal(t, stats.CoverageCounts{
					Considered: new(uint64(len(tc.files))), Inspected: &tc.inspected, Excluded: new(uint64(0)), Failed: &tc.failed,
				}, source.Counts)
				require.Contains(t, source.Analyses, stats.AnalysisEvidence{
					Name: stats.AnalysisX509, Requested: stats.StateYes, Enabled: stats.StateYes, Executed: stats.StateYes, Findings: tc.findings,
				})
			})
		}
	}
}

func assertMinimalKeystoreCertificate(t *testing.T, doc cdx.BOM, root, certFile, certAlias string) {
	t.Helper()
	var certificates []cdx.Component
	if doc.Components != nil {
		for _, component := range *doc.Components {
			if cp := component.CryptoProperties; cp != nil && cp.CertificateProperties != nil {
				certificates = append(certificates, component)
			}
		}
	}
	if certFile == "" {
		require.Empty(t, certificates)
		return
	}
	require.Len(t, certificates, 1)
	cert := certificates[0]
	require.NotNil(t, cert.Hashes)
	require.Contains(t, *cert.Hashes, cdx.Hash{Algorithm: cdx.HashAlgoSHA256, Value: "692b5634a2da898028ae0062bfe4c31c0d20b1171e73a15c40820e4afd16dd81"})
	require.NotNil(t, cert.Evidence)
	require.NotNil(t, cert.Evidence.Occurrences)
	occurrences := *cert.Evidence.Occurrences
	require.Len(t, occurrences, 1)
	path := filepath.ToSlash(filepath.Join(root, certFile))
	location := url.URL{Scheme: "filesystem", Path: "/" + strings.TrimPrefix(path, "/")}
	require.Equal(t, location.String(), occurrences[0].Location)
	var context model.ObservationContext
	require.NoError(t, json.Unmarshal([]byte(occurrences[0].AdditionalContext), &context))
	require.Equal(t, strings.TrimPrefix(filepath.Ext(certFile), "."), context.Detector)
	require.Equal(t, model.OriginKeystore, context.Origin.Kind)
	require.Equal(t, certAlias, context.Origin.Member)
}

func minimalKeystoreCoverage(t *testing.T, doc cdx.BOM) stats.CoverageRecord {
	t.Helper()
	require.NotNil(t, doc.Metadata)
	require.NotNil(t, doc.Metadata.Properties)
	for _, property := range *doc.Metadata.Properties {
		if property.Name == "cbom-lens:scan:coverage:v1" {
			var report stats.CoverageReport
			require.NoError(t, json.Unmarshal([]byte(property.Value), &report))
			require.Len(t, report.Sources, 1)
			return report.Sources[0]
		}
	}
	t.Fatal("CBOM has no scan coverage property")
	return stats.CoverageRecord{}
}
