//go:build !sensor_minimal

package main

import (
	"bytes"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/OmniTrustILM/cbom-lens/internal/tlsrecords"
	"github.com/stretchr/testify/require"
)

const observationExamples = "../../docs/examples/observations"

func TestImportObservationsStandalone(t *testing.T) {
	filesystem := filepath.Join(observationExamples, "filesystem.json")
	tls := filepath.Join(observationExamples, "tls.json")
	files := []string{"--input", filesystem, "--input", tls}

	output, err := runImportObservations(files, "--validate-only")
	require.NoError(t, err)
	require.Empty(t, output)

	tlsInput, err := os.ReadFile("../../internal/tlsrecords/testdata/paired.jsonl")
	require.NoError(t, err)
	nativeTLS, report := tlsrecords.Import(bytes.NewReader(tlsInput))
	require.Empty(t, report.Issues)

	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			flags := []string{"--output-version", version}
			if version == "1.7" {
				flags = nil // The default is also checked here.
			}
			raw, err := runImportObservations(files, flags...)
			require.NoError(t, err)
			document := decodeObservationBOM(t, raw)
			require.Equal(t, version, document.SpecVersion.String())
			require.Equal(t, "CycloneDX", document.BOMFormat)

			assertImportedFilesystemObservation(t, version, document)

			assertImportedTLSObservation(t, document, nativeTLS)
			require.Contains(t, string(raw), "alias-edge-server")

			replayedRaw, err := runImportObservations(files, append(flags, files...)...)
			require.NoError(t, err)
			replay := decodeObservationBOM(t, replayedRaw)
			require.Equal(t, document.Components, replay.Components)
			require.Equal(t, document.Dependencies, replay.Dependencies)
			require.Equal(t, document.Services, replay.Services)
			require.Equal(t, document.Metadata.Properties, replay.Metadata.Properties)
		})
	}
}

func TestImportObservationsScopesIDsAndKeepsConflictingEvidence(t *testing.T) {
	example := filepath.Join(observationExamples, "filesystem.json")
	raw, err := os.ReadFile(example)
	require.NoError(t, err)

	conflict := writeObservationInput(t, strings.Replace(string(raw), `"location": "shared.pem"`, `"location": "other.pem"`, 1))
	otherOrigin := writeObservationInput(t, strings.Replace(string(raw), `"scope": "filesystem-fixture"`, `"scope": "second-fixture"`, 1))
	output, err := runImportObservations([]string{"--input", example, "--input", conflict, "--input", otherOrigin})
	require.NoError(t, err)
	document := decodeObservationBOM(t, output)
	require.NotNil(t, document.Components)

	var refs []string
	var locations []string
	for _, component := range *document.Components {
		if component.Name != "shared.fixture.test" {
			continue
		}
		refs = append(refs, component.BOMRef)
		require.NotNil(t, component.Evidence)
		require.NotNil(t, component.Evidence.Occurrences)
		for _, occurrence := range *component.Evidence.Occurrences {
			locations = append(locations, occurrence.Location)
		}
	}
	require.Len(t, refs, 2)
	require.NotEqual(t, refs[0], refs[1])
	require.ElementsMatch(t, []string{"shared.pem", "shared.pem", "other.pem"}, locations)
}

func TestImportObservationsRejectsInvalidInputWithoutEchoingIt(t *testing.T) {
	const canary = "CANARY-private-value"
	const base = `"collector":{"id":"fixture","version":"1"},"source":{"kind":"file","scope":"fixture"}`
	cases := map[string]string{
		"unknown version": `{"version":64,"collector":{"id":"` + canary + `","version":"1"},"source":{"kind":"file","scope":"fixture"}}`,
		"malformed":       `{"version":1,"` + canary,
		"unknown field":   `{"version":1,` + base + `,"` + canary + `":true}`,
		"missing field":   `{"version":1,"collector":{"id":"` + canary + `"},"source":{"kind":"file","scope":"fixture"}}`,
		"dangling reference": `{"version":1,` + base + `,"observations":[{"id":"item","assetId":"` + canary +
			`","method":"file-parse","role":"stored-artifact"}]}`,
		"unsafe locator": `{"version":1,` + base + `,"assets":[{"id":"a","type":"certificate","name":"leaf"}],` +
			`"observations":[{"id":"item","assetId":"a","method":"file-parse","role":"stored-artifact",` +
			`"location":"https://user:` + canary + `@appliance.example/file"}]}`,
	}
	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), canary+".json")
			require.NoError(t, os.WriteFile(path, []byte(payload), 0600))
			output, err := runImportObservations([]string{"--input", path}, "--validate-only")
			require.Error(t, err)
			require.NotContains(t, err.Error(), canary)
			require.Empty(t, output)
		})
	}
}

func TestImportObservationsRejectsUnsupportedArguments(t *testing.T) {
	example := filepath.Join(observationExamples, "filesystem.json")
	many := make([]string, 0, 2*(maxObservationInputs+1))
	for range maxObservationInputs + 1 {
		many = append(many, "--input", example)
	}
	for name, args := range map[string][]string{
		"missing files":       nil,
		"too many files":      many,
		"stdin":               {"--input", "-"},
		"URL":                 {"--input", "https://example.test/CANARY"},
		"share":               {"--input", "//example.test/CANARY"},
		"missing path":        {"--input", filepath.Join(t.TempDir(), "CANARY")},
		"directory":           {"--input", t.TempDir()},
		"output version":      {"--input", example, "--output-version", "CANARY"},
		"positional argument": {"CANARY"},
		"unknown flag":        {"--CANARY"},
	} {
		t.Run(name, func(t *testing.T) {
			output, err := runImportObservations(args)
			require.Error(t, err)
			require.NotContains(t, err.Error(), "CANARY")
			require.Empty(t, output)
		})
	}
}

func assertImportedFilesystemObservation(t *testing.T, version string, imported cdx.BOM) {
	t.Helper()
	root, err := filepath.Abs("../../testing/quality_corpus/testdata/filesystem")
	require.NoError(t, err)
	config := model.Scan{
		Filesystem: model.Filesystem{
			Enabled: true, Paths: []string{root}, Detectors: &model.DetectorSelection{model.DetectorPEM},
		},
		CBOM: model.CBOM{Version: version},
	}
	lens, err := NewLens(t.Context(), stats.New(t.Name()), config)
	require.NoError(t, err)
	var output bytes.Buffer
	require.NoError(t, lens.Do(t.Context(), &output))
	native := decodeObservationBOM(t, output.Bytes())

	nativeCert := observationComponent(t, native, "shared.fixture.test")
	importedCert := observationComponent(t, imported, "shared.fixture.test")
	require.NotEqual(t, nativeCert.BOMRef, importedCert.BOMRef)
	require.NotNil(t, nativeCert.Hashes)
	require.NotNil(t, importedCert.Hashes)
	require.Len(t, *importedCert.Hashes, 1)
	hash := (*importedCert.Hashes)[0]
	require.Equal(t, cdx.HashAlgoSHA256, hash.Algorithm)
	require.Contains(t, *nativeCert.Hashes, hash)
	require.Equal(t, nativeCert.CryptoProperties.CertificateProperties.CertificateFormat,
		importedCert.CryptoProperties.CertificateProperties.CertificateFormat)
	require.Equal(t, signatureOID(t, native, nativeCert), signatureOID(t, imported, importedCert))

	location := url.URL{Scheme: "filesystem", Path: "/" + strings.TrimPrefix(filepath.ToSlash(filepath.Join(root, "shared.pem")), "/")}
	stored := observationOccurrence(t, importedCert, "shared.pem")
	wantStored := observationOccurrence(t, nativeCert, location.String())
	require.Equal(t, wantStored.Line, stored.Line)
	require.Equal(t, wantStored.Offset, stored.Offset)
	nativeDetails, importedDetails := observationDetails(t, wantStored), observationDetails(t, stored)
	require.Equal(t, model.EvidenceStoredArtifact, importedDetails.Role)
	require.Equal(t, nativeDetails.Role, importedDetails.Role)
	require.Equal(t, nativeDetails.Method, importedDetails.Method)
	require.Equal(t, nativeDetails.Detector, importedDetails.Detector)
	require.Nil(t, nativeDetails.ExternalClaim)
	require.NotNil(t, importedDetails.ExternalClaim)
	require.Equal(t, "fixture-files", importedDetails.ExternalClaim.Collector.ID)
}

func signatureOID(t *testing.T, document cdx.BOM, cert cdx.Component) string {
	t.Helper()
	props := cert.CryptoProperties.CertificateProperties
	ref := string(props.SignatureAlgorithmRef)
	if document.SpecVersion == cdx.SpecVersion1_7 {
		require.NotNil(t, props.RelatedCryptographicAssets)
		for _, asset := range *props.RelatedCryptographicAssets {
			if asset.Type == "algorithm" {
				ref = asset.Ref
			}
		}
	}
	require.NotEmpty(t, ref)
	for _, component := range *document.Components {
		if component.BOMRef == ref {
			return component.CryptoProperties.OID
		}
	}
	t.Fatal("CBOM signature reference does not resolve")
	return ""
}

func assertImportedTLSObservation(t *testing.T, document cdx.BOM, native []model.Detection) {
	t.Helper()
	const endpoint = "tcp://192.0.2.10:24443"
	protocol := observationComponent(t, document, "TLS connection observation")
	observed := observationDetails(t, observationOccurrence(t, protocol, endpoint))
	for _, detection := range native {
		for _, observation := range detection.Observations {
			if observation.Location != endpoint {
				continue
			}
			want := observation.Context
			require.Equal(t, want.Origin.Kind, observed.Origin.Kind)
			require.Equal(t, want.Origin.Scope, observed.Origin.Scope)
			require.Equal(t, want.Origin.Source, observed.Origin.Source)
			require.Equal(t, want.Target, observed.Target)
			require.Equal(t, want.Method, observed.Method)
			require.Equal(t, want.Detector, observed.Detector)
			require.Equal(t, want.Side, observed.Side)
			require.Equal(t, want.Role, observed.Role)
			require.Equal(t, want.ObservedAt, observed.ObservedAt)
			nativeProtocol := detection.Components[0].CryptoProperties.ProtocolProperties
			importedProtocol := protocol.CryptoProperties.ProtocolProperties
			require.Equal(t, nativeProtocol.Type, importedProtocol.Type)
			require.Equal(t, nativeProtocol.Version, importedProtocol.Version)
			require.Equal(t, nativeProtocol.CipherSuites, importedProtocol.CipherSuites)
			return
		}
	}
	t.Fatalf("native fixture has no observation at %s", endpoint)
}

func runImportObservations(inputs []string, extra ...string) ([]byte, error) {
	cmd := newImportObservationsCommand()
	var output bytes.Buffer
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetOut(&output)
	cmd.SetArgs(append(append([]string(nil), inputs...), extra...))
	err := cmd.Execute()
	return output.Bytes(), err
}

func decodeObservationBOM(t *testing.T, raw []byte) cdx.BOM {
	t.Helper()
	var document cdx.BOM
	require.NoError(t, json.Unmarshal(raw, &document))
	return document
}

func observationComponent(t *testing.T, bom cdx.BOM, name string) cdx.Component {
	t.Helper()
	require.NotNil(t, bom.Components)
	for _, component := range *bom.Components {
		if component.Name == name {
			return component
		}
	}
	t.Fatalf("missing component %s", name)
	return cdx.Component{}
}

func observationOccurrence(t *testing.T, component cdx.Component, location string) cdx.EvidenceOccurrence {
	t.Helper()
	require.NotNil(t, component.Evidence)
	require.NotNil(t, component.Evidence.Occurrences)
	for _, occurrence := range *component.Evidence.Occurrences {
		if occurrence.Location == location {
			return occurrence
		}
	}
	t.Fatalf("missing occurrence at %s", location)
	return cdx.EvidenceOccurrence{}
}

func observationDetails(t *testing.T, occurrence cdx.EvidenceOccurrence) model.ObservationContext {
	t.Helper()
	var details model.ObservationContext
	require.NoError(t, json.Unmarshal([]byte(occurrence.AdditionalContext), &details))
	return details
}

func writeObservationInput(t *testing.T, input string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "observations.json")
	require.NoError(t, os.WriteFile(path, []byte(input), 0600))
	return path
}
