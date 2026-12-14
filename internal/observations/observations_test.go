package observations

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"testing/iotest"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/stretchr/testify/require"
)

const testOrigin = `"version":1,"collector":{"id":"fixture","version":"2.0"},"source":{"kind":"file","scope":"fixture-root","id":"node-a"}`
const testAsset = `{"id":"leaf","type":"certificate","name":"leaf.example","format":"X.509"}`
const testObservation = `"id":"reading","assetId":"leaf","method":"file-parse","role":"stored-artifact"`

func TestReadRejectsMalformedOrOutOfBoundsDocuments(t *testing.T) {
	const canary = "CANARY-private-value"
	base := "{" + testOrigin + "}"
	padded := base + strings.Repeat(" ", maxDocumentBytes-len(base))
	_, err := Read(strings.NewReader(padded))
	require.NoError(t, err)

	cases := []struct {
		name, input, diagnostic string
	}{
		{"size", padded + " ", "exceeds 1 MiB"},
		{"depth", `{"canary":` + strings.Repeat("[", maxJSONDepth) + strings.Repeat("]", maxJSONDepth) + "}", "16 JSON levels"},
		{"UTF-8", base + "\xff", "UTF-8"},
		{"duplicate key", `{"` + canary + `":1,"` + canary + `":2}`, "duplicate JSON object key"},
		{"malformed nested JSON", `{"value":[}`, "malformed JSON"},
		{"trailing object", base + base, "exactly one JSON observation object"},
		{"missing version", `{}`, "/version is required"},
		{"fractional version", strings.Replace(base, `"version":1`, `"version":1.0`, 1), "supported observation version 1"},
		{"section size", "{" + testOrigin + `,"assets":[` + strings.Repeat(testAsset+",", 1024) + testAsset + "]}", "maxItems"},
		{"numeric overflow", "{" + testOrigin + `,"coverage":{"outcome":"unknown","counts":{"inspected":18446744073709551616}}}`, "outside the supported type or range"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Read(strings.NewReader(tc.input))
			require.ErrorContains(t, err, tc.diagnostic)
			require.NotContains(t, err.Error(), canary)
		})
	}
	_, err = Read(iotest.ErrReader(errors.New(canary)))
	require.ErrorContains(t, err, "cannot read observation input")
	require.NotContains(t, err.Error(), canary)
}

func TestReadRejectsUnusableClaims(t *testing.T) {
	cases := []struct {
		name, section, diagnostic string
	}{
		{"asset ambiguity", `"assets":[` + testAsset + `,{"id":"leaf","type":"certificate","name":"second.example"}]`, "conflicting declarations"},
		{"reversed times", `"assets":[` + testAsset + `],"observations":[{` + testObservation + `,"observedAt":"2026-01-15T12:05:00Z","observedUntil":"2026-01-15T12:00:00Z"}]`, "ordered observation times"},
		{"end only", `"assets":[` + testAsset + `],"observations":[{` + testObservation + `,"observedUntil":"2026-01-15T12:00:00Z"}]`, "observations with observedUntil require observedAt"},
		{"bad date", `"assets":[` + testAsset + `],"observations":[{` + testObservation + `,"observedAt":"2026-02-31T12:00:00Z"}]`, "/observedAt must be an RFC 3339 date-time"},
		{"bad endpoint", `"assets":[` + testAsset + `],"observations":[{` + testObservation + `,"target":{"endpoint":"tcp://example.test:443/detail"}}]`, "credential-free listener URI"},
		{"bad scope", `"source":{"kind":"file","scope":"//share/root"}`, "publishable source label"},
		{"missing relationship target", `"assets":[` + testAsset + `],"relationships":[{"id":"rel","from":"leaf","kind":"depends-on","to":"absent"}]`, "/relationships/0/to"},
		{"missing relationship source", `"assets":[` + testAsset + `],"relationships":[{"id":"rel","from":"absent","kind":"depends-on","to":"leaf"}]`, "/relationships/0/from"},
		{"incompatible relationship", `"assets":[` + testAsset + `],"relationships":[{"id":"rel","from":"leaf","kind":"protocol-crypto","unresolved":"alias"}]`, "incompatible asset types"},
		{"reversed available interval", `"coverage":{"outcome":"partial","available":{"start":"2026-01-15T12:05:00Z","end":"2026-01-15T12:00:00Z"}}`, "/coverage/available"},
		{"reversed coverage gap", `"coverage":{"outcome":"partial","gaps":[{"start":"2026-01-15T12:05:00Z","end":"2026-01-15T12:00:00Z"}]}`, "/coverage/gaps/0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			header := testOrigin
			if tc.name == "bad scope" {
				header = strings.Split(testOrigin, `,"source"`)[0]
			}
			_, err := Read(strings.NewReader("{" + header + "," + tc.section + "}"))
			require.ErrorContains(t, err, tc.diagnostic)
		})
	}
}

func TestCoverageOnlyRetainsCollectorAndKnownZero(t *testing.T) {
	coverage := requireDocument(t, `"coverage":{"outcome":"partial","counts":{"inspected":0},"reasons":["sampling"],"discarded":0}`)
	bom := writeTestBOM(t, "1.7", coverage, coverage)
	require.NotNil(t, bom.Components)
	require.Empty(t, *bom.Components)
	require.NotNil(t, bom.Metadata.Properties)
	values := make(map[string]string)
	for _, property := range *bom.Metadata.Properties {
		values[property.Name] = property.Value
	}
	require.Len(t, values, 2)
	require.JSONEq(t, `{"collector":{"id":"fixture","version":"2.0"},"source":{"kind":"file","scope":"fixture-root","id":"node-a"}}`,
		values[model.ExternalObservationSourceProperty])
	require.JSONEq(t, `{"collector":{"id":"fixture","version":"2.0"},"source":{"kind":"file","scope":"fixture-root","id":"node-a"},
	"coverage":{"outcome":"partial","counts":{"considered":null,"inspected":0,"excluded":null,"failed":null},"reasons":["sampling"],"discarded":0}}`,
		values[model.ExternalObservationCoverageProperty])
}

func TestProjectionPreservesSignaturesAndUnresolvedRelationshipClaims(t *testing.T) {
	const protocol = `{"id":"tls","type":"protocol","name":"TLS","protocol":"tls","protocolVersion":"1.3"}`
	const signature = `{"id":"signature","type":"algorithm","name":"signature-first"}`
	first := requireDocument(t, `"assets":[`+testAsset+","+signature+","+protocol+`],
	"relationships":[
		{"id":"signature","from":"leaf","kind":"signature-algorithm","to":"signature"},
		{"id":"protocol-leaf","from":"tls","kind":"protocol-crypto","to":"leaf"},
		{"id":"missing-leaf","from":"tls","kind":"protocol-crypto","unresolved":"server-alias"},
		{"id":"depends","from":"tls","kind":"depends-on","to":"leaf"}]`)
	second := requireDocument(t, `"assets":[`+testAsset+","+
		strings.Replace(signature, "signature-first", "signature-second", 1)+`],
	"relationships":[{"id":"signature","from":"leaf","kind":"signature-algorithm","to":"signature"}]`)

	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			document := writeTestBOM(t, version, first, second, first)
			reversed := writeTestBOM(t, version, second, first)
			require.Equal(t, document.Components, reversed.Components)
			require.Equal(t, document.Dependencies, reversed.Dependencies)
			require.Len(t, *document.Components, 4)
			var certificate, protocol cdx.Component
			for _, component := range *document.Components {
				switch component.Name {
				case "leaf.example":
					certificate = component
				case "TLS":
					protocol = component
				}
			}
			require.NotEmpty(t, certificate.BOMRef)
			require.NotEmpty(t, protocol.BOMRef)

			certProps := certificate.CryptoProperties.CertificateProperties
			require.Empty(t, certProps.SignatureAlgorithmRef)
			require.Nil(t, certProps.RelatedCryptographicAssets)
			require.Len(t, claimedRelationships(t, certificate), 2)
			require.ElementsMatch(t, []string{"depends", "missing-leaf", "protocol-leaf"},
				relationshipIDs(claimedRelationships(t, protocol)))

			protocolProps := protocol.CryptoProperties.ProtocolProperties
			if version == "1.6" {
				require.Equal(t, &[]cdx.BOMReference{cdx.BOMReference(certificate.BOMRef)}, protocolProps.CryptoRefArray)
			} else {
				require.Equal(t, &[]cdx.RelatedCryptographicAsset{{Ref: certificate.BOMRef, Type: "certificate"}},
					protocolProps.RelatedCryptographicAssets)
			}
			require.Equal(t, &[]cdx.Dependency{{Ref: protocol.BOMRef, Dependencies: &[]string{certificate.BOMRef}}},
				document.Dependencies)
		})
	}
}

func requireDocument(t *testing.T, section string) Document {
	t.Helper()
	document, err := Read(strings.NewReader("{" + testOrigin + "," + section + "}"))
	require.NoError(t, err)
	return document
}

func writeTestBOM(t *testing.T, version string, docs ...Document) cdx.BOM {
	t.Helper()
	var output bytes.Buffer
	require.NoError(t, WriteBOM(t.Context(), &output, version, "test", docs))
	var result cdx.BOM
	require.NoError(t, json.Unmarshal(output.Bytes(), &result))
	return result
}

func claimedRelationships(t *testing.T, component cdx.Component) []relationshipClaim {
	t.Helper()
	var claims []relationshipClaim
	for _, property := range *component.Properties {
		if property.Name != model.ExternalObservationRelationshipProperty {
			continue
		}
		var claim relationshipClaim
		require.NoError(t, json.Unmarshal([]byte(property.Value), &claim))
		claims = append(claims, claim)
	}
	return claims
}

func relationshipIDs(claims []relationshipClaim) []string {
	ids := make([]string, len(claims))
	for i, claim := range claims {
		ids[i] = claim.ID
	}
	return ids
}
