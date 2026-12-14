package enrichment

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEnrichDocuments(t *testing.T) {
	for _, spec := range []string{"1.6", "1.7"} {
		t.Run(spec, func(t *testing.T) {
			oldCert := certificate("original-cert", strings.Repeat("a", 64),
				occurrence("shared.pem", "/src", 4), occurrence("copy.pem", "/src", 1))
			oldCert["description"] = "description from the input BOM"
			oldEvidence := objectField(oldCert, "evidence")
			oldEvidence["licenses"] = []any{object{"license": object{"id": "MIT"}}}
			oldCert["properties"] = []any{object{"name": "unrelated", "value": "keep"}}
			oldAlgorithm := object{"type": "library", "name": "retained original software", "bom-ref": "conflict"}
			metadata := object{
				"timestamp":  "2026-01-02T03:04:05Z",
				"component":  object{"type": "application", "name": "input subject", "bom-ref": "subject"},
				"properties": []any{object{"name": "retained", "value": "metadata"}},
				"tools":      object{"components": []any{object{"type": "application", "name": "build tool"}}},
			}
			if spec == "1.6" {
				metadata["tools"] = []any{object{"name": "legacy build tool", "version": "2"}}
			}
			base := document(spec, oldCert, oldAlgorithm)
			base["serialNumber"] = "urn:uuid:30dc6832-7403-4767-8615-cc00fe70e5fc"
			base["version"] = 7
			base["metadata"] = metadata
			base["services"] = []any{object{"bom-ref": "service", "name": "input service"}}
			base["properties"] = []any{object{"name": "unrelated-document-field", "value": "keep"}}
			base["dependencies"] = []any{object{"ref": "subject", "dependsOn": []any{"conflict", "service"}}}

			newCert := certificate("scan-cert", strings.Repeat("A", 64),
				occurrence("shared.pem", "/src", 4), occurrence("archive.zip!/a.pem", "/src", 1))
			certProps := objectField(objectField(newCert, "cryptoProperties"), "certificateProperties")
			if spec == "1.6" {
				certProps["signatureAlgorithmRef"] = "conflict"
			} else {
				certProps["relatedCryptographicAssets"] = []any{object{"type": "algorithm", "ref": "conflict"}}
			}
			newAlgorithm := object{
				"name": "SHA-256", "type": "cryptographic-asset", "bom-ref": "conflict",
				"cryptoProperties": object{"assetType": "algorithm", "oid": "2.16.840.1.101.3.4.2.1"},
			}
			differentCert := certificate("other", strings.Repeat("b", 64), occurrence("shared.pem", "/src", 4))
			scan := document(spec, newCert, newAlgorithm, differentCert)
			scan["dependencies"] = []any{object{"ref": "scan-cert", "dependsOn": []any{"conflict"}}}

			input := []byte(jsonKey(base))
			originalInput := bytes.Clone(input)
			scanJSON := []byte(jsonKey(scan))
			result := mergeForTest(t, input, scanJSON)
			require.Equal(t, originalInput, input)
			require.Equal(t, base["serialNumber"], result["serialNumber"])
			require.Equal(t, json.Number("8"), result["version"])
			require.Equal(t, spec, result["specVersion"])
			require.Equal(t, jsonKey(base["properties"]), jsonKey(result["properties"]))
			require.Equal(t, jsonKey(base["services"]), jsonKey(result["services"]))
			gotMetadata := objectField(result, "metadata")
			for _, field := range []string{"component", "timestamp", "properties"} {
				require.Equal(t, jsonKey(metadata[field]), jsonKey(gotMetadata[field]))
			}
			require.Equal(t, 2, toolCount(gotMetadata))
			require.Len(t, arrayField(result, "components"), 4)
			stored := byComponentRef(t, result, "original-cert")
			require.Equal(t, oldCert["description"], stored["description"])
			require.Equal(t, jsonKey(oldEvidence["licenses"]), jsonKey(objectField(stored, "evidence")["licenses"]))
			require.Equal(t, 3, occurrenceCount(stored))
			require.Equal(t, "retained original software", byComponentRef(t, result, "conflict")["name"])
			gotCertProps := objectField(objectField(stored, "cryptoProperties"), "certificateProperties")
			var algorithmRef string
			if spec == "1.6" {
				algorithmRef = stringField(gotCertProps, "signatureAlgorithmRef")
			} else {
				algorithmRef = stringField(arrayField(gotCertProps, "relatedCryptographicAssets")[0].(map[string]any), "ref")
			}
			require.NotEqual(t, "conflict", algorithmRef)
			require.Equal(t, "SHA-256", byComponentRef(t, result, algorithmRef)["name"])
			dependencies := arrayField(result, "dependencies")
			require.Equal(t, jsonKey(arrayField(base, "dependencies")[0]), jsonKey(dependencies[0]))
			require.Equal(t, object{"ref": "original-cert", "dependsOn": []any{algorithmRef}}, dependencies[1])

			replayed := mergeForTest(t, []byte(jsonKey(result)), scanJSON)
			require.Equal(t, json.Number("9"), replayed["version"])
			require.Equal(t, 3, toolCount(objectField(replayed, "metadata")))
			for _, field := range []string{"components", "dependencies", "services"} {
				require.Equal(t, jsonKey(result[field]), jsonKey(replayed[field]))
			}
		})
	}
}

func TestAmbiguousCertificatesAndSourceCoordinates(t *testing.T) {
	for _, spec := range []string{"1.6", "1.7"} {
		t.Run(spec, func(t *testing.T) {
			digest := strings.Repeat("a", 64)
			repeated := certificate("one", digest, occurrence("certificate.pem", "/first", 1))
			base := document(spec, repeated, certificate("two", digest), certificate("weak", ""),
				certificate("strong", strings.Repeat("b", 64), occurrence("path.pem", "/first", 1)))
			scan := document(spec, repeated, certificate("weak", ""),
				certificate("different-ref", strings.Repeat("b", 64),
					occurrence("path.pem", "/first", 1), occurrence("path.pem", "/other", 1),
					occurrence("path.pem", "/first", 2), occurrence("/first/path.pem", "/first", 1)))
			out := mergeForTest(t, []byte(jsonKey(base)), []byte(jsonKey(scan)))
			require.Len(t, arrayField(out, "components"), 6)
			require.Equal(t, 4, occurrenceCount(byComponentRef(t, out, "strong")))
			replay := mergeForTest(t, []byte(jsonKey(out)), []byte(jsonKey(scan)))
			require.Equal(t, out["components"], replay["components"])
		})
	}
}

func TestReplayScanFixtures(t *testing.T) {
	for _, spec := range []string{"1.6", "1.7"} {
		t.Run(spec, func(t *testing.T) {
			contents, err := os.ReadFile(filepath.Join("..", "..", "docs", "site", "examples", "network-"+spec+"-subject.json"))
			require.NoError(t, err)
			source, err := decode(contents)
			require.NoError(t, err)
			out := mergeForTest(t, contents, contents)
			for _, key := range []string{"components", "services", "dependencies"} {
				require.True(t, jsonKey(source[key]) == jsonKey(out[key]), "%s changed on scan replay", key)
			}
		})
	}
}

func TestRejectEnrichmentInputs(t *testing.T) {
	tests := []struct {
		name          string
		base, scan    []byte
		outputVersion string
		error         string
	}{
		{"malformed", []byte(`{"broken"`), []byte(jsonKey(document("1.6"))), "", "reading input"},
		{"null", []byte("null"), []byte(jsonKey(document("1.6"))), "", "expected a JSON object"},
		{"unsupported", []byte(jsonKey(document("1.5"))), []byte(jsonKey(document("1.6"))), "", "unsupported"},
		{"assertion", []byte(jsonKey(document("1.6"))), []byte(jsonKey(document("1.6"))), "1.7", "output CycloneDX version"},
		{"scan conflict", []byte(jsonKey(document("1.6"))), []byte(jsonKey(document("1.7"))), "", "scan CycloneDX version"},
		{"signed", []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","signature":{"algorithm":"HS256","value":"AAA"}}`), []byte(jsonKey(document("1.6"))), "", "contains a signature"},
		{"duplicate scan refs", []byte(jsonKey(document("1.6"))), []byte(jsonKey(document("1.6", certificate("dupe", ""), certificate("dupe", strings.Repeat("f", 64))))), "", "duplicate bom-ref"},
		{"unresolved scan reference", []byte(jsonKey(document("1.6", certificate("only-in-input", "")))), []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","dependencies":[{"ref":"only-in-input"}]}`), "", "unavailable object"},
		{"unresolved identity tool", []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"tools":{"components":[{"bom-ref":"input-only","type":"application","name":"input tool"}]}}}`), []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"finding","evidence":{"identity":{"field":"name","tools":["input-only"]}}}]}`), "", "unavailable object"},
		{"unresolved model dataset", []byte(`{"bomFormat":"CycloneDX","specVersion":"1.7","components":[{"bom-ref":"input-only","type":"data","name":"dataset"}]}`), []byte(`{"bomFormat":"CycloneDX","specVersion":"1.7","components":[{"type":"machine-learning-model","name":"model","modelCard":{"modelParameters":{"datasets":[{"ref":"input-only"}]}}}]}`), "", "unavailable object"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			initial := bytes.Clone(test.base)
			out, err := Merge(test.base, test.scan, Options{OutputVersion: test.outputVersion})
			require.ErrorContains(t, err, test.error)
			require.Nil(t, out)
			require.Equal(t, initial, test.base)
		})
	}
}

func TestRemapsScanImageAndServiceContext(t *testing.T) {
	for _, spec := range []string{"1.6", "1.7"} {
		t.Run(spec, func(t *testing.T) {
			fingerprint := strings.Repeat("a", 64)
			base := document(spec, certificate("baseline", fingerprint))
			base["metadata"] = object{"component": object{"type": "application", "name": "input subject", "bom-ref": "image"}}
			base["services"] = []any{object{"name": "input service", "bom-ref": "listener"}}
			context := object{
				"origin":     object{"kind": "image", "scope": "repository/image"},
				"serviceRef": "listener", "componentRef": "image", "claim": "listener",
			}
			scanCert := certificate("scan", fingerprint, object{"location": "some.pem", "additionalContext": jsonKey(context)})
			scan := document(spec, scanCert)
			scan["metadata"] = object{"component": object{
				"type": "container", "name": "repository/image", "version": "sha256:" + strings.Repeat("b", 64), "bom-ref": "image",
			}}
			scan["services"] = []any{object{"name": "scan listener", "bom-ref": "listener", "endpoints": []any{"tcp://127.0.0.1:443"}}}
			out := mergeForTest(t, []byte(jsonKey(base)), []byte(jsonKey(scan)))

			require.Equal(t, base["metadata"].(map[string]any)["component"], objectField(out, "metadata")["component"])
			require.Len(t, arrayField(out, "components"), 2)
			require.Len(t, arrayField(out, "services"), 2)
			stored := byComponentRef(t, out, "baseline")
			gotOccurrence := arrayField(objectField(stored, "evidence"), "occurrences")[0].(map[string]any)
			gotContext, err := decode([]byte(stringField(gotOccurrence, "additionalContext")))
			require.NoError(t, err)
			require.NotEqual(t, "image", gotContext["componentRef"])
			require.Equal(t, "repository/image", byComponentRef(t, out, stringField(gotContext, "componentRef"))["name"])
			gotService := arrayField(out, "services")[1].(map[string]any)
			require.NotEqual(t, "listener", gotContext["serviceRef"])
			require.Equal(t, gotService["bom-ref"], gotContext["serviceRef"])
			require.Equal(t, "listener", gotContext["claim"])

			replay := mergeForTest(t, []byte(jsonKey(out)), []byte(jsonKey(scan)))
			require.Equal(t, out["components"], replay["components"])
			require.Equal(t, out["services"], replay["services"])
		})
	}
}

func TestReplayAfterProtocolRelationshipCollision(t *testing.T) {
	for _, spec := range []string{"1.6", "1.7"} {
		t.Run(spec, func(t *testing.T) {
			const protocolRef = "crypto/protocol/tls@63d4cedf-5a31-57e9-b27b-fbb6942404b0"
			protocol := object{
				"type": "cryptographic-asset", "name": "TLS", "bom-ref": protocolRef,
				"cryptoProperties": object{
					"assetType":          "protocol",
					"protocolProperties": object{"type": "tls", "version": "1.2", "cryptoRefArray": []any{"collision"}},
				},
			}
			base := document(spec, protocol, object{"type": "library", "name": "input package", "bom-ref": "collision"})
			scan := document(spec, protocol, object{
				"type": "cryptographic-asset", "name": "SHA-256", "bom-ref": "collision",
				"cryptoProperties": object{"assetType": "algorithm", "oid": "2.16.840.1.101.3.4.2.1"},
			})
			scanJSON := []byte(jsonKey(scan))
			out := mergeForTest(t, []byte(jsonKey(base)), scanJSON)
			require.Len(t, arrayField(out, "components"), 3)
			replay := mergeForTest(t, []byte(jsonKey(out)), scanJSON)
			require.Equal(t, out["components"], replay["components"])
		})
	}
}

func TestDistinctRelatedMaterialValuesDoNotCoalesce(t *testing.T) {
	for _, spec := range []string{"1.6", "1.7"} {
		t.Run(spec, func(t *testing.T) {
			const sharedRef = "crypto/key/symmetric@63d4cedf-5a31-57e9-b27b-fbb6942404b0"
			material := func(payload string) object {
				return object{
					"bom-ref": sharedRef, "type": "cryptographic-asset", "name": "symmetric key",
					"cryptoProperties": object{
						"assetType":                       "related-crypto-material",
						"relatedCryptoMaterialProperties": object{"type": "secret-key", "size": 128, "value": payload},
					},
				}
			}
			base := document(spec, material("AAAAAAAAAAAAAAAAAAAAAA=="))
			scan := document(spec, material("AQEBAQEBAQEBAQEBAQEBAQ=="))
			scan["dependencies"] = []any{object{"ref": sharedRef, "dependsOn": []any{}}}

			scanJSON := []byte(jsonKey(scan))
			out := mergeForTest(t, []byte(jsonKey(base)), scanJSON)
			components := arrayField(out, "components")
			require.Len(t, components, 2)
			require.True(t, jsonKey(arrayField(base, "components")[0]) == jsonKey(components[0]), "existing material changed")
			added := components[1].(map[string]any)
			addedRef := stringField(added, "bom-ref")
			addedMaterial := objectField(objectField(added, "cryptoProperties"), "relatedCryptoMaterialProperties")
			require.True(t, addedMaterial["value"] == "AQEBAQEBAQEBAQEBAQEBAQ==", "added material must be the incoming key")
			require.NotEmpty(t, addedRef)
			require.NotEqual(t, sharedRef, addedRef)
			require.Equal(t, []any{object{"ref": addedRef, "dependsOn": []any{}}}, arrayField(out, "dependencies"))

			replay := mergeForTest(t, []byte(jsonKey(out)), scanJSON)
			require.True(t, jsonKey(components) == jsonKey(replay["components"]), "replay changed material assets")
		})
	}
}

func TestDistinctRelatedMaterialHashesDoNotCoalesce(t *testing.T) {
	for _, spec := range []string{"1.6", "1.7"} {
		t.Run(spec, func(t *testing.T) {
			const sharedRef = "crypto/key/public@63d4cedf-5a31-57e9-b27b-fbb6942404b0"
			material := func(digest string) object {
				return object{
					"bom-ref": sharedRef, "type": "cryptographic-asset", "name": "public key",
					"hashes": []any{object{"alg": "SHA-256", "content": digest}},
					"cryptoProperties": object{
						"assetType":                       "related-crypto-material",
						"relatedCryptoMaterialProperties": object{"type": "public-key", "size": 256},
					},
				}
			}
			oldKey, newKey := material(strings.Repeat("a", 64)), material(strings.Repeat("b", 64))
			base := document(spec, oldKey)
			cert := certificate("scan-cert", strings.Repeat("c", 64))
			certProps := objectField(objectField(cert, "cryptoProperties"), "certificateProperties")
			if spec == "1.6" {
				certProps["subjectPublicKeyRef"] = sharedRef
			} else {
				certProps["relatedCryptographicAssets"] = []any{object{"type": "publicKey", "ref": sharedRef}}
			}
			scanJSON := []byte(jsonKey(document(spec, newKey, cert)))
			out := mergeForTest(t, []byte(jsonKey(base)), scanJSON)
			components := arrayField(out, "components")
			require.Len(t, components, 3)
			require.Equal(t, oldKey["hashes"], byComponentRef(t, out, sharedRef)["hashes"])
			gotCertProps := objectField(objectField(byComponentRef(t, out, "scan-cert"), "cryptoProperties"), "certificateProperties")
			gotRef := stringField(gotCertProps, "subjectPublicKeyRef")
			if spec == "1.7" {
				gotRef = stringField(arrayField(gotCertProps, "relatedCryptographicAssets")[0].(map[string]any), "ref")
			}
			require.NotEmpty(t, gotRef)
			require.NotEqual(t, sharedRef, gotRef)
			require.Equal(t, newKey["hashes"], byComponentRef(t, out, gotRef)["hashes"])

			replay := mergeForTest(t, []byte(jsonKey(out)), scanJSON)
			require.Equal(t, out["components"], replay["components"])
		})
	}
}

func TestRemapsEvidenceToolsAndModelDatasets(t *testing.T) {
	for _, spec := range []string{"1.6", "1.7"} {
		t.Run(spec, func(t *testing.T) {
			base := document(spec,
				object{"bom-ref": "tool-component", "type": "application", "name": "original tool ref owner"},
				object{"bom-ref": "dataset", "type": "data", "name": "original dataset"},
				object{"bom-ref": "inline", "type": "data", "name": "original inline ref owner"},
			)
			originalTool := object{"type": "application", "name": "original generator"}
			legacyTool := object{"vendor": "vendor", "name": "original generator", "version": "2"}
			baseMetadata := object{"timestamp": "2026-01-02T03:04:05Z", "tools": object{"components": []any{originalTool}}}
			if spec == "1.6" {
				baseMetadata["tools"] = []any{legacyTool}
			}
			base["metadata"] = baseMetadata
			baseService := object{"bom-ref": "tool-service", "name": "original service ref owner"}
			base["services"] = []any{baseService}

			findings := object{
				"bom-ref": "finding", "type": "library", "name": "scan finding",
				"evidence": object{"identity": object{"field": "name", "tools": []any{"tool-component"}, "concludedValue": "tool-component"}},
			}
			model := object{
				"bom-ref": "model", "type": "machine-learning-model", "name": "scan model",
				"evidence": object{"identity": []any{object{"field": "name", "tools": []any{"tool-service", "tool-component"}}}},
				"modelCard": object{"modelParameters": object{"datasets": []any{
					object{"ref": "dataset"}, object{"bom-ref": "inline", "type": "dataset", "name": "scan inline dataset"},
					object{"ref": "inline"},
				}}},
			}
			scan := document(spec, findings, model, object{"bom-ref": "dataset", "type": "data", "name": "scan dataset"})
			scan["metadata"] = object{"tools": object{
				"components": []any{
					object{"bom-ref": "tool-component", "type": "application", "name": "scan analysis tool"},
					object{"bom-ref": "unused", "type": "application", "name": "uncited scan tool"},
				},
				"services": []any{object{"bom-ref": "tool-service", "name": "scan analysis service"}},
			}}
			scanJSON := []byte(jsonKey(scan))
			out := mergeForTest(t, []byte(jsonKey(base)), scanJSON)

			components := arrayField(out, "components")
			require.Len(t, components, 7)
			require.Len(t, arrayField(out, "services"), 2)
			require.Equal(t, baseService, arrayField(out, "services")[0])
			require.Equal(t, baseMetadata["timestamp"], objectField(out, "metadata")["timestamp"])
			if spec == "1.6" {
				require.Equal(t, legacyTool, arrayField(objectField(out, "metadata"), "tools")[0])
			} else {
				require.Equal(t, originalTool, arrayField(objectField(objectField(out, "metadata"), "tools"), "components")[0])
			}
			findingsEvidence := objectField(components[3].(map[string]any), "evidence")
			identity := objectField(findingsEvidence, "identity")
			componentRef := arrayField(identity, "tools")[0].(string)
			require.NotEqual(t, "tool-component", componentRef)
			require.Equal(t, "scan analysis tool", byComponentRef(t, out, componentRef)["name"])
			require.Equal(t, "tool-component", identity["concludedValue"])

			enrichedModel := components[4].(map[string]any)
			service := arrayField(out, "services")[1].(map[string]any)
			require.Equal(t, "scan analysis service", service["name"])
			require.NotEqual(t, "tool-service", service["bom-ref"])
			modelEvidence := arrayField(objectField(enrichedModel, "evidence"), "identity")[0].(map[string]any)
			require.Equal(t, []any{service["bom-ref"], componentRef}, arrayField(modelEvidence, "tools"))
			datasets := arrayField(objectField(objectField(enrichedModel, "modelCard"), "modelParameters"), "datasets")
			datasetRef := stringField(datasets[0].(map[string]any), "ref")
			require.NotEqual(t, "dataset", datasetRef)
			require.Equal(t, "scan dataset", byComponentRef(t, out, datasetRef)["name"])
			inlineRef := stringField(datasets[1].(map[string]any), "bom-ref")
			require.NotEqual(t, "inline", inlineRef)
			require.Equal(t, inlineRef, stringField(datasets[2].(map[string]any), "ref"))

			replay := mergeForTest(t, []byte(jsonKey(out)), scanJSON)
			require.Equal(t, out["components"], replay["components"])
			require.Equal(t, out["services"], replay["services"])
			require.Equal(t, 3, toolCount(objectField(replay, "metadata")))
		})
	}
}

func TestReplayWithCollidingLicenseRef(t *testing.T) {
	for _, spec := range []string{"1.6", "1.7"} {
		t.Run(spec, func(t *testing.T) {
			base := document(spec, object{
				"bom-ref": "existing", "name": "existing package", "type": "library",
				"licenses": []any{object{"license": object{"id": "MIT", "bom-ref": "license"}}},
			})
			scan := document(spec, object{
				"bom-ref": "incoming", "name": "incoming package", "type": "library",
				"licenses": []any{object{"license": object{"id": "Apache-2.0", "bom-ref": "license"}}},
			})
			scanJSON := []byte(jsonKey(scan))
			out := mergeForTest(t, []byte(jsonKey(base)), scanJSON)
			components := arrayField(out, "components")
			require.Len(t, components, 2)
			original := objectField(arrayField(components[0].(map[string]any), "licenses")[0].(map[string]any), "license")
			require.Equal(t, object{"id": "MIT", "bom-ref": "license"}, original)
			added := objectField(arrayField(components[1].(map[string]any), "licenses")[0].(map[string]any), "license")
			require.Equal(t, "Apache-2.0", added["id"])
			require.NotEmpty(t, added["bom-ref"])
			require.NotEqual(t, "license", added["bom-ref"])
			replay := mergeForTest(t, []byte(jsonKey(out)), scanJSON)
			require.Equal(t, out["components"], replay["components"])
		})
	}
}

func TestRemapsLinksToCoalescedOccurrences(t *testing.T) {
	for _, spec := range []string{"1.6", "1.7"} {
		t.Run(spec, func(t *testing.T) {
			for _, storedRef := range []string{"base-occurrence", ""} {
				fingerprint := strings.Repeat("a", 64)
				stored := object{"location": "shared.pem"}
				if storedRef != "" {
					stored["bom-ref"] = storedRef
				}
				unlinked := object{"location": "unlinked.pem"}
				base := document(spec, certificate("base-cert", fingerprint, stored, unlinked))
				scan := document(spec, certificate("scan-cert", fingerprint,
					object{"bom-ref": "scan-occurrence", "location": "shared.pem"},
					object{"bom-ref": "also-shared", "location": "shared.pem"},
					object{"bom-ref": "scan-unlinked", "location": "unlinked.pem"},
				))
				scan["dependencies"] = []any{object{"ref": "scan-cert", "dependsOn": []any{"also-shared", "scan-occurrence"}}}
				scanJSON := []byte(jsonKey(scan))
				out := mergeForTest(t, []byte(jsonKey(base)), scanJSON)
				findings := objectField(byComponentRef(t, out, "base-cert"), "evidence")
				occurrences := arrayField(findings, "occurrences")
				require.Len(t, occurrences, 2)
				wantRef := storedRef
				if wantRef == "" {
					wantRef = "scan-occurrence"
				}
				require.Equal(t, object{"location": "shared.pem", "bom-ref": wantRef}, occurrences[0])
				require.Equal(t, unlinked, occurrences[1])
				require.Equal(t, []any{object{"ref": "base-cert", "dependsOn": []any{wantRef}}}, out["dependencies"])
				replay := mergeForTest(t, []byte(jsonKey(out)), scanJSON)
				require.Equal(t, out["components"], replay["components"])
				require.Equal(t, out["dependencies"], replay["dependencies"])
			}
		})
	}
}

func TestReferencedOccurrenceReplayUsesRemappedContext(t *testing.T) {
	for _, spec := range []string{"1.6", "1.7"} {
		t.Run(spec, func(t *testing.T) {
			fingerprint := strings.Repeat("a", 64)
			base := document(spec, certificate("base-cert", fingerprint))
			base["services"] = []any{object{"bom-ref": "service", "name": "original ref owner"}}
			scanOccurrence := func(ref, origin string, line int) object {
				return object{
					"bom-ref": ref, "location": "shared.pem", "line": line,
					"additionalContext": jsonKey(object{"origin": object{"scope": origin}, "serviceRef": "service"}),
				}
			}
			cert := certificate("scan-cert", fingerprint,
				scanOccurrence("retained", "/source", 1),
				scanOccurrence("coalesced", "/source", 1),
				scanOccurrence("different-line", "/source", 2),
				scanOccurrence("different-origin", "/other", 1),
			)
			objectField(cert, "evidence")["identity"] = object{
				"field": "name", "tools": []any{"coalesced", "retained", "different-line", "different-origin"},
			}
			scan := document(spec, cert)
			scan["services"] = []any{object{"bom-ref": "service", "name": "scan service", "endpoints": []any{"tcp://127.0.0.1:443"}}}
			scanJSON := []byte(jsonKey(scan))
			out := mergeForTest(t, []byte(jsonKey(base)), scanJSON)

			evidence := objectField(byComponentRef(t, out, "base-cert"), "evidence")
			occurrences := arrayField(evidence, "occurrences")
			tools := arrayField(objectField(evidence, "identity"), "tools")
			require.Equal(t, []any{"retained", "different-line", "different-origin"}, tools)
			require.Len(t, occurrences, len(tools))
			service := arrayField(out, "services")[1].(map[string]any)
			require.NotEqual(t, "service", service["bom-ref"])
			for i, raw := range occurrences {
				occ := raw.(map[string]any)
				require.Equal(t, tools[i], occ["bom-ref"])
				context, err := decode([]byte(stringField(occ, "additionalContext")))
				require.NoError(t, err)
				require.Equal(t, service["bom-ref"], context["serviceRef"])
			}
			replay := mergeForTest(t, []byte(jsonKey(out)), scanJSON)
			require.Equal(t, out["components"], replay["components"])
			require.Equal(t, out["services"], replay["services"])
		})
	}
}

func TestRewritesReferencesInsidePedigree(t *testing.T) {
	for _, spec := range []string{"1.6", "1.7"} {
		t.Run(spec, func(t *testing.T) {
			base := document(spec,
				object{"bom-ref": "ancestor", "type": "library", "name": "original ancestor ref owner"},
				object{"bom-ref": "data", "type": "data", "name": "original data ref owner"},
				object{"bom-ref": "tool", "type": "application", "name": "original tool ref owner"},
				object{"bom-ref": "variant", "type": "library", "name": "original variant ref owner"},
			)
			model := object{
				"type": "machine-learning-model", "name": "ancestor model",
				"evidence":  object{"identity": object{"field": "name", "tools": []any{"tool"}}},
				"modelCard": object{"modelParameters": object{"datasets": []any{object{"ref": "data"}}}},
			}
			ancestor := object{
				"bom-ref": "ancestor", "type": "library", "name": "scan ancestor",
				"components": []any{model},
			}
			descendant := object{"bom-ref": "data", "type": "data", "name": "scan data"}
			variant := object{
				"bom-ref": "variant", "type": "library", "name": "scan variant",
				"pedigree": object{"variants": []any{object{
					"type": "library", "name": "nested variant",
					"evidence": object{"occurrences": []any{object{
						"location": "repo/variant", "additionalContext": jsonKey(object{"componentRef": "ancestor"}),
					}}},
				}}},
			}
			finding := object{
				"bom-ref": "finding", "type": "library", "name": "scan finding",
				"pedigree": object{"ancestors": []any{ancestor}, "descendants": []any{descendant}, "variants": []any{variant}},
			}
			scan := document(spec, finding)
			scan["metadata"] = object{"tools": object{
				"components": []any{object{"bom-ref": "tool", "type": "application", "name": "pedigree analyzer"}},
			}}
			scan["dependencies"] = []any{object{"ref": "finding", "dependsOn": []any{"variant"}}}
			scanJSON := []byte(jsonKey(scan))
			out := mergeForTest(t, []byte(jsonKey(base)), scanJSON)

			components := arrayField(out, "components")
			require.Len(t, components, 6)
			enrichedFinding := components[4].(map[string]any)
			pedigree := objectField(enrichedFinding, "pedigree")
			gotAncestor := arrayField(pedigree, "ancestors")[0].(map[string]any)
			gotModel := arrayField(gotAncestor, "components")[0].(map[string]any)
			gotDescendant := arrayField(pedigree, "descendants")[0].(map[string]any)
			gotVariant := arrayField(pedigree, "variants")[0].(map[string]any)
			for _, component := range []object{gotAncestor, gotDescendant, gotVariant} {
				require.NotContains(t, []string{"ancestor", "data", "variant"}, stringField(component, "bom-ref"))
			}
			identity := objectField(objectField(gotModel, "evidence"), "identity")
			toolRef := arrayField(identity, "tools")[0].(string)
			require.NotEqual(t, "tool", toolRef)
			require.Equal(t, "pedigree analyzer", byComponentRef(t, out, toolRef)["name"])
			datasets := arrayField(objectField(objectField(gotModel, "modelCard"), "modelParameters"), "datasets")
			require.Equal(t, gotDescendant["bom-ref"], datasets[0].(map[string]any)["ref"])

			nested := arrayField(objectField(gotVariant, "pedigree"), "variants")[0].(map[string]any)
			occ := arrayField(objectField(nested, "evidence"), "occurrences")[0].(map[string]any)
			context, err := decode([]byte(stringField(occ, "additionalContext")))
			require.NoError(t, err)
			require.Equal(t, gotAncestor["bom-ref"], context["componentRef"])
			require.Equal(t, []any{object{"ref": enrichedFinding["bom-ref"], "dependsOn": []any{gotVariant["bom-ref"]}}}, out["dependencies"])
			replay := mergeForTest(t, []byte(jsonKey(out)), scanJSON)
			require.Equal(t, out["components"], replay["components"])
			require.Equal(t, out["dependencies"], replay["dependencies"])
		})
	}
}

func TestReplaysPedigreeAddedToMatchedCertificate(t *testing.T) {
	for _, spec := range []string{"1.6", "1.7"} {
		t.Run(spec, func(t *testing.T) {
			fingerprint := strings.Repeat("a", 64)
			base := document(spec, certificate("original", fingerprint), object{
				"bom-ref": "ancestor", "type": "library", "name": "original ref owner",
			})
			incoming := certificate("scan", fingerprint)
			incoming["pedigree"] = object{"ancestors": []any{
				object{"bom-ref": "ancestor", "type": "library", "name": "scan ancestor"},
			}}
			scan := document(spec, incoming)
			scan["dependencies"] = []any{object{"ref": "scan", "dependsOn": []any{"ancestor"}}}
			scanJSON := []byte(jsonKey(scan))
			out := mergeForTest(t, []byte(jsonKey(base)), scanJSON)

			require.Len(t, arrayField(out, "components"), 2)
			pedigree := objectField(byComponentRef(t, out, "original"), "pedigree")
			ancestors := arrayField(pedigree, "ancestors")
			require.Len(t, ancestors, 1)
			newRef := stringField(ancestors[0].(map[string]any), "bom-ref")
			require.NotEmpty(t, newRef)
			require.NotEqual(t, "ancestor", newRef)
			require.Equal(t, []any{object{"ref": "original", "dependsOn": []any{newRef}}}, out["dependencies"])
			replay := mergeForTest(t, []byte(jsonKey(out)), scanJSON)
			require.Equal(t, out["components"], replay["components"])
			require.Equal(t, out["dependencies"], replay["dependencies"])
		})
	}
}

func TestRejectsUnresolvedPedigreeReference(t *testing.T) {
	for _, spec := range []string{"1.6", "1.7"} {
		t.Run(spec, func(t *testing.T) {
			base := document(spec, object{"type": "application", "name": "input tool", "bom-ref": "input-only"})
			scan := document(spec, object{
				"type": "library", "name": "finding",
				"pedigree": object{"variants": []any{object{
					"type": "library", "name": "variant",
					"evidence": object{"identity": object{"field": "name", "tools": []any{"input-only"}}},
				}}},
			})
			out, err := Merge([]byte(jsonKey(base)), []byte(jsonKey(scan)), Options{})
			require.ErrorContains(t, err, "unavailable object")
			require.Nil(t, out)
		})
	}
}

func TestKnownBOMLinkPrefixRefAndExternalLink(t *testing.T) {
	for _, spec := range []string{"1.6", "1.7"} {
		t.Run(spec, func(t *testing.T) {
			const local = "urn:cdx:30dc6832-7403-4767-8615-cc00fe70e5fc/1#tool"
			const external = "urn:cdx:fabc6832-7403-4767-8615-cc00fe70e5fc/3#external"
			base := document(spec, object{"type": "library", "name": "original ref owner", "bom-ref": local})
			scan := document(spec,
				object{"type": "application", "name": "scan tool", "bom-ref": local},
				object{
					"type": "library", "name": "scan finding", "bom-ref": "finding",
					"evidence": object{"identity": object{"field": "name", "tools": []any{local, external}}},
				},
			)
			out := mergeForTest(t, []byte(jsonKey(base)), []byte(jsonKey(scan)))
			require.Equal(t, "original ref owner", byComponentRef(t, out, local)["name"])
			finding := arrayField(out, "components")[2].(map[string]any)
			refs := arrayField(objectField(objectField(finding, "evidence"), "identity"), "tools")
			require.Len(t, refs, 2)
			require.NotEqual(t, local, refs[0])
			require.Equal(t, "scan tool", byComponentRef(t, out, refs[0].(string))["name"])
			require.Equal(t, external, refs[1])
		})
	}
}

func TestMergesMatchedCertificateEvidenceAndReplaysNestedLicenseRef(t *testing.T) {
	for _, spec := range []string{"1.6", "1.7"} {
		t.Run(spec, func(t *testing.T) {
			const licenseRef = "evidence-license"
			fingerprint := strings.Repeat("a", 64)
			oldCert := certificate("original", fingerprint)
			oldIdentity := object{"field": "name", "concludedValue": "original name"}
			oldStack := object{"frames": []any{object{"module": "original"}}}
			oldCert["evidence"] = object{
				"identity": oldIdentity, "callstack": oldStack,
				"licenses":  []any{object{"license": object{"id": "MIT", "bom-ref": licenseRef}}},
				"copyright": []any{object{"text": "original copyright"}},
			}
			incoming := certificate("incoming", fingerprint)
			incoming["evidence"] = object{
				"identity":  []any{oldIdentity, object{"field": "name", "concludedValue": "incoming name", "tools": []any{licenseRef}}},
				"callstack": object{"frames": []any{object{"module": "incoming"}}},
				"licenses":  []any{object{"license": object{"id": "Apache-2.0", "bom-ref": licenseRef}}},
				"copyright": []any{object{"text": "incoming copyright"}},
			}
			scanJSON := []byte(jsonKey(document(spec, incoming)))
			out := mergeForTest(t, []byte(jsonKey(document(spec, oldCert))), scanJSON)
			require.Len(t, arrayField(out, "components"), 1)
			evidence := objectField(byComponentRef(t, out, "original"), "evidence")
			require.Equal(t, oldStack, evidence["callstack"])
			require.Equal(t, []any{object{"text": "original copyright"}, object{"text": "incoming copyright"}}, evidence["copyright"])
			licenses := arrayField(evidence, "licenses")
			require.Len(t, licenses, 2)
			require.Equal(t, arrayField(objectField(oldCert, "evidence"), "licenses")[0], licenses[0])
			added := objectField(licenses[1].(map[string]any), "license")
			require.Equal(t, "Apache-2.0", added["id"])
			require.NotEqual(t, licenseRef, added["bom-ref"])
			identity := arrayField(evidence, "identity")
			require.Len(t, identity, 2)
			require.Equal(t, oldIdentity, identity[0])
			require.Equal(t, []any{added["bom-ref"]}, arrayField(identity[1].(map[string]any), "tools"))
			replay := mergeForTest(t, []byte(jsonKey(out)), scanJSON)
			require.Equal(t, out["components"], replay["components"])
		})
	}
}

func TestMatchedCertificateLicenseChoices(t *testing.T) {
	for _, spec := range []string{"1.6", "1.7"} {
		t.Run(spec, func(t *testing.T) {
			expression := []any{object{"expression": "MIT OR Apache-2.0"}}
			list := []any{object{"license": object{"id": "MIT"}}}
			for _, choices := range []struct{ original, addition []any }{
				{expression, list}, {list, expression},
			} {
				fingerprint := strings.Repeat("a", 64)
				oldCert, incoming := certificate("base", fingerprint), certificate("scan", fingerprint)
				oldCert["evidence"] = object{"licenses": choices.original}
				callstack := object{"frames": []any{object{"module": "scan"}}}
				incomingIdentity := object{"field": "name", "concludedValue": "incoming"}
				incoming["evidence"] = object{"licenses": choices.addition, "callstack": callstack, "identity": incomingIdentity}
				out := mergeForTest(t, []byte(jsonKey(document(spec, oldCert))), []byte(jsonKey(document(spec, incoming))))
				evidence := objectField(byComponentRef(t, out, "base"), "evidence")
				expected := choices.original
				if spec == "1.7" {
					expected = append(append([]any{}, expected...), choices.addition...)
				}
				require.Equal(t, expected, evidence["licenses"])
				require.Equal(t, callstack, evidence["callstack"])
				require.Equal(t, incomingIdentity, evidence["identity"])
			}
		})
	}
}

func TestMissingDocumentIdentifiers(t *testing.T) {
	input := []byte(jsonKey(document("1.7")))
	out := mergeForTest(t, input, input)
	require.NotContains(t, out, "serialNumber")
	require.Equal(t, json.Number("2"), out["version"])
	require.Equal(t, 1, toolCount(objectField(out, "metadata")))
}

func document(spec string, components ...any) object {
	doc := object{"bomFormat": "CycloneDX", "specVersion": spec}
	if len(components) > 0 {
		doc["components"] = components
	}
	return doc
}

func certificate(ref, sha256 string, locations ...any) object {
	value := object{
		"type": "cryptographic-asset", "name": "CN=shared.example", "bom-ref": ref,
		"cryptoProperties": object{"assetType": "certificate", "certificateProperties": object{"subjectName": "CN=shared.example"}},
	}
	if sha256 != "" {
		value["hashes"] = []any{object{"alg": "SHA-256", "content": sha256}}
	}
	if len(locations) > 0 {
		value["evidence"] = object{"occurrences": locations}
	}
	return value
}

func occurrence(path, root string, line int) object {
	return object{"location": path, "line": line, "additionalContext": jsonKey(object{"origin": object{"kind": "filesystem", "scope": root}})}
}

func mergeForTest(t *testing.T, input, scan []byte) object {
	t.Helper()
	output, err := Merge(input, scan, Options{GeneratorVersion: "7.8.9"})
	require.NoError(t, err)
	result, err := decode(output)
	require.NoError(t, err)
	return result
}

func byComponentRef(t *testing.T, doc object, ref string) object {
	t.Helper()
	for _, raw := range arrayField(doc, "components") {
		component := raw.(map[string]any)
		if stringField(component, "bom-ref") == ref {
			return component
		}
	}
	t.Fatalf("no component with ref %q", ref)
	return nil
}

func toolCount(metadata object) int {
	if legacy := arrayField(metadata, "tools"); legacy != nil {
		return len(legacy)
	}
	return len(arrayField(objectField(metadata, "tools"), "components"))
}

func occurrenceCount(component object) int {
	return len(arrayField(objectField(component, "evidence"), "occurrences"))
}
