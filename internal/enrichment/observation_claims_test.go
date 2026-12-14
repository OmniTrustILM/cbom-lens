package enrichment

import (
	"bytes"
	"os"
	"testing"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/observations"
	"github.com/stretchr/testify/require"
)

func TestEnrichImportedObservationClaims(t *testing.T) {
	example, err := os.ReadFile("../../docs/examples/observations/filesystem.json")
	require.NoError(t, err)
	secondOrigin := bytes.Replace(example, []byte(`"filesystem-fixture"`), []byte(`"second-fixture"`), 1)
	newRelease := bytes.Replace(example, []byte(`"2.1.0"`), []byte(`"2.2.0"`), 1)

	for _, spec := range []string{"1.6", "1.7"} {
		t.Run(spec, func(t *testing.T) {
			scan := importedBOMForTest(t, spec, example, secondOrigin)
			scanDoc, err := decode(scan)
			require.NoError(t, err)
			imported := observationCertificates(scanDoc)
			require.Len(t, imported, 2)
			collidingNativeRef := stringField(imported[0], bomRefField)
			digest := fingerprint(imported[0])
			require.NotEmpty(t, digest)
			base := document(spec, certificate(collidingNativeRef, digest, occurrence("native.pem", "/native", 1)))
			f5Property := object{"name": "cbom-lens:f5:configuration", "value": `{"coverage":"partial"}`}
			base["metadata"] = object{"properties": []any{f5Property}}

			scanMetadata := objectField(scanDoc, "metadata")
			retained := selectObservationProperties(scanMetadata, model.ExternalObservationSourceProperty, model.ExternalObservationCoverageProperty)
			require.Len(t, retained, 4)
			scanMetadata["properties"] = append(arrayField(scanMetadata, "properties"),
				object{"name": "unrelated-scan-property", "value": "skip"})
			scan = []byte(jsonKey(scanDoc))
			out := mergeForTest(t, []byte(jsonKey(base)), scan)
			properties := arrayField(objectField(out, "metadata"), "properties")
			require.Equal(t, append([]any{f5Property}, retained...), properties)
			native := byComponentRef(t, out, collidingNativeRef)
			require.Equal(t, 1, occurrenceCount(native))
			require.Empty(t, arrayField(native, "properties"))
			currentCerts := observationCertificates(out)
			require.Len(t, currentCerts, 2)
			for _, cert := range currentCerts {
				require.NotEqual(t, collidingNativeRef, stringField(cert, bomRefField))
				require.Equal(t, digest, fingerprint(cert))
				require.Equal(t, 1, occurrenceCount(cert))
				require.Len(t, selectObservationProperties(cert, model.ExternalObservationRelationshipProperty), 1)
			}
			replay := mergeForTest(t, []byte(jsonKey(out)), scan)
			require.Equal(t, out["components"], replay["components"])
			require.Equal(t, properties, arrayField(objectField(replay, "metadata"), "properties"))

			updated := mergeForTest(t, []byte(jsonKey(out)), importedBOMForTest(t, spec, newRelease))
			updatedCerts := observationCertificates(updated)
			require.Len(t, updatedCerts, 2)
			for i, cert := range updatedCerts {
				require.Equal(t, currentCerts[i][bomRefField], cert[bomRefField])
				if occurrenceCount(cert) == 1 {
					require.Equal(t, currentCerts[i], cert)
					continue
				}
				require.Equal(t, 2, occurrenceCount(cert))
				require.Len(t, selectObservationProperties(cert, model.ExternalObservationAssetProperty), 2)
				require.Len(t, selectObservationProperties(cert, model.ExternalObservationRelationshipProperty), 2)
				records := arrayField(objectField(cert, evidenceField), occurrencesField)
				observed := records[len(records)-1].(map[string]any)
				context, err := decode([]byte(stringField(observed, "additionalContext")))
				require.NoError(t, err)
				require.Equal(t, "2.2.0", stringField(objectField(objectField(context, "externalClaim"), "collector"), "version"))
			}
			require.Equal(t, 3, occurrenceCount(updatedCerts[0])+occurrenceCount(updatedCerts[1]))
		})
	}
}

func TestEnrichImportedSignatureConflicts(t *testing.T) {
	example, err := os.ReadFile("../../docs/examples/observations/filesystem.json")
	require.NoError(t, err)
	// Reuse the same source-local ID with different facts. The scoped claim
	// keys, rather than the source-local ID, distinguish these targets.
	other := bytes.Replace(example, []byte(`"1.2.840.10045.4.3.2"`), []byte(`"1.2.840.10045.4.3.3"`), 1)
	unresolved := bytes.Replace(example, []byte(`"to": "signature"`), []byte(`"unresolved": "signature"`), 1)
	require.NotEqual(t, example, other)
	require.NotEqual(t, example, unresolved)

	for _, spec := range []string{"1.6", "1.7"} {
		t.Run(spec, func(t *testing.T) {
			first := importedBOMForTest(t, spec, example)
			second := importedBOMForTest(t, spec, other)
			combined := importedBOMForTest(t, spec, example, other)
			unknown := importedBOMForTest(t, spec, unresolved)

			initial, err := decode(first)
			require.NoError(t, err)
			collidingRef := importedCertificateSignature(t, spec, singleObservationCertificate(t, initial))
			require.NotEmpty(t, collidingRef)
			combinedDoc, err := decode(combined)
			require.NoError(t, err)
			unknownDoc, err := decode(unknown)
			require.NoError(t, err)
			wantClaims := append(
				selectObservationProperties(singleObservationCertificate(t, combinedDoc), model.ExternalObservationRelationshipProperty),
				selectObservationProperties(singleObservationCertificate(t, unknownDoc), model.ExternalObservationRelationshipProperty)...,
			)
			require.Len(t, wantClaims, 3)

			for _, test := range []struct {
				name            string
				initial, update []byte
			}{
				{"combined conflict", first, combined},
				{"second claim", first, second},
				{"reverse order", second, first},
			} {
				t.Run(test.name, func(t *testing.T) {
					const keyRef = "unrelated-public-key"
					unrelatedAlgorithm := object{
						"type": "cryptographic-asset", "name": "unrelated algorithm", bomRefField: collidingRef,
						"cryptoProperties": object{"assetType": "algorithm"},
					}
					publicKey := object{
						"type": "cryptographic-asset", "name": "unrelated public key", bomRefField: keyRef,
						"cryptoProperties": object{"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": object{"type": "public-key"}},
					}
					base := document(spec, unrelatedAlgorithm, publicKey)
					out := mergeForTest(t, []byte(jsonKey(base)), test.initial)
					cert := singleObservationCertificate(t, out)
					oldSignature := importedCertificateSignature(t, spec, cert)
					require.NotEmpty(t, oldSignature)
					require.NotEqual(t, collidingRef, oldSignature)
					target := byComponentRef(t, out, oldSignature)
					require.Len(t, selectObservationProperties(target, model.ExternalObservationAssetProperty), 1)

					props := certificateProperties(cert)
					otherLinks := []any{object{"type": "publicKey", "ref": keyRef}, object{"type": "algorithm", "ref": collidingRef}}
					if spec == "1.6" {
						props["subjectPublicKeyRef"] = keyRef
					} else {
						props["relatedCryptographicAssets"] = append(arrayField(props, "relatedCryptographicAssets"), otherLinks...)
					}
					withUnknown := mergeForTest(t, []byte(jsonKey(out)), unknown)
					require.Equal(t, props, certificateProperties(singleObservationCertificate(t, withUnknown)))

					conflicted := mergeForTest(t, []byte(jsonKey(withUnknown)), test.update)
					cert = singleObservationCertificate(t, conflicted)
					finalProps := certificateProperties(cert)
					require.NotContains(t, finalProps, "signatureAlgorithmRef")
					if spec == "1.6" {
						require.Equal(t, keyRef, finalProps["subjectPublicKeyRef"])
					} else {
						require.Equal(t, otherLinks, arrayField(finalProps, "relatedCryptographicAssets"))
					}
					require.ElementsMatch(t, wantClaims, selectObservationProperties(cert, model.ExternalObservationRelationshipProperty))
					for _, replay := range [][]byte{first, second, combined} {
						replayed := mergeForTest(t, []byte(jsonKey(conflicted)), replay)
						require.Equal(t, conflicted["components"], replayed["components"])
					}
				})
			}
		})
	}
}

func singleObservationCertificate(t *testing.T, doc object) object {
	t.Helper()
	certs := observationCertificates(doc)
	require.Len(t, certs, 1)
	return certs[0]
}

func importedCertificateSignature(t *testing.T, spec string, cert object) string {
	t.Helper()
	props := certificateProperties(cert)
	if spec == "1.6" {
		return stringField(props, "signatureAlgorithmRef")
	}
	links := arrayField(props, "relatedCryptographicAssets")
	require.Len(t, links, 1)
	link := links[0].(map[string]any)
	require.Equal(t, "algorithm", stringField(link, "type"))
	return stringField(link, "ref")
}

func certificateProperties(cert object) object {
	return objectField(objectField(cert, "cryptoProperties"), "certificateProperties")
}

func TestEnrichImportedServiceNamesReplay(t *testing.T) {
	tls, err := os.ReadFile("../../docs/examples/observations/tls.json")
	require.NoError(t, err)
	https := bytes.Replace(tls, []byte(`"service": "tls"`), []byte(`"service": "https"`), 1)
	require.NotEqual(t, tls, https)

	for _, spec := range []string{"1.6", "1.7"} {
		t.Run(spec, func(t *testing.T) {
			combined := importedBOMForTest(t, spec, tls, https)
			initial, err := decode(combined)
			require.NoError(t, err)
			components := arrayField(initial, "components")
			require.Len(t, components, 1)
			protocol := components[0].(map[string]any)
			require.Equal(t, 2, occurrenceCount(protocol))

			for _, constituent := range [][]byte{tls, https} {
				replayed := mergeForTest(t, combined, importedBOMForTest(t, spec, constituent))
				require.Equal(t, 2, occurrenceCount(byComponentRef(t, replayed, stringField(protocol, bomRefField))))
				require.Equal(t, initial["components"], replayed["components"])
				require.Equal(t, initial["services"], replayed["services"])
			}

			serviceNames := make(map[string]string)
			for _, raw := range arrayField(initial, "services") {
				service := raw.(map[string]any)
				serviceNames[stringField(service, bomRefField)] = stringField(service, "name")
			}
			require.Len(t, serviceNames, 2)
			for _, raw := range arrayField(objectField(protocol, evidenceField), occurrencesField) {
				context, err := decode([]byte(stringField(raw.(map[string]any), "additionalContext")))
				require.NoError(t, err)
				label := stringField(objectField(context, "target"), "service")
				require.Equal(t, label, serviceNames[stringField(context, "serviceRef")])
			}
		})
	}
}

func importedBOMForTest(t *testing.T, spec string, documents ...[]byte) []byte {
	t.Helper()
	var inputs []observations.Document
	for _, raw := range documents {
		doc, err := observations.Read(bytes.NewReader(raw))
		require.NoError(t, err)
		inputs = append(inputs, doc)
	}
	var out bytes.Buffer
	require.NoError(t, observations.WriteBOM(t.Context(), &out, spec, "dev", inputs))
	return out.Bytes()
}

func observationCertificates(document object) []object {
	var certificates []object
	for _, raw := range arrayField(document, "components") {
		component := raw.(map[string]any)
		if stringField(objectField(component, "cryptoProperties"), "assetType") == "certificate" {
			if _, supplied := observationAssetKey(component); supplied {
				certificates = append(certificates, component)
			}
		}
	}
	return certificates
}
