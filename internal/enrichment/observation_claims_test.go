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
