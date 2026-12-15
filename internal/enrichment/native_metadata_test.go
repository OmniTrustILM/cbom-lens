package enrichment

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/stretchr/testify/require"
)

const (
	nativeEvidenceName = "cbom-lens:enrichment:native-evidence:v1"
	nativeCoverageName = "cbom-lens:scan:coverage:v1"
	nativeWindowName   = "cbom-lens:observation:window:v1"
	nativeExportName   = "cbom-lens:appliance-tls:export:v1"
	nativePolicyName   = "cbom-lens:jvm-policy:file:v1"
	nativeSourceName   = "cbom-lens:source:id"
	nativeNetworkName  = "cbom-lens:network:id"

	firstNativeSerial  = "urn:uuid:30dc6832-7403-4767-8615-cc00fe70e5fc"
	secondNativeSerial = "urn:uuid:4059bfb5-5776-43a6-8884-ac6be94616a1"
	nativeTimestamp    = "2026-01-15T12:00:00Z"
)

func TestEnrichNativeMetadata(t *testing.T) {
	gates := []struct {
		name string
		test func(*testing.T, string)
	}{
		{"metadata-only", testNativeMetadataOnly},
		{"scope-collision", testNativeScopeCollision},
		{"same-source-conflict", testNativeSameSourceConflict},
		{"window-replay", testNativeWindowReplay},
		{"chain-and-external", testNativeChainAndExternal},
	}
	for _, spec := range []string{"1.6", "1.7"} {
		t.Run(spec, func(t *testing.T) {
			for _, gate := range gates {
				t.Run(gate.name, func(t *testing.T) {
					gate.test(t, spec)
				})
			}
		})
	}
}

func testNativeMetadataOnly(t *testing.T, spec string) {
	config := fixtureProperty(nativeExportName, `{ "role":"configuration", "producerExtension":{"enabled":true} }`)
	source := fixtureProperty(nativeSourceName, "fixture-a")
	unrelated := fixtureProperty("vendor:configuration", "skip")
	legacy := fixtureProperty("cbom_lens_files_total", "22")
	empty := fixtureProperty(nativePolicyName, "")
	base := document(spec)
	base["metadata"] = object{"properties": []any{empty}}
	withoutClaims := mergeNativeFixture(t, base, nativeScanFixture(spec, unrelated, legacy, empty))
	require.Equal(t, []any{empty}, arrayField(objectField(withoutClaims, "metadata"), "properties"))

	for _, test := range []struct {
		name     string
		revision json.Number
		want     json.Number
	}{
		{"default-revision", "", "1"},
		{"exact-revision", "9007199254740993", "9007199254740993"},
	} {
		t.Run(test.name, func(t *testing.T) {
			scan := nativeScanFixture(spec, config, unrelated, source, legacy, empty)
			if test.revision != "" {
				scan["version"] = test.revision
			}
			out := mergeNativeFixture(t, base, scan)
			require.Empty(t, arrayField(out, "components"))
			require.Equal(t, json.Number("2"), out["version"])
			groups := nativeFixtureGroups(out)
			requireNativeGroup(t, groups, object{"version": test.want, "properties": []any{config, source}})
			require.Equal(t, append([]any{empty}, groups...), arrayField(objectField(out, "metadata"), "properties"))

			replayed := mergeNativeFixture(t, out, scan)
			require.Equal(t, groups, nativeFixtureGroups(replayed))
			require.Equal(t, json.Number("3"), replayed["version"])
			require.Equal(t, 2, toolCount(objectField(replayed, "metadata")))
		})
	}
}

func testNativeScopeCollision(t *testing.T, spec string) {
	first := nativeScanFixture(spec,
		fixtureProperty(nativeSourceName, "fixture-a"), fixtureProperty(nativeNetworkName, "network-a"),
		fixtureProperty(nativeCoverageName, `{"sources":[{"id":"source-1","outcome":"complete"}]}`))
	second := nativeScanFixture(spec,
		fixtureProperty(nativeSourceName, "fixture-b"), fixtureProperty(nativeNetworkName, "network-b"),
		fixtureProperty(nativeCoverageName, `{"sources":[{"id":"source-1","outcome":"partial","reasons":["sampling"]}]}`))
	objectField(second, "metadata")["timestamp"] = nativeTimestamp
	out := mergeNativeFixture(t, document(spec), first)
	requireNativeGroup(t, nativeFixtureGroups(out), nativeGroupFixture(first, "1"))

	out = mergeNativeFixture(t, out, second)
	groups := nativeFixtureGroups(out)
	require.Len(t, groups, 2, "one native evidence group per source")
	checkNativeGroup(t, groups[0], nativeGroupFixture(first, "1"))
	checkNativeGroup(t, groups[1], nativeGroupFixture(second, "1"))
	require.Equal(t, groups, arrayField(objectField(out, "metadata"), "properties"))
}

func testNativeSameSourceConflict(t *testing.T, spec string) {
	source := fixtureProperty(nativeSourceName, "fixture-a")
	first := nativeScanFixture(spec, source,
		fixtureProperty(nativeCoverageName, `{"sources":[{"id":"source-1","kind":"filesystem","scope":"filesystem_root","unit":"filesystem_entries","outcome":"complete","counts":{"considered":8,"inspected":8,"excluded":0,"failed":0}}]}`))
	second := nativeScanFixture(spec, source,
		fixtureProperty(nativeCoverageName, `{"sources":[{"id":"source-1","kind":"filesystem","scope":"filesystem_root","unit":"filesystem_entries","outcome":"partial","counts":{"considered":8,"inspected":3,"excluded":0,"failed":5},"reasons":["permission_denied"]}]}`))
	for _, scan := range []object{first, second} {
		scan["serialNumber"] = firstNativeSerial
		scan["version"] = json.Number("7")
		objectField(scan, "metadata")["timestamp"] = nativeTimestamp
	}
	out := mergeNativeFixture(t, document(spec), first)
	out = mergeNativeFixture(t, out, second)
	groups := nativeFixtureGroups(out)
	require.Len(t, groups, 2, "both original native evidence groups")
	checkNativeGroup(t, groups[0], nativeGroupFixture(first, "7"))
	checkNativeGroup(t, groups[1], nativeGroupFixture(second, "7"))
	require.Equal(t, groups, arrayField(objectField(out, "metadata"), "properties"))
}

func testNativeWindowReplay(t *testing.T, spec string) {
	first := nativeScanFixture(spec,
		fixtureProperty(nativeWindowName, `{"attribution":{"listener":"192.0.2.10:443","side":"client-facing"},"start":"2026-01-15T12:00:00Z","end":"2026-01-15T12:00:01Z","accepted":4,"replays":1,"loss":{"late":1},"incomplete":true}`),
		fixtureProperty(nativeCoverageName, `{"sources":[{"id":"source-1","outcome":"partial","unit":"observation_records","counts":{"considered":6,"inspected":4,"excluded":1,"failed":1}}]}`))
	second := nativeScanFixture(spec,
		fixtureProperty(nativeWindowName, `{"attribution":{"listener":"192.0.2.10:443","side":"client-facing"},"start":"2026-01-15T12:00:01Z","end":"2026-01-15T12:00:02Z","accepted":0,"replays":0}`),
		fixtureProperty(nativeCoverageName, `{"sources":[{"id":"source-1","outcome":"complete","unit":"observation_records","counts":{"considered":0,"inspected":0,"excluded":0,"failed":0}}]}`))
	first["serialNumber"] = firstNativeSerial
	out := mergeNativeFixture(t, document(spec), first)
	out = mergeNativeFixture(t, out, second)
	groups := nativeFixtureGroups(out)
	require.Len(t, groups, 2, "one native evidence group per observation window")
	checkNativeGroup(t, groups[0], nativeGroupFixture(first, "1"))
	checkNativeGroup(t, groups[1], nativeGroupFixture(second, "1"))
	replayed := mergeNativeFixture(t, out, first)
	require.Equal(t, groups, nativeFixtureGroups(replayed))
	require.Equal(t, json.Number("4"), replayed["version"])
	require.Equal(t, 3, toolCount(objectField(replayed, "metadata")))

	first["serialNumber"] = secondNativeSerial
	distinct := mergeNativeFixture(t, replayed, first)
	got := nativeFixtureGroups(distinct)
	require.Len(t, got, 3)
	require.Equal(t, groups, got[:2])
	checkNativeGroup(t, got[2], nativeGroupFixture(first, "1"))

	first["version"] = json.Number("2")
	updated := mergeNativeFixture(t, distinct, first)
	revised := nativeFixtureGroups(updated)
	require.Len(t, revised, 4)
	require.Equal(t, got, revised[:3])
	checkNativeGroup(t, revised[3], nativeGroupFixture(first, "2"))

	objectField(first, "metadata")["timestamp"] = nativeTimestamp
	timestamped := nativeFixtureGroups(mergeNativeFixture(t, updated, first))
	require.Len(t, timestamped, 5)
	require.Equal(t, revised, timestamped[:4])
	checkNativeGroup(t, timestamped[4], nativeGroupFixture(first, "2"))
}

func testNativeChainAndExternal(t *testing.T, spec string) {
	example, err := os.ReadFile("../../docs/examples/observations/tls.json")
	require.NoError(t, err)
	external, err := decode(importedBOMForTest(t, spec, example))
	require.NoError(t, err)
	externalMetadata := objectField(external, "metadata")
	externalEvidence := selectObservationProperties(externalMetadata,
		model.ExternalObservationSourceProperty, model.ExternalObservationCoverageProperty)
	require.Len(t, externalEvidence, 2)
	components := arrayField(external, "components")
	require.NotEmpty(t, components)
	claim := selectObservationProperties(components[0].(object), model.ExternalObservationRelationshipProperty)
	require.Len(t, claim, 1)
	require.Contains(t, stringField(claim[0].(object), "value"), `"unresolved":"alias-edge-server"`)

	base := document(spec)
	base["serialNumber"] = secondNativeSerial
	base["version"] = json.Number("12")
	baseProperty := fixtureProperty(nativeSourceName, "base-source")
	baseMetadata := object{
		"component":  object{"type": "application", "name": "original subject", "bom-ref": "base-subject"},
		"properties": []any{baseProperty},
		"timestamp":  "2026-01-01T00:00:00Z",
	}
	base["metadata"] = baseMetadata
	externalOnly := mergeNativeFixture(t, base, external)
	require.Empty(t, nativeFixtureGroups(externalOnly))

	firstPolicy := fixtureProperty(nativePolicyName, `{"path":"conf/java.security","custom":"extra"}`)
	secondPolicy := fixtureProperty(nativePolicyName, `{"path":"lib/security/java.security"}`)
	first := nativeScanFixture(spec, firstPolicy, secondPolicy, firstPolicy)
	raw := fixtureProperty(nativeSourceName, "chain-source")
	externalMetadata["properties"] = append(arrayField(externalMetadata, "properties"), raw)
	chain := mergeNativeFixture(t, external, first)
	chainGroups := nativeFixtureGroups(chain)
	requireNativeGroup(t, chainGroups, nativeGroupFixture(first, "1"))

	// Exercise byte-for-byte pass-through, including producer whitespace.
	chainGroup := fixtureProperty(nativeEvidenceName, " "+stringField(chainGroups[0].(object), "value")+" ")
	chainMetadata := objectField(chain, "metadata")
	chainMetadata["properties"] = append(append(externalEvidence, raw), chainGroup, fixtureProperty(nativeEvidenceName, ""))
	out := mergeNativeFixture(t, base, chain)
	groups := nativeFixtureGroups(out)
	require.Len(t, groups, 2)
	require.Equal(t, chainGroup, groups[0])
	checkNativeGroup(t, groups[1], nativeGroupFixture(chain, "2", raw))

	wantProperties := append(append([]any{baseProperty}, externalEvidence...), groups...)
	replayed := mergeNativeFixture(t, out, chain)
	for _, result := range []object{out, replayed} {
		metadata := objectField(result, "metadata")
		require.Equal(t, wantProperties, arrayField(metadata, "properties"))
		require.Equal(t, base["serialNumber"], result["serialNumber"])
		require.Equal(t, baseMetadata["component"], metadata["component"])
		require.Equal(t, baseMetadata["timestamp"], metadata["timestamp"])
		require.Equal(t, external["components"], result["components"])
		require.Equal(t, external["services"], result["services"])
	}
	require.Equal(t, json.Number("13"), out["version"])
	require.Equal(t, json.Number("14"), replayed["version"])
	require.Equal(t, 1, toolCount(objectField(out, "metadata")))
	require.Equal(t, 2, toolCount(objectField(replayed, "metadata")))
}

func fixtureProperty(name, value string) object {
	return object{"name": name, "value": value}
}

func nativeScanFixture(spec string, properties ...any) object {
	scan := document(spec)
	scan["metadata"] = object{"properties": properties}
	return scan
}

func mergeNativeFixture(t *testing.T, base, scan object) object {
	t.Helper()
	return mergeForTest(t, []byte(jsonKey(base)), []byte(jsonKey(scan)))
}

func nativeFixtureGroups(doc object) []any {
	var groups []any
	for _, raw := range arrayField(objectField(doc, "metadata"), "properties") {
		if stringField(raw.(object), "name") == nativeEvidenceName {
			groups = append(groups, raw)
		}
	}
	return groups
}

func nativeGroupFixture(scan object, version json.Number, properties ...any) object {
	metadata := objectField(scan, "metadata")
	if len(properties) == 0 {
		properties = arrayField(metadata, "properties")
	}
	group := object{"version": version, "properties": properties}
	if serial := stringField(scan, "serialNumber"); serial != "" {
		group["serialNumber"] = serial
	}
	if timestamp := stringField(metadata, "timestamp"); timestamp != "" {
		group["timestamp"] = timestamp
	}
	return group
}

func requireNativeGroup(t *testing.T, groups []any, expected object) {
	t.Helper()
	require.Len(t, groups, 1, "expected the incoming native evidence group")
	checkNativeGroup(t, groups[0], expected)
}

func checkNativeGroup(t *testing.T, raw any, expected object) {
	t.Helper()
	group, err := decode([]byte(stringField(raw.(object), "value")))
	require.NoError(t, err)
	require.Equal(t, expected, group)
}
