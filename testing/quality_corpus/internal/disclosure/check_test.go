package disclosure

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func TestInspectEscapedCredentialUserinfo(t *testing.T) {
	fixture, err := NewFixture(Spec{ID: "credential-userinfo", Material: "credential"})
	if err != nil {
		t.Fatal(err)
	}
	user, password, ok := strings.Cut(string(fixture.Copy), ":")
	if !ok || !strings.HasSuffix(password, "<%+~") {
		t.Fatal("fixture is missing the required credential shape")
	}
	probe := NewProbe([]Fixture{fixture})
	for _, tc := range []struct {
		name, user string
	}{
		{"original-user", user},
		{"different-user", "another-user"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			endpoint := url.URL{Scheme: "https", Host: "example.invalid", User: url.UserPassword(tc.user, password)}
			raw, err := json.Marshal(map[string]string{"url": endpoint.String()})
			if err != nil {
				t.Fatal("could not encode fixture payload")
			}
			findings, inspectErr := probe.Inspect(raw)
			if inspectErr != nil || len(findings) != 1 || findings[0] != (Finding{FixtureID: fixture.ID, Path: "$/object/0/value"}) {
				t.Fatal("escaped credential userinfo was not detected at the structural value path")
			}
		})
	}
}

func TestInspectEmbeddedJSON(t *testing.T) {
	fixture, err := NewFixture(Spec{ID: "credential-embedded-json", Material: "credential"})
	if err != nil {
		t.Fatal(err)
	}
	probe := NewProbe([]Fixture{fixture})
	encoded := marshalDisclosureTestJSON(t, string(fixture.Copy))
	duplicateObject := `{"duplicate":"clean","duplicate":` + encoded + "}"
	keyObject := "{" + encoded + `:"clean"}`
	wrap := func(embedded string) string {
		return marshalDisclosureTestJSON(t, map[string]string{"additionalContext": embedded})
	}
	for _, tc := range []struct {
		name, artifact, path string
	}{
		{"duplicate key", wrap(duplicateObject), "$/object/0/value/json/object/1/value"},
		{"object key", wrap(keyObject), "$/object/0/value/json/object/0/key"},
		{"string value", wrap(encoded), "$/object/0/value/json"},
		{"array value", wrap("[" + encoded + "]"), "$/object/0/value/json/array/0"},
		{"multiple encodings", wrap(marshalDisclosureTestJSON(t, duplicateObject)), "$/object/0/value/json/json/object/1/value"},
		{"quoted log token", "message=" + wrap(duplicateObject), "$/line/0/quoted/1/json/object/1/value"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			findings, inspectErr := probe.Inspect([]byte(tc.artifact))
			want := Finding{FixtureID: fixture.ID, Path: tc.path}
			if inspectErr != nil || len(findings) != 1 || findings[0] != want {
				t.Fatal("embedded JSON credential was not detected at the expected structural path")
			}
		})
	}
}

func marshalDisclosureTestJSON(t *testing.T, data any) string {
	t.Helper()
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal("could not encode fixture payload")
	}
	return string(raw)
}

func TestInspectEmbeddedJSONDepthLimit(t *testing.T) {
	fixture, err := NewFixture(Spec{ID: "credential-embedded-json", Material: "credential"})
	if err != nil {
		t.Fatal(err)
	}
	probe := NewProbe([]Fixture{fixture})
	nested := marshalDisclosureTestJSON(t, "clean")
	for range maxEmbeddedJSONDepth {
		nested = marshalDisclosureTestJSON(t, nested)
	}
	if findings, err := probe.Inspect([]byte(nested)); err != nil || len(findings) != 0 {
		t.Fatal("clean JSON at the embedded depth limit was rejected")
	}
	nested = marshalDisclosureTestJSON(t, nested)
	if findings, err := probe.Inspect([]byte(nested)); err != errEmbeddedJSONDepth || len(findings) != 0 {
		t.Fatal("expected incomplete inspection above the embedded depth limit")
	}
	artifact := []byte(nested + "\n" + string(fixture.Copy))
	findings, err := probe.Inspect(artifact)
	if err != errEmbeddedJSONDepth || len(findings) != 1 || findings[0] != (Finding{FixtureID: fixture.ID, Path: "$/bytes"}) {
		t.Fatal("an incomplete inspection must preserve confirmed raw findings")
	}
}

func TestInspectEmbeddedJSONByteBudget(t *testing.T) {
	const document = `{"value":"clean"}`
	artifact := []byte(marshalDisclosureTestJSON(t, []string{document, document}))
	scan := artifactScan{inspect: func([]byte, string) {}, remainingEmbeddedBytes: 2 * len(document)}
	if err := scan.artifact(artifact); err != nil || scan.remainingEmbeddedBytes != 0 {
		t.Fatal("clean JSON at the embedded byte limit was rejected")
	}
	scan.remainingEmbeddedBytes = 2*len(document) - 1
	if err := scan.artifact(artifact); err != errEmbeddedJSONBytes {
		t.Fatal("expected incomplete inspection above the cumulative embedded byte limit")
	}
}
