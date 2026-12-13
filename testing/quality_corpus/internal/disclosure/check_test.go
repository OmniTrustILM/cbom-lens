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
			findings := probe.Inspect(raw)
			if len(findings) != 1 || findings[0] != (Finding{FixtureID: fixture.ID, Path: "$/object/0/value"}) {
				t.Fatal("escaped credential userinfo was not detected at the structural value path")
			}
		})
	}
}
