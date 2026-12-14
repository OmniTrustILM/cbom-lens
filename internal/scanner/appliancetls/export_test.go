package appliancetls

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/stretchr/testify/require"
)

func TestParseLimits(t *testing.T) {
	empty := `{"format":"f5-bigip-icontrol-rest-v1","virtuals":{"items":[]}`
	for _, tc := range []struct {
		name, input string
	}{
		{"bytes", strings.Repeat(" ", maxExportBytes+1)},
		{"depth", empty + `,"unrelated":` + strings.Repeat("[", maxJSONDepth) + "0" + strings.Repeat("]", maxJSONDepth) + "}"},
		{"objects", empty + `,"nonTLSProfiles":[` + strings.Repeat(`"/Tenant/tcp",`, maxObjects) + `"/Tenant/tcp"]}`},
		{"certificate entries", empty + `,"clientSSLProfiles":{"items":[{"fullPath":"/Tenant/tls","certKeyChain":[` +
			strings.Repeat(`{"cert":"/Tenant/a.crt"},`, maxCertificateChain) + `{"cert":"/Tenant/a.crt"}]}]}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Parse(strings.NewReader(tc.input))
			require.ErrorIs(t, err, ErrLimit)
			require.Empty(t, got)
		})
	}
}

func TestParseMalformedDoesNotRevealContent(t *testing.T) {
	const prefix = `{"format":"f5-bigip-icontrol-rest-v1","virtuals":{"items":[]}`
	for _, input := range []string{
		"",
		prefix + `,"duplicate-marker":1,"duplicate-marker":2}`,
		prefix + `,"revision":"https://host/private-marker"}`,
		prefix + `,"source":{"passphrase":"private-marker"}}`,
		prefix + `,"declaredProfileFields":"private-marker"}`,
		prefix + `,"source":"edge"}{}`,
		prefix + `,"clientSSLProfiles":{"items":["private-marker"]}}`,
		`{"format":"private-marker","virtuals":{"items":[]}}`,
		`{"format":"f5-bigip-icontrol-rest-v1"}`,
	} {
		got, err := Parse(strings.NewReader(input))
		require.Equal(t, ErrInvalid, err)
		require.Empty(t, got)
	}
	got, err := Parse(iotest.ErrReader(errors.New("private-read-error-marker")))
	require.Equal(t, ErrRead, err)
	require.Empty(t, got)
}

func TestUnspecifiedRevisionAndLocalCertificateOverride(t *testing.T) {
	input := `{
	  "format":"f5-bigip-icontrol-rest-v1",
	  "source":"edge",
	  "declaredProfileFields":true,
	  "virtuals":{"items":[
	    {"fullPath":"/Tenant/local","profilesReference":{"items":[{"fullPath":"/Common/standard","context":"clientside"},{"fullPath":"/Tenant/override","context":"clientside"}]}},
	    {"fullPath":"/Tenant/disabled","profilesReference":{"items":[{"fullPath":"/Tenant/disabled","context":"clientside"}]}},
	    {"fullPath":"/Tenant/proxy","profilesReference":{"items":[{"fullPath":"/Tenant/proxy","context":"clientside"}]}},
	    {"fullPath":"/Tenant/mismatch","profilesReference":{"items":[{"fullPath":"/Common/standard","context":"serverside"}]}},
	    {"fullPath":"/Tenant/claim","profilesReference":{"items":[{"fullPath":"/Common/standard","context":"clientside"}]}},
	    {"fullPath":"/Tenant/duplicate","profilesReference":{"items":[]}},
	    {"fullPath":"/Tenant/duplicate","profilesReference":{"items":[{"fullPath":"/Common/standard","context":"clientside"}]}}
	  ]},
	  "passthrough":["/Tenant/claim","/Tenant/absent","/Tenant/duplicate"],
	  "clientSSLProfiles":{"items":[
	    {"fullPath":"/Common/standard","mode":"enabled","ciphers":"DEFAULT","cert":"/Common/public.crt",
	     "proxySsl":"disabled","proxySslPassthrough":"disabled","sslForwardProxy":"disabled","sslForwardProxyBypass":"disabled"},
	    {"fullPath":"/Tenant/override","defaultsFrom":"/Common/standard","ciphers":"DEFAULT","certKeyChain":[]},
	    {"fullPath":"/Tenant/disabled","defaultsFrom":"/Common/standard","mode":"disabled"},
	    {"fullPath":"/Tenant/proxy","defaultsFrom":"/Common/standard","proxySsl":"enabled"}
	  ]},
	  "certificates":{"items":[{"fullPath":"/Common/public.crt"}]}
	}`
	e, err := Parse(strings.NewReader(input))
	require.NoError(t, err)
	property, err := e.Property()
	require.NoError(t, err)
	require.NotContains(t, property.Value, `"revision"`)
	require.Equal(t, model.SourceID("edge"), e.Source)

	profiles := make(map[string]model.TLSConfigurationProfile)
	for _, p := range e.Profiles {
		profiles[p.Ref] = p
	}
	require.Equal(t, "/Common/standard", profiles["/Tenant/override"].Parent)
	require.Len(t, profiles["/Common/standard"].Certificates, 1)
	require.Empty(t, profiles["/Tenant/override"].Certificates)
	require.Equal(t, "/Tenant/override", profiles["/Tenant/override"].Settings["ciphers"].Profile)
	require.Equal(t, "disabled", profiles["/Tenant/disabled"].Settings["mode"].Value)

	listeners := make(map[string]model.TLSConfigurationListener)
	for _, l := range e.Listeners {
		listeners[l.Ref] = l
	}
	require.Equal(t, "termination", listeners["/Tenant/local"].Mode)
	require.Len(t, listeners["/Tenant/local"].Bindings, 2)
	require.NotContains(t, listeners, "/Tenant/duplicate")
	require.Empty(t, listeners["/Tenant/mismatch"].Bindings)
	for _, ref := range []string{"/Tenant/claim", "/Tenant/proxy", "/Tenant/disabled", "/Tenant/mismatch"} {
		require.Equal(t, "unknown", listeners[ref].Mode)
	}
	require.Len(t, listeners["/Tenant/claim"].Bindings, 1)
	require.Len(t, listeners["/Tenant/proxy"].Bindings, 1)

	codes := issueCodes(e)
	require.Contains(t, codes, "conflicting-listener")
	require.Contains(t, codes, "profile-side-mismatch")
	require.Contains(t, codes, "passthrough-conflict")
	require.Contains(t, codes, "unresolved-passthrough-listener")
}

func TestDeclaredProfileModeRequiresKnownSwitches(t *testing.T) {
	input := `{
	  "format":"f5-bigip-icontrol-rest-v1",
	  "declaredProfileFields":true,
	  "virtuals":{"items":[
	    {"fullPath":"/P/omitted","profilesReference":{"items":[{"fullPath":"/P/omitted","context":"clientside"}]}},
	    {"fullPath":"/P/known","profilesReference":{"items":[{"fullPath":"/P/known","context":"clientside"}]}},
	    {"fullPath":"/P/bypassed","profilesReference":{"items":[{"fullPath":"/P/bypassed","context":"clientside"}]}}
	  ]},
	  "clientSSLProfiles":{"items":[
	    {"fullPath":"/P/base","mode":"enabled","proxySsl":"disabled","proxySslPassthrough":"disabled","sslForwardProxy":"disabled"},
	    {"fullPath":"/P/omitted","defaultsFrom":"/P/base"},
	    {"fullPath":"/P/known","defaultsFrom":"/P/base","sslForwardProxyBypass":"disabled"},
	    {"fullPath":"/P/bypassed","defaultsFrom":"/P/base","sslForwardProxyBypass":"enabled"}
	  ]}
	}`
	e, err := Parse(strings.NewReader(input))
	require.NoError(t, err)
	require.Empty(t, e.Issues)

	wantModes := map[string]string{
		"/P/omitted":  "unknown",
		"/P/known":    "termination",
		"/P/bypassed": "unknown",
	}
	require.Len(t, e.Listeners, len(wantModes))
	for _, listener := range e.Listeners {
		require.Len(t, listener.Bindings, 1)
		require.Equal(t, listener.Ref, listener.Bindings[0].Profile)
		require.Equal(t, wantModes[listener.Ref], listener.Mode, listener.Ref)
	}
}

func TestProfileInheritanceLimitDoesNotCreateEdges(t *testing.T) {
	profiles := make([]map[string]string, 0, maxInheritance+1)
	for i := range maxInheritance + 1 {
		profile := map[string]string{"fullPath": fmt.Sprintf("/P/p%d", i)}
		if i < maxInheritance {
			profile["defaultsFrom"] = fmt.Sprintf("/P/p%d", i+1)
		} else {
			profile["mode"] = "enabled"
		}
		profiles = append(profiles, profile)
	}
	encoded, err := json.Marshal(profiles)
	require.NoError(t, err)
	input := `{"format":"f5-bigip-icontrol-rest-v1","declaredProfileFields":true,"virtuals":{"items":[]},"clientSSLProfiles":{"items":` + string(encoded) + `}}`
	e, err := Parse(strings.NewReader(input))
	require.NoError(t, err)

	require.Len(t, e.Profiles, maxInheritance+1)
	require.Equal(t, "/P/p0", e.Profiles[0].Ref)
	require.True(t, e.Profiles[0].Incomplete)
	require.Empty(t, e.Profiles[0].Parent)
	require.Empty(t, e.Profiles[0].Settings)
	require.Equal(t, "/P/p1", e.Profiles[1].Ref)
	require.False(t, e.Profiles[1].Incomplete)
	require.Equal(t, "/P/p2", e.Profiles[1].Parent)
	require.Equal(t, "enabled", e.Profiles[1].Settings["mode"].Value)
	require.Equal(t, []string{"inheritance-limit"}, issueCodes(e))
}

func TestExportKeepsConflictsAndOmitsUnsafeReferences(t *testing.T) {
	input := `{
	  "format":"f5-bigip-icontrol-rest-v1",
	  "revision":"review-2",
	  "virtuals":{"items":[
	    {"fullPath":"/Zone/listener","pool":"https://internal/private-marker","profilesReference":{"items":[
	      {"fullPath":"/Zone/local","context":"clientside"},
	      {"fullPath":"/Zone/kind","context":"clientside"},
	      {"fullPath":"/Zone/unknown","context":"all"},
	      {"fullPath":"https://internal/private-marker","context":"clientside"}
	    ]}}
	  ]},
	  "nonTLSProfiles":["/Zone/kind", "https://internal/private-marker"],
	  "clientSSLProfiles":{"items":[
	    {"fullPath":"/Zone/local","defaultsFrom":"/Zone/parent","ciphers":"PRIVATE_KEY@synthetic/forbidden!","cert":"/Zone/double.crt"},
	    {"fullPath":"/Zone/missing","defaultsFrom":"/Zone/missing-parent"},
	    {"fullPath":"/Zone/invalid","defaultsFrom":"https://internal/private-marker","cert":"https://internal/private-marker"},
	    {"fullPath":"/Zone/parent"}, {"fullPath":"/Zone/parent"},
	    {"fullPath":"/Zone/kind","mode":"enabled"},
	    {"fullPath":"local","mode":"enabled"}
	  ]},
	  "certificates":{"items":[{"fullPath":"/Zone/double.crt"},{"fullPath":"/Zone/double.crt"}]}
	}`
	e, err := Parse(strings.NewReader(input))
	require.NoError(t, err)
	require.Equal(t, model.SourceID("review-2"), e.Revision)
	require.Empty(t, e.Certificates)
	require.Len(t, e.Listeners, 1)
	require.Len(t, e.Listeners[0].Bindings, 1)
	require.Equal(t, "/Zone/local", e.Listeners[0].Bindings[0].Profile)
	require.Equal(t, "unknown", e.Listeners[0].Mode)
	require.Subset(t, issueCodes(e), []string{
		"invalid-declaration", "invalid-backend-reference", "invalid-profile-reference", "invalid-profile", "invalid-parent",
		"missing-parent", "conflicting-parent", "invalid-setting", "conflicting-certificate", "invalid-certificate-reference",
		"conflicting-profile-kind", "unknown-profile-side",
	})
	serialized, err := e.Property()
	require.NoError(t, err)
	require.NotContains(t, serialized.Value, "private-marker")
	require.NotContains(t, serialized.Value, "PRIVATE_KEY")
}

func issueCodes(e Export) []string {
	var codes []string
	for _, issue := range e.Issues {
		codes = append(codes, issue.Code)
	}
	return codes
}
