package tlsconfig

import (
	"encoding/json"
	"strings"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/stretchr/testify/require"
)

func TestConfiguredDetection(t *testing.T) {
	result, err := Parse("testdata", "profiles.cnf")
	require.NoError(t, err)
	config := configuration{
		root: "/authorized", entry: "profiles.cnf", location: "filesystem:///authorized/profiles.cnf", result: result,
	}
	detection := config.detection()
	require.Equal(t, "TLS-CONFIG", detection.Source)
	require.Equal(t, config.location, detection.Location)
	require.Len(t, detection.Components, 6)

	components := make(map[[2]string]cdx.Component)
	refs := make(map[string]bool)
	for _, component := range detection.Components {
		properties := configProperties(component)
		require.Equal(t, []string{"configured"}, properties["evidence"])
		require.NotContains(t, properties, "incomplete")
		require.NotContains(t, properties, "issue")
		require.Equal(t, cdx.CryptoAssetTypeProtocol, component.CryptoProperties.AssetType)
		require.Equal(t, cdx.CryptoProtocolTypeTLS, component.CryptoProperties.ProtocolProperties.Type)
		var source sourceRecord
		require.Len(t, properties["source"], 1)
		require.NoError(t, json.Unmarshal([]byte(properties["source"][0]), &source))
		require.Equal(t, config.root, source.Root)
		require.Equal(t, config.entry, source.Entry)
		key := [2]string{source.Profile, strings.Join(properties["scope"], "")}
		require.NotContains(t, components, key)
		components[key] = component
		require.NotContains(t, refs, component.BOMRef)
		refs[component.BOMRef] = true
	}

	profile := components[[2]string{"system_default", ""}]
	properties := configProperties(profile)
	require.JSONEq(t, `{"root":"/authorized","entry":"profiles.cnf","profile":"system_default","reference":{"file":"profiles.cnf","section":"profiles.registry","line":5}}`, properties["source"][0])
	require.Len(t, properties["setting"], 3)
	require.JSONEq(t, `{"kind":"MinProtocol","status":"resolved","source":{"file":"profiles.cnf","section":"baseline","line":10},"values":["TLSv1.2"]}`, properties["setting"][0])
	require.JSONEq(t, `{"kind":"MaxProtocol","status":"resolved","source":{"file":"profiles.cnf","section":"baseline","line":12},"values":["TLSv1.3"]}`, properties["setting"][1])
	require.JSONEq(t, `{"kind":"Groups","status":"resolved","source":{"file":"group-override.cnf","section":"baseline","line":1},"values":["X25519MLKEM768","secp256r1","SecP384r1MLKEM1024"]}`, properties["setting"][2])
	require.Empty(t, profile.CryptoProperties.ProtocolProperties.Version)
	require.Nil(t, profile.CryptoProperties.ProtocolProperties.CipherSuites)

	legacy := components[[2]string{"system_default", "tls-1.2-and-earlier"}]
	require.Equal(t, properties["source"], configProperties(legacy)["source"])
	require.JSONEq(t, `{"kind":"CipherString","status":"resolved","source":{"file":"profiles.cnf","section":"baseline","line":14}}`, configProperties(legacy)["setting"][0])
	require.Empty(t, legacy.CryptoProperties.ProtocolProperties.Version)
	require.Equal(t, []cdx.CipherSuite{{Name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}}, *legacy.CryptoProperties.ProtocolProperties.CipherSuites)

	modern := components[[2]string{"system_default", "tls-1.3"}]
	require.Equal(t, properties["source"], configProperties(modern)["source"])
	require.JSONEq(t, `{"kind":"Ciphersuites","status":"resolved","source":{"file":"profiles.cnf","section":"baseline","line":15}}`, configProperties(modern)["setting"][0])
	require.Equal(t, "1.3", modern.CryptoProperties.ProtocolProperties.Version)
	require.Equal(t, []cdx.CipherSuite{{Name: "TLS_AES_128_GCM_SHA256"}, {Name: "TLS_CHACHA20_POLY1305_SHA256"}}, *modern.CryptoProperties.ProtocolProperties.CipherSuites)

	application := components[[2]string{"application", ""}]
	require.JSONEq(t, `{"root":"/authorized","entry":"profiles.cnf","profile":"application","reference":{"file":"profiles.cnf","section":"profiles.registry","line":8}}`, configProperties(application)["source"][0])
	require.Len(t, configProperties(application)["setting"], 1)
	require.JSONEq(t, `{"kind":"MaxProtocol","status":"resolved","source":{"file":"profiles.cnf","section":"narrow.tls","line":21},"values":["None"]}`, configProperties(application)["setting"][0])
	empty := components[[2]string{"application", "tls-1.3"}]
	require.JSONEq(t, `{"kind":"Ciphersuites","status":"resolved","source":{"file":"profiles.cnf","section":"narrow.tls","line":22}}`, configProperties(empty)["setting"][0])
	require.Equal(t, &[]cdx.CipherSuite{}, empty.CryptoProperties.ProtocolProperties.CipherSuites)
	require.NotContains(t, components, [2]string{"application", "tls-1.2-and-earlier"})
	require.NotContains(t, components, [2]string{"separate", "tls-1.3"})

	require.Equal(t, detection, config.detection())
	for _, config := range []configuration{
		{root: "/another-root", entry: config.entry, result: result},
		{root: config.root, entry: "another.cnf", result: result},
	} {
		for _, component := range config.detection().Components {
			require.NotContains(t, refs, component.BOMRef)
		}
	}
}

func TestConfiguredDetection_Incomplete(t *testing.T) {
	result, err := Parse("testdata", "partial.cnf")
	require.NoError(t, err)
	config := configuration{root: "/authorized", entry: "partial.cnf", result: result}
	detection := config.detection()
	require.Len(t, detection.Components, 4)
	for _, component := range detection.Components {
		properties := configProperties(component)
		require.Equal(t, []string{"true"}, properties["incomplete"])
		require.Nil(t, component.CryptoProperties.ProtocolProperties.CipherSuites)
	}
	profile, legacy, modern := detection.Components[0], detection.Components[1], detection.Components[2]
	require.Len(t, configProperties(profile)["setting"], 3)
	require.JSONEq(t, `{"kind":"MinProtocol","status":"unresolved","source":{"file":"partial.cnf","section":"profile","line":10}}`, configProperties(profile)["setting"][0])
	require.JSONEq(t, `{"kind":"CipherString","status":"unresolved","source":{"file":"partial.cnf","section":"profile","line":8}}`, configProperties(legacy)["setting"][0])
	require.JSONEq(t, `{"kind":"Ciphersuites","status":"unresolved","source":{"file":"partial.cnf","section":"profile","line":9}}`, configProperties(modern)["setting"][0])
	require.Equal(t, "1.3", modern.CryptoProperties.ProtocolProperties.Version)

	diagnostics := detection.Components[3]
	require.JSONEq(t, `{"root":"/authorized","entry":"partial.cnf"}`, configProperties(diagnostics)["source"][0])
	issues := configProperties(diagnostics)["issue"]
	require.Len(t, issues, len(result.Issues))
	require.JSONEq(t, `{"code":"include-unavailable","source":{"file":"partial.cnf","section":"profile","line":13}}`, issues[0])
	require.JSONEq(t, `{"code":"include-cycle","source":{"file":"partial-cycle.cnf","section":"profile","line":1}}`, issues[1])

	raw, err := json.Marshal(detection)
	require.NoError(t, err)
	for _, value := range []string{"!AES128-SHA", "synthetic-unsupported-marker", "SYNTHETIC_UNSET"} {
		require.NotContains(t, string(raw), value)
	}
	config.result.Profiles = nil
	require.Equal(t, []cdx.Component{diagnostics}, config.detection().Components)
}

func configProperties(component cdx.Component) map[string][]string {
	properties := make(map[string][]string)
	for _, property := range *component.Properties {
		suffix := strings.TrimPrefix(property.Name, propertyPrefix)
		properties[suffix] = append(properties[suffix], property.Value)
	}
	return properties
}
