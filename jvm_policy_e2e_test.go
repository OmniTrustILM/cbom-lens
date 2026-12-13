package lens_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/bom"
	"github.com/opencontainers/go-digest"
	"github.com/stretchr/testify/require"
)

const (
	jvmPolicyFileProperty = "cbom-lens:jvm-policy:file:v1"
	jvmPolicyLinkProperty = "cbom-lens:jvm-policy:association:v1"
	jvmHomeA              = "opt/java-a"
	jvmHomeB              = "opt/java-b"
	jvmFileA              = jvmHomeA + "/conf/security/java.security"
	jvmFileB              = jvmHomeB + "/lib/security/java.security"
	jvmCertA              = jvmHomeA + "/leaf.pem"
	jvmCertB              = jvmHomeB + "/leaf.pem"
	jvmForeignCert        = jvmHomeA + "/other-image.pem"
)

const jvmSecurityA = `jdk.certpath.disabledAlgorithms=MD2
jdk.tls.disabledAlgorithms=TLSv1, ArcFour
jdk.certpath.disabledAlgorithms=RSA keySize < 3072, \
    SHA256 usage TLSServer & denyAfter 2040-01-01 & jdkCA, \
    MD5, RSA keySize < jvm-malformed-marker
example.credentials=jvm-unrelated-marker
`

const jvmSecurityB = "jdk.certpath.disabledAlgorithms=RSA keySize < 2048\n"

type jvmWireCondition struct {
	Kind     string
	Operator string
	Bits     int
	Usage    []string
	Date     string
}

type jvmWireRule struct {
	Property   string
	Purpose    string
	Algorithm  string
	Conditions []jvmWireCondition
	Status     string
	Line       int
}

type jvmWirePolicy struct {
	Location              string
	Installation          string
	Origin                struct{ Kind, Digest, LayerDiffID string }
	Activity              string
	MultipleInstallations bool
	Incomplete            bool
	Rules                 []jvmWireRule
}

type jvmWireLink struct {
	PolicyLocation   string
	EvidenceLocation string
	EvidenceRole     string
	ObservedKeyBits  int
	Activity         string
	Applicability    string
	Rule             jvmWireRule
}

func TestJVMPolicyEntryPoints(t *testing.T) {
	root := tmpDir(t)
	leaf := jvmPolicyLeaf(t)
	files := map[string][]byte{
		jvmFileA: []byte(jvmSecurityA), jvmFileB: []byte(jvmSecurityB),
		jvmCertA: leaf, jvmCertB: leaf, "opt/java-ab/unrelated.pem": leaf,
	}
	for name, content := range files {
		path := filepath.Join(root, "fs", filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
		require.NoError(t, os.WriteFile(path, content, 0o600))
	}
	base := map[string][]byte{
		jvmFileA: []byte("jdk.certpath.disabledAlgorithms=RSA keySize < 1024"),
		"opt/removed/conf/security/java.security": []byte("jdk.tls.disabledAlgorithms=TLSv1.1"),
	}
	top := map[string][]byte{"opt/.wh.removed": nil}
	for name, content := range files {
		top[name] = content
	}
	manifest := writeLocalImageFixtureLayers(t, filepath.Join(root, "image"), base, top)
	writeLocalImageFixtureLayers(t, filepath.Join(root, "other-image"), map[string][]byte{jvmForeignCert: leaf})
	manifestData, err := json.Marshal(manifest)
	require.NoError(t, err)
	imageDigest := digest.FromBytes(manifestData).String()

	for _, version := range []cdx.SpecVersion{cdx.SpecVersion1_6, cdx.SpecVersion1_7} {
		for _, source := range []string{"filesystem", "images"} {
			t.Run(version.String()+" "+source, func(t *testing.T) {
				enabled := scanJVMPolicyFixture(t, root, source, version, "enabled", "[pem, jvm_policy]")
				disabled := scanJVMPolicyFixture(t, root, source, version, "disabled", "[pem]")
				policyOnly := scanJVMPolicyFixture(t, root, source, version, "policy-only", "[jvm_policy]")

				policies := jvmPolicies(t, enabled)
				require.Equal(t, policies, jvmPolicies(t, policyOnly))
				require.Empty(t, jvmPolicies(t, disabled))
				require.Len(t, policies, 2)
				a, b := policies[0], policies[1]
				require.True(t, strings.HasSuffix(a.Location, "/"+jvmFileA), a.Location)
				require.True(t, strings.HasSuffix(b.Location, "/"+jvmFileB), b.Location)
				require.True(t, strings.HasSuffix(a.Installation, "/"+jvmHomeA), a.Installation)
				require.True(t, strings.HasSuffix(b.Installation, "/"+jvmHomeB), b.Installation)
				for _, item := range policies {
					require.Equal(t, "unknown", item.Activity)
					require.True(t, item.MultipleInstallations)
					if source == "images" {
						require.Equal(t, "image", item.Origin.Kind)
						require.Equal(t, imageDigest, item.Origin.Digest)
						require.Equal(t, manifest.Layers[1].Digest.String(), item.Origin.LayerDiffID)
					} else {
						require.Equal(t, "file", item.Origin.Kind)
					}
				}
				require.True(t, a.Incomplete)
				require.False(t, b.Incomplete)
				require.Equal(t, []jvmWireRule{
					{Property: "jdk.tls.disabledAlgorithms", Purpose: "tls", Algorithm: "TLSv1", Status: "unconditional", Line: 2},
					{Property: "jdk.tls.disabledAlgorithms", Purpose: "tls", Algorithm: "RC4", Status: "unconditional", Line: 2},
					{Property: "jdk.certpath.disabledAlgorithms", Purpose: "certificate-validation", Algorithm: "RSA", Status: "conditional", Line: 3, Conditions: []jvmWireCondition{{Kind: "keySize", Operator: "<", Bits: 3072}}},
					{Property: "jdk.certpath.disabledAlgorithms", Purpose: "certificate-validation", Algorithm: "SHA-256", Status: "conditional", Line: 3, Conditions: []jvmWireCondition{
						{Kind: "usage", Usage: []string{"TLSServer"}}, {Kind: "denyAfter", Date: "2040-01-01"}, {Kind: "jdkCA"},
					}},
					{Property: "jdk.certpath.disabledAlgorithms", Purpose: "certificate-validation", Algorithm: "MD5", Status: "unconditional", Line: 3},
					{Property: "jdk.certpath.disabledAlgorithms", Purpose: "certificate-validation", Algorithm: "RSA", Status: "unresolved", Line: 3},
				}, a.Rules)
				require.Equal(t, []jvmWireRule{{
					Property: "jdk.certpath.disabledAlgorithms", Purpose: "certificate-validation", Algorithm: "RSA", Status: "conditional", Line: 1,
					Conditions: []jvmWireCondition{{Kind: "keySize", Operator: "<", Bits: 2048}},
				}}, b.Rules)

				assertJVMPolicyAssociations(t, source, enabled, disabled, policyOnly, a, b)
			})
		}
	}
}

func TestJVMPolicyEd25519KeySize(t *testing.T) {
	root := tmpDir(t)
	subject, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	_, issuer, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	parent := &x509.Certificate{Subject: pkix.Name{CommonName: "Ed25519 issuer"}}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Ed25519 leaf"},
		NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC),
		SignatureAlgorithm: x509.PureEd25519,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, subject, issuer)
	require.NoError(t, err)
	files := map[string][]byte{
		jvmFileA: []byte("jdk.certpath.disabledAlgorithms=Ed25519 keySize < 256, Ed25519 keySize == 256, Ed25519, EdDSA"),
		jvmCertA: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	}
	for name, content := range files {
		path := filepath.Join(root, "fs", filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
		require.NoError(t, os.WriteFile(path, content, 0o600))
	}

	enabled := scanJVMPolicyFixture(t, root, "filesystem", cdx.SpecVersion1_7, "ed25519-enabled", "[pem, jvm_policy]")
	disabled := scanJVMPolicyFixture(t, root, "filesystem", cdx.SpecVersion1_7, "ed25519-disabled", "[pem]")
	assets := jvmComponents(enabled, true)
	links := jvmLinks(t, assets)["Ed25519"]
	require.Equal(t, jvmComponents(disabled, true), assets, "policy enrichment must preserve the components and their occurrences")
	key := slices.IndexFunc(assets, func(component cdx.Component) bool {
		return component.CryptoProperties != nil && component.CryptoProperties.AssetType == cdx.CryptoAssetTypeRelatedCryptoMaterial
	})
	require.NotEqual(t, -1, key)
	require.Equal(t, new(256), assets[key].CryptoProperties.RelatedCryptoMaterialProperties.Size)

	require.Len(t, links, 7)
	unconditional := make(map[string][]string)
	subjectLinks := 0
	for _, link := range links {
		if len(link.Rule.Conditions) == 0 {
			require.Equal(t, "matches", link.Applicability)
			unconditional[link.EvidenceRole] = append(unconditional[link.EvidenceRole], link.Rule.Algorithm)
			continue
		}
		require.Equal(t, "unresolved", link.Applicability)
		if link.EvidenceRole == "certificate-signature" {
			require.Zero(t, link.ObservedKeyBits)
			continue
		}
		subjectLinks++
		require.Equal(t, "certificate-subject-key", link.EvidenceRole)
		require.Equal(t, 255, link.ObservedKeyBits)
		require.Equal(t, []jvmWireCondition{{Kind: "keySize", Operator: "<", Bits: 256}}, link.Rule.Conditions)
	}
	require.Equal(t, 1, subjectLinks)
	require.ElementsMatch(t, []string{"ED25519", "EDDSA"}, unconditional["certificate-signature"])
	require.ElementsMatch(t, []string{"ED25519", "EDDSA"}, unconditional["certificate-subject-key"])
}

func jvmPolicyLeaf(t *testing.T) []byte {
	t.Helper()
	issuer, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	subject, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	parent := &x509.Certificate{Subject: pkix.Name{CommonName: "JVM fixture issuer"}}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "JVM fixture leaf"},
		NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC),
		SignatureAlgorithm: x509.SHA256WithRSA,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &subject.PublicKey, issuer)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func scanJVMPolicyFixture(t *testing.T, root, source string, version cdx.SpecVersion, mode, detectors string) cdx.BOM {
	t.Helper()
	config := fmt.Sprintf("version: 0\nservice:\n  mode: manual\ncbom:\n  version: %q\n", version.String())
	if source == "filesystem" {
		config += fmt.Sprintf("filesystem:\n  enabled: true\n  paths: [./fs]\n  detectors: %s\n", detectors)
	} else {
		config += fmt.Sprintf("containers:\n  enabled: true\n  detectors: %s\n  config:\n    - type: local\n      path: ./image\n    - type: local\n      path: ./other-image\n", detectors)
	}
	path := filepath.Join(root, fmt.Sprintf("%s-%s-%s.yaml", source, version.String(), mode))
	require.NoError(t, os.WriteFile(path, []byte(config), 0o600))
	cmd := exec.CommandContext(t.Context(), lensPath, "run", "--config", path)
	output, err := cmd.Output()
	if exit, ok := err.(*exec.ExitError); ok {
		t.Logf("%s", exit.Stderr)
	}
	require.NoError(t, err)
	require.NotContains(t, string(output), "jvm-unrelated-marker")
	require.NotContains(t, string(output), "jvm-malformed-marker")
	check, err := bom.NewValidator(version)
	require.NoError(t, err)
	require.NoError(t, check.ValidateBytes(output))
	var document cdx.BOM
	require.NoError(t, json.Unmarshal(output, &document))
	require.Equal(t, version, document.SpecVersion)
	return document
}

func jvmPolicies(t *testing.T, document cdx.BOM) []jvmWirePolicy {
	t.Helper()
	var policies []jvmWirePolicy
	require.NotNil(t, document.Metadata)
	require.NotNil(t, document.Metadata.Properties)
	for _, property := range *document.Metadata.Properties {
		if property.Name == jvmPolicyFileProperty {
			var item jvmWirePolicy
			require.NoError(t, json.Unmarshal([]byte(property.Value), &item))
			policies = append(policies, item)
		}
	}
	slices.SortFunc(policies, func(a, b jvmWirePolicy) int { return strings.Compare(a.Installation, b.Installation) })
	return policies
}

func assertJVMPolicyAssociations(t *testing.T, source string, enabled, disabled, policyOnly cdx.BOM, a, b jvmWirePolicy) {
	t.Helper()
	require.Empty(t, jvmComponents(policyOnly, true))
	unchanged := jvmComponents(disabled, false)
	require.NotEmpty(t, unchanged)
	require.Empty(t, jvmLinks(t, unchanged))
	components := jvmComponents(enabled, false)
	links := jvmLinks(t, components)
	require.Equal(t, unchanged, components, "policy enrichment must preserve the components and their occurrences")
	require.Equal(t, disabled.Dependencies, enabled.Dependencies)
	require.Equal(t, disabled.Services, enabled.Services)
	require.Len(t, links, 2, "only independently observed RSA key and signature algorithms receive links")
	var prefix string
	if source == "images" {
		prefix = "container://"
	} else {
		prefix = "filesystem://"
	}
	evidence := func(policy jvmWirePolicy, rule jvmWireRule, tail string) jvmWireLink {
		location, err := url.Parse(policy.Location)
		require.NoError(t, err)
		require.True(t, strings.HasPrefix(policy.Location, prefix))
		policySuffix := "/" + jvmFileA
		if policy.Installation == b.Installation {
			policySuffix = "/" + jvmFileB
		}
		location.Path = strings.TrimSuffix(location.Path, policySuffix) + "/" + tail
		location.RawPath = ""
		return jvmWireLink{
			PolicyLocation: policy.Location, EvidenceLocation: location.String(), EvidenceRole: "certificate-signature",
			Activity: "unknown", Applicability: "unresolved", Rule: rule,
		}
	}
	publicKey := evidence(a, a.Rules[2], jvmCertA)
	publicKey.EvidenceRole, publicKey.ObservedKeyBits, publicKey.Applicability = "certificate-subject-key", 2048, "matches"
	require.Equal(t, []jvmWireLink{publicKey}, links["RSA-2048"])
	require.ElementsMatch(t, []jvmWireLink{
		evidence(a, a.Rules[2], jvmCertA), evidence(a, a.Rules[3], jvmCertA), evidence(b, b.Rules[0], jvmCertB),
	}, links["SHA256-RSA"])
}

func jvmComponents(document cdx.BOM, cryptoOnly bool) []cdx.Component {
	if document.Components == nil {
		return nil
	}
	components := slices.Clone(*document.Components)
	if cryptoOnly {
		components = slices.DeleteFunc(components, func(c cdx.Component) bool { return c.Type != cdx.ComponentTypeCryptographicAsset })
	}
	return components
}

func jvmLinks(t *testing.T, components []cdx.Component) map[string][]jvmWireLink {
	t.Helper()
	out := make(map[string][]jvmWireLink)
	for i, component := range components {
		if component.Properties == nil {
			continue
		}
		properties := slices.Clone(*component.Properties)
		filtered := slices.DeleteFunc(properties, func(property cdx.Property) bool {
			if property.Name != jvmPolicyLinkProperty {
				return false
			}
			require.NotNil(t, component.CryptoProperties)
			require.Equal(t, cdx.CryptoAssetTypeAlgorithm, component.CryptoProperties.AssetType)
			var link jvmWireLink
			require.NoError(t, json.Unmarshal([]byte(property.Value), &link))
			out[component.Name] = append(out[component.Name], link)
			return true
		})
		if len(filtered) != len(*component.Properties) {
			components[i].Properties = nil
			if len(filtered) != 0 {
				components[i].Properties = &filtered
			}
		}
	}
	return out
}
