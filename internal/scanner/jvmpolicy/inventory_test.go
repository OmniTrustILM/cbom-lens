package jvmpolicy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/stretchr/testify/require"
)

func TestInventoryBindsCertificateMaterialByInstallation(t *testing.T) {
	var inventory Inventory
	policy := inventory.EntryAnalysis("scan-host")
	scope := model.ObservationOrigin{Kind: model.OriginFile, Scope: "/workspace"}
	entry := func(location, contents string) *testEntry {
		return &testEntry{observation: testObservation(scope, location), contents: contents}
	}

	leaf := entry("/workspace/a/lib/site.pem", "")
	detection := testCertificate(leaf.observation, "scan-host")
	detect(t, policy, leaf, detection)
	detect(t, policy, entry("/workspace/a/other/cacerts", ""), testCertificate(testObservation(scope, "/workspace/a/other/cacerts"), "scan-host"))
	detect(t, policy, entry("/workspace/c/lib/site.pem", ""), testCertificate(testObservation(scope, "/workspace/c/lib/site.pem"), "scan-host"))
	detect(t, policy, entry("/workspace/a/lib/second.pem", ""), testCertificate(testObservation(scope, "/workspace/a/lib/second.pem"), "different-host"))
	detect(t, policy, entry("/workspace/a/conf/security/java.security", "jdk.certpath.disabledAlgorithms=RSA keySize < 3072\njdk.tls.disabledAlgorithms=RSA"))
	detect(t, policy, entry("/workspace/b/lib/security/java.security", "jdk.certpath.disabledAlgorithms=RSA keySize < 1024"))
	detect(t, policy, entry("/workspace/c/conf/security/java.security", "jdk.certpath.disabledAlgorithms=RSA keySize < 1024"))
	detect(t, policy, entry("/workspace/a/lib/security/java.security", "jdk.certpath.disabledAlgorithms=SHA1"))

	files, algorithms := inventory.Properties()
	require.Len(t, files, 4)
	for _, property := range files {
		require.Equal(t, PolicyProperty, property.Name)
		file := unmarshalProperty[policyFile](t, property)
		require.Equal(t, "unknown", file.Activity)
		require.True(t, file.MultipleInstallations)
		require.Equal(t, file.Installation == "/workspace/a", file.CompetingFiles)
	}

	rules := testAssociations(t, algorithms["signature"])
	require.Len(t, rules, 3)
	require.ElementsMatch(t, []string{"/workspace/a", "/workspace/a", "/workspace/c"},
		[]string{rules[0].Installation, rules[1].Installation, rules[2].Installation})
	for _, rule := range rules {
		require.Equal(t, "unknown", rule.Activity)
		require.Equal(t, signatureRole, rule.EvidenceRole)
		require.Equal(t, "unresolved", rule.Applicability)
		require.Zero(t, rule.ObservedKeyBits)
		require.NotContains(t, rule.EvidenceLocation, "cacerts")
		require.NotContains(t, rule.EvidenceLocation, "second.pem")
	}
	rules = testAssociations(t, algorithms["key-algorithm"])
	require.Len(t, rules, 1)
	require.Equal(t, "/workspace/a", rules[0].Installation)
	require.Equal(t, subjectPublicKeyRole, rules[0].EvidenceRole)
	require.Equal(t, 2048, rules[0].ObservedKeyBits)
	require.Equal(t, "unresolved", rules[0].Applicability)
	require.Equal(t, "filesystem:///workspace/a/lib/site.pem", rules[0].EvidenceLocation)
}

func TestECSignatureAssociationLeavesIssuerKeySizeUnknown(t *testing.T) {
	policy, err := Parse(strings.NewReader("jdk.certpath.disabledAlgorithms=EC keySize < 256"))
	require.NoError(t, err)
	require.Len(t, policy.Rules, 1)

	evidence := candidate{algorithm: "ECDSA-SHA256", role: signatureRole}
	property, ok := ruleAssociation(evidence, policyFile{Activity: "unknown"}, policy.Rules[0])
	require.True(t, ok)
	match := unmarshalProperty[association](t, property)
	require.Equal(t, signatureRole, match.EvidenceRole)
	require.Equal(t, "unresolved", match.Applicability)
	require.Zero(t, match.ObservedKeyBits)
}

func TestECAssociationDistinguishesSignatureAndSubjectKey(t *testing.T) {
	signature := candidate{algorithm: "ECDSA-SHA256", role: signatureRole}
	subject := candidate{algorithm: "ECDSA-P-256", role: subjectPublicKeyRole, bits: 256}
	for _, tt := range []struct {
		name          string
		condition     string
		evidence      candidate
		applicability string
	}{
		{"ECDSA signature", "ECDSA", signature, "matches"},
		{"ECDSA subject key", "ECDSA", subject, ""},
		{"EC subject key size", "EC keySize == 256", subject, "matches"},
		{"named curve subject key", "secp256r1", subject, "matches"},
		{"named curve subject key size", "secp256r1 keySize == 256", subject, "unresolved"},
		{"named curve numerical nonmatch", "secp256r1 keySize > 256", subject, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			policy, err := Parse(strings.NewReader("jdk.certpath.disabledAlgorithms=" + tt.condition))
			require.NoError(t, err)
			require.False(t, policy.Incomplete)
			require.Len(t, policy.Rules, 1)

			property, ok := ruleAssociation(tt.evidence, policyFile{Activity: "unknown"}, policy.Rules[0])
			require.Equal(t, tt.applicability != "", ok)
			if ok {
				link := unmarshalProperty[association](t, property)
				require.Equal(t, tt.applicability, link.Applicability)
				require.Equal(t, tt.evidence.role, link.EvidenceRole)
				require.Equal(t, tt.evidence.bits, link.ObservedKeyBits)
				require.Equal(t, policy.Rules[0], link.Rule)
			}
		})
	}
}

func TestInventoryKeepsFinalImageScopeAndNestedJavaHome(t *testing.T) {
	var inventory Inventory
	policy := inventory.EntryAnalysis("")
	origin := model.ObservationOrigin{Kind: model.OriginImage, Scope: "example.com/runtime:stable", ConfigDigest: "configuration", LayerDiffID: "one"}
	evidenceOrigin := origin
	evidenceOrigin.LayerDiffID = "two"
	scoped := func(o model.ObservationOrigin, file string) model.Observation {
		location := url.URL{Scheme: "container", Host: "local", Path: "/" + o.Scope + file}
		return model.Observation{Location: location.String(), Context: model.ObservationContext{Origin: o}}
	}

	outerPolicy := &testEntry{
		observation: scoped(origin, "/opt/jvm/conf/security/java.security"),
		contents:    "jdk.certpath.disabledAlgorithms=RSA keySize < 4096",
	}
	innerPolicy := &testEntry{
		observation: scoped(origin, "/opt/jvm/jre/lib/security/java.security"),
		contents:    "jdk.certpath.disabledAlgorithms=SHA1, RSA keySize < 3072",
	}
	detect(t, policy, outerPolicy)
	detect(t, policy, innerPolicy)
	leaf := &testEntry{observation: scoped(evidenceOrigin, "/opt/jvm/jre/lib/site.pem")}
	detect(t, policy, leaf, testCertificate(leaf.observation, ""))
	evidenceOrigin.ConfigDigest = "other-configuration"
	otherImage := &testEntry{observation: scoped(evidenceOrigin, "/opt/jvm/jre/lib/stranger.pem")}
	detect(t, policy, otherImage, testCertificate(otherImage.observation, ""))
	archive := &testEntry{observation: scoped(origin, "/opt/jvm/lib/bundle.zip!/lib/security/java.security")}
	detect(t, policy, archive)
	require.Zero(t, archive.opens)

	files, algorithms := inventory.Properties()
	require.Len(t, files, 2)
	signature := testAssociations(t, algorithms["signature"])
	require.Len(t, signature, 2)
	for _, association := range signature {
		require.Equal(t, "/opt/jvm/jre", association.Installation)
		require.Equal(t, leaf.observation.Location, association.EvidenceLocation)
	}
	require.ElementsMatch(t, []string{"matches", "unresolved"}, []string{signature[0].Applicability, signature[1].Applicability})
	keys := testAssociations(t, algorithms["key-algorithm"])
	require.Len(t, keys, 1)
	require.Equal(t, "/opt/jvm/jre", keys[0].Installation)
	require.Equal(t, "matches", keys[0].Applicability)
}

func TestInventoryDoesNotAssociateSystemRootPolicies(t *testing.T) {
	for _, tt := range []struct {
		name   string
		origin model.ObservationOrigin
		root   string
	}{
		{name: "filesystem", origin: model.ObservationOrigin{Kind: model.OriginFile, Scope: "/"}},
		{name: "Windows volume", origin: model.ObservationOrigin{Kind: model.OriginFile, Scope: "C:/"}, root: "/C:"},
		{name: "image", origin: model.ObservationOrigin{Kind: model.OriginImage, Scope: "example.com/runtime:stable", ConfigDigest: "configuration"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var inventory Inventory
			policy := inventory.EntryAnalysis("")
			entry := func(file, contents string) *testEntry {
				observation := testObservation(tt.origin, tt.root+file)
				if tt.origin.Kind == model.OriginImage {
					location := url.URL{Scheme: "container", Host: "local", Path: "/" + tt.origin.Scope + file}
					observation.Location = location.String()
				}
				return &testEntry{observation: observation, contents: contents}
			}

			const rsaRule = "jdk.certpath.disabledAlgorithms=RSA"
			rootPolicy := entry("/lib/security/java.security", rsaRule)
			unrelated := entry("/etc/ssl/leaf.pem", "")
			detect(t, policy, rootPolicy)
			detect(t, policy, unrelated, testCertificate(unrelated.observation, ""))

			files, algorithms := inventory.Properties()
			require.Len(t, files, 1)
			file := unmarshalProperty[policyFile](t, files[0])
			require.Equal(t, rootPolicy.observation.Location, file.Location)
			require.Len(t, file.Rules, 1)
			require.Equal(t, "RSA", file.Rules[0].Algorithm)
			require.Empty(t, algorithms)

			nestedPolicy := entry("/opt/jdk/conf/security/java.security", rsaRule)
			nestedCert := entry("/opt/jdk/lib/leaf.pem", "")
			detect(t, policy, nestedPolicy)
			detect(t, policy, nestedCert, testCertificate(nestedCert.observation, ""))

			files, algorithms = inventory.Properties()
			require.Len(t, files, 2)
			require.Len(t, algorithms, 2)
			for _, properties := range algorithms {
				rules := testAssociations(t, properties)
				require.Len(t, rules, 1)
				require.Equal(t, nestedPolicy.observation.Location, rules[0].PolicyLocation)
				require.Equal(t, nestedCert.observation.Location, rules[0].EvidenceLocation)
			}
		})
	}
}

func TestInventorySkipsUnscopedFilesAndBoundsInput(t *testing.T) {
	var inventory Inventory
	policy := inventory.EntryAnalysis("")
	observation := testObservation(model.ObservationOrigin{Kind: model.OriginFile, Scope: "/root"}, "/root/conf/security/java.security")
	oversize := &testEntry{observation: observation, contents: strings.Repeat("x", MaxFileSize+1)}
	count, err := policy(t.Context(), oversize, oversize.info(t), nil)
	require.ErrorIs(t, err, model.ErrTooBig)
	require.Zero(t, count)
	require.Zero(t, oversize.opens)
	blocked := &testEntry{observation: observation, err: errors.New("unavailable")}
	_, err = policy(t.Context(), blocked, blocked.info(t), nil)
	require.ErrorIs(t, err, blocked.err)

	// A short stat can disagree with the actual read. Parse still applies its ceiling.
	stat := (&testEntry{}).info(t)
	_, err = policy(t.Context(), oversize, stat, nil)
	require.ErrorIs(t, err, model.ErrTooBig)
	require.Equal(t, 1, oversize.opens)

	directory := &testEntry{observation: observation, mode: fs.ModeDir}
	detect(t, policy, directory)
	require.Zero(t, directory.opens)
	unscoped := &testEntry{observation: testObservation(model.ObservationOrigin{}, "/root/conf/security/java.security")}
	detect(t, policy, unscoped)
	require.Zero(t, unscoped.opens)
	files, algorithms := inventory.Properties()
	require.Len(t, files, 1)
	require.True(t, unmarshalProperty[policyFile](t, files[0]).Incomplete)
	require.Empty(t, algorithms)
}

type testEntry struct {
	observation model.Observation
	contents    string
	mode        fs.FileMode
	err         error
	opens       int
}

func (e *testEntry) Location() string               { return e.observation.Location }
func (e *testEntry) Observation() model.Observation { return e.observation }

func (e *testEntry) Open() (io.ReadCloser, error) {
	e.opens++
	if e.err != nil {
		return nil, e.err
	}
	return io.NopCloser(strings.NewReader(e.contents)), nil
}

func (e *testEntry) Stat() (fs.FileInfo, error) {
	file := &fstest.MapFile{Data: []byte(e.contents), Mode: e.mode}
	return fs.Stat(fstest.MapFS{"entry": file}, "entry")
}

func (e *testEntry) info(t *testing.T) fs.FileInfo {
	t.Helper()
	info, err := e.Stat()
	require.NoError(t, err)
	return info
}

func detect(t *testing.T, run func(ctx context.Context, entry model.Entry, info fs.FileInfo, detections []model.Detection) (int, error), entry *testEntry, detections ...model.Detection) {
	t.Helper()
	_, err := run(t.Context(), entry, entry.info(t), detections)
	require.NoError(t, err)
}

func testObservation(origin model.ObservationOrigin, location string) model.Observation {
	uri := url.URL{Scheme: "filesystem", Path: location}
	return model.Observation{Location: uri.String(), Context: model.ObservationContext{Origin: origin}}
}

func testCertificate(observation model.Observation, source string) model.Detection {
	observation.Context.Role = model.EvidenceStoredArtifact
	observation.Context.Origin.Source = source
	components := []cdx.Component{
		{BOMRef: "certificate", CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeCertificate,
			CertificateProperties: &cdx.CertificateProperties{
				SubjectName: "Leaf", IssuerName: "CA", SignatureAlgorithmRef: "signature", SubjectPublicKeyRef: "subject-key",
			},
		}},
		{BOMRef: "signature", Name: "SHA1-RSA", CryptoProperties: &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeAlgorithm}},
		{BOMRef: "key-algorithm", Name: "RSA-2048", CryptoProperties: &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeAlgorithm}},
		{BOMRef: "subject-key", CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeRelatedCryptoMaterial,
			RelatedCryptoMaterialProperties: &cdx.RelatedCryptoMaterialProperties{
				Type: cdx.RelatedCryptoMaterialTypePublicKey, AlgorithmRef: "key-algorithm", Size: new(2048),
			},
		}},
	}
	return model.Detection{Components: components, Observations: []model.Observation{observation}}
}

func unmarshalProperty[T any](t *testing.T, property cdx.Property) T {
	t.Helper()
	var value T
	require.NoError(t, json.Unmarshal([]byte(property.Value), &value))
	return value
}

func testAssociations(t *testing.T, properties []cdx.Property) []association {
	t.Helper()
	var associations []association
	for _, property := range properties {
		require.Equal(t, AssociationProperty, property.Name)
		associations = append(associations, unmarshalProperty[association](t, property))
	}
	return associations
}
