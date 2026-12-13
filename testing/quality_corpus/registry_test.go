package main

import (
	"path/filepath"
	"testing"
)

func TestNativeRegistryReference(t *testing.T) {
	const location = "registry://HKCU:64/Software/CBOMLensCorpus-reference/CorpusCertificate.p7b"
	fixtures := filepath.Join("testdata", "registry")
	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			ref := filepath.Join(fixtures, "reference-"+version+".json")
			check := func(t *testing.T, wantCode int, path string) report {
				t.Helper()
				got, _ := runReport(t, wantCode, path, "-manifest", filepath.Join(fixtures, "truth.json"), "-profile", "native-registry")
				if got.SpecVersion != version {
					t.Fatalf("checked version %q, want %s", got.SpecVersion, version)
				}
				assertSource(t, got, "registry", "checked")
				return got
			}
			baseline := check(t, 0, ref)
			assertScore(t, baseline.Identities, 5, 0, 0)
			assertScore(t, baseline.Occurrences, 5, 0, 0)
			assertScore(t, baseline.Relationships, 5, 0, 0)

			for _, tc := range []struct{ name, substitute string }{
				{"missing seeded occurrence", ""},
				{"wrong hive", "registry://HKLM:64/Software/CBOMLensCorpus-reference/CorpusCertificate.p7b"},
				{"wrong root key", "registry://HKCU:64/Software/CBOMLensCorpus-other/CorpusCertificate.p7b"},
				{"wrong value", "registry://HKCU:64/Software/CBOMLensCorpus-reference/OtherCertificate.p7b"},
				{"wrong view", "registry://HKCU:32/Software/CBOMLensCorpus-reference/CorpusCertificate.p7b"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					doc := readDocument(t, ref)
					cert := findComponent(t, doc, "shared-certificate")
					if tc.substitute == "" {
						delete(cert, "evidence")
					} else {
						occurrences(cert)[0].(object)["location"] = tc.substitute
					}
					got := check(t, 1, writeJSON(t, doc))
					requireSemanticReport(t, got)
					assertScore(t, got.Identities, 5, 0, 0)
					assertScore(t, got.Relationships, 5, 0, 0)
					fp := 0
					if tc.substitute != "" {
						fp = 1
						assertContains(t, got.Occurrences.Unexpected, "shared-certificate at <unlisted location>")
					}
					assertScore(t, got.Occurrences, 4, fp, 1)
					assertContains(t, got.Occurrences.Missing, "shared-certificate at "+location)
				})
			}

			t.Run("wrong signature algorithm link", func(t *testing.T) {
				doc := readDocument(t, ref)
				cert := findComponent(t, doc, "shared-certificate")
				properties := cert["cryptoProperties"].(object)["certificateProperties"].(object)
				if version == "1.6" {
					properties["signatureAlgorithmRef"] = "sha256"
				} else {
					properties["relatedCryptographicAssets"].([]any)[0].(object)["ref"] = "sha256"
				}
				got := check(t, 1, writeJSON(t, doc))
				requireSemanticReport(t, got)
				assertScore(t, got.Identities, 5, 0, 0)
				assertScore(t, got.Occurrences, 5, 0, 0)
				assertScore(t, got.Relationships, 4, 1, 1)
				assertContains(t, got.Relationships.Missing, "signature-algorithm from shared-certificate to ecdsa-sha256")
				assertContains(t, got.Relationships.Unexpected, "signature-algorithm from shared-certificate to sha256")
			})

			t.Run("missing subject public key link", func(t *testing.T) {
				doc := readDocument(t, ref)
				cert := findComponent(t, doc, "shared-certificate")
				properties := cert["cryptoProperties"].(object)["certificateProperties"].(object)
				if version == "1.6" {
					delete(properties, "subjectPublicKeyRef")
				} else {
					properties["relatedCryptographicAssets"] = properties["relatedCryptographicAssets"].([]any)[:1]
				}
				got := check(t, 1, writeJSON(t, doc))
				requireSemanticReport(t, got)
				assertScore(t, got.Identities, 5, 0, 0)
				assertScore(t, got.Occurrences, 5, 0, 0)
				assertScore(t, got.Relationships, 4, 0, 1)
				assertContains(t, got.Relationships.Missing, "subject-public-key from shared-certificate to shared-public-key")
			})
		})
	}
}
