package main

import (
	"path/filepath"
	"testing"
)

func TestContainerImageReference(t *testing.T) {
	const location = "container://corpus-image/phase6-v1/certificate.p7b"
	fixtures := filepath.Join("testdata", "container")
	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			ref := filepath.Join(fixtures, "reference-"+version+".json")
			check := func(t *testing.T, wantCode int, path string) report {
				t.Helper()
				got, _ := runReport(t, wantCode, path, "-manifest", filepath.Join(fixtures, "truth.json"), "-profile", "container-image")
				if got.SpecVersion != version {
					t.Fatalf("checked version %q, want %s", got.SpecVersion, version)
				}
				assertSource(t, got, "containers", "checked")
				return got
			}
			baseline := check(t, 0, ref)
			assertScore(t, baseline.Identities, 5, 0, 0)
			assertScore(t, baseline.Occurrences, 5, 0, 0)
			assertScore(t, baseline.Relationships, 5, 0, 0)

			for _, tc := range []struct{ name, substitute string }{
				{"missing image location", ""},
				{"wrong engine", "container://elsewhere/phase6-v1/certificate.p7b"},
				{"wrong image tag", "container://corpus-image/phase6-other/certificate.p7b"},
				{"wrong file path", "container://corpus-image/phase6-v1/elsewhere/certificate.p7b"},
				{"filesystem reassignment", "filesystem:///certificate.p7b"},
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
			})
		})
	}
}
