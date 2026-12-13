package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/bom"
	"github.com/OmniTrustILM/cbom-lens/testing/quality_corpus/internal/disclosure"
)

type object = map[string]any

func TestReferenceCorpus(t *testing.T) {
	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			path := filepath.Join("testdata", "reference-"+version+".json")
			got, first := runReport(t, 0, path)
			if got.Status != "pass" || got.SpecVersion != version || got.Profile != "reference" || len(got.Issues) != 0 {
				t.Fatalf("unexpected report header: %+v", got)
			}
			assertScore(t, got.Identities, 7, 0, 0)
			assertScore(t, got.Occurrences, 14, 0, 0)
			assertScore(t, got.Relationships, 9, 0, 0)
			assertSource(t, got, "filesystem", "checked")
			assertSource(t, got, "listener", "checked")
			assertSource(t, got, "registry", "skipped")
			if !slices.ContainsFunc(got.Skips, func(entry skip) bool { return entry.Case == "live-listener-scan" }) {
				t.Fatal("live listener coverage must be skipped when checking a reference")
			}
			_, second := runReport(t, 0, path)
			if !bytes.Equal(first, second) {
				t.Fatal("repeated runs must emit identical reports")
			}
		})
	}
}

func TestExpandedFilesystemCorpus(t *testing.T) {
	const signedMember = "signed.zip!/META-INF/FIXTURE.EC"
	for _, version := range []string{"1.6", "1.7"} {
		for _, profile := range []string{"reference", "filesystem"} {
			t.Run(version+"/"+profile, func(t *testing.T) {
				check := func(t *testing.T, wantCode int, mutate func(object)) report {
					t.Helper()
					got := runExpandedReport(t, version, profile, wantCode, mutate)
					if got.SpecVersion != version || got.Profile != profile {
						t.Fatalf("unexpected report header: %+v", got)
					}
					assertSource(t, got, "filesystem", "checked")
					return got
				}

				t.Run("baseline", func(t *testing.T) {
					got := check(t, 0, nil)
					assertScore(t, got.Identities, 10, 0, 0)
					assertScore(t, got.Occurrences, 44, 0, 0)
					assertScore(t, got.Relationships, 11, 0, 0)
				})

				for _, tc := range []struct {
					location string
					offset   any
					detail   string
				}{
					{"repeated.pem", float64(0), "repeated.pem line=1 offset=0"},
					{"repeated.pem", float64(651), "repeated.pem line=14 offset=651"},
					{signedMember, nil, signedMember},
				} {
					t.Run("drop "+tc.detail, func(t *testing.T) {
						got := check(t, 1, func(doc object) {
							cert := findComponent(t, doc, "shared-certificate")
							cert["evidence"].(object)["occurrences"] = slices.DeleteFunc(occurrences(cert), func(row any) bool {
								entry := row.(object)
								return entry["location"] == tc.location && entry["offset"] == tc.offset
							})
						})
						requireSemanticReport(t, got)
						assertScore(t, got.Occurrences, 43, 0, 1)
						assertContains(t, got.Occurrences.Missing, "shared-certificate at "+tc.detail)
					})
				}

				t.Run("repeat identical event", func(t *testing.T) {
					got := check(t, 0, func(doc object) {
						cert := findComponent(t, doc, "shared-certificate")
						list := occurrences(cert)
						for _, raw := range list {
							row := raw.(object)
							if row["location"] == "repeated.pem" {
								replay := maps.Clone(row)
								delete(replay, "bom-ref")
								cert["evidence"].(object)["occurrences"] = append(list, replay)
								return
							}
						}
						t.Fatal("repeated PEM occurrence missing")
					})
					assertScore(t, got.Identities, 10, 0, 0)
					assertScore(t, got.Occurrences, 44, 0, 0)
					assertScore(t, got.Relationships, 11, 0, 0)
				})

				t.Run("invent member offset", func(t *testing.T) {
					got := check(t, 1, func(doc object) {
						for _, raw := range occurrences(findComponent(t, doc, "shared-certificate")) {
							row := raw.(object)
							if row["location"] == signedMember {
								row["offset"] = 0
							}
						}
					})
					requireSemanticReport(t, got)
					assertScore(t, got.Occurrences, 43, 1, 1)
					assertContains(t, got.Occurrences.Missing, "shared-certificate at "+signedMember)
					assertContains(t, got.Occurrences.Unexpected, "shared-certificate at "+signedMember+" offset=0")
				})

				t.Run("merge same-name certificates", func(t *testing.T) {
					got := check(t, 1, func(doc object) {
						shared := findComponent(t, doc, "shared-certificate")
						sameName := findComponent(t, doc, "same-name-certificate")
						if shared["name"] != sameName["name"] {
							t.Fatal("expected certificates with the same name")
						}
						shared["evidence"].(object)["occurrences"] = append(occurrences(shared), occurrences(sameName)...)
						doc["components"] = slices.DeleteFunc(doc["components"].([]any), func(row any) bool {
							return row.(object)["bom-ref"] == sameName["bom-ref"]
						})
					})
					requireSemanticReport(t, got)
					assertScore(t, got.Identities, 9, 0, 1)
					assertContains(t, got.Identities.Missing, "same-name-certificate")
					assertScore(t, got.Occurrences, 42, 2, 2)
					assertContains(t, got.Occurrences.Missing, "same-name-certificate at same-name.der offset=0")
					assertContains(t, got.Occurrences.Unexpected, "shared-certificate at same-name.der offset=0")
					if len(got.Issues) != 0 {
						t.Errorf("unexpected issues: %+v", got.Issues)
					}
				})

				t.Run("wrong signer public key", func(t *testing.T) {
					got := check(t, 1, func(doc object) {
						signer := findComponent(t, doc, "shared-certificate")
						props := signer["cryptoProperties"].(object)["certificateProperties"].(object)
						if version == "1.6" {
							props["subjectPublicKeyRef"] = "same-name-public-key"
							return
						}
						for _, raw := range props["relatedCryptographicAssets"].([]any) {
							link := raw.(object)
							if link["type"] == "publicKey" {
								link["ref"] = "same-name-public-key"
							}
						}
					})
					requireSemanticReport(t, got)
					assertScore(t, got.Relationships, 10, 1, 1)
					assertContains(t, got.Relationships.Missing, "subject-public-key from shared-certificate to shared-public-key")
					assertIssue(t, got, "prohibited-relationship", "subject-public-key from shared-certificate to same-name-public-key")
				})
			})
		}
	}
}

func runExpandedReport(t *testing.T, version, profile string, wantCode int, mutate func(object)) report {
	t.Helper()
	path := filepath.Join("testdata", "expanded-filesystem-reference-"+version+".json")
	doc := readDocument(t, path)
	if mutate != nil {
		mutate(doc)
	}
	args := []string{"-manifest", filepath.Join("testdata", "expanded-filesystem-truth.json"), "-profile", profile}
	if profile == "filesystem" {
		root := t.TempDir()
		args = append(args, "-filesystem-root", root)
		doc["metadata"] = object{"properties": []any{
			object{"name": "cbom_lens_sources_total", "value": "1"},
			object{"name": "cbom_lens_sources_errors", "value": "0"},
		}}
		for _, component := range doc["components"].([]any) {
			for _, raw := range occurrences(component.(object)) {
				row := raw.(object)
				location, member, nested := strings.Cut(row["location"].(string), "!/")
				location = "filesystem://" + filepath.Join(root, filepath.FromSlash(location))
				if nested {
					location += "!/" + member
				}
				row["location"] = location
			}
		}
	}
	got, _ := runReport(t, wantCode, writeJSON(t, doc), args...)
	return got
}

func TestSchemaValidRegressions(t *testing.T) {
	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			t.Run("dropped occurrence", func(t *testing.T) {
				doc := reference(t, version)
				evidence := findComponent(t, doc, "cert")["evidence"].(object)
				evidence["occurrences"] = evidence["occurrences"].([]any)[1:]
				got, _ := runReport(t, 1, writeJSON(t, doc))
				requireSemanticReport(t, got)
				assertScore(t, got.Occurrences, 13, 0, 1)
				assertContains(t, got.Occurrences.Missing, "shared-certificate at shared.pem line=1 offset=0")
			})
			t.Run("dropped certificate listener occurrence", func(t *testing.T) {
				doc := reference(t, version)
				evidence := findComponent(t, doc, "cert")["evidence"].(object)
				target := "tcp://frontend.fixture.test:443"
				evidence["occurrences"] = slices.DeleteFunc(evidence["occurrences"].([]any), func(row any) bool {
					return row.(object)["location"] == target
				})
				got, _ := runReport(t, 1, writeJSON(t, doc))
				requireSemanticReport(t, got)
				assertScore(t, got.Identities, 7, 0, 0)
				assertScore(t, got.Occurrences, 13, 0, 1)
				assertScore(t, got.Relationships, 9, 0, 0)
				assertContains(t, got.Occurrences.Missing, "shared-certificate at "+target)
				if len(got.Issues) != 0 {
					t.Errorf("unexpected issues: %+v", got.Issues)
				}
			})
			t.Run("offset omitted", func(t *testing.T) {
				doc := reference(t, version)
				delete(occurrences(findComponent(t, doc, "cert"))[0].(object), "offset")
				got, _ := runReport(t, 1, writeJSON(t, doc))
				requireSemanticReport(t, got)
				assertScore(t, got.Occurrences, 13, 1, 1)
				assertContains(t, got.Occurrences.Missing, "shared-certificate at shared.pem line=1 offset=0")
				assertContains(t, got.Occurrences.Unexpected, "shared-certificate at shared.pem line=1")
			})
			t.Run("swapped listener evidence", func(t *testing.T) {
				doc := reference(t, version)
				front := occurrences(findComponent(t, doc, "frontend"))
				back := occurrences(findComponent(t, doc, "backend"))
				front[0], back[0] = back[0], front[0]
				got, _ := runReport(t, 1, writeJSON(t, doc))
				requireSemanticReport(t, got)
				assertScore(t, got.Identities, 7, 0, 0)
				assertScore(t, got.Relationships, 7, 2, 2)
				assertIssue(t, got, "prohibited-relationship", "cipher-suite from frontend-tls TLS_AES_256_GCM_SHA384 at tcp://frontend.fixture.test:443")
				assertIssue(t, got, "prohibited-relationship", "cipher-suite from backend-tls TLS_AES_128_GCM_SHA256 at tcp://backend.fixture.test:8443")
			})
			t.Run("invented platform", func(t *testing.T) {
				doc := reference(t, version)
				algorithm := findComponent(t, doc, "sig")["cryptoProperties"].(object)["algorithmProperties"].(object)
				algorithm["implementationPlatform"] = "x86_64"
				algorithm["executionEnvironment"] = "hardware"
				got, _ := runReport(t, 1, writeJSON(t, doc))
				requireSemanticReport(t, got)
				assertIssue(t, got, "unsupported-platform", "ecdsa-sha256.implementationPlatform")
				assertIssue(t, got, "unsupported-platform", "ecdsa-sha256.executionEnvironment")
			})
			t.Run("duplicate occurrence", func(t *testing.T) {
				doc := reference(t, version)
				evidence := findComponent(t, doc, "cert")["evidence"].(object)
				list := evidence["occurrences"].([]any)
				evidence["occurrences"] = append(list, list[0])
				got, _ := runReport(t, 0, writeJSON(t, doc))
				assertScore(t, got.Occurrences, 14, 0, 0)
			})
		})
	}
}

func TestReferenceGraphIntegrity(t *testing.T) {
	doc := reference(t, "1.7")
	// The occurrence shares a reference with a different kind of entity.
	occurrences(findComponent(t, doc, "cert"))[0].(object)["bom-ref"] = "frontend"
	protocol := findComponent(t, doc, "frontend")["cryptoProperties"].(object)["protocolProperties"].(object)
	protocol["relatedCryptographicAssets"].([]any)[0].(object)["ref"] = "unlisted-raw-value"
	got, encoded := runReport(t, 1, writeJSON(t, doc))
	requireSemanticReport(t, got)
	assertIssue(t, got, "duplicate-reference", "/components/5/bom-ref")
	assertIssue(t, got, "dangling-reference", "/components/5 protocol-certificate")
	if bytes.Contains(encoded, []byte("unlisted-raw-value")) {
		t.Fatal("report exposed an unlisted ref")
	}
}

func TestSchemaAndSourceCoverage(t *testing.T) {
	t.Run("schema failure leaves source unchecked", func(t *testing.T) {
		doc := reference(t, "1.6")
		doc["specVersion"] = "1.5"
		got, _ := runReport(t, 1, writeJSON(t, doc))
		assertIssue(t, got, "schema-validation", "document")
		assertSource(t, got, "filesystem", "not-checked")
		if got.Occurrences != nil {
			t.Fatal("occurrence score must be absent when schema validation fails")
		}
	})
	t.Run("filesystem counters", func(t *testing.T) {
		doc := reference(t, "1.7")
		root := t.TempDir()
		doc["components"] = doc["components"].([]any)[:5]
		for _, raw := range doc["components"].([]any) {
			evidence := raw.(object)["evidence"].(object)
			list := evidence["occurrences"].([]any)[:2]
			evidence["occurrences"] = list
			for _, entry := range list {
				row := entry.(object)
				row["location"] = "filesystem://" + filepath.Join(root, row["location"].(string))
			}
		}
		properties := []any{
			object{"name": "cbom_lens_sources_total", "value": "1"},
			object{"name": "cbom_lens_sources_errors", "value": "0"},
		}
		doc["metadata"] = object{"properties": properties}
		args := []string{"-profile", "filesystem", "-filesystem-root", root}
		got, _ := runReport(t, 0, writeJSON(t, doc), args...)
		assertScore(t, got.Occurrences, 10, 0, 0)
		assertSource(t, got, "filesystem", "checked")
		assertSource(t, got, "listener", "skipped")

		properties[1].(object)["value"] = "1"
		got, _ = runReport(t, 1, writeJSON(t, doc), args...)
		assertSource(t, got, "filesystem", "incomplete")
		assertIssue(t, got, "incomplete-source", "cbom_lens_sources_errors")
	})
}

func TestFixtureMatchesTruth(t *testing.T) {
	truth, err := loadManifest(truthPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"shared.pem", "shared-copy.pem"} {
		t.Run(name, func(t *testing.T) {
			raw := readFile(t, filepath.Join("testdata", "filesystem", name))
			block, remainder := pem.Decode(raw)
			if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(remainder)) != 0 {
				t.Fatal("expected a single public certificate")
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			for id, digest := range map[string][32]byte{
				"shared-certificate": sha256.Sum256(cert.Raw),
				"shared-public-key":  sha256.Sum256(cert.RawSubjectPublicKeyInfo),
			} {
				if !slices.ContainsFunc(truth.Assets, func(a expectedAsset) bool {
					return a.ID == id && a.SHA256 == fmt.Sprintf("%x", digest)
				}) {
					t.Errorf("fixture digest disagrees with truth for %s", id)
				}
			}
			start := bytes.Index(raw, []byte("-----BEGIN CERTIFICATE-----"))
			line := bytes.Count(raw[:start], []byte("\n")) + 1
			if !slices.ContainsFunc(truth.Occurrences, func(row expectedOccurrence) bool {
				return row.Asset == "shared-certificate" && row.Source == "filesystem" && row.Location == name &&
					row.Offset != nil && *row.Offset == start && row.Line != nil && *row.Line == line
			}) {
				t.Error("fixture position disagrees with truth")
			}
		})
	}
}

func TestManifestAndCLIInputErrors(t *testing.T) {
	raw := readFile(t, truthPath)
	for _, tc := range []struct {
		name       string
		mutate     func(object)
		diagnostic string
	}{
		{"unknown field", func(doc object) { doc["typo"] = 0 }, `unknown field "typo"`},
		{"unknown profile source", func(doc object) {
			doc["profiles"].(object)["reference"] = []string{"filesystem", "misspelled-source"}
		}, "unknown or duplicate source"},
		{"unsafe fixture path", func(doc object) {
			doc["fixtures"].([]any)[0].(object)["path"] = "../shared.pem"
		}, "invalid fixture entry"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var doc object
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			tc.mutate(doc)
			args := []string{"-bom", "ignored.json", "-manifest", writeJSON(t, doc)}
			assertCLIError(t, args, tc.diagnostic)
		})
	}
	t.Run("mismatched fixture checksum", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "filesystem"), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "filesystem", "shared.pem"), []byte("changed"), 0600); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "truth.json")
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		assertCLIError(t, []string{"-bom", "ignored.json", "-manifest", path}, "fixture checksum mismatch")
	})
	assertCLIError(t, nil, "provide -bom PATH")
	assertCLIError(t, []string{"-bom", "missing.json", "-manifest", truthPath}, "read CBOM")
}

const truthPath = "testdata/truth.json"

func reference(t *testing.T, version string) object {
	t.Helper()
	return readDocument(t, filepath.Join("testdata", "reference-"+version+".json"))
}

func readDocument(t *testing.T, path string) object {
	t.Helper()
	var doc object
	if err := json.Unmarshal(readFile(t, path), &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func findComponent(t *testing.T, doc object, ref string) object {
	t.Helper()
	for _, raw := range doc["components"].([]any) {
		component := raw.(object)
		if component["bom-ref"] == ref {
			return component
		}
	}
	t.Fatalf("component %q missing from fixture", ref)
	return nil
}

func occurrences(component object) []any {
	return component["evidence"].(object)["occurrences"].([]any)
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func writeJSON(t *testing.T, doc object) string {
	t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "bom.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func runReport(t *testing.T, wantCode int, path string, flags ...string) (report, []byte) {
	t.Helper()
	var out, stderr bytes.Buffer
	args := append([]string{"-bom", path, "-manifest", truthPath}, flags...)
	if code := run(args, &out, &stderr); code != wantCode || stderr.Len() != 0 {
		t.Fatalf("exit %d, want %d, stderr %q, report %s", code, wantCode, &stderr, &out)
	}
	var got report
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	return got, out.Bytes()
}

func requireSemanticReport(t *testing.T, got report) {
	t.Helper()
	if got.Status != "fail" || got.Identities == nil || got.Occurrences == nil || got.Relationships == nil {
		t.Fatalf("expected a schema-valid semantic failure, got %+v", got)
	}
}

func assertScore(t *testing.T, got *score, tp, fp, fn int) {
	t.Helper()
	precision, recall := float64(tp)/float64(tp+fp), float64(tp)/float64(tp+fn)
	if got == nil || got.TruePositives != tp || got.FalsePositives != fp || got.FalseNegatives != fn ||
		got.Precision == nil || *got.Precision != precision || got.Recall == nil || *got.Recall != recall {
		t.Fatalf("score %+v, want TP=%d FP=%d FN=%d precision=%g recall=%g", got, tp, fp, fn, precision, recall)
	}
}

func assertSource(t *testing.T, got report, source, status string) {
	t.Helper()
	if !slices.Contains(got.Sources, sourceStatus{Source: source, Status: status}) {
		t.Errorf("sources %+v lack %s=%s", got.Sources, source, status)
	}
}

func assertIssue(t *testing.T, got report, code, subject string) {
	t.Helper()
	if !slices.ContainsFunc(got.Issues, func(issue issue) bool { return issue.Code == code && issue.Subject == subject }) {
		t.Errorf("issues %+v lack %s for %s", got.Issues, code, subject)
	}
}

func assertContains(t *testing.T, values []string, want string) {
	t.Helper()
	if !slices.Contains(values, want) {
		t.Errorf("%v lack %q", values, want)
	}
}

func assertCLIError(t *testing.T, args []string, want string) {
	t.Helper()
	var stderr bytes.Buffer
	if code := run(args, io.Discard, &stderr); code != 2 || !strings.Contains(stderr.String(), want) {
		t.Errorf("exit %d, stderr %q, want exit 2 with %q", code, &stderr, want)
	}
}

func TestDisclosureRejectsInjectedCanaries(t *testing.T) {
	dataRoot := "testdata"
	scenario, err := os.ReadFile(filepath.Join(dataRoot, "disclosure", "scenario.json"))
	if err != nil {
		t.Fatal("read synthetic disclosure specification")
	}
	var input struct{ Fixtures []disclosure.Spec }
	if err := json.Unmarshal(scenario, &input); err != nil || len(input.Fixtures) != 2 {
		t.Fatal("parse synthetic disclosure specification")
	}
	var fixtures []disclosure.Fixture
	for _, spec := range input.Fixtures {
		fixture, err := disclosure.NewFixture(spec)
		if err != nil {
			t.Fatalf("generate synthetic fixture %s", spec.ID)
		}
		if spec.Material == "private-key" &&
			(!disclosure.ValidPrivateKey(fixture.Input) || disclosure.ValidPrivateKey([]byte(spec.ID))) {
			t.Fatal("expected an independently parseable private key fixture")
		}
		fixtures = append(fixtures, fixture)
	}
	probe := disclosure.NewProbe(fixtures)
	validator, err := bom.NewValidator(cdx.SpecVersion1_6, cdx.SpecVersion1_7)
	if err != nil {
		t.Fatal("load offline CycloneDX schemas")
	}
	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(dataRoot, "reference-"+version+".json"))
			findings, inspectErr := probe.Inspect(raw)
			if err != nil || inspectErr != nil || validator.ValidateBytes(raw) != nil || len(findings) != 0 {
				t.Fatal("clean CycloneDX control must pass")
			}
			for _, fixture := range fixtures {
				const marker = "cbom-disclosure-injection-marker"
				var doc object
				if err := json.Unmarshal(raw, &doc); err != nil {
					t.Fatal("read reference document")
				}
				doc["components"].([]any)[0].(object)["description"] = marker
				copyTarget, err := json.Marshal(doc)
				if err != nil || bytes.Count(copyTarget, []byte(marker)) != 1 {
					t.Fatal("prepare one valid injection site")
				}
				var escaped []byte
				for _, c := range string(fixture.Copy) {
					escaped = fmt.Appendf(escaped, `\u%04x`, c)
				}
				type injection struct{ name, jsonString string }
				cases := []injection{
					{"copy", fmt.Sprintf("%q", fixture.Copy)},
					{"fully escaped", `"` + string(escaped) + `"`},
					{"base64", `"` + base64.StdEncoding.EncodeToString(fixture.Copy) + `"`},
					{"base64url", `"` + base64.RawURLEncoding.EncodeToString(fixture.Copy) + `"`},
					{"hex", `"` + strings.ToUpper(hex.EncodeToString(fixture.Copy)) + `"`},
				}
				if fixture.Material == "private-key" {
					payload, _ := pem.Decode(fixture.Copy)
					if payload == nil {
						t.Fatal("decode synthetic key payload")
					}
					cases = append(cases, injection{
						"base64 payload", `"` + base64.StdEncoding.EncodeToString(payload.Bytes) + `"`,
					})
				}
				for _, c := range cases {
					t.Run(fixture.ID+"/"+c.name, func(t *testing.T) {
						mutated := bytes.Replace(copyTarget, []byte(`"`+marker+`"`), []byte(c.jsonString), 1)
						if validator.ValidateBytes(mutated) != nil {
							t.Fatal("injected copy must remain schema-valid")
						}
						findings, inspectErr := probe.Inspect(mutated)
						if inspectErr != nil || len(findings) != 1 || findings[0].FixtureID != fixture.ID ||
							!strings.HasPrefix(findings[0].Path, "$/object/") || !strings.HasSuffix(findings[0].Path, "/value") {
							t.Fatal("expected rejection with fixture ID and structural path")
						}
						report, err := json.Marshal(findings)
						reportFindings, inspectErr := probe.Inspect(report)
						if err != nil || inspectErr != nil || len(reportFindings) > 0 {
							t.Fatal("finding must not disclose synthetic material")
						}
					})
				}
			}
		})
	}
}
