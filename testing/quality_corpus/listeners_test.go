package main

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDirectTLSReferences(t *testing.T) {
	dir := filepath.Join("testdata", "listeners")
	for _, file := range []string{"reference-a.der", "reference-b.der"} {
		raw, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(raw)
		if err != nil || cert.Subject.CommonName != "expanded-shared.fixture.test" {
			t.Fatalf("unexpected public fixture certificate: %v", err)
		}
	}
	for _, version := range []string{"1.6", "1.7"} {
		for _, scenario := range []string{"reference", "swapped-certificates", "swapped-suites", "missing-certificate-link"} {
			t.Run(version+"/"+scenario, func(t *testing.T) {
				path := filepath.Join(dir, scenario+"-"+version+".json")
				if scenario == "missing-certificate-link" {
					path = withoutListenerCertificateLink(t, dir, version)
				}
				var output, stderr bytes.Buffer
				code := run([]string{"-manifest", filepath.Join(dir, "reference-truth.json"),
					"-profile", "reference", "-bom", path}, &output, &stderr)
				var got report
				if err := json.Unmarshal(output.Bytes(), &got); err != nil || got.SpecVersion != version {
					t.Fatalf("checker exit %d: %s (%v)", code, stderr.String(), err)
				}
				assertScore(t, got.Identities, 4, 0, 0)
				assertScore(t, got.Occurrences, 4, 0, 0)
				if scenario == "reference" {
					if code != 0 || got.Status != "pass" || len(got.Issues) != 0 {
						t.Fatalf("reference failed: %s", output.String())
					}
					assertScore(t, got.Relationships, 4, 0, 0)
					return
				}
				if scenario == "missing-certificate-link" {
					if code != 1 {
						t.Fatalf("missing supported certificate link yielded exit %d: %s", code, output.String())
					}
					requireSemanticReport(t, got)
					assertScore(t, got.Relationships, 3, 0, 1)
					assertContains(t, got.Relationships.Missing, "protocol-certificate from tls-a to certificate-a at tcp://127.0.0.1:18443")
					return
				}
				if code != 1 || got.Status != "fail" || len(got.Issues) != 2 {
					t.Fatalf("negative did not fail on the two swapped links: %s", output.String())
				}
				for _, problem := range got.Issues {
					if problem.Code != "prohibited-relationship" {
						t.Fatalf("negative failed for a non-relationship reason: %s", output.String())
					}
				}
				assertScore(t, got.Relationships, 2, 2, 2)
				want := "protocol-certificate"
				if scenario == "swapped-suites" {
					want = "cipher-suite"
				}
				for _, link := range append(got.Relationships.Missing, got.Relationships.Unexpected...) {
					if !strings.HasPrefix(link, want+" ") {
						t.Fatalf("wrong relationship diff: %s", link)
					}
				}
			})
		}
	}
}

func withoutListenerCertificateLink(t *testing.T, dir, version string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "reference-"+version+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc object
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	protocol := findComponent(t, doc, "tls-a")["cryptoProperties"].(object)["protocolProperties"].(object)
	delete(protocol, "cryptoRefArray")
	delete(protocol, "relatedCryptographicAssets")
	raw, err = json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "missing-certificate-link.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
