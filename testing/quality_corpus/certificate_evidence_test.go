package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestFilesystemCertificateEvidence(t *testing.T) {
	truth, err := loadManifest(filepath.Join("testdata", "expanded-filesystem-truth.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := applyCertificateEvidence(&truth, filepath.Join("testdata", "expanded-filesystem-certificate-evidence.json")); err != nil {
		t.Fatal(err)
	}
	if len(truth.Occurrences) != 48 {
		t.Fatalf("got %d occurrences, want 48", len(truth.Occurrences))
	}
	var descriptions []string
	for _, row := range truth.Occurrences {
		if row.Asset == "sha256" && (row.Location == "repeated.pem" || row.Location == "same-name.der") {
			fact := occurrenceFact{row.Asset, row.Location, position(row.Line), position(row.Offset)}
			descriptions = append(descriptions, fact.describe(map[string]bool{row.Location: true}))
		}
	}
	slices.Sort(descriptions)
	want := []string{"sha256 at repeated.pem line=1 offset=0", "sha256 at repeated.pem line=14 offset=651", "sha256 at same-name.der offset=0"}
	if !slices.Equal(descriptions, want) {
		t.Fatalf("got %q, want %q", descriptions, want)
	}
}

func TestCertificateEvidenceRequiresPinnedPosition(t *testing.T) {
	truth, err := loadManifest(filepath.Join("testdata", "expanded-filesystem-truth.json"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "certificate-evidence.json")
	raw := []byte(`[{"certificate":"shared-certificate","locations":["standalone.p7b"],"assets":["shared-public-key"]}]`)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := applyCertificateEvidence(&truth, path); err == nil {
		t.Fatal("accepted an occurrence with no pinned certificate position")
	}
}
