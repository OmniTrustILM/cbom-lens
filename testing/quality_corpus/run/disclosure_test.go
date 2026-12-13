package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/OmniTrustILM/cbom-lens/testing/quality_corpus/internal/disclosure"
)

func TestDisclosureRejectsBeforeExport(t *testing.T) {
	fixture, err := disclosure.NewFixture(disclosure.Spec{ID: "credential-copy", Material: "credential"})
	if err != nil {
		t.Fatal("generate synthetic fixture")
	}
	probe := disclosure.NewProbe([]disclosure.Fixture{fixture})
	for _, target := range []string{"1.6.cbom.json", "1.6.scanner.log"} {
		t.Run(target, func(t *testing.T) {
			out := t.TempDir()
			var capture scannerCapture
			capture.stdout.WriteString("safe output")
			capture.stderr.WriteString("safe output")
			if target == "1.6.cbom.json" {
				capture.stdout.Write(fixture.Copy)
			} else {
				capture.stderr.Write(fixture.Copy)
			}
			var gate disclosureResult
			if exportDisclosureOutputs(capture, out, "1.6", probe, &gate) || gate.Status != "failed" {
				t.Fatal("disclosing capture must fail before export")
			}
			entries, err := os.ReadDir(out)
			if err != nil || len(entries) != 0 {
				t.Fatal("disclosing capture created exported artifacts")
			}
			report, err := json.Marshal(gate)
			if err != nil || len(probe.Inspect(report)) > 0 {
				t.Fatal("capture failure diagnostics disclosed the fixture")
			}
		})
	}
	out := filepath.Join(t.TempDir(), "summary.json")
	result := runResult{Problem: string(fixture.Copy), disclosureProbe: probe}
	if err := writeSummary(out, result); err == nil || !strings.Contains(err.Error(), fixture.ID+" $/") || len(probe.Inspect([]byte(err.Error()))) > 0 {
		t.Fatal("expected summary rejection with only fixture ID and structural path")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatal("disclosing run summary was exported")
	}
}

func TestDisclosureMaterialRequiresExactScope(t *testing.T) {
	for _, version := range versions {
		t.Run(version, func(t *testing.T) {
			const root = "filesystem:///synthetic/root/credential.txt"
			docJSON := `{"specVersion":"REVISION","components":[{"type":"cryptographic-asset","cryptoProperties":{"assetType":"related-crypto-material","relatedCryptoMaterialProperties":{"type":"credential"}},"evidence":{"occurrences":[{"location":"COORDINATE","line":2,"offset":16}]}}]}`
			raw := strings.NewReplacer("REVISION", version, "COORDINATE", root).Replace(docJSON)
			doc, err := readBOM([]byte(raw), version)
			if err != nil || doc.materialOccurrences("credential", root, 2, 16) != 1 ||
				doc.materialOccurrences("credential", root, 3, 16) != 0 ||
				doc.materialOccurrences("credential", root, 2, 17) != 0 ||
				doc.materialOccurrences("private-key", root, 2, 16) != 0 ||
				doc.materialOccurrences("credential", root+".unrelated", 2, 16) != 0 {
				t.Fatal("material occurrence was not scoped to the expected type, path and available position")
			}
		})
	}
}
