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
			findings, inspectErr := probe.Inspect(report)
			if err != nil || inspectErr != nil || len(findings) > 0 {
				t.Fatal("capture failure diagnostics disclosed the fixture")
			}
		})
	}
	out := filepath.Join(t.TempDir(), "summary.json")
	result := runResult{Problem: string(fixture.Copy), disclosureProbe: probe}
	err = writeSummary(out, result)
	if err == nil || !strings.Contains(err.Error(), fixture.ID+" $/") {
		t.Fatal("expected summary rejection with fixture ID and structural path")
	}
	if findings, inspectErr := probe.Inspect([]byte(err.Error())); inspectErr != nil || len(findings) > 0 {
		t.Fatal("summary rejection diagnostics disclosed the fixture")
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

func TestDisclosureWithholdsOutputsWhenInspectionIncomplete(t *testing.T) {
	fixture, err := disclosure.NewFixture(disclosure.Spec{ID: "credential-copy", Material: "credential"})
	if err != nil {
		t.Fatal("generate synthetic fixture")
	}
	probe := disclosure.NewProbe([]disclosure.Fixture{fixture})
	const reason = "embedded JSON depth limit exceeded"
	nested := "clean"
	for range 12 {
		raw, err := json.Marshal(nested)
		if err != nil {
			t.Fatal("encode nested JSON test data")
		}
		nested = string(raw)
	}

	out := t.TempDir()
	var capture scannerCapture
	capture.stdout.WriteString("clean")
	capture.stderr.WriteString(nested)
	var gate disclosureResult
	if exportDisclosureOutputs(capture, out, "1.6", probe, &gate) ||
		gate.Status != incomplete || gate.Reason != reason || gate.exitCode() != 2 {
		t.Fatal("incomplete scanner artifact inspection must withhold both outputs")
	}
	if len(gate.Artifacts) != 2 || gate.Artifacts[1].Status != incomplete || gate.Artifacts[1].Reason != reason {
		t.Fatal("expected a safe reason on the incompletely checked artifact")
	}

	result := runResult{Problem: nested, disclosureProbe: probe}
	if err := writeSummary(filepath.Join(out, "summary.json"), result); err == nil ||
		!strings.Contains(err.Error(), "inspection incomplete: "+reason) {
		t.Fatal("incomplete summary inspection must report the JSON limit")
	}
	capture.stderr.WriteByte('\n')
	capture.stderr.Write(fixture.Copy)
	gate = disclosureResult{}
	if exportDisclosureOutputs(capture, out, "1.6", probe, &gate) || gate.Status != "failed" || gate.exitCode() != 1 {
		t.Fatal("confirmed disclosure must fail after an incomplete inspection")
	}
	entries, err := os.ReadDir(out)
	if err != nil || len(entries) != 0 {
		t.Fatal("disclosure inspection created exported artifacts")
	}
}
