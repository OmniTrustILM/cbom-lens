package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/bom"
)

const defaultManifest = "testing/quality_corpus/testdata/truth.json"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, out, stderr io.Writer) int {
	flags := flag.NewFlagSet("quality_corpus", flag.ContinueOnError)
	flags.SetOutput(stderr)
	input := flags.String("bom", "", "CycloneDX JSON document")
	truthPath := flags.String("manifest", defaultManifest, "truth manifest and adjacent fixtures")
	certificateEvidence := flags.String("certificate-evidence", "", "filesystem certificate coordinates shared by derived assets")
	options := checkOptions{}
	flags.StringVar(&options.Profile, "profile", "reference", "truth manifest profile, such as reference or filesystem")
	flags.StringVar(&options.FilesystemRoot, "filesystem-root", "", "root used for a scanner filesystem run")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if *input == "" || flags.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "provide -bom PATH")
		return 2
	}
	truth, err := loadManifest(*truthPath)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	if *certificateEvidence != "" {
		if options.Profile != "filesystem" {
			_, _ = fmt.Fprintln(stderr, "-certificate-evidence requires the filesystem profile")
			return 2
		}
		if err := applyCertificateEvidence(&truth, *certificateEvidence); err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			return 2
		}
	}
	if options.Profile == "filesystem" && options.FilesystemRoot == "" {
		options.FilesystemRoot = filepath.Join(filepath.Dir(*truthPath), "filesystem")
	}
	raw, err := os.ReadFile(*input)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "read CBOM:", err)
		return 2
	}
	validator, err := bom.NewValidator(cdx.SpecVersion1_6, cdx.SpecVersion1_7)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "compile CycloneDX schemas:", err)
		return 2
	}
	result, err := checkDocument(validator, truth, options, raw)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(result); err != nil {
		_, _ = fmt.Fprintln(stderr, "encode report:", err)
		return 2
	}
	if result.Status != "pass" {
		return 1
	}
	return 0
}
