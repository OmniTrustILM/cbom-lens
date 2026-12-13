package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const fixtureDigest = "3d98446b062fc0a2f6ca6f10e963a3898f0c399bc6602d1f395baa78b9f1ecf6"

func TestCorpusProvenanceRejectsRelativeGit(t *testing.T) {
	repo := t.TempDir()
	t.Chdir(repo)
	t.Setenv("PATH", ".")
	t.Setenv("GODEBUG", "execerrdot=0")
	if err := os.WriteFile(executablePath(repo, "git"), []byte("not a Git executable\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := corpusProvenance(repo); err == nil || err.Error() != "locate Git executable for corpus provenance" {
		t.Fatalf("expected the relative Git executable to be rejected before invocation, got %v", err)
	}
}

func TestSourceOutcomes(t *testing.T) {
	ok := 0
	failed := 1
	scan := processResult{"exited", &ok}
	global := &counters{SourcesTotal: 2, FilesTotal: 5}
	files := sourceResult{
		Source: "filesystem", Required: true, Prepared: true,
		Sentinels: []sentinel{{Found: true}},
	}
	ports := sourceResult{
		Source: "ports", Required: true, Prepared: true,
		Sentinels: []sentinel{{Found: false}},
	}
	files.assess(scan, global, 2, "pass")
	ports.assess(scan, global, 2, "pass")
	if files.Outcome != executedPassed || ports.Outcome != incomplete ||
		!strings.Contains(ports.Reason, "source-specific sentinel") || statusCode([]sourceResult{files, ports}) != 2 {
		t.Fatalf("scanner total masked missing source evidence: %+v, %+v", files, ports)
	}

	isolated := &counters{SourcesTotal: 1}
	for _, entry := range []struct {
		name     string
		source   sourceResult
		scan     processResult
		counts   *counters
		semantic string
		outcome  string
		code     int
	}{
		{"disabled", sourceResult{Outcome: outOfProfile}, scan, nil, "", outOfProfile, 0},
		{"required out of profile", sourceResult{Required: true, Outcome: outOfProfile}, scan, nil, "", outOfProfile, 2},
		{"unsupported", sourceResult{Required: true, Outcome: unsupported}, scan, nil, "", unsupported, 2},
		{"environment-skip", sourceResult{Required: true, Outcome: environmentSkip}, scan, nil, "", environmentSkip, 2},
		{"optional-skip", sourceResult{Outcome: environmentSkip}, scan, nil, "", environmentSkip, 0},
		{"process failure", sourceResult{Required: true, Prepared: true}, processResult{"exited", &failed}, nil, "", incomplete, 2},
		{"root inaccessible", sourceResult{Required: true, Prepared: true}, scan, &counters{SourcesTotal: 1, SourcesErrors: 1}, "", incomplete, 2},
		{"partially visible root", sourceResult{Required: true, Prepared: true, ExpectedCounters: &counters{SourcesTotal: 1, FilesTotal: 6},
			ScopedCounters: &counters{SourcesTotal: 1, FilesTotal: 5}, Sentinels: []sentinel{{Found: true}}}, scan, isolated, "pass", incomplete, 2},
		{"empty without scope", sourceResult{Required: true, Prepared: true, DeliberatelyEmpty: true}, scan, isolated, "pass", incomplete, 2},
		{"unmarked empty", sourceResult{Required: true, Prepared: true, ExpectedCounters: isolated, ScopedCounters: isolated}, scan, isolated, "pass", incomplete, 2},
		{"empty confirmed", sourceResult{Required: true, Prepared: true, DeliberatelyEmpty: true, ExpectedCounters: isolated, ScopedCounters: isolated}, scan, isolated, "pass", executedPassed, 0},
		{"checker failure", sourceResult{Required: true, Prepared: true, Sentinels: []sentinel{{Found: true}}}, scan, isolated, "fail", executedFailed, 1},
		{"checker unavailable", sourceResult{Required: true, Prepared: true, Sentinels: []sentinel{{Found: true}}}, scan, isolated, "", incomplete, 2},
	} {
		t.Run(entry.name, func(t *testing.T) {
			entry.source.assess(entry.scan, entry.counts, 1, entry.semantic)
			if entry.source.Outcome != entry.outcome || statusCode([]sourceResult{entry.source}) != entry.code {
				t.Fatalf("got %+v, want %s and exit %d", entry.source, entry.outcome, entry.code)
			}
		})
	}
}

func TestFixturePreparation(t *testing.T) {
	testData := filepath.Join("..", "testdata")
	for _, name := range []string{"filesystem", "expanded-filesystem"} {
		p := profiles[name]
		data, err := loadFixtures(filepath.Join(testData, p.manifest), p.root)
		if err != nil {
			t.Fatal(err)
		}
		if err := verifyFixtures(filepath.Join(testData, p.root), data.checksums); err != nil {
			t.Fatal(err)
		}
		if len(data.manifestHash) != 64 || len(data.sentinelDigest) != 64 {
			t.Fatalf("digests missing: %+v", data)
		}
	}

	root := t.TempDir()
	data := []byte("public fixture")
	if err := os.WriteFile(filepath.Join(root, "first"), data, 0600); err != nil {
		t.Fatal(err)
	}
	expected := []fixture{{"first", digest(data)}, {"missing", digest(data)}}
	for _, test := range []struct {
		path string
		list []fixture
		want string
	}{
		{filepath.Join(root, "not-a-directory"), expected, "inaccessible"},
		{filepath.Join(root, "first"), expected, "is not a directory"},
		{root, nil, "unexpected entry"},
		{root, expected, "missing 1 expected"},
		{root, []fixture{{"first", digest(nil)}}, "has changed"},
		{root, []fixture{expected[0], expected[0]}, "duplicate"},
	} {
		if err := verifyFixtures(test.path, test.list); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("verifyFixtures(%s, %v) = %v, want %q", test.path, test.list, err, test.want)
		}
	}
}

func TestRunnerInvocation(t *testing.T) {
	var out, stderr bytes.Buffer
	if code := run([]string{"-help"}, &out, &stderr); code != 0 {
		t.Fatalf("help exit %d: %s", code, &stderr)
	}
	for _, test := range []struct {
		args []string
		want string
	}{
		{[]string{"-detector", "ports", "-profile", "filesystem", "-out", "unused"}, "requires the built-in detector set"},
		{[]string{"-profile", "reference", "-out", "unused"}, "unknown runner profile"},
		{nil, "provide -out NEW_DIRECTORY"},
		{[]string{"-out", t.TempDir()}, ""},
	} {
		stderr.Reset()
		if code := run(test.args, &out, &stderr); code != 2 || stderr.Len() == 0 || !strings.Contains(stderr.String(), test.want) {
			t.Errorf("run(%v) = %d (%s), want 2 and %q", test.args, code, &stderr, test.want)
		}
	}
}

func TestRunnerCanonicalizesCheckout(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, corpusDir), 0700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(t.TempDir(), "checkout")
	if err := os.Symlink(root, alias); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	t.Chdir(alias)
	if workingDir, err := os.Getwd(); err != nil || workingDir != alias {
		t.Skip("working directory is already canonical on this platform")
	}
	var stderr bytes.Buffer
	code := run([]string{"-out", filepath.Join(corpusDir, "output")}, io.Discard, &stderr)
	if code != 2 || !strings.Contains(stderr.String(), "place run output outside the corpus directory") {
		t.Fatalf("run through checkout symlink = %d (%s)", code, &stderr)
	}
}

func TestBOMExecutionEvidence(t *testing.T) {
	path := "filesystem:///fixture/shared.pem"
	raw := testBOM("1.7", path, 1)
	doc, err := readBOM(raw, "1.7")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := doc.counters(); err != nil || *got != (counters{SourcesTotal: 1, FilesTotal: 1}) {
		t.Fatalf("counters = %+v, %v", got, err)
	}
	if doc.hasSentinel(sentinel{Location: "tcp://127.0.0.1:443", SHA256: fixtureDigest}) ||
		doc.hasSentinel(sentinel{Location: path, SHA256: digest(nil)}) ||
		!doc.hasSentinel(sentinel{Location: path, SHA256: fixtureDigest}) {
		t.Fatal("sentinel did not bind the certificate fingerprint to its exact location")
	}
	if _, err := readBOM(raw, "1.6"); err == nil {
		t.Error("different spec version was accepted")
	}
	if _, err := readBOM([]byte("not json"), "1.7"); err == nil {
		t.Error("malformed CBOM was accepted")
	}
	props := doc.Metadata.Properties
	doc.Metadata.Properties = append(props, props[0])
	if _, err := doc.counters(); err == nil {
		t.Error("duplicate counter was accepted")
	}
	doc.Metadata.Properties = props[1:]
	if _, err := doc.counters(); err == nil {
		t.Error("missing counter was accepted")
	}
}

func TestVersionRunner(t *testing.T) {
	t.Setenv("CBOMLENSCONFIG", "ambient config must stay out")
	t.Setenv("_LENS_PRINT_STDOUT", "ambient product test hook must stay out")
	testBinary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	empty := newResult(options{profile: "empty-filesystem"}).Runs[0]
	scan := scanRun{out: out, scanner: testBinary, checker: testBinary}
	scan.filesystemVersion(&empty, profiles["empty-filesystem"], fixtureSet{}, root, "")
	if empty.Sources[0].Outcome != executedPassed || empty.SemanticStatus != "pass" {
		t.Fatalf("empty run = %+v", empty)
	}
	if report, err := os.ReadFile(filepath.Join(out, empty.CheckerReport)); err != nil || !strings.Contains(string(report), "pass") {
		t.Fatalf("empty report = %s, %v", report, err)
	}

	input := []byte("public fixture bytes")
	if err := os.WriteFile(filepath.Join(root, "shared.pem"), input, 0600); err != nil {
		t.Fatal(err)
	}
	fixtures := fixtureSet{checksums: []fixture{{"shared.pem", digest(input)}}, sentinelDigest: fixtureDigest}
	nonempty := newResult(options{profile: "filesystem"}).Runs[1]
	scan.filesystemVersion(&nonempty, profiles["filesystem"], fixtures, root, "truth.json")
	if nonempty.Sources[0].Outcome != executedFailed || nonempty.SemanticStatus != "fail" {
		t.Fatalf("nonempty run = %+v", nonempty)
	}
	nonempty = newResult(options{profile: "filesystem"}).Runs[0]
	scan.filesystemVersion(&nonempty, profiles["filesystem"], fixtures, filepath.Join(root, "missing"), "truth.json")
	if nonempty.Sources[0].Outcome != incomplete || nonempty.Scanner.State != "not-started" || len(nonempty.Problems) != 1 {
		t.Fatalf("failed fixture preparation = %+v", nonempty)
	}
}

func TestEmptyCheckRejectsCollectedComponents(t *testing.T) {
	raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"application","name":"unexpected fixture output"}]}`)
	doc, err := readBOM(raw, "1.6")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "empty.report.json")
	if status := checkEmpty(raw, doc, "1.6", path); status != "fail" {
		t.Fatalf("empty check accepted collected components: %s", status)
	}
	report, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(report, []byte("unexpected components")) {
		t.Fatalf("empty report = %s, %v", report, err)
	}
}

func TestProcessFailures(t *testing.T) {
	out := filepath.Join(t.TempDir(), "output")
	ctx := context.Background()
	cmd := exec.CommandContext(ctx, filepath.Join(t.TempDir(), "missing-command"))
	if got := execute(cmd, ctx, out, ""); got.State != "failed-to-start" {
		t.Fatalf("missing executable resulted in %+v", got)
	}
	if got := execute(cmd, ctx, filepath.Dir(out), ""); got.State != "output-error" {
		t.Fatalf("unwritable log resulted in %+v", got)
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	timed, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	cmd = exec.CommandContext(timed, binary, "long-running-helper")
	if got := execute(cmd, timed, out, ""); got.State != "timed-out" {
		t.Fatalf("timed-out process resulted in %+v", got)
	}
}

func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "run":
			if os.Getenv("CBOMLENSCONFIG") != "-" || os.Getenv("_LENS_PRINT_STDOUT") != "" {
				os.Exit(3)
			}
			config, _ := io.ReadAll(os.Stdin)
			version := "1.6"
			if bytes.Contains(config, []byte(`"1.7"`)) {
				version = "1.7"
			}
			var location string
			count := 0
			switch {
			case bytes.Contains(config, []byte("name: corpus-image")):
				host := os.Getenv("DOCKER_HOST")
				if host != containerTestHost || !bytes.Contains(config, []byte(fmt.Sprintf("host: %q", host))) {
					os.Exit(3)
				}
				count = 1
			case bytes.Contains(config, []byte("hive: HKCU")):
				if string(config) != fmt.Sprintf(registryConfig, registryTestKey, version) {
					os.Exit(3)
				}
				count = 1
			default:
				if _, err := os.Stat("shared.pem"); err == nil {
					root, _ := os.Getwd()
					location = "filesystem://" + filepath.Join(root, "shared.pem")
					count = 1
				}
			}
			if _, err := os.Stdout.Write(testBOM(version, location, count)); err != nil {
				os.Exit(3)
			}
			os.Exit(0)
		case "-manifest":
			_, _ = fmt.Fprintln(os.Stdout, `{"status":"fail"}`)
			os.Exit(1)
		case "long-running-helper":
			time.Sleep(10 * time.Second)
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}

func testBOM(version, location string, files int) []byte {
	var locations []string
	if location != "" {
		locations = []string{location}
	}
	return testBOMWithSources(version, locations, files, 1)
}

func testBOMWithSources(version string, locations []string, files, sources int) []byte {
	props := []map[string]string{}
	for name, value := range map[string]int{
		"cbom_lens_sources_total": sources, "cbom_lens_sources_errors": 0, "cbom_lens_files_total": files,
		"cbom_lens_files_errors": 0, "cbom_lens_files_excluded": 0,
	} {
		props = append(props, map[string]string{"name": name, "value": fmt.Sprint(value)})
	}
	doc := map[string]any{
		"bomFormat": "CycloneDX", "specVersion": version, "version": 1,
		"metadata": map[string]any{"properties": props},
	}
	if len(locations) != 0 {
		occurrences := make([]map[string]string, 0, len(locations))
		for _, location := range locations {
			occurrences = append(occurrences, map[string]string{"location": location})
		}
		doc["components"] = []any{map[string]any{
			"type": "cryptographic-asset", "name": "public certificate",
			"cryptoProperties": map[string]any{"assetType": "certificate"},
			"hashes":           []any{map[string]string{"alg": "SHA-256", "content": fixtureDigest}},
			"evidence":         map[string]any{"occurrences": occurrences},
		}}
	}
	raw, _ := json.Marshal(doc)
	return raw
}
