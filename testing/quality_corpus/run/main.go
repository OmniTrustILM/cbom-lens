package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/bom"
	"github.com/OmniTrustILM/cbom-lens/testing/quality_corpus/internal/disclosure"
)

var versions = [...]string{"1.6", "1.7"}

const config = `version: 0
service:
  mode: manual
  log: stderr
filesystem:
  enabled: true
  paths: []
containers:
  enabled: false
ports:
  enabled: false
registry:
  enabled: false
cbom:
  version: "%s"
  extensions: []
`

type options struct {
	profile  string
	detector string
	out      string
	nmap     string
	cover    bool
}

func parseOptions(args []string, stderr io.Writer) (options, error) {
	flags := flag.NewFlagSet("run-corpus", flag.ContinueOnError)
	flags.SetOutput(stderr)
	var opts options
	flags.StringVar(&opts.profile, "profile", "filesystem", "filesystem, expanded-filesystem, empty-filesystem, benchmark, live-ports, mixed-filesystem-ports, container-image, native-registry, passive-filesystem, passive-image, passive-registry, or passive-disclosure")
	flags.StringVar(&opts.detector, "detector", "builtin", "detector choice for this runner profile")
	flags.StringVar(&opts.out, "out", "", "new output directory with an existing parent")
	flags.StringVar(&opts.nmap, "nmap", "", "absolute path to the selected Nmap executable for the ports profiles")
	flags.BoolVar(&opts.cover, "cover", false, "build a separately instrumented scanner")
	if err := flags.Parse(args); err != nil {
		return opts, err
	}
	if _, ok := profiles[opts.profile]; !ok {
		return opts, fmt.Errorf("unknown runner profile %q", opts.profile)
	}
	if opts.profile == benchmarkProfile && opts.cover {
		return opts, fmt.Errorf("benchmark requires an uninstrumented scanner")
	}
	if opts.detector != "builtin" {
		return opts, fmt.Errorf("profile %q requires the built-in detector set; the scanner CLI does not support detector selection", opts.profile)
	}
	if portsEnabled(opts.profile) && !filepath.IsAbs(opts.nmap) {
		return opts, fmt.Errorf("%s requires -nmap ABSOLUTE_PATH", opts.profile)
	}
	if !portsEnabled(opts.profile) && opts.nmap != "" {
		return opts, fmt.Errorf("-nmap is only supported by the ports profiles")
	}
	if flags.NArg() != 0 || opts.out == "" {
		return opts, fmt.Errorf("provide -out NEW_DIRECTORY")
	}
	return opts, nil
}

type runResult struct {
	SchemaVersion      int              `json:"schemaVersion"`
	Profile            string           `json:"profile"`
	Detector           string           `json:"detector"`
	DetectorSelection  string           `json:"productDetectorSelection"`
	Backend            string           `json:"backend"`
	FilesystemRoot     string           `json:"filesystemRoot,omitempty"`
	BackendPreflight   *preflightResult `json:"backendPreflight,omitempty"`
	ContainerImage     *containerSpec   `json:"containerImage,omitempty"`
	ListenerEvidence   string           `json:"listenerEvidenceFile,omitempty"`
	FixtureManifestSum string           `json:"fixtureManifestSha256,omitempty"`
	Fixtures           []fixture        `json:"fixtures"`
	Corpus             *provenance      `json:"corpus,omitempty"`
	Scanner            *scannerBuild    `json:"scanner,omitempty"`
	ScannerBuild       *processResult   `json:"scannerBuild,omitempty"`
	CheckerBuild       *processResult   `json:"checkerBuild,omitempty"`
	CoverageDirectory  string           `json:"executableCoverageDirectory,omitempty"`
	Runs               []versionResult  `json:"runs"`
	Problem            string           `json:"problem,omitempty"`
	Exit               int              `json:"exitCode"`

	DisclosureFixtures []disclosureEvidence `json:"disclosureFixtures,omitempty"`
	SummaryDisclosure  string               `json:"summaryDisclosure,omitempty"`
	disclosureProbe    disclosure.Probe

	Registry  *registryEvidence `json:"registry,omitempty"`
	Benchmark *benchmarkRun     `json:"benchmark,omitempty"`
}

type versionResult struct {
	Version         string                `json:"version"`
	Options         string                `json:"optionsFile,omitempty"`
	Scanner         processResult         `json:"scanner"`
	Checker         processResult         `json:"checker"`
	CheckerReport   string                `json:"checkerReport,omitempty"`
	Truth           string                `json:"truthFile,omitempty"`
	TruthSHA256     string                `json:"truthSha256,omitempty"`
	SemanticStatus  string                `json:"semanticStatus"`
	Counters        *counters             `json:"globalCounters,omitempty"`
	Sources         []sourceResult        `json:"sources"`
	Problems        []string              `json:"problems,omitempty"`
	Unsupported     []string              `json:"unsupportedEvidence,omitempty"`
	OfflineAttempts *offlineAttemptResult `json:"offlineAttempts,omitempty"`
	Disclosure      *disclosureResult     `json:"disclosure,omitempty"`

	CertificateEvidence *fixture         `json:"certificateEvidence,omitempty"`
	Benchmark           *benchmarkSample `json:"benchmark,omitempty"`

	offlineTracer *offlineTracer
}

func newResult(opts options) runResult {
	r := runResult{
		SchemaVersion: 1, Profile: opts.profile, Detector: opts.detector, DetectorSelection: unsupported,
		Backend: "local filesystem", Fixtures: []fixture{},
	}
	for _, version := range versions {
		result := versionResult{
			Version: version, SemanticStatus: incomplete,
			Scanner: processResult{State: "not-started"}, Checker: processResult{State: "not-started"},
			Sources: []sourceResult{
				{Source: "filesystem", Required: true, Outcome: incomplete, Reason: "run did not reach source preparation"},
				{Source: "ports", Outcome: outOfProfile},
				{Source: "containers", Outcome: outOfProfile},
				{Source: "registry", Outcome: outOfProfile},
			},
		}
		if portsEnabled(opts.profile) {
			r.Backend = "explicit Nmap TLS scripts"
			if opts.profile == listenerProfile {
				result.Sources[0] = sourceResult{Source: "filesystem", Outcome: outOfProfile}
			} else {
				r.Backend = "local filesystem and explicit Nmap TLS scripts"
			}
			result.Sources[1] = sourceResult{Source: "ports", Required: true, Outcome: incomplete, Reason: "run did not reach source preparation"}
			result.Unsupported = []string{"client negotiation, observation method, side and time in the emitted CBOM"}
			if version == "1.6" {
				result.Unsupported = append(result.Unsupported, "endpoint ownership of the live TLS version-level suite and certificate links")
			}
		}
		if opts.profile == containerProfile || opts.profile == passiveImage {
			r.Backend = "local Docker-compatible engine"
			result.Sources[0] = sourceResult{Source: "filesystem", Outcome: outOfProfile}
			result.Sources[containerSource] = sourceResult{Source: "containers", Required: true, Outcome: incomplete, Reason: "run did not reach source preparation"}
		}
		if opts.profile == registryProfile || opts.profile == passiveRegistry {
			r.Backend = "native Windows Registry"
			result.Sources[0] = sourceResult{Source: "filesystem", Outcome: outOfProfile}
			result.Sources[registrySource] = sourceResult{Source: "registry", Required: true, Outcome: incomplete, Reason: "run did not reach source preparation"}
		}
		r.Runs = append(r.Runs, result)
	}
	if opts.profile == benchmarkProfile {
		initializeBenchmark(&r)
	}
	return r
}

func main() {
	if code, handled := offlineHelper(os.Args[1:]); handled {
		os.Exit(code)
	}
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	opts, err := parseOptions(args, stderr)
	if err == flag.ErrHelp {
		return 0
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	repo, err := os.Getwd()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "resolve repository working directory")
		return 2
	}
	// The scanner child reports locations from its physical working directory.
	repo, err = filepath.EvalSymlinks(repo)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "resolve repository working directory symlinks")
		return 2
	}
	out, err := makeOutputDir(repo, opts.out)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	r := newResult(opts)
	if err := runProfiles(repo, out, &r, opts); err != nil {
		r.Problem = err.Error()
	}
	for _, version := range r.Runs {
		r.Exit = max(r.Exit, statusCode(version.Sources), version.OfflineAttempts.exitCode(), version.Disclosure.exitCode())
		if version.Benchmark != nil {
			r.Exit = max(r.Exit, version.Benchmark.assess(version))
		}
	}
	summary := filepath.Join(out, "summary.json")
	if err := writeSummary(summary, r); err != nil {
		_, _ = fmt.Fprintln(stderr, "write run summary:", err)
		return 2
	}
	_, _ = fmt.Fprintln(stdout, summary)
	return r.Exit
}

func makeOutputDir(repo, requested string) (string, error) {
	parent, err := filepath.Abs(filepath.Dir(requested))
	if err != nil {
		return "", err
	}
	parent, err = filepath.EvalSymlinks(parent)
	if err != nil {
		return "", fmt.Errorf("resolve output directory parent: %w", err)
	}
	out := filepath.Join(parent, filepath.Base(requested))
	if relative, err := filepath.Rel(filepath.Join(repo, corpusDir), out); err == nil && filepath.IsLocal(relative) {
		return "", fmt.Errorf("place run output outside the corpus directory")
	}
	return out, os.Mkdir(out, 0700)
}

func runProfiles(repo, out string, r *runResult, opts options) error {
	selected := profiles[opts.profile]
	corpus, err := corpusProvenance(repo)
	if err != nil {
		return err
	}
	r.Corpus = &corpus
	if isPassive(opts.profile) || opts.profile == disclosureProfile {
		for i := range r.Runs {
			r.Runs[i].OfflineAttempts = &offlineAttemptResult{Status: "unverified", Reason: "passive source preflight did not complete"}
		}
	}
	var prepared fixtureSet
	var manifest string
	var listenerDir string
	var live liveListeners
	var container containerSpec
	var fingerprint string
	defer live.close()
	switch {
	case opts.profile == disclosureProfile:
		return runDisclosureProfile(repo, out, r, opts)
	case portsEnabled(opts.profile):
		listenerDir = filepath.Join(repo, corpusDir, "testdata", selected.root)
		manifest = filepath.Join(listenerDir, selected.manifest)
		skip, err := prepareLiveProfile(opts, r, &live, manifest, out)
		if skip || err != nil {
			return err
		}
	case opts.profile == containerProfile || opts.profile == passiveImage:
		manifest = filepath.Join(repo, corpusDir, "testdata", selected.root, selected.manifest)
		var skip bool
		container, fingerprint, skip, err = prepareContainerProfile(r, manifest, out, os.Getenv("DOCKER_HOST"))
		if skip || err != nil {
			return err
		}
	case opts.profile == registryProfile || opts.profile == passiveRegistry:
		if opts.profile == passiveRegistry {
			configureOffline(r, out, "")
		}
		manifest = filepath.Join(repo, corpusDir, "testdata", selected.root, selected.manifest)
		return withRegistryFixture(r, manifest, out, func(sample *registryEvidence, fingerprint, plantedTruth string) error {
			return buildAndScanVersions(repo, out, r, opts, plantedTruth, func(result *versionResult, coverDir, scanner, checker string) {
				runRegistryVersion(result, sample, fingerprint, out, coverDir, scanner, checker)
			})
		})
	case selected.manifest == "":
		r.FilesystemRoot = filepath.Join(out, selected.root)
		if err := os.Mkdir(r.FilesystemRoot, 0700); err != nil {
			return fmt.Errorf("create empty fixture root")
		}
	default:
		testdata := filepath.Join(repo, corpusDir, "testdata")
		r.FilesystemRoot = filepath.Join(testdata, selected.root)
		manifest = filepath.Join(testdata, selected.manifest)
		prepared, err = loadFixtures(manifest, selected.root)
		if err != nil {
			return err
		}
		r.FixtureManifestSum, r.Fixtures = prepared.manifestHash, prepared.checksums
		if selected.certificateEvidence != "" {
			raw, err := os.ReadFile(filepath.Join(testdata, selected.certificateEvidence))
			if err != nil {
				return fmt.Errorf("read filesystem certificate evidence: %w", err)
			}
			if err := os.WriteFile(filepath.Join(out, selected.certificateEvidence), raw, 0600); err != nil {
				return fmt.Errorf("save filesystem certificate evidence: %w", err)
			}
			prepared.certificateEvidence = &fixture{Path: selected.certificateEvidence, SHA256: digest(raw)}
		}
	}
	if opts.profile == benchmarkProfile {
		return runBenchmark(repo, out, r, opts, selected, prepared, manifest)
	}
	if isPassive(opts.profile) {
		var engineSocket string
		if opts.profile == passiveImage {
			engineSocket, _ = localContainerHost(r.BackendPreflight.Path, runtime.GOOS)
		}
		configureOffline(r, out, engineSocket)
	}
	return buildAndScanVersions(repo, out, r, opts, manifest, func(result *versionResult, coverDir, scanner, checker string) {
		switch opts.profile {
		case listenerProfile, mixedProfile:
			runLiveVersion(result, live, opts, r.FilesystemRoot, out, coverDir, scanner, checker)
		case containerProfile, passiveImage:
			runContainerVersion(result, container, fingerprint, r.BackendPreflight.Path, out, coverDir, scanner, checker)
		default:
			runVersion(result, selected, prepared, r.FilesystemRoot, out, coverDir, scanner, checker, manifest)
		}
	})
}

func buildAndScanVersions(repo, out string, r *runResult, opts options, manifest string,
	scan func(result *versionResult, coverDir, scanner, checker string),
) error {
	var coverDir string
	if opts.cover {
		r.CoverageDirectory = "executable-coverage"
		coverDir = filepath.Join(out, r.CoverageDirectory)
		if err := os.Mkdir(coverDir, 0700); err != nil {
			return fmt.Errorf("create executable coverage directory")
		}
	}
	scanner := executablePath(out, "cbom-lens")
	built := build(repo, "./cmd/cbom-lens", scanner, filepath.Join(out, "build-scanner.log"), opts.cover)
	r.ScannerBuild = &built
	if !built.succeeded() {
		return fmt.Errorf("scanner build failed")
	}
	info, err := readScannerBuild(scanner)
	if err != nil {
		return err
	}
	r.Scanner = &info
	if info.Revision != r.Corpus.Revision {
		return fmt.Errorf("scanner build and corpus revisions disagree")
	}
	checker := executablePath(out, "quality-corpus")
	if manifest != "" {
		built := build(repo, "./"+corpusDir, checker, filepath.Join(out, "build-checker.log"), false)
		r.CheckerBuild = &built
		if !built.succeeded() {
			return fmt.Errorf("checker build failed")
		}
	}
	for index := range r.Runs {
		scan(&r.Runs[index], coverDir, scanner, checker)
	}
	return nil
}

func runVersion(result *versionResult, selected profile, fixtureSet fixtureSet, root, out, coverDir, scanner, checker, manifest string) {
	source := &result.Sources[0]
	source.Outcome, source.Reason, source.Scope = "", "", root
	source.DeliberatelyEmpty = manifest == ""
	result.CertificateEvidence = fixtureSet.certificateEvidence
	source.ExpectedCounters = &counters{SourcesTotal: 1, FilesTotal: len(fixtureSet.checksums) + selected.members, FilesExcluded: selected.excluded}
	if !source.DeliberatelyEmpty {
		source.Sentinels = []sentinel{{
			Location: "filesystem://" + filepath.Join(root, selected.sentinelPath),
			SHA256:   fixtureSet.sentinelDigest,
		}}
	}
	if err := verifyFixtures(root, fixtureSet.checksums); err != nil {
		result.Problems = append(result.Problems, err.Error())
		source.assess(result.Scanner, result.Counters, 1, result.SemanticStatus)
		return
	}
	source.Prepared = true
	conf := fmt.Sprintf(config, result.Version)
	scanVersion(result, []*sourceResult{source}, root, out, coverDir, scanner, checker, conf, manifest, "filesystem")
}

func scanVersion(result *versionResult, sources []*sourceResult, dir, out, coverDir, scanner, checker, conf, manifest, profile string, extraEnv ...string) {
	defer func() {
		for _, source := range sources {
			source.assess(result.Scanner, result.Counters, len(sources), result.SemanticStatus)
		}
	}()
	timeout := 30 * time.Second
	if profile == "ports" || profile == mixedProfile {
		timeout = 60 * time.Second
	}
	if !launchScanner(result, dir, out, coverDir, scanner, conf, timeout, nil, extraEnv...) {
		return
	}
	bomPath := filepath.Join(out, result.Version+".cbom.json")
	if !result.Scanner.succeeded() {
		if result.Benchmark == nil || result.Benchmark.Measurement == nil ||
			result.Benchmark.Measurement.BOMBytes == nil || *result.Benchmark.Measurement.BOMBytes == 0 {
			return
		}
	}
	raw, err := os.ReadFile(bomPath)
	if err != nil {
		result.Problems = append(result.Problems, "read scanner output")
		return
	}
	doc, err := readBOM(raw, result.Version)
	if err != nil {
		result.Problems = append(result.Problems, err.Error())
	}
	if err == nil {
		result.Counters, err = doc.counters()
		if err != nil {
			result.Problems = append(result.Problems, err.Error())
		}
		ascribeSourceEvidence(doc, sources, result.Counters)
	}
	result.CheckerReport = result.Version + ".report.json"
	reportPath := filepath.Join(out, result.CheckerReport)
	if len(sources) == 1 && sources[0].DeliberatelyEmpty {
		result.SemanticStatus = checkEmpty(raw, doc, result.Version, reportPath)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	args := []string{"-manifest", manifest, "-profile", profile, "-bom", bomPath}
	if profile == "filesystem" || profile == mixedProfile {
		args = append(args, "-filesystem-root", dir)
	}
	if result.CertificateEvidence != nil {
		args = append(args, "-certificate-evidence", filepath.Join(out, result.CertificateEvidence.Path))
	}
	cmd := exec.CommandContext(ctx, checker, args...)
	cmd.Env = scannerEnv("")
	result.Checker = execute(cmd, ctx, reportPath, filepath.Join(out, result.Version+".checker.log"))
	if result.Checker.succeeded() {
		result.SemanticStatus = "pass"
	} else if result.Checker.State == "exited" && *result.Checker.Exit == 1 {
		result.SemanticStatus = "fail"
	}
}

func launchScanner(result *versionResult, dir, out, coverDir, scanner, conf string, timeout time.Duration, capture *scannerCapture, extraEnv ...string) bool {
	if result.OfflineAttempts != nil {
		conf = passiveOptions(conf)
	}
	result.Options = result.Version + ".options.yaml"
	if err := os.WriteFile(filepath.Join(out, result.Options), []byte(conf), 0600); err != nil {
		result.Problems = append(result.Problems, "write scanner configuration")
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd, tracePath := scannerCommand(ctx, result, scanner, out)
	cmd.Dir, cmd.Env, cmd.Stdin = dir, append(scannerEnv(coverDir), extraEnv...), strings.NewReader(conf)
	if capture == nil {
		var measured *benchmarkMeasurement
		if result.Benchmark != nil {
			measured = result.Benchmark.Measurement
		}
		result.Scanner = executeMeasured(cmd, ctx, filepath.Join(out, result.Version+".cbom.json"),
			filepath.Join(out, result.Version+".scanner.log"), measured)
	} else {
		result.Scanner = executeCommand(cmd, ctx, &capture.stdout, &capture.stderr, nil)
	}
	if tracePath != "" {
		result.Scanner, result.OfflineAttempts = readOfflineTrace(tracePath, result.Scanner)
	}
	return true
}

func writeSummary(path string, r runResult) error {
	if len(r.DisclosureFixtures) == 2 {
		r.SummaryDisclosure = "passed"
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if findings := r.disclosureProbe.Inspect(data); len(findings) > 0 {
		return fmt.Errorf("synthetic disclosure: %s %s", findings[0].FixtureID, findings[0].Path)
	}
	return os.WriteFile(path, data, 0600)
}

func checkEmpty(raw []byte, doc ascribedBOM, version, reportPath string) string {
	report := struct {
		Status string `json:"status"`
		Reason string `json:"reason,omitempty"`
	}{Status: "pass"}
	validator, err := bom.NewValidator(cdx.SpecVersion1_6, cdx.SpecVersion1_7)
	switch {
	case err != nil:
		report.Status, report.Reason = incomplete, "could not load offline schemas"
	case validator.ValidateBytes(raw) != nil || doc.Version != version:
		report.Status, report.Reason = "fail", "empty CBOM failed schema or version validation"
	case len(doc.Components) != 0 || (doc.Metadata.Component != nil &&
		(len(doc.Metadata.Component.Components) != 0 || doc.Metadata.Component.Crypto.Kind != "")):
		report.Status, report.Reason = "fail", "empty fixture yielded unexpected components"
	}
	if err := writeJSON(reportPath, report); err != nil {
		return incomplete
	}
	return report.Status
}

func writeJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0600)
}

func executablePath(dir, name string) string {
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return filepath.Join(dir, name)
}
