# CBOM quality corpus

Run the checker tests and the independently authored reference documents
from the repository root. Once the Go toolchain and module cache are available,
the commands can run with `GOPROXY=off`. The checker reads local files and
validates them against the vendored CycloneDX schemas.

```sh
go test ./testing/quality_corpus
for version in 1.6 1.7; do
  go run ./testing/quality_corpus -profile reference \
    -bom "testing/quality_corpus/testdata/reference-$version.json"
  go run ./testing/quality_corpus -profile reference \
    -manifest testing/quality_corpus/testdata/expanded-filesystem-truth.json \
    -bom "testing/quality_corpus/testdata/expanded-filesystem-reference-$version.json"
done
```

Each Wave 1C reference has 7 matching identities, 14 occurrences, and 9 typed
relationships, including one certificate at two files and two listeners. The
listeners each report a different configured suite for TLS 1.3. Negotiation
requires separate evidence. The tests exercise dropped and duplicate
occurrences, unreported positions, swapped listener evidence, invented
platform claims, and graph integrity.

Each expanded reference matches 10 identities, 44 occurrences and 11 typed
relationships. The [expanded truth manifest](testdata/expanded-filesystem-truth.json)
pins the independently measured fixture hashes, DER certificate and SPKI
identities, positions and permitted links. The tests exercise each dropped
PEM position, a same-name merge, a missing ZIP member occurrence, a wrong
signer link and replay of an identical observation. The fixture set covers
PEM, compact DER, standalone PKCS#7, certificate-only PKCS#12 and JKS trust
stores, a signed ZIP member, and a public ML-DSA-65 certificate. Genuine JCEKS
is unscored because the current keystore loader rejects its file magic.

The checker writes JSON to stdout. Exit status 0 means the selected scope
passed, 1 means schema or semantic checks failed, and 2 means invocation or
input failed. Build the command as shown below to capture its exact exit code.

## Compare current scanner output

Build the runner from the repository root with a cached Go toolchain and
modules. Set `CBOM_CORPUS_RUN_ROOT` to an existing absolute scratch directory
in the workspace to keep evidence there. The runner creates the directory
given to `-out`.

```sh
run_dir=$(mktemp -d "${CBOM_CORPUS_RUN_ROOT:-${TMPDIR:-/tmp}}/cbom-quality.XXXXXX")
GOPROXY=off go build -o "$run_dir/run-corpus" ./testing/quality_corpus/run
"$run_dir/run-corpus" -profile filesystem -out "$run_dir/filesystem"
```

Use `-profile expanded-filesystem` for the Phase 2 comparison or
`-profile empty-filesystem` for an isolated, deliberately empty root. Give
each invocation its own output directory. The scanner runs both CycloneDX
versions in manual mode with only the fixture directory enabled and
`extensions: []`. The built-in detector set is the sole supported runner
choice. The scanner CLI assembles this set internally.

The original, expanded and passive filesystem runs score derived public keys
and algorithms at the measured positions of their enclosing certificates.
The live expectation files name the affected assets and locations and reuse
the certificate positions already pinned in each manifest. They keep both
positions of `repeated.pem` and byte offset zero in compact DER. The runner
saves the expectation file and reports its SHA-256. To replay a saved CBOM
with the standalone checker, use the matching manifest and its
`-certificate-evidence` file from the run directory with `-profile filesystem`
and `-filesystem-root` set to the recorded root. The standalone reference
commands retain their original location and position expectations.

Read `summary.json` for the version results, resolved scan options, scanner
and corpus provenance, Go toolchain, platform, backend, and fixture
checksums. The output directory also contains the scanner configurations,
CBOMs and checker reports where those steps completed. Exit 0 means all
required sources completed and passed, exit 1 denotes a completed failure,
and exit 2 denotes an incomplete run or invocation error.
The runner builds with its local Go toolchain. A runner built with
`-trimpath` may need a compatible installed `go` executable on `PATH`.

The nonempty profiles check their expected root and fixture bytes before
launch. A certificate fingerprint at its expected fixture location
establishes source-specific evidence even when its line or offset fails
semantic comparison. The empty profile requires affirmative execution
evidence from its isolated root and validates the empty result. Scanner
exit and scan counters are reported alongside semantic scores. Missing
execution evidence prevents an enabled source from passing, even when the
global count appears plausible.

### Direct TLS listeners

Select a compatible installed Nmap explicitly from the repository root.
The runner checks that it can load the scanner's `ssl-enum-ciphers`,
`ssl-cert`, and `ssh-hostkey` scripts.

```sh
"$run_dir/run-corpus" -profile live-ports -nmap "$(command -v nmap)" \
  -out "$run_dir/live-ports"
```

The profile binds two ephemeral IPv4 loopback ports. Both servers use the
same synthetic P-256 certificate and TLS 1.2. Each accepts a different
single suite. Before launching the scanner, the Go TLS client verifies
the public certificate and negotiated suite at each endpoint and confirms
the opposite suite is rejected. The output retains the public DER and
SPKI hashes, exact address-to-suite mapping, accepted and rejected
handshake observations, and the frozen fixture spec. The private key
exists only in the runner process. The scanner configurations enable
ports only and specify the two sampled ports, numeric `127.0.0.1`, and
no CBOM extensions. Nmap's explicit-target path disables host discovery
and DNS.

The ports source needs both endpoint certificate sentinels, a single
attributable attempt, and zero scanner errors. A missing backend or an
unavailable loopback bind at preflight returns exit 2 with a required
`environment-skipped` source. A backend failure after preflight leaves
the run incomplete. Missing supported CBOM facts stay in the semantic
diff. Inspect the independent client observations and checker reports
alongside the source execution outcomes in `summary.json`.

The live CycloneDX 1.6 emitter groups suites and certificate links by
TLS version. Both standalone locations and the version-level sets are
scored, with endpoint ownership of the union reported as unsupported.
CycloneDX 1.7 requires each exact endpoint, its suite, and its certificate
link. An inventory records capabilities. The measured connections are
recorded separately in `listener-observations.json`.

The offline checker test uses independent [listener references](testdata/listeners/)
with two distinct public certificate identities. Swapped certificate links
and swapped endpoint suites fail in both CycloneDX versions even when the
document stays schema-valid. Dropping a supported certificate link also
fails. The two public DER files come from the Phase 2 same-name synthetic
pair and were checked with OpenSSL. The fixture inputs are available under
Apache-2.0. Run the positive references without a runner or a network.

```sh
listener_data=testing/quality_corpus/testdata/listeners
for version in 1.6 1.7; do
  GOPROXY=off go run ./testing/quality_corpus -profile reference \
    -manifest "$listener_data/reference-truth.json" \
    -bom "$listener_data/reference-$version.json"
done
```

### Mixed filesystem and TCP listeners

Use the same explicit Nmap backend with the mixed profile.

```sh
"$run_dir/run-corpus" -profile mixed-filesystem-ports -nmap "$(command -v nmap)" \
  -out "$run_dir/mixed-filesystem-ports"
```

Before either scan, the runner verifies both loopback handshakes, copies
the exact public DER into a separate one-file filesystem root, verifies
the copy and binds the two versioned truth manifests. Only filesystem
and the two explicit loopback ports are enabled. The checker requires
one shared certificate identity, its three distinct locations, the
whole-file DER offset of zero for the certificate and its derived assets,
and the typed links supported by each version. The global attempt count must agree with the two
configured sources. A filesystem certificate sentinel and both endpoint
certificate sentinels independently prove the required scopes. The
runner reports these alongside the semantic diff. The local image and
native Registry have individual profiles.

### Synthetic proxy observations

The [proxy fixtures](testdata/proxy/) contain versioned, hand-authored
handshake and configuration records with side, target, method and time.
The documentation-range targets are fixture coordinates. The complete
case records different TLS 1.2 suites on the two legs and an exact replay
of the client-facing event. Both legs share the same public DER certificate.
The partial case has one client-facing handshake and backend configuration
whose values match the complete case's backend handshake. Each truth
manifest pins the event file and the public certificate by SHA-256 and
records their Apache-2.0 provenance.

Run the standalone checker from the repository root with the Go version
required by `go.mod` and a populated module cache. If that Go executable
is outside `PATH`, set `CBOM_CORPUS_GO` to its path.

```sh
export GOPROXY=off GOSUMDB=off GOVCS='*:off' GOTOOLCHAIN=local
proxy_data=testing/quality_corpus/testdata/proxy
corpus_go=${CBOM_CORPUS_GO:-go}
for scenario in complete partial; do
  for version in 1.6 1.7; do
    "$corpus_go" run -mod=readonly ./testing/quality_corpus -profile "proxy-$scenario" \
      -manifest "$proxy_data/$scenario-truth.json" \
      -bom "$proxy_data/$scenario-reference-$version.json"
  done
done
"$corpus_go" test -mod=readonly ./testing/quality_corpus -run '^TestProxy'
```

Both CycloneDX versions can carry scoped suite and certificate links in
these standalone references. Their scores cover the representable
identities, locations and links. The checker verifies negotiation claims
in the truth separately using matching independent handshake records.
Backend configuration provides zero handshake evidence. The checker
tests reject a suite swap, a fabricated backend certificate occurrence
and a configuration-only negotiation claim.

The source report includes visibility, the raw event count, distinct
handshakes, configuration records, duplicate replays and any missing
handshake legs. The complete case scores 3 identities, 4 occurrences
and 4 links with two distinct handshakes and one replay. The partial
case scores 2 identities, 2 occurrences and 2 links with one distinct
handshake. Its report lists the missing backend leg even when all
observable facts pass. The scanner CLI probes direct endpoints for
capabilities. Live application-session proxy correlation is reported as
unsupported.

### Local container image

Use a dedicated local Docker Engine or Docker-compatible Podman socket with
Linux-image support. Set `DOCKER_HOST` explicitly to its absolute
`unix:///...` URL, or use a local `npipe:////./pipe/...` URL on Windows.
The runner uses that same endpoint for its preflight and both scanner
configurations.

From the repository root, package and preload the
[fixture](testdata/container/image.json) with cached Python 3 and the local
engine CLI. The recipe creates a Linux arm64 scratch image with a single
public PKCS#7 certificate bag. The image is never started. Its file is
`/certificate.p7b`, and the only tag is
`localhost/cbom-quality-corpus:phase6-v1`.

```sh
container_data=testing/quality_corpus/testdata/container
python3 "$container_data/build-image.py" "$run_dir/container-fixture.tar"
docker --host "$DOCKER_HOST" image load --input "$run_dir/container-fixture.tar"
"$run_dir/run-corpus" -profile container-image -out "$run_dir/container-image"
```

The recipe builds the tar locally without a base image, pulls, build
contexts, or registry access. The specification pins the public fixture,
recipe, uncompressed layer DiffID, image configuration ID, OCI manifest,
and load archive by SHA-256. Preflight inspects the exact local tag and
checks the image ID, layer, tag and Linux platform before scanning. The
runner enables only that image source and requires its certificate
fingerprint at
`container://corpus-image/localhost/cbom-quality-corpus:phase6-v1/certificate.p7b`.
The location is bound before scanning from the configured engine name,
verified full image reference, and exact file path. The checker uses the
run's `container-truth/truth.json`, saved with its checksummed inputs. The
summary records the bound manifest's SHA-256 for each version.
An unavailable local socket, engine, or Linux-image mode is an
`environment-skipped` required coverage gap. On a reachable compatible
engine, a missing or different image fails preflight. A scan without the
fixture evidence is incomplete even when the source attempt count is one.
Both incomplete outcomes exit 2 and include their reason in
`summary.json`.

The standalone reference documents retain the original coordinate
`container://corpus-image/phase6-v1/certificate.p7b`. Their
[reference truth](testdata/container/truth.json) pins the certificate and
public key hashes, algorithm OIDs, and typed links in both versions. The
certificate bag has no emitted internal position. The manifest records
the source and provenance of the public certificate and the recipe under
Apache-2.0. To check a live CBOM offline, use the same command with the
run's bound manifest and CBOM paths.

```sh
for version in 1.6 1.7; do
  GOPROXY=off go run ./testing/quality_corpus -profile container-image \
    -manifest "$container_data/truth.json" \
    -bom "$container_data/reference-$version.json"
done
```

### Native Windows Registry

Run this profile from the repository root in PowerShell on native Windows.
Use a cached Go toolchain and modules. Set `CBOM_CORPUS_RUN_ROOT` to an
existing absolute workspace scratch directory outside `testing/quality_corpus`.
The runner creates a new `native-registry` output directory under `$runDir`.

```powershell
$env:GOPROXY = 'off'
$env:GOSUMDB = 'off'
$env:GOTOOLCHAIN = 'local'
$runDir = Join-Path $env:CBOM_CORPUS_RUN_ROOT ('cbom-quality-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $runDir | Out-Null
go build -mod=readonly -o "$runDir\run-corpus.exe" ./testing/quality_corpus/run
& "$runDir\run-corpus.exe" -profile native-registry -out "$runDir\native-registry"
```

The runner plants the [checksummed public PKCS#7 fixture](testdata/registry/truth.json)
as `REG_BINARY` in `HKCU\Software\CBOMLensCorpus-<random>`, with value name
`CorpusCertificate.p7b`. It reopens the key independently in the 64-bit view,
checks the value type and bytes, and scans only that key and view in manual
mode with `extensions: []` for both CycloneDX versions. The checker uses the
sampled `registry://HKCU:64/Software/CBOMLensCorpus-<random>/CorpusCertificate.p7b`
coordinate in the run's `registry.truth.json`.

Each version requires one source attempt, one value, zero exclusions and
errors, and the fixture certificate fingerprint at the exact value location.
A supported scan that omits that occurrence is incomplete and exits 2.
The `registry` entry in `summary.json` records the key, view, value, location,
readback type and SHA-256, and cleanup status. The runner deletes its key and
reopens the same location to verify absence, including after a run failure.
A cleanup failure leaves the run incomplete. To exercise native readback and
cleanup after success and an injected failure, run the focused Windows test.

```powershell
go test -mod=readonly -run '^TestNativeRegistryFixtureCleanup$' -v ./testing/quality_corpus/run
```

Non-Windows preflight reports the required Registry source as `unsupported`.
A native preflight that cannot create the disposable key because of access
permissions reports `environment-skipped`. Both leave a required coverage
gap and exit 2. Windows 11 x64 verified the native profile with the loaded
LocalSystem HKCU hive in a disposable guest. Both versions matched five
identities, five occurrences, and five typed links. Independent Registry64
readback matched the pinned `REG_BINARY` bytes. The cleanup test verified
key removal after success and after an injected failure. The Windows arm64
cross-build verified compilation. Native arm64 Registry coverage remains
unverified.

The standalone references each match five identities, five occurrences, and
five typed links. Check them with the same cached Go toolchain and modules.

```powershell
$registryData = 'testing/quality_corpus/testdata/registry'
foreach ($version in '1.6', '1.7') {
    go run -mod=readonly ./testing/quality_corpus -profile native-registry `
        -manifest "$registryData/truth.json" -bom "$registryData/reference-$version.json"
}
```

### Wave 1C and expanded filesystem baselines

On macOS arm64, `c4a9454` restores the measured certificate positions,
removes the unsupported implementation claims and emits one ML-DSA-65
identity. The original live filesystem profile expects 5 identities, 10
occurrences and 5 relationships. The expanded live profile expects 10
identities, 48 occurrences and 11 relationships. Its four additional
occurrences preserve the second position for the derived public key and
three algorithms in `repeated.pem`. The standalone references retain their
7/14/9 and 10/44/11 counts.

### Historical Wave 1C discrepancies at `ae677795`

Both output versions return checker exit 1 on that baseline. All 5
filesystem identities and all 5 relationships match. Of 10 expected
occurrences, 8 match. The two certificate rows are missing the expected
line and offset in `shared.pem` and `shared-copy.pem`. Their positionless
counterparts appear as two unexpected occurrences.

The scanner also emits five unsupported static claims on the verified
platform. ECDSA with SHA-256 and SHA-256 each include an implementation
platform and an execution environment. The P-256 algorithm includes an
execution environment. The corpus expects these properties to remain absent
or unknown when the input supplies no implementation evidence. These
discrepancies remain failures in the report.

### Historical expanded filesystem discrepancies at `ae677795`

Both output versions return checker exit 1 on the same baseline. The scanner
completes with one attempted source and zero source or file errors. All three
certificate identities, including the two with identical subject and issuer
names, remain distinct. All five expected occurrences at
`signed.zip!/META-INF/FIXTURE.EC` and all 11 relationships match.

| Fact | True positives | False positives | False negatives |
| --- | ---: | ---: | ---: |
| Identity | 10 | 1 | 0 |
| Occurrence | 38 | 5 | 6 |
| Relationship | 11 | 0 | 0 |

Five positioned PEM sightings are missing. `repeated.pem` contributes one
positionless row for its two expected sightings at line 1, offset 0 and
line 14, offset 651. Each other PEM file contributes one positionless row.
`same-name.der` also contributes a positionless row where its certificate
starts at byte zero. The internal positions in PKCS#7, PKCS#12 and JKS are
unknown, and the ZIP member's full path is preserved.

The certificate-signature and public-key paths emit separate ML-DSA-65
algorithm components for OID `2.16.840.1.101.3.4.3.18`. The two emitted
components differ in their references and in the signature path's host
platform claim. Both retain a software execution-environment claim. These
three claims and the five Wave 1C static claims remain failures in the
expanded report.

### Coverage and scores

The runner distinguishes disabled or out-of-profile cases, unsupported
capabilities, confirmed environment skips, incomplete execution, completed
failures, and completed passes. Unsupported and skipped required cases leave
a coverage gap. The standalone checker uses `checked` when it evaluates a
source and uses its verdict and scores for the semantic outcome. Its
filesystem profile also checks for one attempted source and zero source
errors. The checker projection scores standalone location and position
fields. The richer method, side and time fields remain in the truth or
source record.

Collect checker and runner statement coverage independently of scan outcomes.
Executable coverage is optional and uses a separate instrumented scan.

```sh
GOPROXY=off go test -coverprofile="$run_dir/corpus.cover" ./testing/quality_corpus/...
"$run_dir/run-corpus" -profile empty-filesystem -cover -out "$run_dir/instrumented"
go tool covdata percent -i="$run_dir/instrumented/executable-coverage"
```

Executable coverage records which Go statements ran. Source execution still
requires its own scoped evidence and does not depend on coverage
instrumentation.

The identity, occurrence, and relationship scores each give true positives,
false positives, false negatives, precision, and recall. Undefined ratios
are JSON `null`. The missing and unexpected lists identify differing facts.
BOM references resolve links within a document. Stable evidence identifies
the assets across documents. An occurrence with offset zero carries a
position, while an omitted offset is unknown. Repeating an identical
occurrence leaves its score unchanged.

### Fixed-workload benchmark

From the repository root, use the cached Go toolchain and modules and a fresh
output directory. Run on macOS to collect direct scanner-process peak RSS.
The profile still checks correctness on other hosts, with resource measurements
marked incomplete when peak RSS is unavailable.

```sh
benchmark_dir=$(mktemp -d "${CBOM_CORPUS_RUN_ROOT:-${TMPDIR:-/tmp}}/cbom-benchmark.XXXXXX")
GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local go build -mod=readonly \
  -o "$benchmark_dir/run-corpus" ./testing/quality_corpus/run
benchmark_status=0
"$benchmark_dir/run-corpus" -profile benchmark -out "$benchmark_dir/run" || benchmark_status=$?
printf 'Benchmark exit %s\n' "$benchmark_status"
```

The [recipe](testdata/benchmark/workload.json) pins nine physical files totaling
13,233 bytes, their individual sizes and hashes, the expanded truth manifest,
and the certificate-position evidence. The scanner walks 12 files and ZIP
members, including two excluded members. Each version must match 10 identities,
48 occurrences, and 11 typed links with zero excess or missing facts.

The runner builds the normal scanner and checker once before scanning. It uses
manual mode with only the fixed filesystem source enabled and `extensions: []`.
It runs one warm-up followed by three measured scans per version. Keep the
filesystem cache warm under the same convention. The runner reads the fixtures
for verification before each scan and leaves the OS cache in place. Setup,
builds, and checker time are outside the scanner process interval. The benchmark
rejects `-cover`.

The run's `summary.json` records the host, scanner toolchain, revision and dirty
state, recipe hash, and all eight trials. Each trial's `benchmark.directory`
identifies its own configuration, scanner log, CBOM, and checker report when
available. In measured trials, `benchmark.measurement` reports scanner wall
time in nanoseconds, direct-process peak RSS in bytes from Darwin `ru_maxrss`,
and exact CBOM bytes. Use `benchmark.eligible` to select measured trials for
comparison. Eligibility requires a successful scanner, complete source evidence,
a passing strict checker, and all three measurements. Warm-ups are excluded.
Keep failed or incomplete trials and their `eligibilityReason`. A missing
collector leaves the measurements incomplete while retaining the correctness
result. Exit 1 denotes completed correctness failure. Exit 2 includes incomplete
source execution or measurements.

The initial local run passed all eight CBOM checks and all six measured trials
were eligible. It measures one scanner revision with its local changes. For a
comparison, rerun with the same recipe, host, options, toolchain, and cache
convention. Retain the run records in the workspace-local machine-readable
rollup alongside correctness, source coverage, semantic failures, and skips.

## Extend the corpus

### Review a truth change

1. Derive the changed expectations from public or synthetic input bytes or
   independent observations. Check certificate DER and SPKI hashes, algorithm
   OIDs, permitted links, and exact file, archive, endpoint, or Registry
   coordinates. Treat byte offset zero as a position. Record the input's
   provenance, redistribution terms, and SHA-256 in the manifest.
2. Update the applicable truth, fixture hashes and position evidence together.
   Update both hand-authored CycloneDX references and their corruption cases
   when the changed facts apply to them. Keep the
   [Wave 1C controls](testdata/truth.json) as a small reference profile. Run
   both reference checks and the applicable live profile. Review missing and
   unexpected facts against the independent evidence and retain unexplained
   scanner differences as failures.
3. Refresh the [benchmark recipe](testdata/benchmark/workload.json) only for an
   intentional change to its pinned workload or correctness inputs. Update
   individual sizes and hashes, file and byte totals, and truth and position
   evidence hashes together. Keep the recipe hash and scanner revision with
   each result, preserve the old records, and identify the new workload in
   subsequent comparisons. The recipe's `version` identifies its format.

### Add a source

1. Define the bounded fixture scope, independently verified source coordinate,
   expected facts, prohibited associations, and preflight requirements.
   Add standalone 1.6 and 1.7 references and corruption cases for a missing
   occurrence and a wrong association when applicable. Run the existing
   reference and checker tests.
2. Add a runner profile that verifies the fixture bytes or independent readback
   and records the effective options and attempted scope. Plant a distinct
   source-specific sentinel, such as a known public certificate fingerprint at
   the exact source coordinate. For a deliberately empty scope, prove the
   attempt with source-scoped execution evidence. Verify that a missing source
   or sentinel fails even when another source contributes a valid count.
3. Run both versions with the strict checker and record separate preflight and
   execution outcomes. Use a skip for a confirmed unavailable prerequisite and
   record unsupported capabilities as unscored. Retain a required source gap in
   the rollup. Treat supported missing facts and failures after a successful
   preflight as failures.

### Passive offline runs

Use the pinned filesystem control in manual mode to verify its CBOM under
passive scan options. Both configurations omit the ports source, discovery
and publication settings. The passive image profile reuses the preloaded
fixture and the exact declared local `DOCKER_HOST`. Run passive Registry
only in the documented native Windows environment with disposable HKCU
write access. Both passive CBOMs passed on Windows x64. Windows network
isolation and process-tree attempt tracing remain unverified. The passive
Registry runner exits 2 when the required trace is unavailable.

```sh
"$run_dir/run-corpus" -profile passive-filesystem -out "$run_dir/passive-filesystem"
# With the dedicated local image daemon and pinned image prepared above
"$run_dir/run-corpus" -profile passive-image -out "$run_dir/passive-image"
```

Attempt tracing requires a disposable Linux amd64 or arm64 environment
with `PTRACE_GET_SYSCALL_INFO` support, an unprivileged user with empty
effective, permitted and inheritable capability sets and no-new-privileges
enabled, and a network namespace with every interface down. Give that user access to the cached toolchain, checkout and
output directory. Run in an isolated guest or sandbox and expose only the
dedicated engine socket to the image scenario. For example, from a privileged
setup shell in a disposable Linux guest, with `corpus_uid` and `corpus_gid`
set to the unprivileged corpus account:

```sh
unshare --net setpriv --reuid "$corpus_uid" --regid "$corpus_gid" \
  --clear-groups --no-new-privs "$run_dir/run-corpus" \
  -profile passive-filesystem -out "$run_dir/passive-filesystem-traced"
```

The runner calibrates by following a child spawned under the tracer and
requiring the failed connection attempt to be observed. Each scanner
trace follows descendant tasks and counts `connect`, `sendto`, `sendmsg`
and `sendmmsg` at entry, with error returns counted separately. The one
permitted destination for `passive-image` is the declared Unix socket.
Trace summaries contain only counts, status and fixed diagnostics. They
contain no packet contents. Unsupported syscall ABIs or io_uring usage
leave the proof incomplete.

`offlineAttempts` is separate from semantic status. An unverified or
incomplete required trace gives exit 2 while a completed trace with an
unexpected attempt contributes exit 1. The passive CBOM checks also run
when tracing is unavailable, retaining any semantic failures.


### Synthetic disclosure canaries

Run `-profile passive-disclosure` with the same corpus runner and the
passive isolation prerequisites above. The profile uses only its two-file
filesystem root in manual mode and requests both CycloneDX versions.

```sh
"$run_dir/run-corpus" -profile passive-disclosure -out "$run_dir/passive-disclosure"
```

The checksummed `testdata/disclosure/scenario.json` specifies an inert
synthetic basic-auth credential for `example.invalid` and a disposable
Ed25519 PKCS#8 private key. The runner generates them locally, checks the
planted bytes, confirms the exact Gitleaks finding independently of the CBOM,
measures the input line and offset, and parses the key with Go's standard
library. Each version must emit exactly one occurrence of the expected
material type at its fixture's exact file coordinate. A reported line must
match the independent Gitleaks finding start line. A reported byte offset
must match the independently measured payload offset. The summary records
the input payload line and the finding start line separately. Both output
versions emit the credential finding line. They omit the credential offset
and both private-key positions.

The CBOM is scanner stdout. The runner holds it and scanner stderr in memory until the disclosure guard
clears them. The guard checks raw bytes,
decoded JSON keys and strings, and Base64, URL-safe Base64, hex, and URL
encodings of the credential and key material. The runner applies the same
check before writing the exported summary. Diagnostics use fixture IDs and
structural paths. Private scratch is removed after the scenario. The tests
inject copies of both canaries into valid documents and exercise rejection
before stdout, stderr, or summary export.
