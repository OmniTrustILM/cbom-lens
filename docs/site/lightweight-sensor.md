# Lightweight offline sensor

The `minimal` profile is a static Linux executable for AMD64 and ARM64. It runs one foreground filesystem scan and writes a CycloneDX 1.6 or 1.7 JSON CBOM to stdout or a local directory. It needs read and traversal permission for the configuration and input paths, and write permission for the selected output. It runs as an ordinary user without a daemon, external program, service account, or network access.

## Install and configure

From the release assets, download `cbom-lens-minimal-<tag>-linux-<arch>` and `SHA256SUMS-cbom-lens-minimal-<tag>-linux-<arch>.txt`. Replace the placeholders with the tag and either `amd64` or `arm64`. In the download directory, pass the matching checksum filename to `sha256sum -c`. Mark the verified binary executable and install it as `cbom-lens` in your chosen directory.

Run `cbom-lens capabilities` to inspect the compiled profile, target, commands, detectors, outputs, CycloneDX versions, and limits as JSON. `cbom-lens version` gives the release version. A standard binary reports `profile: standard`.

Save a plaintext YAML file beside the input directory. This example explicitly selects the detectors common to both profiles and sets a stable source ID for provenance.

```yaml
version: 0
service:
  mode: manual
  log: stderr
filesystem:
  enabled: true
  paths: [fixture]
  detectors: [x509, pem]
cbom:
  version: "1.7"
  source_id: offline-sensor-01
  extensions: []
```

```sh
cbom-lens run --config cbom-lens.yaml > cbom.json
```

`x509` inventories certificates in DER, PKCS#7, PKCS#12 and supported [JKS and JCEKS keystores](scanning-sources.md#java-keystores). `pem` inventories supported PEM certificates, keys and related cryptographic material. The walk inspects regular files and eligible members of bounded ZIP archives. Oversized files, archive exclusions and unreadable inputs appear in the report's coverage. The minimal build defaults to both detectors when no list is set and supports per-root selections. The profile accepts `ilm` as an optional CBOM extension. Set `extensions: []` for standalone output.

To write into an existing directory, add `dir: results` under `service` and run without a redirect. `results` is relative to the process working directory. The sensor publishes a complete report by renaming a staging file in that directory. Shell redirection can create an empty file even if a scan fails before writing stdout.

The profile rejects unavailable selections before collecting evidence. These include secret detection, TLS configuration analysis, JVM policy analysis, all non-filesystem sources, scheduled or discovery operation, and remote publishing. The standard build provides IKEv2 inventory, passive `observe-tls`, and external observation import. The F5 BIG-IP collector is a separate integration. Use the standard distribution for those capabilities. The minimal build retains the shared YAML/CUE validation, cryptography and filesystem readers, Cobra CLI, CBOM builder and embedded CycloneDX schemas. Docker and registry clients, packet capture, Nmap, bundled OpenSSL, Gitleaks and the discovery database are excluded from the compiled package graph.

To upgrade, verify the new release checksum and compare `capabilities` with the deployed binary before replacing it. Run the existing configuration once against a representative root and inspect [coverage metadata](cbom-format.md). When switching from the standard profile, choose the shared detectors explicitly and keep the same input paths, `source_id` and CycloneDX version to preserve provenance comparisons.

## Scan limits and deployment budget

| Limit | Value |
| --- | ---: |
| Filesystem visits across all configured roots, including directories | 10,000 |
| Evidence records before deduplication | 2,500 |
| Final CBOM | 8 MiB |
| Cooperative scan deadline after configuration load | 120 s |
| Concurrent scan workers | 1 |

Evidence records count components, dependencies, observations and relationships delivered to the builder. The sensor exits with a readable error and publishes no report when it exceeds a scan limit or is cancelled. Split a large filesystem into smaller root sets and run each set independently. The 10 MiB per-file read ceiling and ZIP member and expansion limits also apply.

For the [fixed nine-file workload](../../testing/quality_corpus/testdata/benchmark/workload.json), the minimal profile budgets are 24 MiB on disk, a 250 ms median warmed `version` launch, 500 ms median scan CPU, 112 MiB maximum measured scan RSS, and a 128 KiB report. The deployment check uses one CPU and a 128 MiB memory cap. RSS is the high-water measurement reported by `time` and is distinct from the total memory charged to the cgroup. The fixture measurements describe this deployment check. Memory use depends on the scan inputs and the runtime.

### Linux comparison

Both source builds use Go 1.27.5, static linking, the same version string, and the same release optimization flags. The standard source build here omits the OpenSSL bundle included in standard release assets. Each row uses one warm-up and five measured runs. One launch series was taken per profile and target. Scan CPU is user time plus system time. Peak RSS is the largest of the five samples. `time` reports durations with 10 ms resolution.

| Runtime and profile | Binary bytes | Startup median | CPU median 1.6 / 1.7 | Peak RSS 1.6 / 1.7 | BOM bytes 1.6 / 1.7 |
| --- | ---: | ---: | ---: | ---: | ---: |
| ARM64 native, standard | 41,549,984 | 20 ms | 40 / 30 ms | 78,952 / 79,360 KiB | 28,731 / 29,736 |
| ARM64 native, minimal | 20,054,176 | 10 ms | 20 / 10 ms | 37,484 / 46,028 KiB | 28,731 / 29,736 |
| AMD64 emulated, standard | 44,818,592 | 120 ms | 340 / 350 ms | 127,300 / 127,388 KiB | 28,731 / 29,736 |
| AMD64 emulated, minimal | 21,708,960 | 80 ms | 170 / 170 ms | 93,328 / 95,716 KiB | 28,731 / 29,736 |

The ARM64 pair ran in an ARM64 Linux VM with a 128 MiB cgroup memory limit. An earlier emulated AMD64 standard scan was killed at 128 MiB, so the two AMD64 rows use an identical 384 MiB cap. A separate minimal AMD64 run completed at 128 MiB and recorded 80 ms median startup, 160 ms scan CPU for both versions, and a maximum RSS of 95,488 KiB. Both targets ran with one CPU, UID 65534, no capabilities, `no-new-privileges`, a read-only container filesystem and `--network none`. Network isolation verified collection without connectivity. Syscall-level attempt tracing was unavailable in the container.

The standalone corpus checker matched 10 identities, 48 occurrences and 11 typed relationships per report, with no missing or unexpected facts. Python `jsonschema` separately validated the complete 1.6 and 1.7 documents using the vendored schemas offline. Both architectures and profiles emitted identical documents after removing only the per-run serial number and timestamp. Unsupported port and secret-detector selections exited before collection, and a generated tree beyond 10,000 visits produced no stdout report or staged or final local report.

## Reproduce the binaries and comparison

Use the exact Go toolchain declared in [`go.mod`](../../go.mod) and the modules pinned in the checkout. After those are available in the local cache, the following builds require no network. Use the exact release tag as `version` to reproduce a released sensor.

```sh
set -eu
version=vX.Y.Z
export GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=0 GOOS=linux
mkdir -p dist
for GOARCH in amd64 arm64; do
  export GOARCH
  name="cbom-lens-minimal-$version-$GOOS-$GOARCH"
  build() {
    go build -mod=readonly -trimpath -buildvcs=false -ldflags "-s -w -X main.version=$version" "$@" ./cmd/cbom-lens
  }
  build -tags sensor_minimal -o "dist/$name"
  build -tags sensor_minimal -o "dist/$name.repeat"
  cmp "dist/$name" "dist/$name.repeat"
  (cd dist && sha256sum "$name" > "SHA256SUMS-$name.txt")
  build -o "dist/cbom-lens-standard-$version-$GOOS-$GOARCH"
  go list -mod=readonly -deps -tags sensor_minimal ./cmd/cbom-lens
done
```

For each target, mount the [expanded filesystem fixtures](../../testing/quality_corpus/testdata/expanded-filesystem) at the same path for both binaries. Use the example YAML above with `paths: [/fixtures]`, `source_id: sensor-budget-fixture`, and one copy per CycloneDX version. Run the commands below for each binary inside the chosen offline Linux environment. Keep the Go toolchain, fixture paths, configuration, cached runtime image and host identical for the paired comparison.

```sh
# In the target Linux environment, choose the profile binary and its matching YAML.
# Mount /fixtures read-only and use the same /fixtures path for both profiles.
bin=/path/to/cbom-lens
config=/path/to/config.yaml
wc -c "$bin"
for trial in 0 1 2 3 4 5; do
  /usr/bin/time -f 'elapsed=%e' "$bin" version >/dev/null
done
for trial in 0 1 2 3 4 5; do
  /usr/bin/time -f 'elapsed=%e user=%U sys=%S maxrss_kib=%M' \
    "$bin" run --config "$config" > "cbom-$trial.json"
  wc -c "cbom-$trial.json"
done
```

Discard the warm-up (`trial=0`). On the remaining samples compare startup and CPU medians, the maximum RSS, and CBOM bytes with the budget. The [corpus checker](../../testing/quality_corpus/README.md#compare-current-scanner-output) can validate a saved report from either profile. Set `-profile filesystem`, `-filesystem-root /fixtures`, and use the expanded truth manifest and certificate evidence from the fixture directory's parent.
