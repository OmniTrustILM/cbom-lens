# Architecture

This document describes the internal architecture of CBOM-Lens.

For developer onboarding, see the [Development guide](development.md). For detector implementation details, see [Extending detectors](extending-detectors.md).

---

## 1. High-level design

CBOM-Lens is a single binary that operates in two cooperating roles when you run `cbom-lens run`:

- **Supervisor** – default process started by the user.
- **Scan** – a subprocess invoked internally as `cbom-lens _scan`.

### Supervisor responsibilities

1. Parse the `service:` configuration and initialize runtime (logging, repository, mode).
2. Set up resources based on the selected mode (manual, timer, discovery).
3. Spawn a scan as a separate subprocess (`cbom-lens _scan`).
4. Enforce single-scan execution (queue or reject concurrent scans as appropriate).
5. Collect results from the scan and handle them (print, store, upload) according to configuration.

### Scan responsibilities

- Receive scan configuration from the supervisor via stdin.
- Read inputs selected by the scan configuration and apply the relevant detector policy, reader or protocol probe.
- Build and validate the CycloneDX CBOM and write it to stdout.
- Write errors to stderr.

The supervisor and scan communicate purely over stdin/stdout, which keeps the design portable across platforms.

---

## 2. Key packages

- `cmd/cbom-lens/`
  - CLI entrypoint, command-line parsing, wiring of detectors and configuration.

- `internal/model/`
  - Configuration models (`Config`, `Scan`) and detection types.
  - `Detection` can carry the input location, CycloneDX components and dependencies, and observations that identify the source and evidence.

- `internal/scanner/`
  - Content parsers such as `gitleaks`, `pem` and `x509`, and source-specific readers and analysis such as appliance TLS, OpenSSL configuration and JVM policy.

- `internal/walk/`
  - Filesystem and container image traversal.

- `internal/nmap/`
  - Integration with nmap for network port scanning.

- `internal/bom/`
  - CBOM builder, validator, and related utilities.

- `internal/service/`
  - Orchestration of scans, jobs, runners, and supervision logic.

- `internal/dscvr/`
  - Discovery server and HTTP API used in discovery mode.

---

## 3. Configuration objects

Configuration is defined in CUE ([config.cue](../internal/model/config.cue)) and mapped to Go structs in [internal/model](../internal/model/).

There are two main configuration objects:

1. **Config** (`model.Config`, CUE `#Config`)
   - Represents the full configuration for the supervisor and scan.
   - Includes service settings and the [scan source sections](site/scanning-sources.md#configure-a-scan).

2. **Scan** (`model.Scan`, CUE `#ScanConfig`)
   - Represents the subset of configuration used for actual scans.
   - Focuses on scan-related fields, decoupled from long-lived supervisor settings.

The split allows:

- Treating long-lived supervisor settings as relatively static.
- Passing only scan-specific data across process boundaries and APIs.
- Reusing the same validation fragments for both full and subset configs.

---

## 4. Detector interface

Content detectors implement [`service.Detector`](../internal/service/scan.go). They receive eligible entry bytes and a logical input location and return [`model.Detection`](../internal/model/detection.go) values. In the scan process, [`contentDetectors`](../cmd/cbom-lens/lens_detectors.go) constructs the requested adapters and each source applies its effective [detector policy](../internal/service/detector_execution.go). `internal/cdxprops` converts parsed findings to components and source observations.

Source-specific analysis follows the same configuration-to-CBOM flow. The filesystem source can enable OpenSSL configuration analysis, and filesystem and image sources can select JVM policy analysis. TCP endpoints use protocol probes. Saved TLS records and appliance exports use their format readers. [Extending detectors](extending-detectors.md) · [Operator workflow](site/scanning-sources.md#configure-a-scan).

---

## 5. Processing flow

1. **Startup**
   - `cbom-lens run --config cbom-lens.yaml` is invoked.
   - The configuration is loaded and validated using CUE and Go structs.

2. **Supervisor setup**
   - Logging, repository, and mode-specific resources are initialized.

3. **Scan execution**
   - The supervisor spawns a `_scan` subprocess and sends the scan configuration over stdin.
   - The subprocess constructs the requested content detectors and runs the configured sources, applying their detector policies, readers or probes.
   - The subprocess builds and validates the selected CycloneDX version with `internal/bom` and emits the complete CBOM.

4. **Result handling**
   - The supervisor receives the CBOM from the subprocess and writes it to stdout or a configured directory, repository, or both.

5. **Repeat or exit**
   - In `manual` mode, the process exits after the scan.
   - In `timer` mode, the supervisor waits for the next scheduled scan.
   - In `discovery` mode, the supervisor responds to external requests from ILM Core.

---

## 6. Performance considerations

- Some scans (e.g., large container sets or broad port ranges) can be expensive.
- Many operations are parallelized where possible (e.g., walking directories, scanning images) but are constrained to avoid overwhelming the system.
- Use `go test -short` to skip long-running tests during development.

---

## 7. Next steps

- To modify or extend detectors: see [Extending detectors](extending-detectors.md).
- To run and extend tests: see [Testing & CI](testing-ci.md).
- To adjust configuration schema: see the CUE schema [config.cue](../internal/model/config.cue) and the [Configuration reference](site/configuration.md).
