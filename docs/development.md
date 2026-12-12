# Development Guide

This document helps developers and contributors get started working on CBOM-Lens.

For detailed architecture information, see [Architecture](architecture.md). For testing, see [Testing & CI](testing-ci.md).

---

## 1. Prerequisites

- Go toolchain (see `go.mod` for the minimum supported version).
- Git.
- Optional but recommended:
  - Docker or Podman – to run container-related tests.
  - nmap – to run port scan tests.
  - golangci-lint – for linting.

---

## 2. Getting the source

Clone the repository:

```sh
git clone https://github.com/OmniTrustILM/cbom-lens.git
cd cbom-lens
```

---

## 3. Building

Build the main binary:

```sh
go build -o cbom-lens ./cmd/cbom-lens
```

To include the OpenSSL helper used by native port scans in both CycloneDX versions, build a native
helper with `scripts/build-bundled-openssl.py` and pass `-tags bundledopenssl`
to `go build`. The release workflow and Dockerfile show the build tools for
each platform.

Run it:

```sh
./cbom-lens --help
```

For integration tests, a special binary `cbom-lens-ci` is used; see `testing-ci.md`.

---

## 4. Project layout

Key directories:

- `cmd/cbom-lens/` – CLI entrypoint and wiring of detectors.
- `internal/bom/` – CBOM builder and validation logic.
- `internal/cdxprops/` – CycloneDX property helpers and algorithms.
- `internal/dscvr/` – discovery server and related APIs.
- `internal/model/` – configuration, detection, and domain models.
- `internal/nmap/` – integration with nmap.
- `internal/scanner/` – detectors such as gitleaks and x509.
- `internal/service/` – service orchestration, jobs, and runners.
- `internal/walk/` – filesystem and image walking.
- `docs/` – user and developer documentation.
- `testing/` – supporting scripts and test data for integration tests.

See [Architecture](architecture.md) for more details.

---

## 5. Coding guidelines

- Follow idiomatic Go style (`gofmt`, `go vet`).
- Use structured logging consistently.
- Handle errors explicitly and propagate them with context.
- Keep public APIs stable; prefer adding new functions over changing existing signatures.

If you add new configuration fields:

- Update the [Go structs](../internal/model).
- Update the [CUE schema](../internal/model/config.cue).
- Extend the [Configuration reference](site/configuration.md) with the new field.

---

## 6. Running tests

See [Testing & CI](testing-ci.md) for detailed instructions.

Typical commands:

```sh
go test ./...
```

Use the `-short` flag during development to skip long-running tests:

```sh
go test -short ./...
```

---

## 7. Contributing

If you plan to contribute:

- Open an issue or discussion describing the change you plan to make.
- Follow the existing code style and patterns in the repository.
- Add tests for new features or bug fixes.
- Update documentation where relevant.

---

## 8. Next steps

- Understand the internal design: see [Architecture](architecture.md).
- Learn how to build new detectors: see [Extending detectors](extending-detectors.md).
- Set up and run tests: see [Testing & CI](testing-ci.md).
