# CBOM Lens

CBOM Lens scans host filesystems, container images, TCP endpoints, and the Windows Registry for cryptographic assets. It reads [container images](docs/site/scanning-sources.md#container-images) from Docker and Podman engines, local layouts or archives, and OCI registries. It emits a CycloneDX 1.6 or 1.7 Cryptographic Bill of Materials (CBOM) with evidence showing where assets were observed.

[Install CBOM Lens and run your first scan](docs/site/quickstart.md).

## Documentation

- [Operator guide](docs/site/index.md) for scan sources, configuration, scanning modes, and troubleshooting.
- [ILM and CBOM Repository integration](docs/site/integration-ilm.md) for uploads and platform-managed discovery.
- [Passive TLS observations](docs/passive-tls.md) for a live, authorized sensor feed.
- [CBOM output format](docs/site/cbom-format.md) for version differences, references, and evidence.
- [Documentation index](docs/README.md) for developer guides, technical references, and example files.

## CycloneDX 1.7 cryptography registry

CBOM Lens emits `algorithmFamily` and `ellipticCurve` when scan evidence maps to the CycloneDX 1.7 registry. The [registry adoption appendix](docs/appendix-registry-adoption.md) records the project's survey of CBOM producers, evidence for the first known implementation, and how to repeat the comparison.

## Post-Quantum Cryptography support

CBOM Lens recognizes ML-DSA, SLH-DSA, ML-KEM, XMSS, XMSS-MT, and HSS-LMS in supported artifacts. The [PQC support reference](docs/pqc-support.md) lists supported OIDs, encodings, field values, and coverage limits.

## Development

- [Development guide](docs/development.md) to build from source.
- [Architecture](docs/architecture.md) to understand the scanner and supervisor.
- [Extending detectors](docs/extending-detectors.md) and [Testing & CI](docs/testing-ci.md) for contributing.

## License

See [LICENSE.md](LICENSE.md).
