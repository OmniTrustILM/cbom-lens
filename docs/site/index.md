---
sidebar_position: 1
---

# CBOM Lens

CBOM Lens inventories cryptographic assets and writes a CycloneDX Cryptographic Bill of Materials (CBOM). It can report certificates, keys, algorithms, and recognizable secrets from files, container images, and Windows Registry values, as well as TLS and SSH evidence from TCP endpoints.

[Install CBOM Lens and scan a sample certificate](quickstart.md) to create and inspect your first CBOM.

| If you want to | Start here |
| --- | --- |
| Deploy a reduced offline filesystem scanner on Linux | [Lightweight offline sensor](lightweight-sensor.md) |
| Choose scan inputs and supported content detectors | [Configure a scan](scanning-sources.md#configure-a-scan) |
| Inventory TLS profiles and listener bindings from an offline F5 BIG-IP export | [Offline appliance TLS configuration](appliance-tls.md) |
| Look up CLI flags, fields, defaults, and path resolution | [Configuration reference](configuration.md) |
| Run a one-shot scan, set a schedule, or let OmniTrust ILM Core trigger scans | [Scanning modes](scanning-modes.md) |
| Publish results to CBOM Repository or run a discovery from ILM Core | [ILM and CBOM Repository integration](integration-ilm.md) |
| Interpret the JSON, asset references, evidence, and counters | [CBOM output format](cbom-format.md) |
| Diagnose startup errors, missing evidence, or failed uploads | [Troubleshooting](troubleshooting.md) |

These guides cover release 1.1.1 and identify features available in newer source builds. Use `cbom-lens version` to identify your build.
