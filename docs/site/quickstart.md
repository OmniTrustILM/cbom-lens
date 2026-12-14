---
sidebar_position: 2
---

# Quickstart

Install a release binary and scan a single public test certificate. This example explicitly selects CycloneDX 1.7 and works with release 1.1.1 and current source builds.

## Download and verify the binary

Open [GitHub Releases](https://github.com/OmniTrustILM/cbom-lens/releases) and download the binary and the matching SHA-256 checksum file for your platform. Choose `amd64` for Intel and AMD 64-bit systems and `arm64` for 64-bit ARM systems, including Apple Silicon.

The release workflow uses the following filenames. Substitute the tag and architecture for your download. Check the release's **Assets** list for available builds.

| Platform | Example binary | Matching checksum file |
| --- | --- | --- |
| Linux x86-64 | `cbom-lens-1.1.1-linux-amd64` | `SHA256SUMS-cbom-lens-1.1.1-linux-amd64.txt` |
| macOS Apple Silicon | `cbom-lens-1.1.1-darwin-arm64` | `SHA256SUMS-cbom-lens-1.1.1-darwin-arm64.txt` |
| Windows x86-64 | `cbom-lens-1.1.1-windows-amd64.exe` | `SHA256SUMS-cbom-lens-1.1.1-windows-amd64.txt` |

From the downloads directory, calculate the hash of the binary you chose and compare the entire digest with the line for that filename in the checksum file. Use the command for your platform.

```sh
# Linux
sha256sum cbom-lens-1.1.1-linux-amd64

# macOS
shasum -a 256 cbom-lens-1.1.1-darwin-arm64
```

Use `Get-FileHash` in Windows PowerShell.

```powershell
Get-FileHash .\cbom-lens-1.1.1-windows-amd64.exe -Algorithm SHA256
```

Rename the verified binary to `cbom-lens` (`cbom-lens.exe` on Windows) and move it to a new working directory. In that directory on Linux or macOS, make it executable and confirm the installed version.

```sh
chmod +x ./cbom-lens
./cbom-lens version
```

On Windows, run `.\cbom-lens.exe version`. For source builds, see the [development guide](https://github.com/OmniTrustILM/cbom-lens/blob/main/docs/development.md#3-building).

## Create the scan configuration and fixture

In your working directory, create a directory named `fixture`. Save this public test certificate as `fixture/cert.pem`. It is also available in the [release's test fixtures](https://github.com/OmniTrustILM/cbom-lens/blob/1.1.1/internal/bom/testdata/fixtures/ec-p256-cert.pem).

```text
-----BEGIN CERTIFICATE-----
MIIBkjCCATmgAwIBAgIUMFxL66MtPUtS+KTp7Wa6aHvkz9swCgYIKoZIzj0EAwIw
HzEdMBsGA1UEAwwUZWMtcDI1Ni5maXh0dXJlLnRlc3QwHhcNMjYwNzI3MTMzNTAw
WhcNNDYwNzIyMTMzNTAwWjAfMR0wGwYDVQQDDBRlYy1wMjU2LmZpeHR1cmUudGVz
dDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABHIDz6HyoKC/mK2PA76PW5Rr/1kl
HBRRmJa1L4EsGyKBHQftJhcOt+tYLfIlxxniN8bf+BtztDgzi0FedP0vebOjUzBR
MB0GA1UdDgQWBBS5u2D88unDDIqU2DCZO9iwyA5EkTAfBgNVHSMEGDAWgBS5u2D8
8unDDIqU2DCZO9iwyA5EkTAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0cA
MEQCIHLZMxvPrlZHE+qf+7amoDXhX67UooPTQJZkqrumfOlaAiAVq5z/ChE6fNxi
XcYVNm8/gAKJR4ssQeYTKlmEBl6p5g==
-----END CERTIFICATE-----
```

Save the following as `cbom-lens.yaml` next to the `fixture` directory. The relative path points to the fixture beside the configuration file.

```yaml
version: 0
service:
  mode: manual
filesystem:
  enabled: true
  paths: [fixture]
cbom:
  version: "1.7"
```

## Run the scan and inspect the CBOM

If `CBOMLENSCONFIG` is set in your shell, unset it so the command uses `--config`. From the working directory on Linux or macOS, run the scan with stdout redirected.

```sh
./cbom-lens run --config cbom-lens.yaml > cbom.json
```

Run the same scan from Command Prompt on Windows.

```bat
.\cbom-lens.exe run --config cbom-lens.yaml > cbom.json
```

Open `cbom.json` in a JSON viewer or text editor. Check that `bomFormat` is `CycloneDX` and `specVersion` is `1.7`. In `components`, look for an entry with `cryptoProperties.assetType` set to `certificate`, subject `ec-p256.fixture.test`, and an `evidence.occurrences` location ending in `cert.pem`. The output can also contain associated algorithm components.

To let CBOM Lens name and save the file, create a `results` directory in the working directory and add `dir: results` under `service`. Run the same command without the redirect and look for `results/cbom-lens-<timestamp>.json`. See [output destinations](configuration.md#output-destinations) and [CBOM output format](cbom-format.md) for details.

Keep using `cbom-lens run --config` when you change inputs. Choose the [source and any supported detectors](scanning-sources.md#configure-a-scan) in YAML, then set the [scan mode](scanning-modes.md) and destination for your workflow.
