---
sidebar_position: 7
---

# CBOM output format

A CBOM is a CycloneDX JSON document with `bomFormat: "CycloneDX"` and a `specVersion` of `"1.6"` or `"1.7"`. Look in `components` for entries of type `cryptographic-asset`. The `cryptoProperties.assetType` field identifies the asset as a certificate, algorithm, protocol, or related cryptographic material. Within `cryptoProperties`, the corresponding property object describes that asset.

## Choose a CycloneDX version

Current source builds default to CycloneDX 1.7. Release 1.1.1 defaults to 1.6 and supports both versions. Set `cbom.version: "1.7"` or `cbom.version: "1.6"` to match your consumer. CBOM Lens validates the output against its bundled schema before it writes or uploads the JSON. [CycloneDX 1.6 schema](https://cyclonedx.org/schema/bom-1.6.schema.json) · [CycloneDX 1.7 schema](https://cyclonedx.org/schema/bom-1.7.schema.json).

| What to inspect | CycloneDX 1.7 output | CycloneDX 1.6 output |
| --- | --- | --- |
| Algorithm family and curve | `algorithmProperties.algorithmFamily` and `ellipticCurve` when the observed data maps to the registry. Lens also emits the legacy `curve` when available. | The legacy `curve` field when available. |
| Relationships between crypto assets | Typed relationships in `relatedCryptographicAssets`. Entries point to an emitted asset. | Legacy fields such as `signatureAlgorithmRef`, `subjectPublicKeyRef`, `algorithmRef`, and `cryptoRefArray`. |
| Certificate file extension | `certificateProperties.certificateFileExtension` | `certificateProperties.certificateExtension` |
| TLS protocol evidence in newer bundled builds | Endpoint-specific evidence can include verified named groups and signature schemes. | Protocol components group observations by TLS version. |

The registry fields use closed enumerations. For example, a mapped P-256 curve can appear as `secg/secp256r1`. An omitted registry field means Lens could not establish a registry value from the evidence. Certificate fingerprints appear in component-level `hashes`. See the [registry adoption and compatibility notes](https://github.com/OmniTrustILM/cbom-lens/blob/main/docs/appendix-registry-adoption.md) and [port scanner coverage](https://github.com/OmniTrustILM/cbom-lens/blob/main/docs/port-scanner-coverage.md).

## Asset references and evidence

Use `bom-ref` to follow relationships between components. Lens correlates identical assets by content and publishes deterministic UUIDv5-based references that replace internal digests. For example, an algorithm reference uses the form `crypto/algorithm/<name>@<uuid>`. Classical private-key references use the corresponding public key. Some post-quantum private-key references derive from private DER, so someone who already has a candidate key can test whether it appeared in an inventory. [Private-key references](https://github.com/OmniTrustILM/cbom-lens/blob/main/docs/pqc-support.md#private-key-references).

References can change when a release corrects properties that contribute to the identifier, such as a primitive or key size. Corroborate changes across releases with the component's other properties and evidence.

Look at `evidence.occurrences[].location` for every place a component was observed. The same certificate can appear in an image, a host file, and a TLS listener.

```json
{
  "occurrences": [
    { "location": "container://local-docker/1.0/etc/app/cert.pem" },
    { "location": "filesystem:///opt/app/cert.pem" },
    { "location": "tcp://127.0.0.1:8443" }
  ]
}
```

A container location includes the configured engine name, the first tag identifier or the image manifest digest when no tag is available, and the path in the image. For example, `example/app:1.0` contributes `1.0` when it is the first tag. Registry evidence uses locations such as `registry://HKLM:64/SOFTWARE/App/cert`. In newer builds, supported ZIP members use the archive path followed by `!/` and the member path.

## TLS configuration evidence

With [TLS configuration discovery](configuration.md#tls-configuration-files) enabled, both CycloneDX versions emit protocol components for selected profiles and present cipher directives. The component for `Ciphersuites` carries `protocolProperties.version: "1.3"`. The component for `CipherString` uses the `tls-1.2-and-earlier` scope and omits the native version field. Both carry resolved cipher names in order in `protocolProperties.cipherSuites`. An explicit empty `Ciphersuites` produces `cipherSuites: []`. An unresolved cipher directive keeps its setting record with the list omitted. An absent directive produces no setting record.

The profile component carries configured protocol bounds and ordered groups. An explicit `None` bound records a reset. Configured components have their own references and describe file settings only. Live TLS observations retain separate components.

The native occurrence location identifies the discovered file. Component properties under `cbom-lens:tls-config:` describe evidence from the entry and any includes.

| Property suffix | Value |
| --- | --- |
| `evidence` | `configured`. |
| `source` | JSON with `root` and root-relative `entry`. Profile and cipher components also include `profile` and its registry `reference`. |
| `scope` | `tls-1.2-and-earlier` or `tls-1.3` on a cipher component. |
| `setting` | JSON with `kind`, `status` (`resolved` or `unresolved`), and the directive's `source`. Resolved bounds and groups also include `values`. |
| `incomplete` | `true` when profile selection or precedence is incomplete. |
| `issue` | JSON with a parser `code` and `source` on the entry's diagnostic component. This component can appear on its own when profile selection is incomplete. |

Each position has a root-relative `file`, a `section`, and a one-based `line` when available.

## Post-quantum algorithms

Lens recognizes ML-DSA, SLH-DSA, ML-KEM, XMSS, XMSS-MT, and HSS-LMS in supported artifacts. For example, an ML-DSA-65 algorithm component can carry OID `2.16.840.1.101.3.4.3.18`, parameter set `65`, and NIST quantum security category `3`. With the [ILM extension](integration-ilm.md#ilm-extension), its properties can also include private and public key sizes and signature size. ML-KEM carries a ciphertext size in place of a signature size. The [PQC support reference](https://github.com/OmniTrustILM/cbom-lens/blob/main/docs/pqc-support.md) lists recognized OIDs, supported encodings, field values, and coverage limits.

## Scan counters

Look in `metadata.properties` for the following counters. CycloneDX represents their values as strings.

| Counter | What it counts |
| --- | --- |
| `cbom_lens_sources_total` | Top-level sources attempted, such as filesystem roots, container engines, Registry roots or views, and port scans. Port scans contribute one count per loopback address, or one for the set of explicit targets. |
| `cbom_lens_sources_errors` | Source failures such as an unavailable root, unreachable engine, or failed port scan. |
| `cbom_lens_files_total` | Files and file-like entries counted by the scanners, including Registry values passed to detectors and ZIP members considered for scanning. |
| `cbom_lens_files_excluded` | Entries skipped, for example because of a size limit, an unsupported file type, or a ZIP member filter. |
| `cbom_lens_files_errors` | File-level problems such as failures to read metadata or open or read an entry. |

The Registry walker skips values excluded by its filters, above its size limit, or of an unsupported type. Those values leave both `cbom_lens_files_total` and `cbom_lens_files_excluded` unchanged.

Check the counters and logs before interpreting a CBOM with few or no assets. See [Missing evidence](troubleshooting.md#missing-evidence).
