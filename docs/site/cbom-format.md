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
| TLS protocol evidence in newer bundled builds | Protocol components identify each endpoint, including its local source namespace for loopback when available. They can include verified named groups and signature schemes. | Protocol components group observations by TLS version by default. When `ports.network_id` identifies a remote address space, they also distinguish its endpoints. Occurrences retain individual listener and source references. |

The registry fields use closed enumerations. For example, a mapped P-256 curve can appear as `secg/secp256r1`. An omitted registry field means Lens could not establish a registry value from the evidence. Certificate fingerprints appear in component-level `hashes`. See the [registry adoption and compatibility notes](https://github.com/OmniTrustILM/cbom-lens/blob/main/docs/appendix-registry-adoption.md) and [port scanner coverage](https://github.com/OmniTrustILM/cbom-lens/blob/main/docs/port-scanner-coverage.md).

## Generator and subject

Consumers that previously read `metadata.component` to identify CBOM-Lens can read `metadata.tools.components` in current CycloneDX 1.6 and 1.7 output. The generator version matches `cbom-lens version`, which reports the release stamp or `dev` for an unstamped development build.

A subject declaration populates `metadata.component`. The two relevant fields for the example application appear below. [Configuration reference](configuration.md#cbom).

```json
{
  "component": {
    "type": "application",
    "name": "example-service",
    "version": "2.4.0"
  },
  "tools": {
    "components": [
      { "type": "application", "name": "CBOM-Lens", "version": "dev" }
    ]
  }
}
```

Lens can also identify the subject from the scan target. With only container scanning enabled, one configured engine, and one explicitly selected image, Lens sets `metadata.component` to a container when it resolves the image's repository and manifest digest. The repository becomes the name, and the digest becomes the version. An image without cryptographic findings can still be the subject. A declaration takes precedence over this inference.

When Lens has neither a declaration nor a verified single subject, it omits `metadata.component` and still identifies the generator. Examples include daemon-wide image discovery, multiple explicitly selected images, and a scan of both a filesystem and a network listener. A declaration for a shared deployment establishes the scope of the report. Each occurrence still identifies the source that supplied the evidence.

The report also lists known public source identifiers in `metadata.properties`, independently of the subject. `cbom-lens:source:id` records a configured `cbom.source_id` or a known local hostname used by a scanner. `cbom-lens:network:id` records the configured address space for remote port scanning. Lens can include these identifiers even if the configured scan finds no assets. It lists each distinct name and value once, in sorted order. Use the individual occurrences for the exact file, image, or listener where a finding was observed.

```json
{
  "tools": {
    "components": [
      { "type": "application", "name": "CBOM-Lens", "version": "dev" }
    ]
  }
}
```

## Asset references and evidence

Use `bom-ref` to follow relationships between components. Lens correlates identical assets by content and publishes deterministic UUIDv5-based references that replace internal digests. For example, an algorithm reference uses the form `crypto/algorithm/<name>@<uuid>`. Classical private-key references use the corresponding public key. Some post-quantum private-key references derive from private DER, so someone who already has a candidate key can test whether it appeared in an inventory. [Private-key references](https://github.com/OmniTrustILM/cbom-lens/blob/main/docs/pqc-support.md#private-key-references).

References can change when a release corrects properties that contribute to the identifier, such as a primitive or key size. Corroborate changes across releases with the component's other properties and evidence.

### Discovery provenance

Each `evidence.occurrences` entry describes a place and claim for a cryptographic asset. A certificate can have one asset reference and separate occurrences for its stored copies and each listener that presented it. Exact repeats with the same location, position and context collapse to one occurrence. Both output versions include this evidence with extensions disabled.

CycloneDX provides the `location`, `line`, `offset` and `symbol` fields. Positions are relative to the scanned content, such as a file or archive member. Line numbers start at 1 and byte offsets start at 0. For the remaining fields, decode the JSON string in `additionalContext`.

| Field | What it describes |
| --- | --- |
| `origin.kind`, `origin.scope` | Source and the scope needed to interpret it, such as a filesystem root, full image reference, Registry hive and view, or listener address. |
| `origin.source` | Public identifier for the host, filesystem namespace, or container engine that supplied the evidence. Local filesystem, Registry, and loopback observations use `cbom.source_id` or the local hostname when available. Local image engines qualify an opaque socket ID with that namespace when it is known. Remote engines use their hostname or address and port when available. Loopback and link-local engine authorities include the known local namespace, for example `worker-a#127.0.0.1:2375` or `worker-a#[fe80::1%en0]:2375`. A configured engine name can label either type and can provide the source label when the namespace or authority is unavailable. |
| `origin.networkId` | The configured `ports.network_id` for a remote listener. Its service also exposes `cbom-lens:network:id` in `properties`. Service and per-endpoint TLS references incorporate the identifier when supplied. Link-local listeners with a network identifier also qualify these references with the local source namespace when known. |
| `origin.member`, `origin.digest` | A known archive member or keystore alias and an available image digest. For a keystore inside an archive, the archive member also appears in the location. |
| `origin.layerDiffID` | Recorded OCI DiffID for the uncompressed layer that supplied the visible file or its enclosing archive, when available. `origin.digest` identifies the image. |
| `method`, `detector`, `role` | How the evidence was found, the contributing detector, and the claim it supports. Stored inputs use `stored-artifact`. Network detections can report a `successful-probe` or `advertised-option` according to the observed behavior. |
| `componentRef` | The `bom-ref` of the verified container associated with the occurrence. The container appears in `components`, or in `metadata.component` when it is the inferred subject. |
| `target`, `protocol`, `serviceRef` | The observed endpoint and service, version-specific protocol evidence when available, and the `bom-ref` of the associated entry in `services`. |
| `observedAt`, `observedUntil`, `side` | Observation time or collection interval and connection side when the collector knows them. The document timestamp records export time. |

Missing fields are omitted. An exported probe records evidence from the scanner’s own interaction with a listener. A protocol or algorithm occurrence with a TLS version is scoped to that version.

For example, one certificate found in a host file, two images, and a listener keeps one asset reference and four occurrences. Each verified image occurrence links to its own container component, the listener occurrence links to its service, and the file occurrence records its filesystem scope and position. Following these links shows where the certificate was found, even for an aggregate without a subject.

A file occurrence can look like this.

```json
{
  "location": "filesystem:///opt/app/cert.pem",
  "line": 1,
  "offset": 0,
  "additionalContext": "{\"origin\":{\"kind\":\"file\",\"scope\":\"/opt/app\",\"source\":\"payments-east\"},\"method\":\"file-parse\",\"detector\":\"pem\",\"role\":\"stored-artifact\"}"
}
```

After decoding `additionalContext`, use `origin.source` with `location` when comparing observations across hosts or mounted filesystems. Two reports can both list `filesystem:///opt/app/cert.pem` and identify different sources, such as `payments-east` and `payments-west`. Two engines can both list the same image and file path. Their `origin.source` identifies which engine supplied each copy, and `componentRef` can point to the same image if the repository and digest match. For loopback, the source identifies which host the local address belongs to. For remote listeners, use `origin.networkId` with the actual address and port in `target.endpoint`. For example, `east-vpc` and `west-vpc` can both contain `tcp://10.0.0.10:443` and have different service references. Without a network identifier, associate each report with the network where it was collected.

| Source | Location example | What identifies the source or position |
| --- | --- | --- |
| Filesystem | `filesystem:///opt/app/cert.pem` | Host or filesystem namespace in `origin.source`, root in `origin.scope`, and position when known. |
| ZIP member | `filesystem:///opt/app/signed.jar!/META-INF/cert%20%231.RSA` | Host or filesystem namespace, archive path, and the decoded member name in `origin.member`. |
| Java keystore | `filesystem:///opt/app/trust.jks` | Host or filesystem namespace, keystore path, and certificate alias in `origin.member`. |
| OpenSSL configuration | `filesystem:///opt/app/conf/tls.cnf` | Host or filesystem namespace, line and section, and the entry and profile in `target.ref`. |
| Container image | `container://local-docker/registry.example/team/app:1.0/etc/app/cert.pem` | Engine in `origin.source`, immutable image digest, supplying layer DiffID when known, and `componentRef` for a verified image. |
| Windows Registry | `registry://HKLM:64/SOFTWARE/App/cert` | Host in `origin.source`, hive and Registry view in `origin.scope`, and the Registry path. |
| Remote TLS listener | `tcp://192.0.2.10:443` | Scanned address and port in `target.endpoint` and `serviceRef` for the listener. |
| Remote STARTTLS listener | `tcp://[2001:db8::10]:587` | Scanned address and port, application service such as `smtp`, and the STARTTLS probe method. |
| Loopback listener | `tcp://127.0.0.1:443` | Local host in `origin.source`, plus the address, port and `serviceRef`. |
| Listener with unknown address | `tcp port 443` | Port-only evidence. An address or service reference requires a known endpoint. |

Image locations now use the full image reference when available, including the repository and tag or digest. Update consumers that extracted a tag from that path. Filesystem, archive and Registry locations percent-encode characters that would otherwise change the meaning of the URI. Network locations use the scanned address when known, including for loopback scans.

## TLS configuration evidence

With [TLS configuration discovery](configuration.md#tls-configuration-files) enabled, both CycloneDX versions emit protocol components for selected profiles and present cipher directives. The component for `Ciphersuites` carries `protocolProperties.version: "1.3"`. The component for `CipherString` uses the `tls-1.2-and-earlier` scope and omits the native version field. Both carry resolved cipher names in order in `protocolProperties.cipherSuites`. An explicit empty `Ciphersuites` produces `cipherSuites: []`. An unresolved cipher directive keeps its setting record with the list omitted. An absent directive produces no setting record.

The profile component carries configured protocol bounds and ordered groups. An explicit `None` bound records a reset. Configured components use separate references for each known source namespace, so hosts with the same configuration paths and profiles keep their own settings. Live TLS observations retain separate components.

Each occurrence identifies the source file under the authorized filesystem root, including an included file when the statement came from one. The `line` and section in `symbol` identify its position. The `configuration` role describes a configured profile, directive or parser diagnostic. The `target.ref` contains the percent-encoded root-relative entry and, for a profile, appends `#` and the encoded profile name. Component properties under `cbom-lens:tls-config:` describe the parsed settings and diagnostics.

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
