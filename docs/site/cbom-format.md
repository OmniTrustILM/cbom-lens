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

Lens can also identify the subject from the scan target. With only container scanning enabled and one explicitly selected local, registry, or engine image, Lens sets `metadata.component` to a container when it verifies the image's repository and digest. The repository becomes the name, and the digest becomes the version. An image without cryptographic findings can still be the subject. A declaration takes precedence over this inference.

When Lens has neither a declaration nor a verified single subject, it omits `metadata.component` and still identifies the generator. Examples include daemon-wide image discovery, multiple explicitly selected images, and a scan of both a filesystem and a network listener. A declaration for a shared deployment establishes the scope of the report. Each occurrence still identifies the source that supplied the evidence.

The report also lists known public source identifiers in `metadata.properties`, independently of the subject. `cbom-lens:source:id` records a configured `cbom.source_id` or a known local hostname used by a scanner. `cbom-lens:network:id` records a configured address space from `ports.network_id` for TCP or `ikev2.network_id` for IKEv2. For TCP scans, Lens can include these identifiers even if the scan finds no assets. For IKEv2, Lens takes the identifiers from endpoint observations. It lists each distinct name and value once, in sorted order. Use the individual occurrences for the exact file, image, or listener where a finding was observed.

```json
{
  "tools": {
    "components": [
      { "type": "application", "name": "CBOM-Lens", "version": "dev" }
    ]
  }
}
```

## Enrich an existing CBOM

Use the CycloneDX JSON findings from a completed CBOM-Lens scan to enrich an existing CBOM.

```sh
cbom-lens enrich --input existing.json --scan-results findings.json --output enriched.json
```

Both inputs must use the same CycloneDX version, either 1.6 or 1.7. The result uses that version. Use `--output-version` to assert the expected version. The command creates a new file and leaves both inputs untouched. The output directory must support hard links for exclusive publication.

The input serial number is kept when present. A missing serial stays absent. The document revision advances by one, from the CycloneDX default of 1 if omitted, and the CBOM-Lens generator is recorded in `metadata.tools`. Use unsigned inputs and sign the enriched document separately if needed.

A certificate is matched when its SHA-256 DER fingerprint identifies a unique certificate in each document. The original component, subject, and metadata are retained. Occurrences are compared using the location, line, offset, symbol, and reported source context. Location text is compared as supplied, so relative and absolute paths remain distinct. Findings without a unique identity are kept separately, with deterministic references for replaying the same findings. New relationships follow their assigned references. Existing single-valued crypto relationships retain their original target if an incoming target differs. A matched component keeps its existing call stack if a scan reports a different one. In CycloneDX 1.6, an existing license list or SPDX expression takes precedence when the two forms cannot be combined.

### Read incoming native evidence

For CycloneDX 1.6 and 1.7, enrichment appends one repeatable `cbom-lens:enrichment:native-evidence:v1` entry in `metadata.properties` for each incoming scan with native evidence. The base document's native properties stay at the top level of `metadata.properties`. Enrichment carries existing groups from an incoming enriched document forward at the same level and passes their values through as supplied.

Parse each entry's string `value` as a JSON object. Its `version` is the incoming BOM revision and defaults to 1 if omitted in that document. The optional `serialNumber` and `timestamp` come from the incoming BOM and its metadata. Use a JSON reader that preserves integer precision for revisions. The `properties` array retains the original name and string value of each entry, in incoming order, including repeated names. Entries can include scan coverage, observation windows, appliance TLS exports, JVM policy files, and source and network identifiers.

The first appearance of each distinct group sets its order. Exact replay of the whole group collapses to a single entry. Changes to the payload, serial number, revision or timestamp distinguish separate groups, even when they describe the same source. If provenance is absent and the remaining group matches exactly, the match counts as a replay.

Readers should skip undecodable groups and records and continue with the remaining evidence. This Python example leaves source and network IDs as strings, decodes each JSON evidence value independently, and prints integer literals as JSON numbers. It uses exact decimal strings to display revisions written with a decimal point or an exponent.

```python
from decimal import Decimal, InvalidOperation
import json
import sys

group_name = "cbom-lens:enrichment:native-evidence:v1"
text_names = {"cbom-lens:source:id", "cbom-lens:network:id"}

with open(sys.argv[1], encoding="utf-8") as file:
    bom = json.load(file)

metadata = bom.get("metadata") if isinstance(bom, dict) else None
properties = metadata.get("properties") if isinstance(metadata, dict) else None
entries = properties if isinstance(properties, list) else []

for entry in entries:
    if not isinstance(entry, dict) or entry.get("name") != group_name:
        continue
    raw_group = entry.get("value")
    if not isinstance(raw_group, str):
        continue
    try:
        group = json.loads(raw_group, parse_float=Decimal)
    except (InvalidOperation, ValueError):
        continue
    if not isinstance(group, dict) or not isinstance(group.get("properties"), list):
        continue
    revision = group.get("version")
    if isinstance(revision, Decimal):
        if (
            not revision.is_finite()
            or revision < 1
            or revision != revision.to_integral_value()
        ):
            continue
        revision = str(revision)
    elif type(revision) is not int or revision < 1:
        continue

    records = []
    for original in group["properties"]:
        if not isinstance(original, dict):
            continue
        name, value = original.get("name"), original.get("value")
        if not isinstance(name, str) or not isinstance(value, str):
            continue
        if name not in text_names:
            try:
                value = json.loads(value)
            except ValueError:
                continue
            if not isinstance(value, dict):
                continue
        records.append({"name": name, "value": value})
    provenance = {
        name: group[name] for name in ("serialNumber", "timestamp")
        if isinstance(group.get(name), str)
    }
    print(json.dumps({"version": revision, **provenance, "properties": records}))
```

Within an appliance TLS export, use each listener's `bindings` to read its connection sides and profile references. Within a passive observation group, use `cbom-lens:observation:window:v1` together with that group's `cbom-lens:scan:coverage:v1`. See [Per-source coverage](#per-source-coverage) for interpretation.

## Asset references and evidence

Use `bom-ref` to follow relationships between components. Lens correlates identical assets by content and publishes deterministic UUIDv5-based references that replace internal digests. For example, an algorithm reference uses the form `crypto/algorithm/<name>@<uuid>`. Classical private-key references use the corresponding public key. Some post-quantum private-key references derive from private DER, so someone who already has a candidate key can test whether it appeared in an inventory. [Private-key references](https://github.com/OmniTrustILM/cbom-lens/blob/main/docs/pqc-support.md#private-key-references).

References can change when a release corrects properties that contribute to the identifier, such as a primitive or key size. Corroborate changes across releases with the component's other properties and evidence.

### Discovery provenance

Each `evidence.occurrences` entry describes a place and claim for a cryptographic asset. A certificate can have one asset reference and separate occurrences for its stored copies and each listener that presented it. Exact repeats with the same location, position and context collapse to one occurrence. Both output versions include this evidence with extensions disabled.

CycloneDX provides the `location`, `line`, `offset` and `symbol` fields. Positions are relative to the scanned content, such as a file or archive member. Line numbers start at 1 and byte offsets start at 0. CycloneDX 1.6 and 1.7 define `additionalContext` as a string. Lens encodes its extra occurrence fields as JSON text in that string. The raw CBOM shows backslashes before the quotes to escape them inside the string. Parse the CBOM first, then parse the `additionalContext` string to read the Lens fields. The keys inside that string are specific to Lens.

| Field | What it describes |
| --- | --- |
| `origin.kind`, `origin.scope` | Source and the scope needed to interpret it, such as a filesystem root, full image reference, Registry hive and view, or listener address. |
| `origin.source` | Public source identifier when available. Local filesystem, Windows Registry, and loopback observations use `cbom.source_id` or the local hostname. Local image engines qualify an opaque socket ID with that namespace when it is known. Remote engines use their hostname or address and port when available. Loopback and link-local engine authorities include the known local namespace, for example `worker-a#127.0.0.1:2375` or `worker-a#[fe80::1%en0]:2375`. A configured engine name can label either type and can provide the source label when the namespace or authority is unavailable. Direct registry images use the registry authority, including its port when present. Local layouts and archives omit this field. |
| `origin.networkId` | The configured `ports.network_id` for a remote listener. Its service also exposes `cbom-lens:network:id` in `properties`. Service and per-endpoint TLS references incorporate the identifier when supplied. Link-local listeners with a network identifier also qualify these references with the local source namespace when known. |
| `origin.member` | Known archive member or keystore alias. For a keystore inside an archive, the archive member also appears in the location. |
| `origin.digest` | Verified image digest, when available. Registry scans report the selected image manifest digest even when the supplied reference identifies an index. |
| `origin.configDigest` | Digest of the selected image's configuration, when available. A saved archive with only `manifest.json` can supply this digest without a verified image manifest digest. |
| `origin.platform` | Selected image platform when available, expressed as `os/architecture` or `os/architecture/variant`. |
| `origin.layerDiffID` | Digest of the uncompressed layer that supplied the visible file or its enclosing archive, when available. |
| `method`, `detector`, `role` | How the evidence was found, the contributing detector, and the claim it supports. Stored inputs use `stored-artifact`. Network detections can report a `successful-probe` or `advertised-option` according to the observed behavior. |
| `componentRef` | The `bom-ref` of the verified container associated with the occurrence. The container's `name` is the repository, and its `version` is the verified image digest. It appears in `components` or in `metadata.component` when it is the inferred subject. |
| `target`, `protocol`, `serviceRef` | The observed endpoint and service, version-specific protocol evidence when available, and the `bom-ref` of the associated entry in `services`. |
| `observedAt`, `observedUntil`, `side` | Observation time or collection interval and connection side when the collector knows them. The document timestamp records export time. |

Missing fields are omitted. An exported probe records evidence from the scanner’s own interaction with a listener. An occurrence with a TLS version is scoped to that version.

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

The decoded `additionalContext` from this example is ordinary JSON.

```json
{
  "origin": {
    "kind": "file",
    "scope": "/opt/app",
    "source": "payments-east"
  },
  "method": "file-parse",
  "detector": "pem",
  "role": "stored-artifact"
}
```

### Trace an occurrence

1. Find the asset under `components`. A certificate’s SHA-256 fingerprint is in `hashes`. Use the asset’s `bom-ref` to follow relationships within the CBOM.
2. Open `evidence.occurrences` and decode each `additionalContext` string as JSON when present. Read `role`, `method`, and `detector` to understand how the scanner obtained the evidence. Use `observedAt` and `observedUntil` when available to correlate it with host or service records.
3. Resolve the occurrence against the source in the table below. Join `serviceRef` to `services[].bom-ref`. Join `componentRef` to `components[].bom-ref` or `metadata.component.bom-ref` for a verified image that is the subject. Treat missing source IDs and references as unknown. Use `metadata.properties` for the report’s source summary and the occurrence for the source of a specific finding.

| Source | Example location | Where to look |
| --- | --- | --- |
| Filesystem | `filesystem:///opt/app/cert.pem` | Find the host or filesystem namespace in `origin.source`, then open the path under `origin.scope`. Use `line`, `offset`, or `symbol` when present. |
| ZIP or JAR member | `filesystem:///opt/app/signed.jar!/META-INF/cert%20%231.RSA` | Find the archive on the indicated source. Use `origin.member` or the member path after `!/` to locate the entry. A position refers to the scanned member. |
| Keystore | `filesystem:///opt/app/trust.jks` | Open the keystore on the indicated source and look up `origin.member` when Lens reports the alias. For a keystore in an archive, use the location to find the enclosing member. |
| OpenSSL configuration | `filesystem:///opt/app/conf/tls.cnf` | Find the configuration file on the indicated source, then use the line and section in `symbol`. `target.ref` identifies the entry or profile. See [TLS configuration evidence](#tls-configuration-evidence). |
| Container image | `container://registry.example/registry.example/team/app:1.0/etc/app/cert.pem` | Use `origin.source` to find the engine or registry, when available. For a direct registry scan, `origin.scope` holds the supplied reference. Follow `componentRef` for the repository and verified image digest. Use `origin.platform` for the selected variant, the location for the in-image path, and `origin.layerDiffID` for its supplying layer when available. |
| Windows Registry | `registry://HKLM:64/SOFTWARE/App/cert` | Find the Windows host in `origin.source`. Open the hive and view in `origin.scope`, then locate the key or value in the path. |
| Remote TLS or SSH | `tcp://192.0.2.10:443` or `tcp://192.0.2.10:22` | Use `origin.networkId` and `target.endpoint` to locate the listener within the address space. Follow `serviceRef` and use `target.service` and the probe evidence to see what the scanner observed. |
| Remote STARTTLS | `tcp://[2001:db8::10]:587` | Use the same network and endpoint fields, then read `target.service` for the application protocol and `method` for the upgrade probe. |
| Loopback listener | `tcp://127.0.0.1:443` | Use `origin.source` to find the host or network namespace where the scanner made the connection. Follow `serviceRef` for the listener. |
| Listener with unknown address | `tcp port 443` | Use the available claim and port. The listener address and service reference are omitted. |

Use the source namespace together with the location when comparing host observations. Two hosts can have the same file path, and two engines can have the same verified image. Remote addresses can also overlap. With a configured `ports.network_id`, `lab-eu-vpc-01` and `prod-eu-vpc-01` can both report `tcp://10.42.0.7:443` and get distinct service references. Use the report’s network context when `origin.networkId` is absent.

Image locations use the full image reference when available, including the repository and tag or digest. Filesystem, archive, and Registry locations percent-encode characters that would otherwise change the meaning of the URI.

### Worked example for a loopback listener

Open the [loopback CBOM without a subject](examples/loopback-1.7-no-subject.json). The certificate `shared.example.invalid` has a successful TLS 1.3 probe occurrence at `tcp://127.0.0.1:443`.

1. Decode its `additionalContext`. `origin.source` is `review-node-a`, which is also listed as `cbom-lens:source:id` in `metadata.properties`. Look up this ID in your host inventory. If the scanner ran in a container, use the network namespace it scanned from.
2. Find `service:972e3a2c-b909-567c-b226-5411a2dca144` in `services[].bom-ref`, using the `serviceRef` from the occurrence. The service record identifies the TLS listener and its endpoint. The source namespace contributes to the reference, so the same loopback address and port on another host can have a distinct service reference.
3. Use that host’s listener or service inventory for port 443 and the recorded observation interval to locate the owning service. Compare the certificate’s SHA-256 fingerprint with what the service presents or with a stored certificate to confirm the match.

### Complete CBOM examples

These schema-validated examples were generated using synthetic scan data. Each remote example contains one certificate observed at the same endpoint in two network scopes. Within each CycloneDX version, the two files differ only by `metadata.component`. In the undeclared examples, `metadata.properties` still lists both network IDs and `metadata.tools.components` still identifies the generator.

| CycloneDX | Declared subject | No subject |
| --- | --- | --- |
| 1.6 | [CBOM with a declared subject](examples/network-1.6-subject.json) | [CBOM without a subject](examples/network-1.6-no-subject.json) |
| 1.7 | [CBOM with a declared subject](examples/network-1.7-subject.json) | [CBOM without a subject](examples/network-1.7-no-subject.json) |

## IKEv2 proposal evidence

In CycloneDX 1.6 and 1.7, an IKEv2 reply with a selected proposal or an explicit `NO_PROPOSAL_CHOSEN` notification produces a protocol component of type `ike` and version `2.0`. The occurrence identifies the UDP endpoint and its source namespace when known.

`cbom-lens:ikev2:outcome` is `selected` or `rejected`. A selection carries `cbom-lens:ikev2:proposal-number` and `protocolProperties.ikev2TransformTypes` references to the observed algorithms. A rejection carries the notification name in `cbom-lens:ikev2:notify`. Silent endpoints contribute to aggregate coverage as inconclusive probes. [IKEv2 scan example](scanning-sources.md#ikev2-gateways) · [Per-source coverage](#per-source-coverage).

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

## Appliance TLS configuration evidence

Current source builds add `cbom-lens:appliance-tls:export:v1` to `metadata.properties` when an offline appliance scan returns configuration evidence. The property has the same structure in CycloneDX 1.6 and 1.7. [Recover listener, profile, and certificate references](appliance-tls.md#read-the-cbom-evidence).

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

### Per-source coverage

When a standalone scan supplies coverage records, CycloneDX 1.6 and 1.7 include them in `metadata.properties` under `cbom-lens:scan:coverage:v1`. Parse the property's string `value` as JSON to read the report. Coverage is available with optional extensions disabled. A successful empty scope has a `complete` record with a known zero inspected count.

For an enriched document, check both the base properties and every [incoming native evidence group](#read-incoming-native-evidence). Read each report within its own scope and pair an observation window with the coverage in its own group. Identifiers such as `source-1` are local to each report. If separate groups describe the same scope as `complete` and `partial`, retain both results and interpret each in its original context. Avoid summing their counts or using one outcome to replace the other. An absent or undecodable report supplies no usable coverage for that source.

Each record in `sources` describes a selected scope and has a report-local identifier such as `source-1`. Identifiers are assigned in submission order. Scope values describe what was selected, and the `unit` field identifies what each count measures.

| Kind | Scope | Unit |
| --- | --- | --- |
| `filesystem` | `filesystem_root` | `filesystem_entries` counts regular files and eligible archive members. |
| `container_engine` | `explicit_images` or `discovered_images` | `images` counts selected images. An inspected image loaded successfully. Its own coverage record describes file inspection. |
| `container_image` | `image` | `image_entries` counts entries in the merged image filesystem and eligible archive members. |
| `network` | `network_target`, `local_interface`, or `loopback` | `tcp_endpoints` counts TCP address-port pairs. |
| `ikev2` | `network_target` | `udp_endpoints` counts configured IKEv2 address-port pairs. |
| `registry` | `registry_subtree` | `registry_values` counts values in a selected subtree and view. |
| `observation` | `observation_window` | `observation_records` counts input records. |

Within each unit, `counts.considered` measures identified inputs, `inspected` measures processed inputs, `excluded` measures deliberately skipped inputs, and `failed` measures inputs that could not be processed. An integer zero is a measured value. JSON `null` means the count is unknown or inapplicable. Read the existing aggregate counters alongside coverage. The aggregate excluded-file count includes symbolic links and special files skipped by the filesystem walker. Source counts have their own units and may describe overlapping selections, as when an engine counts images and each image counts entries.

| Outcome | Meaning within the selected scope |
| --- | --- |
| `complete` | Inspection finished, including a successful empty scope. |
| `partial` | Some inspection succeeded and some in-scope work was missed. |
| `failed` | A failure prevented inspection across the scope. |
| `excluded` | Policy intentionally skipped the entire scope. |
| `unknown` | Available evidence was insufficient to assess coverage. |

Intentional selection filters define the scope for completeness. Limits within that scope, such as a size limit or unavailable capability, can reduce coverage. Bounded `reasons` identify conditions such as `permission_denied`, `size_limit`, `unavailable`, and `timeout`. Treat partial, failed, excluded, and unknown records as insufficient evidence of absence or removal. Findings from successful inspection remain available in the document. For Registry scans, key and value filters, supported value types, and the configured traversal depth define the selected values. Values within that scope that exceed the size limit are recorded as excluded.

TCP coverage reports one scope per loopback address or one for the explicit target set. Backend inventories can omit endpoints, so endpoint totals and whole-scope completion stay unknown when only an inventory is available. Usable TCP observations from an interrupted inventory can establish partial coverage and supply timing bounds. The document retains findings from successful inventories and findings confirmed by the native scanner before interruption. An interruption or unavailable scanner can fail the scope before it supplies usable evidence.

IKEv2 coverage reports one scope for the configured gateways. A selected proposal or explicit rejection counts as an inspected endpoint. A silent gateway counts as a failed probe with reason `timeout`. The scope is `partial` when only some endpoints yielded usable replies and `unknown` when none did.

`selection` records explicit detector selection, legacy defaults, or unknown policy. Each `analyses` row records whether an analysis was `requested` by the effective policy, `enabled` for the source, and `executed`. Each field accepts `yes`, `no`, `mixed`, or `unknown`. Mixed means both yes and no occurred across inputs. `skipReasons` can explain an earlier match or an unavailable capability. A zero `findings` count records a measured result for executed work. A null count means unknown or inapplicable. The execution status of an analysis with no row is unknown.

For time-bounded sources, `observation.available` gives the available interval in UTC, and `gaps`, `discarded`, and `visibilityLimits` report supplied gaps, discarded record counts, and known constraints. An empty gap or visibility list means none was reported. Null denotes unknown bounds, gaps, discarded counts, or visibility limits. An idle interval can have complete coverage and zero inspected records. An unavailable source has a failed or unknown outcome. For network results with timestamps, the available interval spans the earliest reported start and latest reported end. Gap and loss counts remain unknown.

The report keeps the first 64 source records and the first eight gaps per source. It keeps at most one row per recognized analysis and one for unknown analyses. Reasons and visibility limits use a fixed vocabulary. The report's `omittedSources` counts source records dropped at the limit, and `truncated` flags omitted report detail. A source's own `truncated` flag identifies omitted detail within its record. Truncation describes the report, independently of the inspection outcome. Coverage values use generated identifiers, fixed categories, counts, and timestamps, keeping raw paths, credentials, errors, and configuration out of the property.

## Observation window snapshots

If your collector provides observation windows, save each snapshot as its own CycloneDX 1.6 or 1.7 document. A window summarizes the evidence collected during a fixed period. For example, a snapshot can show the old and new TLS certificates from a rotation, when each was seen, and how often the collector observed each one.

### Compare two snapshots

1. **Check the period.** Read the window start and end in the snapshot metadata. The timestamps use UTC. In a one-minute window starting at 12:00, an observation at 12:00:59 belongs to that window and one at 12:01:00 belongs to the next. The document timestamp is when the snapshot was first prepared for export.
2. **Check coverage.** Review the outcome, available time, gaps, and discarded observations before comparing periods. A complete window with zero inspected records means the source was idle. A failed or partial window can reflect a source outage. An unknown outcome means the collector supplied too little information to judge coverage, or supplied no coverage information. Loss, gaps, or an absent asset cannot establish that an issue was remediated.
3. **Match evidence from the same place.** Compare observations from the same source, scope, target, connection side, evidence method, and role. A changed certificate, negotiated TLS group, or configuration is recorded as a separate claim. Use those claims to determine what changed and when.
4. **Read the counts.** Each claim shows its first and last observation times and the number of accepted deliveries. A delivery with a stable ID is counted once while the window is open. An uncertain count can include repeated deliveries that lacked IDs.

### Read the timing and coverage fields

The collector sets the window duration, how long to accept late arrivals after each window ends, and how far ahead a source clock may be. Both allowances can be at most one window long. Observations can update an earlier window if they arrive and finish preparation before its acceptance deadline. Deliveries that arrive after the deadline or are still being prepared when it passes count as late losses in the current window. This includes a repeated delivery with a stable ID from a closed window. Missing timestamps and timestamps too far in the future also count as losses in the receipt window. A clock adjustment cannot reopen a closed window. When a collector starts partway through its first window, complete coverage requires a reported availability period spanning the whole window, including evidence available from before startup.

In the occurrence details, `observedAt` and `observedUntil` are the earliest and latest event times contributing to the claim. The `count` field excludes replays with the same stable ID, time, and facts. Reuse of a retained ID with a different time or facts counts as a rejection. The `countUncertain` flag identifies counts that include deliveries without stable IDs. Stored IDs are excluded from the snapshot.

Look in the document metadata for the following properties.

| Property | What to look for |
| --- | --- |
| `cbom-lens:observation:window:v1` | `start` and `end` define the period. `runStartedAt` marks the start of the collector run. `accepted` counts accepted deliveries and `replays` counts recognized repeats. `loss` lists rejections by reason. |
| `cbom-lens:scan:coverage:v1` | Read the outcome, available time, gaps, and visibility limits. Discarded observations include known collector losses, window rejections, and deliveries omitted from the document. An unknown outcome can become partial when the window contains both accepted deliveries and known losses. |

### Interpret missing or repeated snapshots

Each sealed window gets a new document serial number and starts at document version 1. A publication retry uses the same serial and document contents. If you receive the same serial twice, count it as one snapshot. A collector restart starts a new run and clears pending snapshots and replay history. Use the run start time to identify snapshots produced before and after the restart.

The collector limits how many evidence groups, stable IDs, and pending snapshots it keeps, as well as the size of each event and document. Check the window summary for these situations.

- **Evidence omitted from a document.** The `truncated` flag and the `omittedGroups` and `omittedDeliveries` counts show that some evidence exceeded the export limit. The `coverageTruncated` flag refers to omitted coverage detail. The `incomplete` flag means the coverage outcome is other than complete.
- **Whole windows lost.** The collector keeps snapshots that are already waiting to publish. When several windows close and space is limited, it gives priority to windows with evidence, coverage, or recorded losses over empty windows with unknown coverage. The `backlogLoss` field counts windows and recorded deliveries lost to queue pressure. Use it to identify a gap in your snapshot history.
- **Snapshot awaiting publication.** If the collector cannot create a valid document within the export limit, the oldest window stays pending. The collector operator can explicitly discard that window to let later snapshots publish. The next available snapshot reports the loss in `discardedWindows`. A failure to send an already prepared snapshot leaves it available for retry.

Existing one-shot and scheduled scans keep their usual output and timing.

### Example workload

In a workload of 1,024 deliveries across 32 groups, the CycloneDX 1.6 and 1.7 snapshots each measured 31,466 bytes. The table shows memory use across three iterations per format on an Apple M4 Max using Go 1.27.5.

| CycloneDX | Document bytes | Allocated bytes per iteration | Peak memory per process |
| --- | ---: | ---: | ---: |
| 1.6 | 31,466 | 9,445,312 | 45.1 MiB |
| 1.7 | 31,466 | 10,722,272 | 46.8 MiB |

Allocation totals cover ingestion and export. Peak memory also includes the benchmark process itself.
