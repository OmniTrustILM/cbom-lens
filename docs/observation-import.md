# Import observations from external collectors

Use `import-observations` to validate a collector's JSON file or turn it into a standalone CycloneDX CBOM. The collector can run independently of CBOM-Lens and only needs the [v1 JSON Schema](../internal/observations/observation-v1.schema.json). The [filesystem example](examples/observations/filesystem.json) reports a stored certificate and its signature algorithm. The [TLS example](examples/observations/tls.json) reports a traffic observation and a certificate reference that the collector could not resolve.

Use the same files in a configured scan, on their own or with other scan sources. Save this example as `scan.yaml` at the repository root.

```yaml
external_observations:
  paths:
    - docs/examples/observations/filesystem.json
    - docs/examples/observations/tls.json
cbom:
  version: "1.7"
service:
  mode: manual
```

Run `cbom-lens run --config scan.yaml`. Lens resolves relative paths against the YAML file's directory, or the working directory when the YAML comes from stdin. An external-observation-only scan can run offline and writes its CBOM to stdout by default. To write to an existing local directory, set `service.dir`.

From the repository root, validate one or more files without writing a BOM.

```sh
cbom-lens import-observations --validate-only \
  --input docs/examples/observations/filesystem.json \
  --input docs/examples/observations/tls.json
```

Generate CycloneDX JSON on stdout with optional extensions disabled. The default output version is 1.7.

```sh
cbom-lens import-observations --output-version 1.6 \
  --input docs/examples/observations/filesystem.json \
  --input docs/examples/observations/tls.json > cbom-1.6.json

cbom-lens import-observations --output-version 1.7 \
  --input docs/examples/observations/filesystem.json \
  --input docs/examples/observations/tls.json > cbom-1.7.json
```

`enrich` takes an existing CycloneDX BOM and a completed scan BOM and writes a new combined document. `import-observations` takes collector observations and generates its own BOM.

To add collector claims to a native CBOM, import all observation files together so the importer can evaluate competing relationship claims before enrichment. Generate the imported BOM in the same CycloneDX version as the native BOM.

```sh
cbom-lens import-observations --output-version 1.7 \
  --input docs/examples/observations/filesystem.json \
  --input docs/examples/observations/tls.json > external-claims.json
cbom-lens enrich --input native-cbom.json --scan-results external-claims.json \
  --output combined-cbom.json
```

The enriched result keeps the native BOM metadata and the imported source, coverage, asset, occurrence, and relationship claims. A native certificate and an imported certificate keep separate identities even when their fingerprints agree. Replaying the same imported claims leaves their count unchanged.

## Write a v1 input

Supply the literal JSON integer `"version": 1`, a `collector` with `id` and `version`, and a `source` with `kind`, `scope`, and an optional `id`. Source kinds are `file`, `image`, `archive`, `keystore`, `registry`, and `network`. Scope identifies the root, listener collection, or other area the collector inspected. The collector's stable ID defines its namespace across releases. Use its release in `collector.version`.

- Each asset requires `id`, `type`, and `name`. V1 supports algorithms with an optional OID, certificates with an optional SHA-256 fingerprint and X.509 format, and protocols with optional TLS type, version, and cipher-suite metadata.
- Each observation requires `id`, `assetId`, `method`, and `role`. Use the role that the source evidence supports. Supply a target ID, listener URI or service when known. A location may include a line or byte offset. Omitted positions mean unknown. Offsets start at zero. Supply RFC 3339 `observedAt` for an instant and add `observedUntil` to specify an interval. Times are normalized to UTC.
- Each relationship requires `id`, `from`, `kind`, and either `to` or `unresolved`. Resolve asset IDs within the same file. Use `unresolved` for a known alias without a corresponding asset, such as a certificate ID from a TLS record. The BOM preserves this alias in the relationship claim without emitting a dangling CycloneDX reference. V1 supports `signature-algorithm`, `protocol-crypto`, and `depends-on`.
- Coverage may stand alone in a file with no assets or observations. Supply `outcome` and any known counts, visibility reasons, available interval, gaps, or discarded count. An omitted count means unknown. A zero is a measured value. Use `partial` for a known gap and `unknown` when the collector lacks enough information to determine completeness.

- A [TLS configuration file](examples/observations/tls-configuration.json) can supply `tlsConfiguration` for a network source with a publishable appliance ID and scope label. Use the role `configuration` and supply a source revision when available. Scope-qualified references and sides identify listener bindings, TLS profiles and their parents. Certificate entries record certificate identities. Use `issues` for unresolved or ambiguous references, including their source position and side when available. A resolved binding, parent, declaration, or certificate reference must match a corresponding definition in the same file. Each top-level TLS configuration array is limited to 1,024 entries.

Use only labels, paths, and credential-free URIs approved for publication. The command accepts up to 16 local regular files, each up to 1 MiB and 16 JSON levels deep, with up to 1,024 entries per asset, observation, or relationship array. It rejects duplicate JSON keys, unknown versions and fields, malformed records, and dangling local references. Where available, diagnostics identify the input ordinal and the failing field or byte position. Input values and file names stay out of diagnostics. The importer opens only paths explicitly supplied to `--input` or `external_observations.paths`. Locations, endpoints, and relationship handles are data. There is no field for executable code, private keys, credentials, or raw protocol payloads.

## Read the resulting BOM

CycloneDX components, relationships, and occurrences carry the supplied asset facts and observations. Occurrence `additionalContext` is a JSON string with the observed origin, target, method, role and times, where supplied. Its `externalClaim` field identifies the collector and claim. If a location was omitted, a target endpoint or source scope can serve as the occurrence location. Check `externalClaim.locationSupplied` before treating that location as collector-supplied.

The `cbom-lens:observation-import:source:v1` and `cbom-lens:observation-import:coverage:v1` metadata properties retain the collector and source that made each assertion. They are separate from scanner-established source identifiers and scan coverage. Likewise, the `cbom-lens:observation-import:asset:v1` and `cbom-lens:observation-import:relationship:v1` component properties retain supplied IDs, provenance, and unresolved or contradictory relationship claims. A claim marked as a successful probe describes the collector's method result.

The `cbom-lens:observation-import:tls-configuration:v1` metadata property retains the collector, source and configuration evidence together. Configuration certificate identities represent named objects in the captured scope.

An asset matches another imported asset only when collector ID, source kind, source scope, optional source ID, scoped asset ID, and normalized asset facts all match. Exact replay adds no components, occurrences, or relationship and coverage claims. Distinct origins stay separate even when names and fingerprints agree. Conflicting declarations for the same asset ID within one input make its references ambiguous and fail validation. Conflicts across files retain their separate claims. When an asset has competing signature-algorithm targets, the BOM keeps both relationship claims and leaves the singular signature-algorithm field unset. A supplied hash or name does not establish a match to a native scanner asset.

V1 readers fail closed on unknown fields and version values. Producers targeting v1 should stay within the published vocabulary and avoid passing through unrecognized collector data.
