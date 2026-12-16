---
sidebar_position: 3
---

# Scanning sources

## Configure a scan

For sources configured through YAML, save the selected sections as `scan.yaml`, then run the command below.

```sh
cbom-lens run --config scan.yaml
```

1. **Choose the input.** Add one or more source sections at the top level. Set `enabled: true` for `filesystem`, `containers`, `ports`, and `registry` when you use them. For IKEv2 gateways, list individual addresses in `ikev2.targets`. For saved TLS connection records or an appliance export, include `tls_records.path` or `appliance_tls.path`. The enabled sources contribute to one CBOM. [Configuration reference](configuration.md#top-level-fields).
2. **Choose the analysis.** Set [content detectors](#content-detectors) for eligible files, image files, or Windows Registry values. `ports` configures live TCP discovery and `ikev2` selects live UDP proposal discovery. `tls_records` and `appliance_tls` use readers for their own input formats. [OpenSSL configuration analysis](configuration.md#tls-configuration-files) is a separate option on the filesystem source.
3. **Choose when and where to write.** `service.mode` controls when Lens runs, output settings select the destination, and `cbom.version` selects the output version. Manual mode writes to stdout when neither a local output directory nor a repository is configured. [Scanning modes](scanning-modes.md) · [Output destinations](configuration.md#output-destinations) · [CBOM format](cbom-format.md#choose-a-cyclonedx-version).

For a fully offline run, use manual mode with local inputs such as a directory, saved image, TLS records, or appliance export. Write to stdout or a local directory. Live TCP and IKEv2 scans need network access to their configured targets. Registry image scans and remote container engines need access to their endpoints, and repository upload needs access to its destination.

## Content detectors

Current source builds support explicit content-detector selection. Use these case-sensitive names for the listed sources. Release 1.1.1 uses its built-in detector selection.

| Name | Sources | Findings |
| --- | --- | --- |
| `x509` | Filesystem, container images, Windows Registry | Certificates and algorithms from binary DER X.509, DER PKCS#7, PKCS#12, JKS and JCEKS. |
| `pem` | Filesystem, container images, Windows Registry | Cryptographic material from PEM blocks, including certificates, PKCS#7 and PKCS#12 containers, keys, certificate requests and revocation lists. |
| `leaks` | Filesystem, container images, Windows Registry | Tokens, credentials, passwords and other recognized secrets. A matched private key can also yield its public key and algorithms. |
| `jvm_policy` | Filesystem and container images | [Static policy rules and scoped associations](#jvm-security-policy) from JVM security property files. |

| Selection | Behavior |
| --- | --- |
| `filesystem.detectors` or `containers.detectors` | Sets the source-wide selection. Override it with `filesystem.roots[].detectors` or `containers.config[].detectors`. An omitted entry list inherits the enclosing selection. |
| `registry.detectors` | Sets one selection for all configured Windows Registry paths. |
| No applicable list | Lens tries `x509`, `pem`, then `leaks` on each eligible entry and stops at the first detector that returns findings. |
| Nonempty list | Lens attempts each selected byte detector independently in its fixed order. `jvm_policy` adds file-based policy analysis when selected. The YAML list order has no effect. |
| `detectors: []` | Overrides any enclosing selection and disables content detectors for that scope. `filesystem.tls_config` continues to control its own OpenSSL configuration analysis. |

An unknown name, duplicate name, or `null` causes a configuration error. Verbose logs show effective selections, executions, and skip reasons by source. Shared parsers used within a detector count as part of that detector's work. [Trace a finding to its input](cbom-format.md#trace-an-occurrence).

### Java keystores

The `x509` detector finds trusted certificates and public certificate chains in JKS and JCEKS versions 1 and 2. Lens tries the conventional default and an empty store password, and reads certificate chains without decrypting private keys. A JCEKS secret-key entry prevents inspection of the entire store. Source coverage reports `unsupported` for an unrecognized version and `read_error` when Lens cannot read a recognized store, including stores with an unsupported entry, a different store password, or corrupt data. If a verified store contains an unreadable certificate, Lens reports `read_error` and retains its readable certificates.

## JVM security policy

Select `jvm_policy` for a filesystem or container source to inventory static Java security restrictions. Use the same detector list at the source level or for an individual root or image. Pair it with `pem` or `x509` to collect independent certificate evidence in the same source. Select `[jvm_policy]` to inventory the policy files alone. Container scans inspect the final image filesystem.

```yaml
filesystem:
  enabled: true
  paths: [/opt/java]
  detectors: [pem, x509, jvm_policy]
```

Lens recognizes regular `<java-home>/conf/security/java.security` and legacy `<java-home>/lib/security/java.security` files. It reads `jdk.tls.disabledAlgorithms` and `jdk.certpath.disabledAlgorithms`, joins lines continued with an unescaped trailing backslash, and uses the last assignment to each property within the same file. A final empty assignment clears earlier rules. Parsing is limited to 256 KiB per file, 256 clauses per property, and 16 conditions per clause. Lens retains supported literal algorithm selectors, normalizes known aliases such as `SHA1` and `SHA-1`, and records `keySize`, `usage`, `denyAfter`, and `jdkCA` conditions. Malformed rules, unsupported selectors, and unresolved includes carry only the recognized fields and an unresolved status. Unrelated properties and raw unresolved values are excluded. [Java security properties](https://docs.oracle.com/en/java/javase/24/security/security-properties-file.html) · [Legacy JSSE settings](https://docs.oracle.com/javase/8/docs/technotes/guides/security/jsse/JSSERefGuide.html) · [OpenJDK rule syntax](https://github.com/openjdk/jdk/blob/master/src/java.base/share/conf/security/java.security)

In CycloneDX 1.6 and 1.7, the `cbom-lens:jvm-policy:file:v1` metadata property records the location, installation, provenance, and parsed rules. Runtime activity is unknown. If Lens finds multiple installations in one source or multiple files for the same installation, it records that ambiguity. The scan reads files only. It leaves included files, launch flags, provider behavior, and runtime overrides unresolved.

The `cbom-lens:jvm-policy:association:v1` property links an existing certificate signature or subject-key algorithm to a matching certificate-validation rule from the closest scanned Java home in the same filesystem root or identified image. Policies whose apparent Java home is the operating system root, a Windows drive root, or the image root remain file evidence only. The link refers to the stored evidence location and leaves its existing occurrence intact. A match describes the static comparison. Key sizes come from the observed subject key, so a signature's issuer key size can remain unresolved. Usage, trust, and date conditions remain unresolved without the evaluation context, as do alternate files for the same home. Lens excludes self-issued certificates and the standard `cacerts` and `jssecacerts` trust stores from this comparison. TLS restrictions remain file records because the scanned files do not establish JVM-specific negotiation or use. Policy records alone create no cryptographic assets.


## Filesystem

Give the scan user read access to files and permission to traverse the directories. Specify roots that contain the certificates, keys, or other artifacts you want to inventory. CBOM Lens walks regular files recursively and skips symbolic links. The scan pipeline skips entries larger than 10 MiB.

```yaml
filesystem:
  enabled: true
  paths:
    - /opt/my-app/tls
    - ./fixtures
```

In a configuration loaded from a file, relative paths start beside that file. Omit `paths` to scan its directory or use `paths: []` to scan from the working directory. See [filesystem path resolution](configuration.md#filesystem-paths) for details.

For per-directory detector selection, supply a nonempty `roots` list in place of `paths`. In this example the first root inherits the source selection and the second uses `leaks`. Relative `roots[].path` values follow the same rules as `paths`. [Detector selection](#content-detectors).

```yaml
filesystem:
  enabled: true
  detectors: [x509, pem]
  roots:
    - path: /opt/my-app/tls
    - path: ./configuration
      detectors: [leaks]
```

Current source builds also inspect selected signature members of ZIP archives on the filesystem and in images. Eligible members have `.RSA`, `.DSA`, `.EC`, or `.PK7` extensions. Evidence for a member uses an `!/` separator between the archive and member paths.

## Container images

In current source builds, local and registry image scans inspect the final filesystem without executing image contents. They apply layer deletions and replacements and skip links and special files. Both support plain, gzip-compressed, and Zstandard-compressed tar layers with non-sparse entries. Each image can have up to 512 layers, with separate 8 GiB limits on total encoded and decoded layer bytes. Byte detectors read files up to 10 MiB.

Use `containers.config` to select a saved image, a remote registry image, or an engine-backed image. [Detector selection](#content-detectors).

### Local image layouts and archives

Scan an OCI layout directory, an OCI layout tar, or a saved image tar with a top-level `manifest.json`. Tar archives can also be gzip-compressed. Lens reads the final image filesystem offline.

```yaml
containers:
  enabled: true
  config:
    - type: local
      path: ./release/image.tar
      reference: registry.example/team/app:1.0
      platform: linux/amd64
      detectors: [x509, pem]
```

Relative image paths start beside the YAML file. Use `reference` for an exact local tag or digest and `platform` to select one image when the layout or archive has multiple candidates.

### Registry images

Set `type: registry` to read directly from an OCI registry. Lens fetches the image over HTTPS. Lens accepts OCI image manifests and indexes, and Docker schema 2 manifests and manifest lists.

Supply a fully qualified `registry/repository:tag` or `registry/repository@digest` reference. The hostname can include a port. Supply the reference without a URL scheme, credentials, or query string. For tag-based scans, write the tag explicitly, including `latest`. Digest references accept `sha256` and `sha512` with lowercase hexadecimal encoding. A reference can also include both tag and digest as `registry/repository:tag@digest`. Lens retrieves that reference by digest.

A tag or digest can identify an index. Lens resolves the reference once per scan and requires exactly one image to match. A `platform` selector such as `linux/amd64` matches OS and architecture. Add the variant where needed, as in `linux/arm64/v8`. Matching is case-sensitive and uses the image metadata. Omitting `platform` leaves all platforms eligible, regardless of the machine running Lens.

```yaml
containers:
  enabled: true
  detectors: [x509, pem]
  config:
    - type: registry
      reference: registry.example:5443/team/app:1.0
      platform: linux/arm64/v8
```

Public registries can be accessed anonymously. For private registries, make credentials available to the scan process through `docker login` or a compatible credential file. `DOCKER_AUTH_CONFIG` accepts Docker auth JSON and can supply credentials without a file. Lens supports Basic and Bearer challenge authentication. The Docker credential keychain reads `config.json` from `DOCKER_CONFIG` when set or from `~/.docker` by default. When neither Docker location contains a configuration, the keychain tries `REGISTRY_AUTH_FILE`, then `$XDG_RUNTIME_DIR/containers/auth.json`, then `$XDG_CONFIG_HOME/containers/auth.json` (default `~/.config/containers/auth.json`). Configured credential helpers must be on the scan process's `PATH`. Lens uses anonymous access when the keychain has no matching credentials. Keep credentials in the keychain and supply only the image reference in CLI arguments or YAML.

The registry, token service, and blob redirects require HTTPS with certificate verification against the system trust store. Lens verifies the manifest, configuration, layer digests, and layer DiffIDs before scanning files. Registry retrieval and image verification share a 30-minute deadline per image. An earlier scan deadline takes precedence. A retrieval or verification failure returns an error. A verified empty image can still produce a CBOM, with zero findings from that image.

The CBOM retains the supplied reference and the resolved image manifest digest, even when the supplied digest identifies an index. Compare manifest digests that use the same algorithm to see whether the selected image for a tag changed across runs. See [container occurrence evidence](cbom-format.md#trace-an-occurrence).

### Engine-backed images

Start a Docker daemon or Docker-compatible Podman API service, and run Lens as a user that can access its socket or endpoint. Make the images available through that engine before scanning.

Each engine provides both its image listing and the files Lens scans. Give engines stable, distinct `name` values to make the sources easy to recognize in the output. Local sockets receive opaque identifiers qualified by a known local namespace. Remote engines use their network authority. See [discovery provenance](cbom-format.md#discovery-provenance).

This example scans two local engines.

```yaml
containers:
  enabled: true
  detectors: [x509, pem]
  config:
    - name: build-docker
      type: docker
      host: unix:///var/run/docker.sock
      images:
        - docker.io/library/alpine:3.22.1
    - name: release-podman
      type: podman
      host: unix:///run/user/1000/podman/podman.sock
      detectors: [x509]
      images:
        - registry.example/team/app:1.0
```

For Podman, set `host` to its Docker-compatible socket for your installation. Use image references that the engine recognizes. Omit `images` or use `images: []` to scan the images the daemon lists. The scan reads the image filesystem and can find the same types of artifacts as a filesystem scan. With multiple engines, resolved image identities are listed as components and there is no inferred subject.

## Executables and firmware bundles

1. Choose one local ELF executable, ELF shared object, or ZIP firmware bundle.
2. Run the `scan-artifact` subcommand of `cbom-lens` with the path to the file as its argument. Use `--cbom-version` with the value `1.6` if your downstream tool requires CycloneDX 1.6. The default is CycloneDX 1.7.
3. Save standard output to a JSON file for use as a standalone CycloneDX CBOM.
4. Check the file component's scan status before interpreting its findings. For a ZIP bundle with a partial result, check the status of each member.

- **ELF executables and shared objects** support conventional ELF32 and ELF64, either byte order, for types `ET_EXEC` and `ET_DYN`. Lens looks for PEM and DER X.509 certificates in uncompressed, allocated `SHT_PROGBITS` sections or in file-backed `PT_LOAD` segments when the section table is absent.
- **ZIP firmware bundles** support conventional single-disk ZIP, with stored or deflated ELF members, PEM certificate members, and members containing exactly one DER certificate. The scanner inspects one archive level. Nested ZIPs, ZIP64, and other firmware layouts are outside this scope.

File components carry `cbom-lens:artifact:status` and, when available, a `cbom-lens:artifact:reason` code. `complete` means the supported inspection finished. `partial` covers conditions such as truncation, a reached limit, or members that could not be fully inspected. Individual ZIP members can report `encrypted` or `unsupported`. A bundle with any such member reports `partial` and keeps findings from members it could read. An ELF with a dynamic segment and no readable dynamic section reports `partial` and can still include certificate findings. Unknown input formats report `unsupported`.

The evidence identifies the outer artifact by SHA-256 when the input fits the budget. ZIP occurrences also record the member path and its zero-based index in the central directory so duplicate member names stay distinguishable. An occurrence's `offset` counts bytes from the start of the ELF file or from the start of the unpacked ZIP member. When available, ELF evidence includes the section name, GNU build ID, and the target architecture, class, and byte order from the ELF header.

A parsed certificate supports a `stored-artifact` claim. A recognized `libcrypto` or `libssl` ABI name from `DT_NEEDED` supports a `library-reference` claim. A shared object's recognized `DT_SONAME` plus two distinct eligible exported function definitions in executable sections supports a `library-capability` claim for that ABI. With insufficient corroboration, the SONAME appears as an `unresolved-hint` in the file occurrence's `additionalContext.artifact.soname`. Free-text algorithm names produce no finding. Runtime use, implementation brand, and exact library version remain undetermined.

The scanner reads the input without executing, mounting, modifying, or extracting it to disk. Reports and logs omit raw payloads and private key material. Inspection checks a five-second deadline while reading and parsing and caps input at 16 MiB. ZIP limits include 256 directory entries, 256 KiB of central directory data, 4 MiB expanded per member, 16 MiB of total expansion, and 32 MiB of cumulative compressed member reads. Inspection tries up to 128 certificate candidates of at most 32 KiB each and records up to 128 library references across the input.

### Interpret the example results

- **ELF executable.** Scan a Linux ARM64 ELF containing two copies of the same certificate. The CBOM shows one certificate component with two distinct occurrence offsets and `arm64` as the target architecture.
- **ZIP firmware bundle.** Put that ELF in the bundle at `boot/crypto.elf` and a standalone DER copy of the same certificate at `trust/anchor.der`. The CBOM keeps the two ELF occurrences under `boot/crypto.elf` and adds a third occurrence at offset zero in `trust/anchor.der`.

To reproduce both results from the repository, run the Go test named `TestScanArtifactEvidence` in the `cmd/cbom-lens` package. It generates the synthetic inputs and checks the expected evidence in CycloneDX 1.6 and 1.7.

## TCP endpoints

In both release 1.1.1 and current builds, the following configuration checks three TCP ports on IPv4 loopback.

```yaml
ports:
  enabled: true
  ports: "22,443,8443"
  ipv4: true
  ipv6: false
```

For a loopback scan, set `ipv4: true` to scan `127.0.0.1`, `ipv6: true` to scan `::1`, or enable both. In a hand-written loopback configuration, omitting both flags leaves both families disabled. The generated configuration enables both. If you omit the port list, the scanner checks ports 1 through 65535.

- **Release 1.1.1** uses Nmap. Install it and make it available on `PATH`, or set `ports.binary` to its executable. This release scans local listeners.
- **Newer builds with bundled OpenSSL** use the native scanner when `ports.binary` is empty. The bundled build includes the helper for both CycloneDX versions. The native scanner collects evidence from direct TLS, supported mail STARTTLS upgrades, and SSH. It connects by IP address. See [Port scanner coverage](https://github.com/OmniTrustILM/cbom-lens/blob/main/docs/port-scanner-coverage.md).
- **Newer builds without bundled OpenSSL** use Nmap. Follow the [build instructions](https://github.com/OmniTrustILM/cbom-lens/blob/main/docs/development.md#3-building) to include the helper in a source build.

### Select remote endpoints

Current source builds support `ports.targets` with either backend. Set it to a list of unicast IP addresses or CIDR prefixes in your scan scope. This example selects ports 22 and 443 on the listed addresses.

```yaml
ports:
  enabled: true
  ports: "22,443"
  network_id: east-vpc
  targets:
    - 192.0.2.10
    - 192.0.2.16/30
```

A nonempty `targets` list replaces the loopback addresses and enables both address families by default. Use `ipv4: false` or `ipv6: false` to filter out a family. At least one target must match an enabled family. To scan loopback, omit `targets` or use an empty list and enable each family you want to scan. Keep the port list and target ranges small enough for the inventory you need.

Use the same `network_id` for scans of the same address space. Give separate address spaces distinct identifiers when they can reuse the same IP addresses. The identifier labels the report evidence and leaves the scan targets unchanged.

For link-local listeners, Lens also records the local source namespace when known, so two scanners on different links can distinguish the same address within one network.

### Migrate a configuration with ports.binary

To use the native scanner in a bundled build, remove `ports.binary` or set it to an empty string. Use numeric ports and ranges such as `"22,443,8000-8100"`. Keep an installed Nmap executable configured in `ports.binary` if you rely on Nmap-specific port syntax or evidence. The two backends can differ in their protocol coverage. [Port scanner coverage](https://github.com/OmniTrustILM/cbom-lens/blob/main/docs/port-scanner-coverage.md#differences-from-nmap).

## IKEv2 gateways

Select individual gateways you are authorized to probe. In this example, the IPv4 gateway uses UDP port 500 and the IPv6 gateway uses UDP port 4500. Replace the documentation addresses with your gateways and save the configuration as `ikev2.yaml`. [IKEv2 configuration fields](configuration.md#ikev2-gateways).

```yaml
version: 0
service:
  mode: manual
ikev2:
  targets:
    - "192.0.2.10"
    - "[2001:db8::10]:4500"
  network_id: example-network
cbom:
  version: "1.7"
```

```sh
cbom-lens run --config ./ikev2.yaml > ikev2.cbom.json
```

Lens needs UDP access to the listed gateways and runs the probe from the standalone binary. Use the same `network_id` across scans of one address space and distinct identifiers for address spaces that reuse IP addresses. The initial exchange reports a selected proposal or an explicit rejection. Silence is inconclusive. [IKEv2 evidence in the CBOM](cbom-format.md#ikev2-proposal-evidence).

## Offline appliance TLS configuration

In current source builds, select `appliance_tls.path` to inventory TLS profiles and listener bindings from an approved F5 BIG-IP configuration export. [Configuration reference](configuration.md#appliance-tls-exports) · [Snapshot schema and scan example](appliance-tls.md).

## Offline TLS connection records

In current source builds, point `tls_records.path` at a regular local file. CBOM Lens accepts Zeek JSON `ssl.log`, uncompressed pcap and pcapng, or a JSON Lines export using its own versioned [record schema and examples](https://github.com/OmniTrustILM/cbom-lens/blob/main/internal/tlsrecords/README.md). Zeek logs and packet captures are read directly using the same offline scan command.

Use the [capture-tool workflows](https://github.com/OmniTrustILM/cbom-lens/tree/main/integrations/capture-workflows) to generate a CBOM from a saved file in Wireshark, a completed tcpdump capture, or a rotated Zeek TLS log.

Keep the other source sections omitted for a records-only scan. The [TLS connection records configuration](configuration.md#tls-connection-records) describes every setting, including relative paths and format detection.

```yaml
version: 0
service:
  mode: manual
tls_records:
  path: ./ssl.log
  listener: tcp://192.0.2.20:443
  side: backend
cbom:
  version: "1.7"
```

```sh
cbom-lens run --config ./connections.yaml > connections.cbom.json
```

Use the same settings for a saved capture by changing `path`, for example to `./connections.pcapng`. Use a separate scan configuration for each listener and side you want to attribute. A Lens JSONL export can use just `path` because the rows already supply attribution. A configurable log export template or local transformation can produce that format from other logs.

Zeek and Lens JSONL can preserve outcomes and opaque certificate references reported by the exporter. Saved captures provide packet-derived evidence without an export. Lens records the plaintext ServerHello's selected version, suite, and visible TLS 1.3 group when available. The UTC observation interval uses timestamps from server payload accepted by reassembly before or while recovering the final ServerHello. The handshake outcome and resumption stay unknown. A records-only capture scan needs no network access, live interface, or session secrets. See [packet capture coverage and limits](https://github.com/OmniTrustILM/cbom-lens/blob/main/internal/tlsrecords/README.md#packet-captures).

Valid observations remain in the CBOM when input is partial. Diagnostics use fixed issue codes with text line numbers or capture packet ordinals when available. The [source coverage report](cbom-format.md#per-source-coverage) counts nonblank text rows and records Zeek rows for other listeners as exclusions. Captures leave row counts, exact connection totals, and the source coverage window unknown.

## Windows Registry

Run CBOM Lens on Windows with read access to the Registry paths you want to inventory. This example scans the machine-wide certificate stores.

```yaml
registry:
  enabled: true
  detectors: [x509, pem]
  paths:
    - hive: HKLM
      key: 'SOFTWARE\Microsoft\SystemCertificates'
```

The selected detectors read binary and string data from eligible Registry values. When `paths` is omitted or empty, it scans the `SystemCertificates` and `Cryptography` subtrees under `SOFTWARE\Microsoft` in both `HKLM` and `HKCU`. You can control recursion, the maximum value size, both Registry views on 64-bit Windows, and key and value filters. See the [Windows Registry scanning reference](https://github.com/OmniTrustILM/cbom-lens/blob/main/docs/registry-scanning.md).
