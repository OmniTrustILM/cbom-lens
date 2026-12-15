---
sidebar_position: 4
---

# Configuration reference

## CLI commands

Use `cbom-lens run --config PATH` for the YAML-based workflow across sources. The configuration selects inputs and supported detectors, when Lens runs, and where the CBOM goes. [Configure a scan](scanning-sources.md#configure-a-scan).

| Command or flag | Behavior |
| --- | --- |
| `cbom-lens run` | Read a YAML configuration and start the configured [scanning mode](scanning-modes.md). |
| `cbom-lens run --config PATH` | Select a configuration file. Use `-` to read YAML from standard input. |
| `cbom-lens scan-image PATH` | Current source builds. Shortcut for scanning one OCI layout directory, OCI layout tar, or saved image archive with the default content detectors and stdout output. |
| `cbom-lens scan-image --registry REFERENCE` | Current source builds. Shortcut for scanning one [registry image](scanning-sources.md#registry-images) over HTTPS by explicit tag or digest, with the default content detectors and stdout output. |
| `scan-image --reference REF` | Select an image by reference or digest within a local layout or archive. With `--registry`, supply the reference as the positional argument. |
| `scan-image --platform PLATFORM` | Select an image matching `os/architecture` or `os/architecture/variant`. Applies to local and registry image inputs. |
| `--verbose` | Enable debug logs even if `service.verbose` is false. See [logging](troubleshooting.md#logging). |
| `cbom-lens version` | Print the Lens version and available build metadata. |
| `cbom-lens run --help` | Show the available flags. |

## Configuration file selection

CBOM Lens uses the first path selected in this order.

1. The path in `CBOMLENSCONFIG`, if the variable is set. Unset it to use `--config`.
2. The path supplied by `--config`.
3. `cbom-lens.yaml` in the user's configuration directory under `cbom-lens/`. This is under `$XDG_CONFIG_HOME or ~/.config` on Linux, `~/Library/Application Support` on macOS, and `%APPDATA%` on Windows.
4. `cbom-lens.yaml` in the working directory.

If no path is selected and neither default file exists, Lens creates a configuration at the user location and runs with it. The generated configuration enables the filesystem source with `paths: []`, sets `service.dir: .`, enables verbose logging and the `ilm` extension, and probes the environment for available container sockets and port scanning. Use an explicit configuration to select your scan scope and destination.

Lens validates YAML using its embedded CUE schema, decodes the fields, and expands `$NAME` and `${NAME}` in string values and string lists. The public fields `cbom.subject`, `cbom.source_id`, `ports.network_id`, and `ikev2.network_id` use literal values. An unset variable expands to an empty string. URL fields must start with a literal `http://` or `https://` to satisfy validation, so use a form such as `https://${REPOSITORY_HOST}`. [Configuration schema](https://github.com/OmniTrustILM/cbom-lens/blob/main/internal/model/config.cue).

## Top-level fields

| Field | Type and default |
| --- | --- |
| `version` | Configuration version, fixed at the integer `0`. Defaults to `0` when omitted. |
| `service` | Optional service settings. Omit to use manual mode with default destinations and logging. |
| `filesystem`, `containers`, `ports`, `registry` | Optional source objects. Each source's `enabled` flag defaults to `false`. |
| `ikev2` | Current source builds. Optional [IKEv2 proposal discovery](#ikev2-gateways) for explicitly configured UDP gateways. |
| `tls_records` | Current source builds. Optional [offline TLS source](#tls-connection-records) for Zeek JSON logs, packet captures, or CBOM Lens JSONL exports. |
| `appliance_tls` | Current source builds. Optional [offline appliance TLS export](#appliance-tls-exports). |
| `external_observations.paths` | Optional list of one to 16 local [external observation JSON files](https://github.com/OmniTrustILM/cbom-lens/blob/main/docs/observation-import.md). Relative paths use the YAML file's directory, or the working directory when reading YAML from stdin. |
| `cbom` | Optional output-format object. |

See [Scanning sources](scanning-sources.md#configure-a-scan) for examples and [content detectors](scanning-sources.md#content-detectors) for supported lists and inheritance. The [manual YAML example](https://github.com/OmniTrustILM/cbom-lens/blob/main/docs/manual-config.yaml) shows how the sections fit together.

## Service

| Field | Type and default |
| --- | --- |
| `mode` | `manual` (default), `timer`, or `discovery`. |
| `verbose` | Boolean, default `false`. |
| `log` | Accepted string with default `stderr`. The current logger writes to stderr regardless of this value. |
| `dir` | Existing local results directory. A relative path uses the process working directory. |
| `repository.base_url` | HTTP or HTTPS base URL for [CBOM Repository](integration-ilm.md#publish-to-cbom-repository). Required in discovery mode. |
| `schedule.cron`, `schedule.duration` | Set one string in timer mode. See [schedule syntax](scanning-modes.md#timer-mode). |
| `server.addr` | Listen address, either `IP:port` or `:port`. Required in discovery mode. |
| `server.base_url` | HTTP or HTTPS URL at which ILM Core can reach Lens. Required in discovery mode. |
| `server.state_file` | Accepted for compatibility with existing configurations. Discovery Provider v2 keeps its checkpoints in Core and ignores this field. |
| `core.base_url` | ILM Core API base URL, starting with `http://` or `https://`. Required in discovery mode. |

The [integration guide](integration-ilm.md) shows a full discovery configuration.

### Output destinations

- When both `service.dir` and `service.repository` are omitted, Lens writes the CBOM to stdout. For manual scans you can redirect it to a JSON file.
- With `service.dir`, Lens writes `cbom-lens-<timestamp>.json` for manual and timer scans, or `cbom-lens-<serial UUID>-<version>.json` for a published discovery revision. Create the directory before starting Lens and give the process permission to write there.
- With `service.repository.base_url`, Lens uploads the CBOM. Set `service.dir` as well for a local copy. When either destination is configured, stdout is no longer the CBOM destination.

## Filesystem paths

`filesystem.paths` is a list of directory paths. When loading a file, Lens resolves each relative path against the configuration file's directory. For example, `fixtures` in `/tmp/scan/cbom-lens.yaml` resolves to `/tmp/scan/fixtures`. Absolute paths work directly.

| Path setting | Directory used |
| --- | --- |
| Omitted in a file | Configuration file's directory. |
| Omitted with stdin or supplied as `[]` | Process working directory. |
| Relative path in a configuration received via stdin or supplied to a discovery job | Process working directory. |

### TLS configuration files

In current source builds, set `filesystem.tls_config: true` together with `filesystem.enabled: true` to inventory section-based OpenSSL TLS settings. The option defaults to `false`. Lens looks for regular files with case-insensitive `.cnf` or `.conf` suffixes in the selected filesystem roots. A file qualifies when its default section's `openssl_conf` assignment leads to a section containing `ssl_conf`.

Lens processes literal includes in place in the configured root, with slash-separated paths relative to that root. Include filenames can use any suffix. Absolute paths, parent traversal, and symlinks that escape the root are rejected. Cycles, missing includes, and parser limits can leave partial findings. Later assignments take precedence within the selected sections.

The resulting CBOM records configured bounds, cipher suites and groups with their source positions. See [TLS configuration evidence](cbom-format.md#tls-configuration-evidence).

## Containers

| Field | Type and default |
| --- | --- |
| `enabled` | Boolean, default `false`. |
| `config` | List of container sources. Omit it or use `[]` to select no sources. |
| `detectors` | Optional default list of [content detectors](scanning-sources.md#content-detectors) for these sources. |
| `config[].type` | `docker`, `podman`, `local`, `registry`, or an empty string (default). The engine types and the empty string use a Docker-compatible API. |
| `config[].name` | Optional engine label in logs and evidence. |
| `config[].host` | Required socket or endpoint for an engine. On Unix, an absolute socket path gets a `unix://` prefix. |
| `config[].images` | Optional list of image references for an engine. An empty or omitted list uses the engine's image listing. |
| `config[].path` | Required directory or archive path for `local`. Relative paths start beside the configuration file, or in the process working directory when YAML comes from stdin. |
| `config[].reference` | Optional reference or digest for `local`. Required explicit tag or digest reference for `registry`. See the [registry reference syntax](scanning-sources.md#registry-images). |
| `config[].platform` | Optional `os/architecture` or `os/architecture/variant` selector for `local` and `registry`. Supply it when the reference otherwise matches multiple images. |
| `config[].detectors` | Optional detector override for this image source. See [detector selection](scanning-sources.md#content-detectors) for omitted and empty lists. |

Omit `host` and `images` for `local` and `registry`. Use `path` only for `local`. [Container image examples](scanning-sources.md#container-images).

If the engine uses client TLS settings from `DOCKER_CERT_PATH` or `DOCKER_TLS_VERIFY`, set `DOCKER_HOST` to its exact configured endpoint. Lens applies those settings and `DOCKER_API_VERSION` only to the engine whose `host` matches `DOCKER_HOST`.

## Ports

| Field | Type and default |
| --- | --- |
| `binary` | Optional Nmap executable name or path. Omit it for native scanning in a build with bundled OpenSSL, or for Nmap on `PATH` in other builds. |
| `ports` | Port expression string, default `"1-65535"`. Syntax depends on the backend. |
| `ipv4`, `ipv6` | Enable the corresponding address family. For loopback, set at least one family to `true`. The generated configuration enables both. In current source builds with a nonempty `targets` list, both flags default to `true`. |
| `targets` | Current source builds only. List of unicast IP addresses and CIDR prefixes. An omitted or empty list uses the enabled loopback addresses. |
| `network_id` | Optional public identifier for the network that contains the remote targets. Use 1–128 ASCII letters, digits, dots, underscores, or hyphens, beginning with a letter or digit. The identifier is literal and appears in report metadata for an enabled remote scan. Loopback uses the local source namespace. |

See [TCP endpoints](scanning-sources.md#tcp-endpoints) for backend selection, compatibility, and target examples.

## IKEv2 gateways

In current source builds, include `ikev2` to probe explicitly configured UDP gateways. The section itself enables IKEv2 discovery. Omit it to keep discovery off. Select TCP scanning with `ports.enabled` if you want both sources in the same CBOM.

| Field | Type and default |
| --- | --- |
| `targets` | Required nonempty list of individual numeric unicast IP addresses with optional UDP ports. A bare address uses port `500`. For an explicit port, use `IPv4:port` or `[IPv6]:port` and a port in the range `1`–`65535`. Lens probes each distinct endpoint once. |
| `network_id` | Optional literal public identifier for the remote address space. Use 1–128 ASCII letters, digits, dots, underscores, or hyphens, beginning with a letter or digit. Loopback evidence uses the local source namespace. |

Use individual IPs without IPv6 zone identifiers. Lens uses the non-ESP marker for UDP port `4500`. [IKEv2 scan example](scanning-sources.md#ikev2-gateways).

## Appliance TLS exports

Current source builds accept one regular local F5 BIG-IP TLS configuration snapshot at `appliance_tls.path`. A relative path uses the configuration file’s directory, or the process working directory when YAML comes from stdin. Omit other scan sources for an appliance-only import. [Snapshot schema and scan example](appliance-tls.md).

## TLS connection records

Include `tls_records` to import one offline file. See [Offline TLS connection records](scanning-sources.md#offline-tls-connection-records) for scan examples and evidence limits.

| Field | Type and default |
| --- | --- |
| `path` | Required local regular file containing Zeek JSON `ssl.log`, uncompressed pcap or pcapng, or a CBOM Lens JSONL export. A relative path uses the configuration file's directory, or the process working directory when YAML comes from stdin. |
| `format` | Optional `zeek`, `capture`, or `jsonl`. Omit to detect the format from the capture header or text rows. When the prefix is inconclusive, `ssl.log`, `ssl.json`, and `ssl.jsonl` select Zeek, `.pcap` and `.pcapng` select capture, and other names select Lens JSONL. |
| `listener` | Required for Zeek and captures. The responder's numeric `tcp://IP:port` with a nonzero port. Enclose IPv6 in brackets, as in `tcp://[2001:db8::20]:443`. Lens JSONL supplies listeners in its records. |
| `side` | Required for Zeek and captures. Use `client-facing` or `backend` to attribute the selected listener. Lens JSONL supplies sides in its records. |
| `source` | Optional public source alias for Zeek and captures. Defaults to `zeek` or `capture`. Lens JSONL supplies its own source aliases. |
| `scope` | Optional public scope alias for Zeek and captures. Defaults to an opaque identifier derived from the bounded file prefix. Lens JSONL supplies scopes in its records. |

Omit `listener`, `side`, `source`, and `scope` for Lens JSONL. Aliases use 1–128 ASCII letters, digits, dots, underscores, or hyphens, beginning with a letter or digit. Choose values suitable for publication in the CBOM.

`tls_records` selects its own format reader. A records-only offline run uses this source and a [local output destination](#output-destinations).

## Registry

| Field | Type and default |
| --- | --- |
| `paths` | List of `{hive, key}` objects. Omit or leave empty for the [default crypto subtrees](scanning-sources.md#windows-registry). |
| `paths[].hive` | Required. One of `HKLM`, `HKCU`, `HKCR`, `HKU`, and `HKCC`. |
| `paths[].key` | Subkey path relative to the hive. An empty string selects the hive root. |
| `max_depth` | Integer, default `0` for unlimited recursion. |
| `max_value_size` | Integer, default `1048576` bytes. Larger values are skipped. |
| `wow64` | Boolean, default `false`. Enable both Registry views on 64-bit Windows. |
| `include`, `exclude` | Optional objects with `keys` and `values` lists of Go regular expressions. Excludes take precedence. |

## CBOM

| Field | Type and default |
| --- | --- |
| `version` | `"1.6"` or `"1.7"`. Release 1.1.1 defaults to `"1.6"`. Current source builds default to `"1.7"`. |
| `extensions` | Optional string list. Use `ilm` to add [ILM-specific properties](integration-ilm.md#ilm-extension). |
| `subject` | Optional component declaration for the scan. Use a `type` supported by the selected CycloneDX schema, a nonblank `name`, and an optional `version` string. |
| `source_id` | Optional public identifier for the local filesystem, Registry, loopback, and local container engine evidence namespace. Use 1–128 ASCII letters, digits, dots, underscores, or hyphens, beginning with a letter or digit. The default is the local hostname when it meets the same rules. |

This manual scan declares the application described by the files in the `fixture` directory beside the configuration file.

```yaml
version: 0
service:
  mode: manual
filesystem:
  enabled: true
  paths: [fixture]
cbom:
  version: "1.7"
  source_id: payments-east
  subject:
    type: application
    name: example-service
    version: "2.4.0"
```

Manual and timer scans use the declaration from their configuration. Discovery job settings replace the startup scan settings for one run, so a `cbom.subject` in a job applies only to that job. The next discovery job uses the configured default unless it supplies its own settings.

An undeclared run can identify its subject automatically when it enables only container scanning and selects one local or registry image or explicitly selects one engine image in `containers.config[].images`. Lens uses the resolved image repository and verified image digest. Scans with other enabled sources, image enumeration, or an unresolved image can leave the subject absent and still report source evidence for each finding. A declaration takes precedence over automatic identification.

Use a stable `source_id` for the inventory namespace when a worker scans a mounted filesystem or when public reports should use an asset label in place of its hostname. The label appears in report metadata and in applicable occurrence evidence, where it helps distinguish identical paths on different sources. The subject describes the scope of the CBOM, so the two fields can identify different things. Remote endpoint evidence carries the address and port of the listener.

For metadata and other version-specific output fields, see [CBOM output format](cbom-format.md).
