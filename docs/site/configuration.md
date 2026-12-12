---
sidebar_position: 4
---

# Configuration reference

## CLI commands

| Command or flag | Behavior |
| --- | --- |
| `cbom-lens run` | Read a YAML configuration and start the configured [scanning mode](scanning-modes.md). |
| `--config PATH` | Select a configuration file. Use `-` to read YAML from standard input. |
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

Lens validates YAML using its embedded CUE schema, decodes the fields, and expands `$NAME` and `${NAME}` in string values and string lists outside `cbom.subject`. An unset variable expands to an empty string. URL fields must start with a literal `http://` or `https://` to satisfy validation, so use a form such as `https://${REPOSITORY_HOST}`. [Configuration schema](https://github.com/OmniTrustILM/cbom-lens/blob/main/internal/model/config.cue).

## Top-level fields

| Field | Type and default |
| --- | --- |
| `version` | Configuration version, fixed at the integer `0`. Defaults to `0` when omitted. |
| `service` | Optional service settings. Omit to use manual mode with default destinations and logging. |
| `filesystem`, `containers`, `ports`, `registry` | Optional source objects. Each source's `enabled` flag defaults to `false`. |
| `cbom` | Optional output-format object. |

See [Scanning sources](scanning-sources.md) for examples. The [manual YAML example](https://github.com/OmniTrustILM/cbom-lens/blob/main/docs/manual-config.yaml) shows how the sections fit together.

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
| `server.state_file` | SQLite state file. Defaults to `./cbom-lens-state-file` when omitted. A relative path uses the process working directory. |
| `core.base_url` | ILM Core API base URL, starting with `http://` or `https://`. Required in discovery mode. |

The [integration guide](integration-ilm.md) shows a full discovery configuration.

### Output destinations

- When both `service.dir` and `service.repository` are omitted, Lens writes the CBOM to stdout. For manual scans you can redirect it to a JSON file.
- With `service.dir`, Lens writes `cbom-lens-<timestamp>.json` inside the configured directory. Create it before starting Lens and give the process permission to write there.
- With `service.repository.base_url`, Lens uploads the CBOM. Set `service.dir` as well for a local copy. When either destination is configured, stdout is no longer the CBOM destination.

## Filesystem paths

`filesystem.paths` is a list of directory paths. When loading a file, Lens resolves each relative path against the configuration file's directory. For example, `fixtures` in `/tmp/scan/cbom-lens.yaml` resolves to `/tmp/scan/fixtures`. Absolute paths work directly.

| Path setting | Directory used |
| --- | --- |
| Omitted in a file | Configuration file's directory. |
| Omitted with stdin or supplied as `[]` | Process working directory. |
| Relative path in a configuration received via stdin or supplied to a discovery job | Process working directory. |

### TLS configuration files

Set `filesystem.tls_config: true` together with `filesystem.enabled: true` to inventory section-based OpenSSL TLS settings. The option defaults to `false`. Lens looks for regular files with case-insensitive `.cnf` or `.conf` suffixes in the selected filesystem roots. A file qualifies when its default section's `openssl_conf` assignment leads to a section containing `ssl_conf`.

Lens processes literal includes in place in the configured root, with slash-separated paths relative to that root. Include filenames can use any suffix. Absolute paths, parent traversal, and symlinks that escape the root are rejected. Cycles, missing includes, and parser limits can leave partial findings. Later assignments take precedence within the selected sections.

The resulting CBOM records configured bounds, cipher suites and groups with their source positions. See [TLS configuration evidence](cbom-format.md#tls-configuration-evidence).

## Containers

| Field | Type and default |
| --- | --- |
| `config` | Optional list of engine entries. Omit it or use `[]` for no entries. Use one distinct daemon per invocation. [Container images](scanning-sources.md#container-images). |
| `config[].host` | Required socket or endpoint string. Use the same endpoint for the process environment variable `DOCKER_HOST`. On Unix, an absolute socket path gets a `unix://` prefix. |
| `config[].type` | Optional string. Accepted values are `docker`, `podman`, or an empty string. Both use a Docker-compatible API. |
| `config[].name` | Optional string used to identify the engine in logs and evidence. |
| `config[].images` | List of image references. An empty or omitted list uses the engine's image listing. |

## Ports

| Field | Type and default |
| --- | --- |
| `binary` | Optional Nmap executable name or path. Omit it for native scanning in a build with bundled OpenSSL, or for Nmap on `PATH` in other builds. |
| `ports` | Port expression string, default `"1-65535"`. Syntax depends on the backend. |
| `ipv4`, `ipv6` | Enable the corresponding address family. For loopback, set at least one family to `true`. The generated configuration enables both. In current source builds with a nonempty `targets` list, both flags default to `true`. |
| `targets` | Current source builds only. List of unicast IP addresses and CIDR prefixes. An omitted or empty list uses the enabled loopback addresses. |

See [TCP endpoints](scanning-sources.md#tcp-endpoints) for backend selection, compatibility, and target examples.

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
  subject:
    type: application
    name: example-service
    version: "2.4.0"
```

Manual and timer scans use the subject from their configuration. A discovery job that supplies scan settings replaces the startup scan settings for one run. Include `cbom.subject` in the job settings to declare a subject for that run. Omit it from the job settings to produce a CBOM without a subject. The next discovery job uses the configured default unless it supplies its own settings.

For metadata and other version-specific output fields, see [CBOM output format](cbom-format.md).
