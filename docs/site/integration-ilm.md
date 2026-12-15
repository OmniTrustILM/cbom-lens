---
sidebar_position: 6
---

# ILM and CBOM Repository integration

## Publish to CBOM Repository

In manual or timer mode, add `repository` under `service` in your scan configuration. Point `base_url` to the repository's base URL. Lens appends `/api/v1/bom` and sets the CycloneDX media type and version from the CBOM.

```yaml
service:
  mode: manual
  repository:
    base_url: "https://cbom-repository.example.net"
```

To save a local copy as well, add `dir` under `service` and point it to an existing directory. Lens attempts both destinations for each completed scan. Inspect stderr for `BOM uploaded successfully.` or an HTTP error. In manual mode, an upload error results in a nonzero exit even when the file was saved.

The Lens configuration accepts a repository base URL. Use an endpoint that accepts requests from the Lens deployment and restrict access to trusted clients.

## Run a discovery from ILM Core

Discovery Provider v2 requires ILM Core 2.21.0 or later. Set `service.core.base_url` to the Core API base URL, including its API prefix. Configure `service.repository.base_url` and advertise the URL Core should use in `service.server.base_url`. Lens must reach Core and the repository, and Core must reach Lens. Use base URLs without embedded credentials or query parameters.

Lens listens for HTTP on `server.addr`. For an HTTPS advertised URL, terminate TLS at a reverse proxy and preserve the advertised path prefix when forwarding. For example, with `https://cbom-lens.example.net/lens`, upstream requests must retain `/lens`.

Set `CBOM_LENS_DISCOVERY_CHECKPOINT_KEY` to a base64-encoded random key of at least 32 bytes. You can generate one with `openssl rand -base64 32`. Supply the same key and scan defaults to every replica, and keep the key stable while there are active or stopped runs. Core holds the checkpoints. Discovery mode requires no SQLite database or sticky routing.

```yaml
version: 0
service:
  mode: discovery
  repository:
    base_url: "https://cbom-repository.example.net"
  server:
    addr: ":8080"
    base_url: "https://cbom-lens.example.net/lens"
  core:
    base_url: "https://core.example.net/api"
filesystem:
  enabled: true
  paths:
    - /opt/my-app/tls
cbom:
  version: "1.7"
```

1. Start Lens with `cbom-lens run --config cbom-lens.yaml`. Lens registers its v2 connector with Core on startup.
2. Approve the v2 connector in ILM and select the existing **Certificates** resource when configuring a discovery. You can start the run immediately or use a Core schedule. This selection runs the configured Lens scan and produces an empty discovery item list.
3. After the upload, copy the **CBOM Repository revision** URL from the run's metadata and open it. ILM 2.21 displays the URL as text with a copy control. It contains the CBOM serial number and exact version and still retrieves that revision after later runs publish.

The platform CBOM inventory sees the document after its next repository synchronization. [CBOM Repository and the platform inventory](https://docs.otilm.com/docs/certificate-key/concept-design/core-components/cbom).

Lens registers with authentication type `none`. Restrict access to trusted clients. When `service.dir` is set, Lens also attempts to write the committed revision into that existing directory using a filename based on the serial and version. Local copy failures appear in the Lens log, while the link reflects repository success.

### Configure one job

A job can use the Lens startup scan settings or supply YAML in the connector's **CBOM-Lens scan configuration** attribute. When present, job settings replace the startup scan settings for that job. Include `version: 0`, the sources you want to scan, and the CBOM settings you need. Keep destinations, server, and Core settings in the startup configuration. Lens supports CycloneDX `1.6` and `1.7` and defaults to `1.7`.

### Full and incremental runs

Full scans use the existing Lens sources. Lens offers an incremental window when the startup configuration uses only `external_observations` and its files declare complete coverage and contain timestamped observations. The same requirements apply to job-level source overrides. For lookbacks and scheduled runs since the last successful execution, Core supplies the lower bound. Lens selects records whose timestamps fall after that bound and through the time fixed in the run checkpoint. For records with an observation interval, Lens uses its end timestamp. Selected assets retain their dependencies.

Use immutable observation snapshots during an active run. Provide complete coverage of the selected window and account for delayed records when choosing the schedule. A declared availability interval must encompass the window. An incremental run that finds no changes completes without uploading a CBOM. Missing or incomplete coverage fails the incremental run so it does not advance the schedule. A full scan can publish partial coverage with a warning or publish an empty standalone CBOM.

### Replicas and upgrade

Each discovery work slice allows up to 18 seconds. The repository lookup, source checks, and scan must finish within the first 8 seconds, leaving up to 10 seconds for upload and verification. Use a smaller input or a standalone manual or timer scan if discovery exceeds the scan budget. Core fences future work when a run is stopped or canceled. A repository upload already in flight may still commit, and a committed revision stays available.

For failover, give replicas the same Lens version, repository URL, key, configuration, and equivalent inputs. Lens checks the content of external observation files. Host-local inputs such as a registry, local container daemon, and locally scoped network scans bind to the scanner host. For filesystem scans, an explicit `cbom.source_id` can identify the same immutable snapshot mounted at the same paths on each replica. Replicas scanning remote targets with a common network ID must reach the same target network. Keep other local inputs unchanged for a run. A replica can recover an already committed revision from the repository even if the original source is unavailable.

Before upgrading, let active v1 runs finish or cancel them on the v1 connector. Leave the v1 service available until its runs have drained. A v1 run cannot resume on v2. After starting and approving the v2 connector, point new discoveries and schedules at it. Existing `state_file` settings remain valid configuration and have no effect in v2. The lightweight sensor remains available for offline standalone scans.

## ILM extension

Add `ilm` to `cbom.extensions` in the configuration used for the scan to include platform-specific properties such as `ilm:component:certificate:base64_content`.

```yaml
cbom:
  version: "1.7"
  extensions:
    - ilm
```

See the [extension property definitions](https://github.com/OmniTrustILM/cbom-lens/blob/main/internal/cdxprops/ilm/ilm.go) and [integration troubleshooting](troubleshooting.md#repository-and-discovery).
