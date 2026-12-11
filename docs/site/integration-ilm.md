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

For discovery mode, configure `repository`, `server`, and `core` under `service`. Lens must reach Core and the repository, and Core must reach the Lens server. Set `core.base_url` to the Core API base URL. Advertise the URL Core should use in `server.base_url`.

Lens serves HTTP on `server.addr`. For an HTTPS `server.base_url` like the one below, deploy a TLS-terminating reverse proxy. Configure it to forward HTTP to `server.addr` and preserve any path prefix in the advertised URL. For example, with `https://cbom-lens.example.net/lens`, upstream requests must retain `/lens` at the beginning of the path.

Create a writable directory on persistent storage for the SQLite state file. Keep that file across restarts so Core can query recorded discovery results. This example assumes that `/var/lib/cbom-lens` and the scan directory exist. Replace the example URLs and paths with your deployment values.

```yaml
version: 0
service:
  mode: discovery
  repository:
    base_url: "https://cbom-repository.example.net"
  server:
    addr: ":8080"
    base_url: "https://cbom-lens.example.net"
    state_file: /var/lib/cbom-lens/discovery.sqlite
  core:
    base_url: "https://core.example.net/api"
filesystem:
  enabled: true
  paths:
    - /opt/my-app/tls
cbom:
  version: "1.7"
```

1. Start Lens with `cbom-lens run --config cbom-lens.yaml`. Lens registers its discovery connector with Core on startup.
2. In ILM, find the connector registered for the Lens server URL and approve it. Select the approved connector when creating a discovery and start the job.
3. Wait for Core to poll the connector. Lens reports the job as `inProgress` during the scan and upload. After a successful upload, the completed job shows the repository URI and upload metadata. Open the repository URI to inspect the CBOM. If upload fails, Lens reports the failure reason.

The platform CBOM inventory shows the uploaded document after its next synchronization. [CBOM Repository and the platform inventory](https://docs.otilm.com/docs/certificate-key/concept-design/core-components/cbom).

Lens processes one discovery at a time. Restrict access to the discovery API to trusted clients. Lens registers the connector with authentication type `none`.

### Configure one job

A job can use the Lens startup scan settings or supply YAML in the connector's **CBOM-Lens scan configuration** attribute. When present, the job settings replace the startup scan settings for that job. Include `version: 0`, the sources you want to scan, and the CBOM settings you need. The job-level `service` section is optional and accepts logging fields. Keep destinations, server, and Core settings in the startup configuration.

In release 1.1.1, set `cbom.version` to `"1.6"` or `"1.7"` in every job-supplied configuration. That release forwards an omitted version as an empty string, which the scan rejects. Current source builds use `"1.7"` when a job omits the field. Set it explicitly when you need consistent output across builds.

## ILM extension

Add `ilm` to `cbom.extensions` in the configuration used for the scan to include platform-specific properties such as `ilm:component:certificate:base64_content`.

```yaml
cbom:
  version: "1.7"
  extensions:
    - ilm
```

See the [extension property definitions](https://github.com/OmniTrustILM/cbom-lens/blob/main/internal/cdxprops/ilm/ilm.go) and [integration troubleshooting](troubleshooting.md#repository-and-discovery).
