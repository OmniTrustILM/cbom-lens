---
sidebar_position: 8
---

# Troubleshooting

## Configuration errors

- Run `cbom-lens version` and confirm that the selected build supports the configured fields. Release 1.1.1 does not accept `ports.targets`.
- Check `CBOMLENSCONFIG` first when Lens appears to ignore `--config`. If both are unset, Lens checks the user configuration directory before the working directory.
- Use the integer `0` if you set `version` explicitly, a mapping for `service`, and a quoted string for `cbom.version`. Use `service.repository.base_url` for uploads and set one schedule in timer mode.
- For a path or URL built from an environment variable, check that the variable is set for the Lens process. To see which base directory applies to a relative path, refer to the [configuration reference](configuration.md#filesystem-paths).

## Logging

Lens writes structured logs to stderr. Keep that stream separate from the CBOM on stdout. In a POSIX shell you can capture both when stdout is the configured CBOM destination.

```sh
cbom-lens run --config cbom-lens.yaml > cbom.json 2> cbom-lens.log
```

Use `--verbose` or `service.verbose: true` for debug logging when needed. Debug logs can include the process environment and expanded configuration. Use a sanitized environment and configuration when collecting debug logs for sharing, and review and redact the output before handing it on.

## Missing evidence

- **Filesystem or Registry**. Check that the source is enabled and that the scan user can read the specified path. Windows Registry scanning requires Windows. Confirm the selected paths, Registry view, and filters. Check the [scan counters](cbom-format.md#scan-counters) for excluded entries and read failures.
- **Engine-backed images**. Check that Lens can reach the endpoint in `containers.config[].host`, access its socket, and read the image from that daemon.
- **Registry images**. Confirm that the tag or digest exists and that the platform selector matches one image. For authorization failures, check the scan process's credential configuration and helper availability. For TLS failures, check that the process trusts the certificates for the registry, token service, and blob redirects. See [registry images](scanning-sources.md#registry-images).
- **TCP endpoints**. For loopback, set `ports.ipv4: true`, `ports.ipv6: true`, or both. Confirm that the listener is available in an enabled family and falls within the configured address and port scope. For Nmap scans, confirm that the executable is installed and that any `ports.binary` setting resolves to it. Native scanning requires a bundled build and a working helper. See [TCP endpoint coverage and backend selection](scanning-sources.md#tcp-endpoints).

## No CBOM file or long-running scan

- If you expected a file, check [output destinations](configuration.md#output-destinations). Ensure that `service.dir` already exists, is writable, and resolves from the working directory.
- `command has no timeout` refers to the scan subprocess. Large directory trees, large image sets, and wide TCP scans can take time. Reduce the scan scope to check progress with a smaller run.
- In manual mode, if the scan subprocess fails and the supervisor remains active, check stderr for the scan failure before retrying. Timer and discovery processes stay active while waiting for triggers.

## Repository and discovery

- **Upload fails**. Check DNS, TLS, and connectivity from Lens to the base URL in `service.repository.base_url` and inspect the repository HTTP response. Confirm that the service accepts the selected CycloneDX version. Lens appends `/api/v1/bom` to the base URL.
- **Discovery server fails to start**. Check that `service.repository`, `service.server`, and `service.core` are all configured. Confirm that the SQLite state file's parent directory exists and is writable, and that Lens can bind the configured listen address.
- **Connector never becomes available**. Check that Lens can reach the Core API and that Core can reach the advertised Lens URL. Verify that the connector has been approved in ILM.
- **Result is missing**. In the discovery result, look for the repository URI or an upload failure reason. A completed upload may appear in the platform CBOM inventory after its next synchronization. If the job stays in progress, check the Lens logs for a scan failure and verify that Core can poll the Lens server.

Follow the [integration walkthrough](integration-ilm.md#run-a-discovery-from-ilm-core) to check startup, routing, and the upload flow.
