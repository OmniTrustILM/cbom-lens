# Generate CBOMs from F5 BIG-IP configuration

Build the collector workflow and the matching Lens CLI from the same checkout on a Linux or macOS runner. Use a runner with access to the approved BIG-IP management endpoint. The workflow collects a validated local observation file and starts Lens in manual mode using `run --config -`. Lens receives the observation file and CycloneDX version.

```sh
mkdir -p build
go build -o build/cbom-lens-f5 ./integrations/f5-bigip
go build -o build/cbom-lens ./cmd/cbom-lens
```

## Authorize reads

Give the collector a dedicated account with read access to the approved partitions and iControl REST objects. Use a partition-scoped read-only role such as Guest where it supports the required reads. The collector uses HTTPS Basic authentication and reads virtual servers, profile bindings, client and server TLS profiles, and certificate identity records with GET requests. Configure the runner to inject `CBOM_F5_MANAGEMENT_URL`, `CBOM_F5_USERNAME`, and `CBOM_F5_PASSWORD` into the collector's environment. Supply a management HTTPS origin and use its certificate hostname. The collector verifies the server certificate using system trust or the PEM trust anchors supplied by `--ca-file`. [BIG-IP user roles](https://techdocs.f5.com/en-us/bigip-15-0-0/big-ip-systems-user-account-administration/user-roles.html) · [iControl REST API guide](https://cdn.f5.com/websites/devcentral.f5.com/downloads/icontrol-rest-api-user-guide-16-1-0.pdf).

Pass each approved virtual server's exact full path with `--virtual`. Its partition is eligible for referenced reads. Pass `--partition NAME` for each further approved partition containing referenced objects, including `--partition Common` if needed. A reference outside the approved scope remains unresolved. Use a stable, publishable `--alias` for the appliance and pass a publishable source label with `--revision` when the trigger has a verified revision. Revision labels form part of the evidence used to identify an unchanged snapshot.

## Invoke from deployment and scheduling

Install the tools and make both triggers call the same workflow with the same scope, alias, local state directory, and CycloneDX version. For example, install this executable wrapper as `/usr/local/bin/collect-edge-cbom`.

```sh
#!/bin/sh
set -eu
exec /usr/local/bin/cbom-lens-f5 \
  --trigger "$1" \
  --alias edge-a \
  --state-dir /var/lib/cbom/f5 \
  --virtual /TenantA/web \
  --partition Common \
  --ca-file /etc/cbom/management-ca.pem \
  --cbom-lens /usr/local/bin/cbom-lens
```

- Call `/usr/local/bin/collect-edge-cbom deployment` after a successful deployment.
- Call `/usr/local/bin/collect-edge-cbom scheduled` from the existing scheduler.

Use the same runner account and private state directory for both triggers. The account needs write permission there. The state filesystem must support advisory file locking and atomic renames. The workflow creates the directory with private permissions when needed. CycloneDX 1.7 is the default. Set `--version 1.6` to select CycloneDX 1.6.

| Standard output | Result |
| --- | --- |
| `updated` | Collection and offline validation succeeded. The workflow atomically replaced `<state-dir>/<alias>.cbom.json`. |
| `unchanged` | The last successful CBOM already contains the same evidence in the requested version. |
| `coalesced` | Another invocation holds this appliance's lock and is handling collection. A later scheduled run picks up changes made after that collection began. |

A failed collection or scan exits nonzero and preserves the last successful CBOM. The management client allows up to three attempts for a retryable request, eight seconds per request, and two minutes for the collection. Lens receives up to one minute. Management credentials, endpoints, and raw management responses stay on the collector side. The Lens child receives `PATH` and any `HOME` or `XDG_CONFIG_HOME` settings required for CLI startup. The explicit local scan configuration comes from stdin. The workflow reports scan failures without printing child output.

When an existing pipeline delivers CBOMs remotely, capture the completed local file after an `updated` result and deliver that file in the pipeline's delivery step. Keep the captured artifact for delivery retries. A retry of collection can return `unchanged` after successful local generation.

## Interpret collected evidence

The collector reads individual objects and binding pages. Run the deployment trigger after configuration writes finish. A supplied revision labels the collection and provides no transactional guarantee across separate management reads. Expanded REST fields provide reported configuration values, with the original profile declarations remaining unknown. The collector verifies TCP, HTTP, UDP, Fast L4, Fast HTTP, HTTP/2, and OneConnect bindings by reading the bound object in the corresponding iControl REST family. Unresolved references and unknown profile modes remain in the evidence. Certificate records identify configured certificate references. The workflow reports static configuration. Runtime handshakes and negotiated settings are outside this evidence. [Offline appliance TLS evidence](../../docs/site/appliance-tls.md) · [Shared observation contract](../../docs/observation-import.md).

## Run the offline Lens integration test

From the repository root, build Lens as shown above and pass its absolute path to the test.

```sh
CBOM_F5_TEST_LENS="$PWD/build/cbom-lens" go test -count=1 -run '^TestWorkflowWithOfflineLens$' ./integrations/f5-bigip
```

The test uses a mock HTTPS management endpoint and a reachable loopback canary. The Lens child runs inside a network-denied macOS sandbox or an isolated Linux network namespace. Install Python's `jsonschema` package for independent validation against the vendored CycloneDX schemas. On Linux, run as a non-root user with passwordless `sudo` and util-linux `unshare` and `setpriv`.
