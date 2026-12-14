---
sidebar_position: 9
---

# Offline appliance TLS configuration

Appliance TLS scans inventory configured listener bindings, shared TLS profiles and overrides, and certificate references from saved configuration exports. Current source builds support one export format, F5 BIG-IP LTM iControl REST snapshots packaged as `f5-bigip-icontrol-rest-v1`. Each additional appliance format needs its own reader. The scan reads one local JSON file without contacting the appliance. [Scan workflow](scanning-sources.md#configure-a-scan) · [Configuration reference](configuration.md#appliance-tls-exports) · [Building from source](https://github.com/OmniTrustILM/cbom-lens/blob/main/docs/development.md#3-building).

For automated collection from an approved BIG-IP management endpoint, use the [read-only F5 workflow](https://github.com/OmniTrustILM/cbom-lens/tree/main/integrations/f5-bigip) from an existing deployment pipeline or scheduler.

## Run the fixture scan

Download the [synthetic F5 snapshot](https://raw.githubusercontent.com/OmniTrustILM/cbom-lens/main/internal/scanner/appliancetls/testdata/f5-tls.json) as `f5-tls.json`. Save this configuration as `appliance-scan.yaml` in the same directory.

```yaml
service:
  mode: manual
appliance_tls:
  path: ./f5-tls.json
cbom:
  version: "1.7"
```

With a current source build of `cbom-lens` and `jq` on your path, run these commands from that directory. This example uses the standard YAML scan command and saves its stdout locally. If you have set `CBOMLENSCONFIG`, unset it so the CLI uses the file supplied by `--config`.

```sh
cbom-lens run --config ./appliance-scan.yaml > appliance.cbom.json
jq '.metadata.properties[] | select(.name == "cbom-lens:appliance-tls:export:v1") | .value | fromjson' appliance.cbom.json
```

Use `cbom.version: "1.6"` to emit the same evidence in CycloneDX 1.6. Both versions report the fixture's source as `synthetic-edge` and its revision as `demo-r17`. The fixture uses a verified projection of locally declared profile fields.

| Listener | Expected configuration evidence |
| --- | --- |
| `/TenantA/web-one`, `/TenantA/web-two` | `termination`. Both bind the same client-facing `/TenantA/shared` profile, which references `/TenantA/web.crt`. Both select backend pool `/TenantA/app`. |
| `/TenantA/web-pinned` | `re-encryption`. Its client-facing `/TenantA/local` profile inherits from `/TenantA/shared` and overrides the cipher expression. Its server-facing `/TenantA/shared` profile is a separate object that references `/TenantA/backend.crt`. |
| `/TenantB/web-one` | `termination` with its own client-facing `/TenantB/shared` profile. The certificate path is missing from the certificate collection and appears as an issue. |
| `/TenantA/relay` | `passthrough` with a known non-TLS TCP profile and no TLS bindings. |
| `/TenantA/unproven-relay`, `/TenantA/layer-four` | `unknown`. The first has an unexpanded profile list and the second has an empty profile list without a passthrough declaration. |
| `/TenantB/missing`, `/TenantA/ambiguous`, `/TenantA/cyclic` | `unknown`. Issues identify a missing profile, duplicate definitions, and cyclic inheritance, respectively. |

## Package an approved snapshot

Create an envelope around the selected iControl REST objects from one snapshot. Expand subcollections before creating the file. The envelope belongs to CBOM Lens and its collections use selected F5 fields.

| Envelope field | Content |
| --- | --- |
| `format` | Required value `f5-bigip-icontrol-rest-v1`. |
| `source`, `revision` | Optional publishable source and snapshot labels. Use an appliance alias and the export's revision when available. Put separately captured snapshots in separate envelopes. Use up to 128 ASCII letters, digits, dots, underscores or hyphens, beginning with a letter or digit. |
| `declaredProfileFields` | Optional boolean. Use `true` only when the exported profile fields were separately verified as locally declared. Omit it or use `false` for raw REST responses. |
| `virtuals.items` | Required array of virtual servers from `ltm/virtual`. Each uses `fullPath`, optional `pool`, and the complete inline `profilesReference.items` array. The binding records use `fullPath` and their reported `context`. |
| `clientSSLProfiles.items`, `serverSSLProfiles.items` | Arrays of records from `ltm/profile/client-ssl` and `ltm/profile/server-ssl`. Include the referenced profiles, their explicit `defaultsFrom` links and their ancestors from the same snapshot. |
| `certificates.items` | Array of certificate records from `sys/file/ssl-cert`. Each entry needs only its `fullPath`. |
| `nonTLSProfiles` | Optional array of full paths explicitly verified as non-TLS in the snapshot. Include entries such as TCP profiles that occur in a complete listener binding list. |
| `passthrough` | Optional array of listener full paths for which the capture operator has independent configuration evidence of intended TLS passthrough. |

Each collection field holds an object with an `items` array. Use `[]` for a known empty binding list. An omitted or unexpanded binding list yields an issue and leaves the listener's mode unknown. [Virtual servers](https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_ltm_virtual.html) · [Virtual profile bindings](https://community.f5.com/t/icontrol-rest-cookbook-virtual-server-profile-ltm-virtual-profiles/68232) · [Client SSL profiles](https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_ltm_profile_client-ssl.html) · [Server SSL profiles](https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_ltm_profile_server-ssl.html) · [Certificate objects](https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_sys_file_ssl-cert.html).

Preserve exact, case-sensitive full paths such as `/TenantA/app/edge-tls` throughout. If exported collections use separate partition and name fields, qualify the names and references from their known F5 identity before packaging. Use up to 256 characters per full path. Each slash-separated segment uses ASCII letters, digits, dots, underscores or hyphens and begins with a letter, digit or underscore.

## Configured modes and limits

Profile context `clientside` maps to `client-facing`. Context `serverside` maps to `server-facing`, the backend connection. Exact cross-partition references can resolve within one snapshot. Multiple profiles on one side retain their own bindings, including SNI configurations.

Expanded iControl REST responses can include inherited settings on a child profile. For raw responses, Lens keeps reported settings and certificate references at their source positions, leaves the declaring profile unknown, and leaves omitted fields unresolved. A resolved `defaultsFrom` link still identifies the parent profile. Equal or different values alone leave declaration origin unknown. [Expanded REST example](https://community.f5.com/t/get-only-non-default-object-properties-via-icontrol-rest/61231) · [F5 inheritance and overrides](https://techdocs.f5.com/en-us/bigiq-7-1-0/managing-ltm-and-network-objects-using-big-iq/managing-local-traffic-profiles.html).

In a verified `declaredProfileFields: true` projection, include the supported fields known to be declared on each profile and use omission to represent inheritance. Lens follows the resolved parent chain and lets each local declaration override inherited `mode`, `ciphers`, `cipherGroup`, `proxySsl`, `proxySslPassthrough`, `sslForwardProxy` and `sslForwardProxyBypass` by field. An explicit empty certificate chain replaces an inherited chain.

For either input, Lens keeps cipher expressions as configured text. It uses `certKeyChain[].cert` when the chain list is present and `cert` otherwise. A certificate link requires a unique catalog entry at the configured full path.

| Mode | Required configuration evidence |
| --- | --- |
| `termination` | Resolved, enabled client-facing TLS profiles and no server-facing TLS profile. |
| `re-encryption` | Resolved, enabled TLS profiles on both sides. |
| `passthrough` | An explicit declaration and a complete binding list with no TLS binding or unresolved entry. |
| `unknown` | Insufficient or conflicting configuration evidence. Examples include an IP-forwarding flag alone, unresolved bindings, unsupported sides, disabled TLS profiles, and enabled proxy SSL or conditional bypass settings. |

To classify termination or re-encryption, each resolved TLS profile needs a known `mode` of `enabled` and all four supported proxy and bypass switches known to be `disabled`. A verified projection may inherit those values from profiles in the export. An unresolved or enabled switch leaves the mode `unknown`, with resolved profile bindings still present.

The file can contain up to 2 MiB of JSON and 64 nesting levels. The combined count of collection entries, listener profile bindings, key-chain entries, and passthrough and non-TLS declarations is limited to 4,096. A profile can have up to 16 key-chain entries, and an inheritance lookup can visit up to 32 profiles. A missing, conflicting, cyclic or over-limit ancestry leaves inherited settings and parent links unresolved while preserving fields reported on the profile itself. An unavailable export file, malformed JSON, duplicate JSON members, an unsupported format, or exceeded input limits stop the whole scan before CBOM output, including when other sources are enabled. Diagnostics omit file contents. Issues for individual records remain alongside valid bindings.

The scan preserves static pool names. Pool membership, policy or iRule execution, destination addresses, management links, credentials, private keys, and certificate contents are outside the evidence. Cipher expansion, appliance defaults outside the snapshot, setting interactions, and SNI selection remain unevaluated. Runtime traffic, handshakes, negotiated settings, and presented certificates remain unknown.

## Read the CBOM evidence

Decode the string value of `cbom-lens:appliance-tls:export:v1` in `metadata.properties`. The structure is the same in CycloneDX 1.6 and 1.7. The property groups evidence under `format`, optional `source` and `revision`, and the `configuration` role. It carries `declaredProfileFields: true` for a verified projection. It carries configuration references without creating certificate or protocol assets. [CBOM output format](cbom-format.md#appliance-tls-configuration-evidence).

1. Find the listener by `listeners[].ref` within the snapshot. Its `scope` is the F5 partition.
2. For each of its `bindings`, match `side` and `profile` to `profiles[].side` and `profiles[].ref`. Follow `parent` within the same side.
3. Match `profiles[].certificates[].ref` to `certificates[].ref`. When present, the `profile` on a setting or certificate link identifies where that value was declared. An omitted `profile` means the declaring profile is unknown.
4. Read `position` as a JSON Pointer into the export. An issue supplies a code, position and any safely identified owner, reference and side.

When comparing to independent observations, use the listener full path with the appliance source and partition to identify the configured target. If observations use endpoints, supply an independently authorized endpoint-to-listener mapping and align by scope and side. Retain the export revision and positions alongside the observed time. Comparing a configured certificate name with a certificate fingerprint requires independent evidence linking the two.
