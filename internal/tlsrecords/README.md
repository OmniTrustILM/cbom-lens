# Offline TLS connection records

Use `tls_records.path` with a local Zeek JSON `ssl.log`, uncompressed pcap or pcapng, or the CBOM Lens JSON Lines format below. The [offline scan configuration](../../docs/site/scanning-sources.md#offline-tls-connection-records) shows the direct-input settings. For native inputs, set `listener` to a responder address and port and supply the observed `side`. Input format is normally detected. Optional `format` values are `zeek`, `capture`, and `jsonl`.

## Zeek JSON

Lens accepts JSON `ssl.log` rows and selects the responder by `id.resp_h` and `id.resp_p`. It reads `ts` as epoch seconds or RFC 3339, maps the reported TLS version, cipher and `curve` when recognized, and reports a fresh or resumed outcome only when `established` is true and `resumed` is explicit. Other rows can preserve partial TLS evidence with an unknown outcome. [Zeek SSL log fields and examples](https://docs.zeek.org/en/current/reference/logs/ssl.html).

Lens uses `uid` for deduplication within the selected source and scope without publishing it. The first server and client chain handles may be read from `cert_chain_fuids` and `client_cert_chain_fuids`, or derived from the reported `cert_chain_fps` and `client_cert_chain_fps`. Both forms are exported only as scoped opaque references. Client addresses and ports, names, subjects, raw fingerprints, and certificate contents stay out of the CBOM. [Current Zeek certificate chain fields](https://docs.zeek.org/en/current/scripts/base/protocols/ssl/main.zeek.html#type-SSL::Info).

## Packet captures

Lens decodes saved pcap and pcapng files locally. Supported inputs include Ethernet and VLAN, Linux cooked, raw IP, and loopback frames carrying TLS over TCP on IPv4 or IPv6. It inspects the plaintext ServerHello and can reconstruct bounded TCP fragments of that handshake. It records the selected TLS version, cipher suite, and an observed TLS 1.3 selected group when available. It leaves outcome and resumption unknown and does not infer a certificate. Raw packet payloads and peer endpoints stay out of the CBOM.

The capture limits are 64 MiB, 250,000 packets, 4,096 active streams, 32,768 tracked TCP stream identities, 64 KiB of buffered prefix per stream, 16 MiB of total buffered prefixes, and 256 KiB per capture block or packet. Finished streams release their buffers and retain their identities to suppress retransmissions. Pcapng supports up to 128 sections and 256 interfaces in each section. Lens accepts frames with up to four VLAN tags and skips deeper stacks with an `input-limit` diagnostic. Flow drops and read limits produce fixed diagnostic codes, with packet ordinals when available. Recovered observations remain available and exact connection counts stay unknown.

## CBOM Lens JSON Lines

The importer accepts sanitized UTF-8 JSON Lines exports containing either or both record shapes. Each object uses `"version": 1`. Blank lines are allowed.

The examples below span several lines for readability. In the import file, each JSON object must occupy one physical line.

### Paired records

Use `kind: "paired"` when an export carries fields from both sides in one row. Supply at least one of `clientFacing` and `backend`. Each object describes its own connection and can use a different listener, timestamp, outcome, suite, group and certificate handles.

Use the [ready-to-import paired JSONL file](testdata/paired.jsonl) to try this format.

```json
{
  "version": 1,
  "kind": "paired",
  "source": "edge",
  "scope": "capture-01",
  "clientFacing": {
    "listener": "tcp://192.0.2.10:24443",
    "id": "front-1",
    "observedAt": "2026-01-15T12:00:00.100Z",
    "outcome": "success",
    "tlsVersion": "1.3",
    "cipher": "TLS_AES_128_GCM_SHA256",
    "group": "X25519MLKEM768",
    "serverCertificate": "alias-edge-server",
    "clientCertificate": "alias-edge-client"
  },
  "backend": {
    "listener": "tcp://192.0.2.20:25443",
    "id": "back-1",
    "observedAt": "2026-01-15T12:00:00.200Z",
    "outcome": "success",
    "tlsVersion": "1.3",
    "cipher": "TLS_AES_256_GCM_SHA384",
    "group": "x25519",
    "serverCertificate": "alias-back-server"
  }
}
```

An omitted side yields a missing-side diagnostic. When one side has invalid fields, a usable side from the same row can still be imported.

### Scoped connection and request records

Use `kind: "connection"` with a `side` of `client-facing` or `backend` for a single observation. A `kind: "request"` row points to one connection by its source, scope, side, listener and ID. Place the listener and ID in the `connection` object for both kinds. Rows can appear in either order. Include one request row per side when the producer can independently identify both connections.

Use the [ready-to-import joined JSONL file](testdata/joined.jsonl) to try this format.

**Connection record**

```json
{
  "version": 1,
  "kind": "connection",
  "source": "edge",
  "scope": "capture-01",
  "side": "backend",
  "connection": {
    "listener": "tcp://192.0.2.20:25443",
    "id": "back-1",
    "observedAt": "2026-01-15T12:00:00.200Z",
    "outcome": "resumed",
    "tlsVersion": "1.3",
    "cipher": "TLS_AES_256_GCM_SHA384"
  }
}
```

**Request record**

```json
{
  "version": 1,
  "kind": "request",
  "source": "edge",
  "scope": "capture-01",
  "side": "backend",
  "connection": {
    "listener": "tcp://192.0.2.20:25443",
    "id": "back-1"
  }
}
```

Include the request object twice to represent two requests through the same connection. The import counts one connection observation and two matched request rows. Requests contribute only association counts. Assign a new scope when an identifier namespace can restart or a connection ID can be reused.

### Fields and evidence

- `source` and `scope` are required publication-safe aliases. These aliases, connection IDs and certificate handles use 1–128 ASCII letters, digits, dots, underscores or hyphens, beginning with a letter or digit.
- `listener` is required and uses `tcp://<IP>:<port>` with a nonzero port. Enclose IPv6 addresses in brackets. Supply the published listener address for the given side. The input excludes client addresses and credentials.
- `id` is required for joining and deduplication. A connection observation without an ID remains visible but contributes an uncertain count.
- `observedAt` accepts RFC 3339 and is normalized to UTC. The optional `tlsVersion` accepts TLS versions `1.0` through `1.3`. Use a recognized TLS cipher suite name and a recognized named group in `cipher` and `group`. Supply the group explicitly from the observation.
- `outcome` accepts `success` for a fresh handshake, `resumed`, `failed` or `unknown`. An omitted outcome is unknown. Use `success` only when the export establishes a fresh successful handshake.
- `serverCertificate` and `clientCertificate` are optional opaque, publication-safe handles for the corresponding certificate roles on that side. Supply aliases dedicated to certificate references. Keep certificate subjects and other identifying details out of the aliases. The importer carries these handles as reported evidence and has no certificate bytes with which to verify a fingerprint or resolve a certificate asset.

Each accepted claim uses the existing observation model for source, scope, listener, side and time. The backend appears as `server-facing` in the observation context. CycloneDX 1.6 and 1.7 keep the outcome, reported negotiation and role-specific certificate handles on the corresponding protocol component as structured evidence. A successful fresh handshake can also populate the native TLS version and suite fields. Group evidence is recorded in the structured property in both versions, including when a suite is missing. Certificate handles stay with the side that reported them. Repeating a scoped connection observation with the same evidence produces one component. Different evidence under the same scoped ID remains visible and makes that ID ambiguous for joining.

For CBOM Lens JSONL and Zeek logs, the importer processes up to 8 MiB of input, 32 KiB per line excluding the line feed, and 10,000 physical lines. It stops at a limit or read error and keeps valid preceding observations. Unknown fields are discarded, including headers, payloads, client identities, request URLs and credentials. Use only publication-safe values in Lens JSONL recognized fields. The report uses fixed issue codes and line numbers. Missing, malformed, unkeyed, ambiguous or unmatched evidence makes the exact connection count unknown. A known count is limited to distinct connection sides represented in the selected export.
