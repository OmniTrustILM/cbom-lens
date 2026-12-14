# Passive TLS observations

Run `observe-tls` to inventory TLS metadata from an authorized passive sensor. The sensor receives a copy of traffic outside the application path and owns any capture privileges. Run CBOM-Lens as an unprivileged user with a dedicated local pipe from the sensor. An adapter on the capture side of the pipe must select the approved listener and connection side, extract the allowlisted handshake fields, and report sensor health. Use a supervisor to restart the pipe and observer after either process exits.

```sh
authorized-sensor-adapter | cbom-lens observe-tls --input - \
  --source edge-sensor --scope approved-edge-443 \
  --listener tcp://192.0.2.10:443 --side client-facing \
  --output-dir ./cbom-windows
```

Create the output directory before running the command. Use `--side backend` for traffic toward a backend. The listener, source alias, scope alias, and side are required. The selected listener must match each handshake message. Use a separate pipe and observer for each scope and side.

The command reads exclusively from its local input pipe. It rejects scan configuration flags and `CBOMLENSCONFIG`. It opens no network sockets and launches no discovery subprocesses. Existing scan modes and their configuration stay available through their usual commands.

## Sensor handoff

Write UTF-8 JSON Lines with one newline-terminated object per message and at most 4,096 bytes per line before the newline. Use a single authorized writer and synchronize the sensor and observer clocks. Send only these two message kinds.

```json
{"kind":"handshake","listener":"tcp://192.0.2.10:443","id":"delivery-1","observedAt":"2026-12-14T12:00:20Z","outcome":"unknown","tlsVersion":"1.3","cipher":"TLS_AES_128_GCM_SHA256","group":"x25519"}
{"kind":"coverage","windowStart":"2026-12-14T12:00:00Z","observations":1,"discarded":0,"gaps":[],"interrupted":false,"restarted":false,"overloaded":false}
```

- A handshake message requires the approved listener and RFC 3339 observation time. The observer accepts handshake timestamps up to one second ahead of its clock. Use the same opaque delivery ID on an exact replay and a fresh ID for a different delivery, including across sensor restarts. IDs use up to 128 ASCII letters, digits, dots, underscores or hyphens and start with a letter or digit. The observer publishes no delivery IDs. An omitted ID makes the resulting count uncertain.
- Send only the outcome, TLS version, cipher and named group that the sensor can observe. The outcome can be `success` for an established fresh handshake, `resumed`, `failed`, or `unknown`. An observed ServerHello typically shows a selection with unknown completion. Keep unavailable fields empty or omit them. The protocol asset records negotiated use only for established fresh handshakes. The evidence property preserves the other observed outcomes and selections.
- A coverage message names a UTC-aligned window start. Send it after the window ends on the observer's clock and within the shorter of five seconds and one window. The default window is one minute. Set the same `--window` duration on the observer and adapter when changing it. The observer retains evidence and the last timely coverage report.
- Set `observations` to the number of handshake messages emitted for the window by event time, including replay deliveries. A mismatch makes coverage partial. Set `discarded` to the number of known sensor-side losses, and supply `gaps` as at most eight chronological, nonoverlapping objects with RFC 3339 `start` and `end` within the window. An observed idle interval has zero observations, zero losses, and an empty gaps array. The CBOM coverage for a complete window records the number of inspected deliveries, including replays, and reports zero for an idle window. Supply the corresponding flags for interruptions, restarts or overload. Silence, unknown counters or absent health reports leave visibility partial.
- Keep raw frames, client addresses and ports, certificate details, session secrets, key shares, application payloads and identifying request data on the capture side of the boundary. The observer rejects additional fields and malformed records. It uses no payload decryption, packet retention, or TLS interception. Use approved public aliases and a listener address suitable for inventory. Diagnostics report fixed error messages.

The observer holds up to 128 pending input messages and four pending export windows. Per window, it retains up to 256 observation groups and 4,096 replay IDs. Input overload and malformed messages count as receipt-time loss. A disagreement with the sensor's delivery count also makes the affected event-time window partial. Missing records can leave the exact totals uncertain. The first interval can be partial while the observer starts. When the feed closes, the observer marks the current interval partial. If it already accepted timestamps in the next interval, that interval can contain observations with unknown coverage. An unexpected EOF exits with an interruption error after attempting to publish these windows.

Every snapshot records the configured source, scope, TCP listener address and port, and side under `attribution` in the `cbom-lens:observation:window:v1` metadata property, including empty windows. Each published file is a standalone CycloneDX 1.7 JSON document by default. Use `--output-version 1.6` for CycloneDX 1.6. Publication uses a separate worker and local atomic rename. Failure retains the same snapshot bytes for retry while capacity remains. A long export outage may drop later windows, and the process reports window loss. The sensor adapter should use a bounded, best-effort handoff so observer backpressure can never block its capture loop or the application. Process restarts begin a new run without recovering unpublished in-memory state.

## Synthetic smoke run

Use an empty local output directory and a synthetic producer. The listener below is a documentation address. The producer emits one handshake and closes the pipe, which exercises the partial final window.

```sh
mkdir ./synthetic-cbom-windows
python3 -c 'import datetime,json; print(json.dumps({"kind":"handshake","id":"fixture","listener":"tcp://192.0.2.10:443","observedAt":datetime.datetime.now(datetime.timezone.utc).isoformat(),"outcome":"unknown","tlsVersion":"1.3","cipher":"TLS_AES_128_GCM_SHA256"}))' |
  cbom-lens observe-tls --input - --source synthetic --scope isolated-fixture \
    --listener tcp://192.0.2.10:443 --side client-facing \
    --output-dir ./synthetic-cbom-windows --output-version 1.7
```

Check the output for a TLS observation and partial coverage. The command should report an interrupted feed. Repeat with `--output-version 1.6` and a separate output directory to inspect the other document version.
