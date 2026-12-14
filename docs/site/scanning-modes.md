---
sidebar_position: 5
---

# Scanning modes

Start Lens with `cbom-lens run --config scan.yaml` in each mode. Choose `service.mode` to control when it starts a scan. Configure the [sources and supported content detectors](scanning-sources.md#configure-a-scan) and [output destinations](configuration.md#output-destinations) separately. Discovery has additional requirements for connecting to ILM Core.

| Set `service.mode` to | When a scan starts |
| --- | --- |
| `manual` | Once per invocation. |
| `timer` | At each configured schedule trigger. |
| `discovery` | When ILM Core submits a discovery job. |

## Manual mode

Use manual mode for a one-shot scan, CI job, or an external scheduler. For example, scan a container image in CI before deployment, or generate CBOMs before and after a change to compare the observed assets. Start with the [quickstart](quickstart.md) or select a [source example](scanning-sources.md#configure-a-scan). After a successful scan, Lens writes or uploads the CBOM according to the configured destination and exits. An upload error is returned in manual mode.

## Timer mode

Set `service.mode: timer` and choose either `schedule.cron` or `schedule.duration` under `service`. The following `service` section triggers a scan at the beginning of each hour.

```yaml
service:
  mode: timer
  schedule:
    cron: "0 * * * *"
```

A timer process stays running. It waits for the first scheduled trigger before scanning. A duration is an interval between triggers and is independent of scan runtime. Set an interval that accommodates the typical runtime of the scan.

### Cron expressions

The order of the five fields is fixed.

| Field | Values |
| --- | --- |
| Minute | `0`–`59` |
| Hour | `0`–`23` |
| Day of month | `1`–`31` |
| Month | `1`–`12` or `JAN`–`DEC` |
| Day of week | `0`–`6` or `SUN`–`SAT` |

Use `*` for any value, commas for lists, hyphens for inclusive ranges, and `/` for steps. For example, `*/15` in the minute field selects every fifteen minutes. You can also use `?` in either day field.

The calendar macros are `@yearly` (or `@annually`), `@monthly`, `@weekly`, `@daily` (or `@midnight`), and `@hourly`. For a fixed interval you can also use `@every 15m`, where the value uses [Go duration syntax](https://pkg.go.dev/time#ParseDuration).

### ISO 8601 duration

Use positive durations with whole-number days, hours, minutes, and seconds. Use `P` to introduce the period and `T` before time components. A day is 24 hours. Examples include `PT15M`, `P1D`, and `P1DT2H3M4S`.

```yaml
service:
  mode: timer
  schedule:
    duration: "PT15M"
```

## Discovery mode

Use discovery mode for scans initiated by the platform. Lens stays running, registers its connector, and waits for ILM Core to submit a job. Follow the [integration guide](integration-ilm.md#run-a-discovery-from-ilm-core) to configure the required services, approve the connector, and find the completed result.
