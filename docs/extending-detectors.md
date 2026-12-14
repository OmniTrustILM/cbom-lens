# Extending Detectors

CBOM Lens uses content detectors to inspect eligible entries from filesystem, container image and Windows Registry sources. Sources supply the input and its provenance. Users select the supported detectors in the scan YAML. [Operator workflow and selection rules](site/scanning-sources.md#configure-a-scan).

For an architectural overview, see [Architecture](architecture.md). For general development workflow, see the [Development guide](development.md).

---

## 1. Detector interface

The [`service.Detector` interface](../internal/service/scan.go) accepts an entry's bytes and logical location.

```go
type Detector interface {
    Detect(ctx context.Context, b []byte, path string) ([]model.Detection, error)
}
```

Treat `b` as immutable and honor cancellation. Detectors can run concurrently. Use `path` as a logical label, for example in allowlist or ignore rules.

A [`model.Detection`](../internal/model/detection.go) can carry `Location`, CycloneDX `Components`, `Dependencies`, and `Observations` that describe the source and evidence. Built-in detectors dispatched under a source policy also expose `Name() model.DetectorName`. [Policy dispatch](../internal/service/detector_execution.go).

---

## 2. Existing detectors

The [`contentDetectors` function](../cmd/cbom-lens/lens_detectors.go) in the scan process constructs the adapters that requested sources need. Each source applies its own effective detector selection.

- `x509` adapts [`x509.Scanner`](../internal/scanner/x509/x509.go) and converts certificate hits to detections.
- `pem` and `leaks` use the generic adapter and convert parsed results with [`internal/cdxprops`](../internal/cdxprops/).

JVM policy and filesystem OpenSSL configuration analysis run as entry analyses. Live TCP discovery, saved TLS connection records and appliance configuration exports use their source's probes or reader. [Detector and source flow](architecture.md#4-detector-interface).

---

## 3. Creating a new detector

### 3.1 Implement the interface

Put a byte parser under [`internal/scanner`](../internal/scanner/) and return typed findings. Use the existing [generic adapter and converter](../cmd/cbom-lens/lens.go) when one scanner result maps to one detection. Follow the X.509 adapter when a scanner result contains multiple separate hits.

### 3.2 Register the detector

Give the adapter a stable `model.DetectorName`. Wire it through [`contentDetectors`](../cmd/cbom-lens/lens_detectors.go) and update [detector selection and validation](../internal/model/detector_config.go) for the applicable sources. Check how the new detector affects dispatch order, explicit selections, and the behavior of configurations with no detector list.

### 3.3 Add tests

- Test the parser with representative inputs and verify the resulting components and evidence.
- Test source eligibility and the user-facing configuration path, including applicable inheritance and default behavior.

---

## 4. Best practices

- Reuse shared parsers and parsed structures where possible.
- Prefer explicit detection rules over broad heuristics.
- Return an empty result for irrelevant entries and an error for analysis failures.
- Use the existing execution logging and omit sensitive values.

---

## 5. Extending CBOM modeling

Convert findings in [`internal/cdxprops`](../internal/cdxprops/) and use [`internal/bom`](../internal/bom/) to build and validate reports. Preserve source evidence and check the emitted result in both supported CycloneDX versions, 1.6 and 1.7. [CBOM output format](site/cbom-format.md).

---

## 6. Next steps

- See the [CUE schema](../internal/model/config.cue) and [configuration reference](site/configuration.md) when adding or modifying configuration fields.
- Update the [supported detector list](site/scanning-sources.md#content-detectors) when capabilities change.
