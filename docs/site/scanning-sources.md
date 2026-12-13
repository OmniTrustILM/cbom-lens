---
sidebar_position: 3
---

# Scanning sources

Add the following source sections at the top level of a [scan configuration](configuration.md). You can combine enabled sources in one scan. Each source is disabled until you set its `enabled` field to `true`. The [evidence walkthrough](cbom-format.md#trace-an-occurrence) shows how to follow a finding back to its source.

## Filesystem

Give the scan user read access to files and permission to traverse the directories. Specify roots that contain the certificates, keys, or other artifacts you want to inventory. CBOM Lens walks regular files recursively and skips symbolic links. The scan pipeline skips entries larger than 10 MiB.

```yaml
filesystem:
  enabled: true
  paths:
    - /opt/my-app/tls
    - ./fixtures
```

In a configuration loaded from a file, relative paths start beside that file. Omit `paths` to scan its directory or use `paths: []` to scan from the working directory. See [filesystem path resolution](configuration.md#filesystem-paths) for details.

Current source builds also inspect selected signature members of ZIP archives on the filesystem and in images. Eligible members have `.RSA`, `.DSA`, `.EC`, or `.PK7` extensions. Evidence for a member uses an `!/` separator between the archive and member paths.

## Container images

Start a Docker daemon or Docker-compatible Podman API service, and run Lens as a user that can access its socket or endpoint. Make the images available through that engine before scanning.

Each engine provides both its image listing and the files Lens scans. Give engines stable, distinct `name` values to make the sources easy to recognize in the output. Local sockets receive opaque identifiers qualified by a known local namespace. Remote engines use their network authority. See [discovery provenance](cbom-format.md#discovery-provenance).

This example scans two local engines.

```yaml
containers:
  enabled: true
  config:
    - name: build-docker
      type: docker
      host: unix:///var/run/docker.sock
      images:
        - docker.io/library/alpine:3.22.1
    - name: release-podman
      type: podman
      host: unix:///run/user/1000/podman/podman.sock
      images:
        - registry.example/team/app:1.0
```

For Podman, set `host` to its Docker-compatible socket for your installation. Use image references that the engine recognizes. Omit `images` or use `images: []` to scan the images the daemon lists. The scan reads the image filesystem and can find the same types of artifacts as a filesystem scan. With multiple engines, resolved image identities are listed as components and there is no inferred subject.

## TCP endpoints

In both release 1.1.1 and current builds, the following configuration checks three TCP ports on IPv4 loopback.

```yaml
ports:
  enabled: true
  ports: "22,443,8443"
  ipv4: true
  ipv6: false
```

For a loopback scan, set `ipv4: true` to scan `127.0.0.1`, `ipv6: true` to scan `::1`, or enable both. In a hand-written loopback configuration, omitting both flags leaves both families disabled. The generated configuration enables both. If you omit the port list, the scanner checks ports 1 through 65535.

- **Release 1.1.1** uses Nmap. Install it and make it available on `PATH`, or set `ports.binary` to its executable. This release scans local listeners.
- **Newer builds with bundled OpenSSL** use the native scanner when `ports.binary` is empty. The bundled build includes the helper for both CycloneDX versions. The native scanner collects evidence from direct TLS, supported mail STARTTLS upgrades, and SSH. It connects by IP address. See [Port scanner coverage](https://github.com/OmniTrustILM/cbom-lens/blob/main/docs/port-scanner-coverage.md).
- **Newer builds without bundled OpenSSL** use Nmap. Follow the [build instructions](https://github.com/OmniTrustILM/cbom-lens/blob/main/docs/development.md#3-building) to include the helper in a source build.

### Select remote endpoints

Current source builds support `ports.targets` with either backend. Set it to a list of unicast IP addresses or CIDR prefixes in your scan scope. This example selects ports 22 and 443 on the listed addresses.

```yaml
ports:
  enabled: true
  ports: "22,443"
  network_id: east-vpc
  targets:
    - 192.0.2.10
    - 192.0.2.16/30
```

A nonempty `targets` list replaces the loopback addresses and enables both address families by default. Use `ipv4: false` or `ipv6: false` to filter out a family. At least one target must match an enabled family. To scan loopback, omit `targets` or use an empty list and enable each family you want to scan. Keep the port list and target ranges small enough for the inventory you need.

Use the same `network_id` for scans of the same address space. Give separate address spaces distinct identifiers when they can reuse the same IP addresses. The identifier labels the report evidence and leaves the scan targets unchanged.

For link-local listeners, Lens also records the local source namespace when known, so two scanners on different links can distinguish the same address within one network.

### Migrate a configuration with ports.binary

To use the native scanner in a bundled build, remove `ports.binary` or set it to an empty string. Use numeric ports and ranges such as `"22,443,8000-8100"`. Keep an installed Nmap executable configured in `ports.binary` if you rely on Nmap-specific port syntax or evidence. The two backends can differ in their protocol coverage. [Port scanner coverage](https://github.com/OmniTrustILM/cbom-lens/blob/main/docs/port-scanner-coverage.md#differences-from-nmap).

## Windows Registry

Run CBOM Lens on Windows with read access to the Registry paths you want to inventory. This example scans the machine-wide certificate stores.

```yaml
registry:
  enabled: true
  paths:
    - hive: HKLM
      key: 'SOFTWARE\Microsoft\SystemCertificates'
```

The scanner passes Registry values to the file detectors. When `paths` is omitted or empty, it scans the `SystemCertificates` and `Cryptography` subtrees under `SOFTWARE\Microsoft` in both `HKLM` and `HKCU`. You can control recursion, the maximum value size, both Registry views on 64-bit Windows, and key and value filters. See the [Windows Registry scanning reference](https://github.com/OmniTrustILM/cbom-lens/blob/main/docs/registry-scanning.md).
