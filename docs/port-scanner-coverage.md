# Port scanner coverage

## Scan scope

The native TCP scanner is available in newer builds with bundled OpenSSL.
Release 1.1.1 uses Nmap for local TCP scans.

CBOM-Lens checks TCP listeners on enabled loopback addresses, `127.0.0.1`
and `::1`, by default. Use [`ports.targets`](site/scanning-sources.md#select-remote-endpoints)
to select IP addresses and CIDR prefixes for either backend. The built-in
scanner accepts comma-separated port numbers and
inclusive numeric ranges, such as `22,443,8000-8100`. An omitted range endpoint
defaults to 1 or 65535. For example, `-1024` starts at port 1, and `1024-` ends
at port 65535. Use `-` or omit `ports.ports` to scan the full range. The scanner
connects by IP address.
The TCP source includes direct TLS and SSH probes. Named virtual-host
enumeration via SNI is outside its scope. IKEv2 has a separate opt-in UDP source.

## Evidence in the CBOM

| Protocol | Evidence | Limits |
| --- | --- | --- |
| Direct TLS 1.2 and 1.3 | Verified version and cipher suites, plus applicable named groups and signature schemes. A separate exact-version handshake collects the leaf certificate when available. | Each version covers the certificate presented on the probe connection. A listener can present other certificates based on the cipher suite or server name. |
| Direct TLS 1.0 and 1.1 | Verified version and cipher suites from exact-version handshakes. | Leaf collection requires a verified suite that the Go TLS client can negotiate at that version. |
| SSLv2 | Version and advertised three-byte cipher IDs from the server greeting. | Evidence stops at the initial server response. The scan records the leaf certificate if it can parse it from the greeting. |
| SSLv3 | Version and two-byte cipher IDs selected in the server greeting. | The probe checks offers `0x0001`–`0x001B`, `0x002F`, `0x0033`, and `0x0035`. The scan records a leaf if it can parse one from the initial handshake messages. |
| SMTP and IMAP STARTTLS, POP3 STLS | The scan checks that the service advertises and accepts the upgrade, then verifies TLS 1.0–1.3 versions and suites by handshake. | A version-specific leaf is included when the Go TLS client completes the upgrade and negotiates a verified suite. The scan ends before mail authentication. Group and signature-scheme checks apply to direct TLS only. |
| SSHv2 | The scan verifies the server’s host-key signature during key exchange for RSA, ECDSA, and Ed25519. The CBOM records a host-key algorithm component. The optional ILM extension includes the public key and its fingerprint. | The probe stops before authentication. DSA keys and OpenSSH host certificates are outside native coverage. |
| SSH 1.3, 1.5 and 1.99 compatibility mode | The scan records the RSA host key advertised by the server, with the same `rsa1` identity, public key and fingerprint fields as the Nmap adapter. An SSH 1.99 greeting also allows SSHv2 key collection. | The SSHv1 probe stops after reading the advertised public key, before key exchange or authentication. The SSH 1.3 and 1.99 coverage checks use synthetic loopback fixtures. |

Most TLS cipher suites come from the bundled OpenSSL catalog. For direct TLS
1.0–1.2, the scanner also checks `TLS_RSA_WITH_RC4_128_SHA` and
`TLS_RSA_WITH_3DES_EDE_CBC_SHA` with exact-version Go TLS handshakes. Both SSL
probes stop before establishing a session.

CycloneDX 1.6 and 1.7 use the same probes. CycloneDX 1.6 groups TLS protocol
components by version and merges the observed suites and certificate references
across ports. CycloneDX 1.7 records TLS capabilities by endpoint, including
verified groups and signature schemes when available. Both versions include
SSH host-key algorithm components and any certificate evidence collected by the probes.

## IKEv2 proposal evidence

The standalone IKEv2 probe works with an empty `PATH`. Lens sends one
`IKE_SA_INIT` request per configured endpoint and waits up to three seconds.
The offers include AES-GCM-16 and AES-CBC with 128- and 256-bit keys,
PRF-HMAC-SHA2-256, MODP-2048, and HMAC-SHA2-256-128 integrity for CBC.
[IKEv2 configuration fields](site/configuration.md#ikev2-gateways) ·
[IKEv2 scan example](site/scanning-sources.md#ikev2-gateways) ·
[IKE_SA_INIT exchange](https://www.rfc-editor.org/rfc/rfc7296.html#section-1.2).

Both CycloneDX versions report the responder's selected proposal number and
transforms, including the encryption key length. GCM has no separate integrity
transform. An explicit `NO_PROPOSAL_CHOSEN` response records rejection of the
offers. Silence, timeouts, malformed replies, and challenges that require a
follow-up are inconclusive. The probe ends after the initial unauthenticated
exchange, before IKE authentication or negotiation of IPsec tunnels and
ESP or AH Child SAs.

## Differences from Nmap

Loopback fixture comparisons with Nmap 7.98 matched the version and suite results
for the tested direct TLS and mail upgrades. Across the mail fixtures, SMTP
exercised TLS 1.0, 1.2, and 1.3, IMAP exercised TLS 1.1 and 1.2, and POP3 exercised
TLS 1.2. The SSL fixture results matched the tested cipher suites when the Nmap
scripts were forced to run. Nmap’s separate SSLv2 script returned suite names
without a certificate fingerprint on the SSLv2 fixture.
[Nmap SSLv2 script](https://nmap.org/nsedoc/scripts/sslv2.html).

Legacy protocol coverage can differ by cipher suite. For example, Nmap's TLS
catalog includes `TLS_RSA_WITH_RC4_128_SHA`, `TLS_RSA_WITH_DES_CBC_SHA`, and
`TLS_RSA_WITH_3DES_EDE_CBC_SHA`. The tested OpenSSL 3.5.10 bundle omitted these
suites for TLS 1.0–1.2. The built-in scanner's Go probes cover the RC4 and 3DES
examples. The single-DES suite remains outside native direct TLS coverage.
[Nmap cipher catalog](https://svn.nmap.org/nmap/nselib/tls.lua).

The SSHv2 comparisons matched the tested RSA, ECDSA, and Ed25519 keys on compatible
fixtures. The built-in scanner also collected a key from an RSA-SHA2-only fixture
where the tested Nmap release returned no key.

These comparisons cover the evidence that feeds the CBOM. Nmap’s
`ssl-enum-ciphers` also reports compression, cipher preference, and letter
grades. Its SSH host-key script includes SSHv1 and DSA probes.
[Nmap cipher enumeration](https://nmap.org/nsedoc/scripts/ssl-enum-ciphers.html) ·
[Nmap SSH host-key source](https://svn.nmap.org/nmap/scripts/ssh-hostkey.nse).

Nmap’s TLS library can also negotiate upgrades for FTP, NNTP, LDAP, LMTP,
PostgreSQL, MySQL, XMPP, VNC, and TDS. These upgrade protocols are outside the
built-in scanner’s scope. CBOM-Lens converts recognized TLS and SSH evidence
from Nmap output. In loopback comparisons, raw Nmap returned upgrade evidence
for FTP, LDAP and PostgreSQL fixtures that the CBOM adapter skipped.
[Nmap TLS library documentation](https://nmap.org/nsedoc/lib/sslcert.html)
and [Nmap TLS library source](https://svn.nmap.org/nmap/nselib/sslcert.lua).

Use an explicit `ports.binary` to keep selecting Nmap. Nmap accepts port
expressions the built-in scanner cannot parse, including service names,
wildcards and protocol qualifiers. Review existing
expressions before switching to the built-in scanner.
[Nmap port specification](https://nmap.org/book/man-port-specification.html)
and [CBOM-Lens configuration migration](site/scanning-sources.md#migrate-a-configuration-with-portsbinary).
