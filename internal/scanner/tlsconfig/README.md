# TLS configuration evidence

Enable discovery with `filesystem.enabled: true` and `filesystem.tls_config: true`.
Lens looks for non-symlink regular files with case-insensitive `.cnf` or
`.conf` suffixes in the selected roots and uses the walker's open root to
parse each candidate and its includes. The candidate must contain a reachable
`ssl_conf` assignment. Include filenames can use any suffix. See
[TLS configuration evidence in the CBOM](../../../docs/site/cbom-format.md#tls-configuration-evidence).

Call `Parse(root, entry)` with a caller-authorized directory and a root-relative
entry path. The parser starts from that file and follows its default section's
`openssl_conf` assignment to the initialization section, then `ssl_conf` to
the profile registry. Each registry assignment selects a profile section.
Literal section names can contain ASCII letters, digits, underscores,
hyphens and dots.
Profiles are reported separately, including `system_default`. A named profile
can be selected at runtime, so the parser reports the settings directly in each
profile without merging in `system_default` or assigning a connection side.

The parser processes literal `.include path` or `.include = path` as inline
input, carrying the current section across file boundaries. All paths are
slash-separated and relative to the supplied root. It opens regular files
only and confines relative symlinks to that root. It rejects absolute paths
and parent path components and skips directory includes. It uses no process
environment, default config discovery, variable expansion or pragma handling.
An include cycle is detected by file identity. Input limits are 256 KiB per
file, 1 MiB per parse, 16 KiB per line, 64 file attempts and eight active files.
The result holds at most 128 profiles and 64 issues.

Within each section the last assignment of an exact key wins across the entry
and included files. Selected TLS commands are matched case-insensitively with
an optional prefix before the first dot. The latest surviving assignment for
each setting wins, treating `Groups` and `Curves` as synonyms. Known DTLS
bounds do not override separate TLS bounds. TLS bounds can explicitly be
`None`. Each setting records its original root-relative file, section and
one-based starting line.

`Profile.Configured` contains static settings. `CipherString` names suites for
TLS 1.2 and earlier, while `Ciphersuites` names TLS 1.3 suites. `Groups` applies
to the profile and has no inferred version or cipher association. Cipher names
and selected single-suite aliases require exact spelling. Recognized aliases
and group names are normalized. Set aliases, expressions, enhanced group
syntax, unknown names and substituted values produce unresolved settings
without exposing the original value or guessing a list. A present, resolved
but empty `Ciphersuites` setting represents
an explicit empty list. An omitted setting has no record.

Precedence across unreadable, unsupported, cyclic or bounded input is
incomplete. Issues include codes and source positions. A fatal error opening
the supplied root or reading the entry returns no evidence. The parser has no
runtime context to establish loaded profiles, available algorithms, listeners,
negotiated values or observed versions within configured bounds.
