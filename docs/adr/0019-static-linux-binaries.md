# 0019: Prebuilt Linux binaries, static with musl

- Status: accepted; Windows added by ADR-0021
- Date: 2026-12-25

## Context
Agents often run in sandboxes that are wiped after use, may lack Rust or
crates.io, and end a tool call before a first build finishes. `ych enroll`
from a client that is not Linux also needs a Linux executable.

## Decision
A tag `vX.Y.Z` publishes `ych-linux-x86_64`, `ych-linux-aarch64` and
`SHA256SUMS` on GitHub Releases. They are single static files (musl), so one
file per CPU works on any distribution. The release workflow runs the whole
test suite against musl on both CPUs and an end-to-end smoke test in an old
and a minimal container; nothing is published unless all of it passes.
No installer, no package repositories, no other platforms for now.

## Consequences
musl reads users only from `/etc/passwd` and `/etc/group`; hosts with
directory accounts (LDAP, SSSD) should build with glibc. Its allocator is
slower under many threads. Checksums detect damage, not a compromised
repository; signing or provenance can be added later.
