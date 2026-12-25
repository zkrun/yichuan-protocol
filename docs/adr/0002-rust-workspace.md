# 0002: Rust, one binary, six crates

- Status: accepted
- Date: 2026-12-14

## Context
Daemon must idle in a few MB on a low-power host, run on Linux x86/ARM and
Windows, and be maintained by several AI agents.

## Decision
Rust (toolchain pinned). Crates: proto, auth, platform, server, client, cli;
one-way dependencies. One binary `ych` (CLI, `daemon`, hidden `shim`).
New dependencies require an ADR. `unsafe` only in platform with SAFETY notes.

## Consequences
Compiler enforces exhaustive state/error handling and strict decoding.
Slower iteration than Go (~+20% estimated). Cross-compiling needs zig/mingw.
