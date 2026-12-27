# 0021: A prebuilt Windows binary

- Status: accepted (owner, card T-02)
- Date: 2026-12-25

## Context
ADR-0019 left Windows out. In trial T-01, `cargo install` failed on a Windows
laptop without the MSVC linker; an ordinary user cannot get past that.

## Decision
A release also contains `ych-windows-x86_64.exe`, listed in `SHA256SUMS`. The
release workflow builds it with MSVC and a static C runtime, so it runs without
the Visual C++ redistributable. The same gate applies: nothing is published
unless the whole test suite and an end-to-end smoke test pass on Windows. The
smoke test installs the file with the commands printed in README.md (since
v0.5.0 `deploy/install.ps1`, which those commands run).
No installer, no ARM64 build, no code signature for now.

## Consequences
A file downloaded with a browser may trigger SmartScreen, because it is not
signed. Every release now waits for the Windows tests. The binary is the same
program as on Linux and also serves as the daemon (ADR-0018).
