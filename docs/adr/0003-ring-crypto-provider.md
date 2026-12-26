# 0003: rustls with the ring provider

- Status: accepted (revisited for P6 in ADR-0022: ring stays)
- Date: 2026-12-14

## Context
rustls' default provider is aws-lc-rs (needs cmake/C toolchain when
cross-compiling). ring cross-compiles easily but rustls marks it deprecated
because it lacks post-quantum (ML-KEM hybrid) key exchange.

## Decision
Use ring everywhere (`rustls`, `tokio-rustls`, `rcgen`, `reqwest` with
`rustls-no-provider`). `ych_auth::provider()` is the only place that picks it.

## Consequences
No PQ key exchange on our TLS today. Switching is a one-function change once
cross-compiling aws-lc-rs is set up; reconsider when the relay (public
internet) lands.
