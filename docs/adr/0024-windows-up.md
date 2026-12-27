# 0024: `ych up` on Windows

- Status: accepted (owner, 2026-12-27)
- Date: 2026-12-27
- Extends ADR-0018 and ADR-0020; the scheduled task and `install.ps1` stay as they are

## Context
On Linux one command installs the daemon, sets up the way in and prints the letter. On
Windows the AI on the host had to put several PowerShell blocks together, and an install
could look fine while every job failed (ADR-0023).

## Decision
- `ych up` takes the same options as on Linux: none, `--addr`, `--url`, `--relay`, `--no-code`.
- It writes `daemon.toml` with the caller's rights, then starts itself once as administrator
  (`ych up-elevated`, hidden) for the embedded `install.ps1` and the firewall. Windows asks once.
  If the owner declines, the old `daemon.toml` comes back. No password, no `-Mode Service`.
- The firewall opens port 7022 for the key listener only, to the tailnet, to private
  addresses, or, only with `--addr` and a public address or a name, to all. `--url` and
  `--relay` open nothing.
- Before it prints a code it pairs as a new client, runs `hostname.exe` and removes that
  client. If this fails there is no code, only the reason and the end of the log.
- If nothing has to change, it does not install, restart or ask.
- A listener on a private or public address that the computer no longer has is removed, because
  ychd would not start. One on a Tailscale address stays, and the owner is told to connect.

## Consequences
- With `--relay` alone there is no local listener, unlike on Linux: the address of a laptop
  changes, and the relay must not depend on it.
- The self-check runs on the host. It cannot see a firewall elsewhere or a tunnel that is
  not set up.
- UAC names an unknown publisher, because `ych.exe` is not signed (ADR-0021).
- CI runs as administrator; the UAC question itself needs a trial on a real computer.
