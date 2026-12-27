# 0026: `ych up` on macOS

- Status: accepted (owner, 2026-12-27)
- Date: 2026-12-27
- Extends ADR-0020, ADR-0024 and ADR-0025

## Context
One command installs the daemon on Linux and on Windows. macOS has launchd, which knows
agents (started when somebody signs in) and daemons (started with the machine).

## Decision
- `ych up` installs a launchd daemon, `/Library/LaunchDaemons/io.github.zkrun.ychd.plist`, that
  runs `~/.config/ych/ych` as the calling account. A Mac that restarted can so be reached
  while nobody is signed in. Installing it needs sudo once; ych never sees the password.
- The options, the self-check before a code is printed, "nothing to do" and undoing a failed
  installation are the same as on Windows. Both use `pairing/host.rs`.
- Jobs outlast the daemon (`AbandonProcessGroup`, process groups of their own). launchd
  starts it again after a crash.
- If the application firewall is on, ych is added to its list at each installation.
- `ych uninstall [--purge]` works as on Linux.
- One account of a Mac can be a host; for a second one `ych up` refuses.

## Consequences
- With FileVault the disk stays locked after a restart until somebody types a password
  there, and nothing on the Mac can be reached before that.
- A Mac that sleeps cannot be reached. `ych up` says so if sleep is on, and changes nothing.
- The Tailscale app for macOS connects when its user signs in. Being reachable over Tailscale
  before that needs the open source `tailscaled` as a system daemon, or `--relay`.
- The daemon is outside the desktop session: programs with windows, the login keychain and
  folders that macOS protects are not available to jobs without further steps by the owner.
- CI covers launchd, sudo and every route on a runner. The question for the password, the
  firewall and a restart need a trial on a real Mac.
