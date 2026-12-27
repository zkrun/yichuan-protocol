# Bearer mode behind Cloudflare Tunnel (P2-10)

[中文](cloudflare.zh-CN.md)

This is how a host is reached by an agent that can only send HTTPS with an
injected `Authorization: Bearer` header (no Tailscale, no client cert).
Placeholders: `<domain>` is your zone, `<host>` is `mini` / `oci` / `win`.

```
agent ──HTTPS──▶ Cloudflare edge ──tunnel──▶ cloudflared ──HTTP──▶ ychd 127.0.0.1:7023 (bearer, tls = false)
```

Without a platform that attaches the token, and without your own domain,
[Tailscale Funnel](funnel.md) is simpler.

TLS ends at Cloudflare; the client checks the machine with `Ych-Expected-Host`
(ADR-0010) instead of a pinned key.

**Shorter from v0.3.0:** set up the tunnel (§3), then run
`ych up --url https://ych-<host>.<domain>` on the host. It does §1 and prints a
pairing code; the agent runs `ych join` and makes its own token, so §2 and §4 are
only for platforms that attach the token themselves.

## 1. Daemon (host side)

Run as the host's own login account. Layout is the same as `enroll.sh`; a later
`ych enroll` keeps this hand-written `daemon.toml` and only appends a key
listener on the SSH address if none covers it (old file saved as
`daemon.toml.before-enroll`):

```
~/.config/ych/
  ych                  # the binary
  daemon.toml
  host.cert.pem host.key.pem   # ych keygen --name host --out .
  authorized_clients   # may be empty if the host is bearer-only
  tokens               # hashes only, see §2
  state/
```

`daemon.toml` for a bearer-only host:

```toml
name = "<host>"
run_as = "<user>"
state_dir = "state"
cert = "host.cert.pem"
key = "host.key.pem"
authorized_clients = "authorized_clients"
tokens = "tokens"

[[listen]]
addr = "127.0.0.1:7023"
auth = "bearer"
tls = false            # allowed only on loopback; the daemon refuses otherwise
```

A host can keep its key-mode listener (`auth = "key"` on the tailnet address,
port 7022) next to this one; each listener has one mode.

systemd: use `deploy/ychd.service` with `User=` and the two paths filled in.

**SELinux (Oracle Linux, RHEL, Fedora):** systemd cannot execute a binary
labelled `config_home_t` and the unit fails with `203/EXEC Permission denied`.
`ych enroll` labels the binary `bin_t` automatically when SELinux is enabled:
it registers a `semanage fcontext` rule for the canonical path (`readlink -f`)
and runs `restorecon -F`, or falls back to `chcon` when `semanage` is missing.
Installing `policycoreutils-python-utils` later does not make an existing `chcon`
label persistent; run `ych enroll` again after installing it. To fix an existing
installation by hand (the `-m` retry handles an existing rule):

```
sudo semanage fcontext -a -t bin_t '/home/<user>/\.config/ych/ych' \
  || sudo semanage fcontext -m -t bin_t '/home/<user>/\.config/ych/ych'
sudo restorecon -F /home/<user>/.config/ych/ych
```

## 2. Token

Format (spec §6.6): `ych_` + 52 lowercase base32 characters (32 random bytes).
One token per host. Only its hash goes on the host:

```
sha256:<64 hex of the token> name=<caller> role=admin
```

On the host, `ych token new <caller> --out <file>` appends the hash line and
writes the token to `<file>` (mode 0600); without `--out` it prints the token
only to a terminal. `ych token list` shows names and hashes, `ych token revoke
<caller>` deletes the lines. These read `~/.config/ych/daemon.toml` (or the
file given by `--daemon-config PATH`); they ignore `YCH_CONFIG` and the client
`--config`. Move the token into the caller's secret store and never paste it
into a chat or a log.
Edits to `tokens` take effect on the next request.

## 3. Tunnel

Remote-managed tunnels (`cloudflared tunnel run --token-file …`) take their
ingress from the Cloudflare dashboard/API, not from a local `config.yml`.

Add, before the final catch-all rule:

```
hostname: ych-<host>.<domain>
service:  http://127.0.0.1:7023
```

and a proxied DNS record `ych-<host>` → `CNAME <tunnel-id>.cfargotunnel.com`.
Back up the tunnel configuration before changing it. A host that already runs
a tunnel reuses it; one more ingress rule is all it needs.

Check without a token (expects 401, proves the route reaches ychd):

```
curl -s https://ych-<host>.<domain>/v1/whoami
{"error":{"code":"unauthorized","msg":"invalid or missing bearer token","retry":false}}
```

## 4. Caller (platform) side

Bind the token to exactly `ych-<host>.<domain>` with scheme Bearer, identity
URL `https://ych-<host>.<domain>/v1/whoami`. With injection active, `whoami`
returns 200 with `host` and `host_id`; store `host_id` and send it as
`Ych-Expected-Host` on every later call.

## 5. Measurements (2026-12-18, one tunnel, Oracle ARM origin)

| What | Result |
|---|---|
| `whoami` through tunnel + platform injection | 200 |
| `exec` with `wait_ms = 55000` (server max) on a running job | returned after ~55 s, 200, job `running` |
| Plain request held open by the origin, 60 / 95 / 105 s | 200 |
| Same, 130 s | `524` from Cloudflare after ~125 s |
| WebSocket upgrade through the tunnel | `101 Switching Protocols`, first frame received |

So the proxy holds a single request for at least 105 s and cuts it at about
120–125 s. `max_wait_ms = 55000` and the client's `MAX_POLL = 50 s` leave more
than 2× margin; no change needed. WebSocket passes through if a later phase
wants it.
