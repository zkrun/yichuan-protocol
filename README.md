# 驿传 Yichuan (`ych`)

Remote execution for AI agents. A stateless CLI (`ych`) talks HTTPS + JSON to
a small daemon on the remote host. The daemon owns the jobs and their output,
so a long task survives a disconnect or a 60–120 s tool-call limit: the agent
comes back with the job id and keeps waiting.

驿传是给 AI agent 用的远程执行协议：远端主机保管作业、输出和传输进度，命令行工具
`ych` 用完即走，下次凭作业号接着等。

## What it does

- **Jobs that outlive the call.** `ych x` and `ych sh` start a job; `ych wait`
  resumes it by id. `cd` and `export` can carry over between scripts.
- **Output sized for agents.** Long output is shortened around likely errors;
  `ych out` searches or pages through the rest on the host.
- **Redaction.** Recognised secrets are replaced with `[REDACTED:…]`.
- **Files.** Edits are journaled and can be undone; interrupted uploads resume.
- **Waiting and input.** Wait for a port, URL, file or output line; answer
  prompts and use full-screen programs (Linux hosts).
- **Two ways to connect.** Pinned Ed25519 keys over TLS 1.3, or bearer tokens
  through Cloudflare Tunnel.

## Status

Early: version 0.1.0, no releases yet, build from source.

| Host | State |
|---|---|
| Linux | All of the above |
| Windows | Jobs (PowerShell), files and password-free install; no interactive input or terminal jobs. See [deploy/windows.md](deploy/windows.md) |

## Security

Jobs run with all the rights of the daemon's account. Redaction prevents
accidental exposure only; it does not stop a program that transforms a secret
before printing it. In an emergency, run `ych lockdown` or `ych panic` on the
host.

## Documentation

- Agents running remote commands: [usage guide](docs/AGENT.md) (Chinese).
- Protocol: [spec/spec.md](spec/spec.md). Decisions: [docs/adr/](docs/adr/).
- Deployment: [Cloudflare Tunnel](deploy/cloudflare.md), [Windows](deploy/windows.md).
- Contributors: [AGENTS.md](AGENTS.md) and [STATUS.md](STATUS.md).
- Design notes (Chinese): [docs/design/](docs/design/).

## Try it locally

```sh
cargo build
Y=target/debug/ych
HFP=$($Y keygen --out /tmp/y/host --name host)
CFP=$($Y keygen --out /tmp/y/client --name client)
echo "$CFP name=me role=admin" > /tmp/y/host/authorized_clients
cat > /tmp/y/host/daemon.toml <<EOF
name = "local"
state_dir = "state"
cert = "host.cert.pem"
key = "host.key.pem"
authorized_clients = "authorized_clients"
[[listen]]
addr = "127.0.0.1:7022"
EOF
cat > /tmp/y/client/config.toml <<EOF
cert = "client.cert.pem"
key = "client.key.pem"
[hosts.local]
url = "https://127.0.0.1:7022"
fp = "$HFP"
EOF
$Y daemon /tmp/y/host/daemon.toml &
export YCH_CONFIG=/tmp/y/client/config.toml
$Y x local -- uname -a
$Y sh local <<'EOF'
for i in 1 2 3; do echo tick $i; sleep 1; done
EOF
```

To reach a host through Tailscale userspace networking, add
`proxy = "socks5h://localhost:1055"` to the host entry and optionally
`preconnect = "<command that restarts tailscaled>"` at the top level.

## License

[MIT](LICENSE)
