# 驿传 Yichuan (`ych`)

Remote execution for AI agents: a stateless CLI talks HTTPS+JSON to a small
daemon that owns jobs and their output, so long tasks, disconnects, and
60–120 s tool-call limits stop being a problem. Status: early (P1a).

- Agents running remote commands: start with [the ych usage guide](docs/AGENT.md).
- Contributors developing ych: start with [AGENTS.md](AGENTS.md) and [STATUS.md](STATUS.md).
- Normative spec: [spec/spec.md](spec/spec.md). Decisions: [docs/adr/](docs/adr/).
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
