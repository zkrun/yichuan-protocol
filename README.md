# 驿传 Yichuan (`ych`)

**English** · [简体中文](README.zh-CN.md) · [Project page](https://yichuan-protocol.pages.dev/en/)

Remote execution for AI agents. A stateless CLI (`ych`) talks HTTPS + JSON to
a small daemon on the remote host. The daemon owns the jobs and their output,
so a long task survives a disconnect or a 60–120 s tool-call limit: the agent
comes back with the job id and keeps waiting.

驿传 was China's old relay post: riders changed horses at each station and the
letter kept moving.

```console
$ ych x demo -- cargo test --workspace
● demo j7 running 88.0s cwd=/home/demo/app  out 1.2KB  err 9.8KB  163 lines
→ still running, keep waiting: ych wait demo j7
$ ych wait demo j7
● demo j7 exit=101 412.6s cwd=/home/demo/app  out 183.0KB  err 11.4KB  2210 lines
```

Illustrative; the job output is left out.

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

## Compared to SSH and Tailscale

Tailscale connects two machines, SSH opens a shell on one of them, and Yichuan
keeps the work: jobs, output, exit codes and file changes. They combine well.
Key mode runs over a tailnet, and `ych enroll` can do the whole setup over SSH.

| | SSH | SSH + tmux | Yichuan |
|---|---|---|---|
| Tool call times out | Later output and exit code are lost | Keeps running if you planned for it | Keeps running; wait again by job id |
| Reply got lost | No way to tell if it ran | Look through the session | Automatic retries return the same job; `ych jobs` lists it |
| Quoting | Joined into one line, parsed again by the remote shell | One more layer | Arguments as an array, scripts over stdin |
| Thousands of lines | All of it | Scrape the screen or filter a log | Start, end and lines near errors; search the rest on the host |
| Secrets in output | Shown | Shown | Recognised ones are redacted |
| A bad file edit | Your own backup | Your own backup | `ych undo` |
| Kept in the sandbox | An SSH key | An SSH key | One private key, or nothing if the platform attaches a token |

SSH remains the better choice for logging in yourself, port forwarding, tools
such as git, rsync and Ansible, or when you do not want another daemon.

## Status

Early: version 0.2.0. [Prebuilt binaries](https://github.com/zkrun/yichuan-protocol/releases)
for Linux and, from v0.3.0, Windows (x86_64); other systems build from source.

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

- Agents running remote commands: [usage guide](docs/AGENT.md), also in
  [Chinese](docs/AGENT.zh-CN.md).
- Protocol: [spec/spec.md](spec/spec.md). Decisions: [docs/adr/](docs/adr/).
- Your own client: [docs/client.md](docs/client.md) with `curl` and a small
  [Python example](examples/python/ych_core.py).
- Deployment: [Cloudflare Tunnel](deploy/cloudflare.md), [Windows](deploy/windows.md).
- Contributors: [AGENTS.md](AGENTS.md) and [STATUS.md](STATUS.md).
- Design notes (Chinese): [docs/design/](docs/design/).

## Connect a host

Two commands, one on each side. You need a Linux host with systemd where you can
use `sudo`.

**First make sure that the agent's machine can connect to the host.** That decides
the command for step 2:

| Your case | Run on the host |
|---|---|
| Both on the same tailnet (easiest) or the same local network | `ych up` |
| The host has a public address, and you can open TCP port 7022 in its firewall and cloud rules | `ych up --addr PUBLIC_ADDRESS` |
| No port can be opened, or the agent can only use HTTPS | [set up a tunnel](deploy/cloudflare.md), then `ych up --url https://…` (from v0.3.0) |

A cloud host often knows only its private address. Plain `ych up` then uses that
one, and machines outside its network cannot connect.

1. **On the agent's machine,** install `ych`. On Linux (x86_64 or aarch64, any distribution)
   download one file; `~/.local/bin` must be on your `PATH`:

   ```sh
   f=ych-linux-$(uname -m)
   base=https://github.com/zkrun/yichuan-protocol/releases/latest/download
   curl -fLO "$base/$f" && curl -fLO "$base/SHA256SUMS"
   sha256sum -c --ignore-missing SHA256SUMS && install -D -m 755 "$f" ~/.local/bin/ych
   ```

   On Windows (x86_64, from v0.3.0), in PowerShell. It downloads one file, compares
   it with its checksum and installs it for your account:

   ```powershell
   $f = 'ych-windows-x86_64.exe'
   $base = 'https://github.com/zkrun/yichuan-protocol/releases/latest/download'
   $dir = "$env:LOCALAPPDATA\Programs\ych"
   $ProgressPreference = 'SilentlyContinue'
   Invoke-WebRequest "$base/$f" -OutFile $f -UseBasicParsing
   Invoke-WebRequest "$base/SHA256SUMS" -OutFile SHA256SUMS -UseBasicParsing
   $want = "$((Select-String -Path SHA256SUMS -Pattern " $f$").Line)".Split(' ')[0]
   if ((Get-FileHash $f -Algorithm SHA256).Hash -eq $want) {
     New-Item -ItemType Directory -Force $dir | Out-Null
     Move-Item -Force $f "$dir\ych.exe"
     $env:Path += ";$dir"
     ych --version
   } else { Write-Error 'Checksum mismatch: nothing was installed.' }
   ```

   `ych` is then found in this window. To keep it, add `%LOCALAPPDATA%\Programs\ych`
   to your user `PATH` in the Windows settings.

   Elsewhere, build it with the Rust toolchain. The first build takes a while: run
   it in the background if your tool calls have a time limit. macOS is not tested.

   ```sh
   git clone https://github.com/zkrun/yichuan-protocol.git
   cd yichuan-protocol
   cargo install --locked --path crates/ych-cli
   ```

2. **On the host,** logged in as the account the agent's commands shall use:

   ```sh
   curl -fLo ych https://github.com/zkrun/yichuan-protocol/releases/latest/download/ych-linux-$(uname -m)
   chmod +x ych && ./ych up      # or with the option from the table
   ```

   It installs the service (sudo may ask for your password) and prints a
   `ych join` line with a pairing code. The code works once, for 10 minutes.
   Another agent later: `~/.config/ych/ych pair`.

3. **On the agent's machine,** in the directory the agent works in, run that line
   and check it. `--as` sets the name you use for the host.

   ```sh
   ych join ychp1,… --as demo
   ych x demo -- uname -a
   ```

4. Keep `.ych/` out of git: it holds the host entry and your private key. `ych`
   looks for it in the current directory; set `YCH_CONFIG` to the full path of
   `.ych/config.toml` to use it from elsewhere.

5. Have the agent read [docs/AGENT.md](docs/AGENT.md) and note in its own
   instructions file (such as `AGENTS.md` or `CLAUDE.md`) that commands on this
   host go through `ych`.

If the code was used by someone else, `ych join` fails for your agent: remove the
unknown entry from `~/.config/ych/authorized_clients` on the host and restart
`ychd.service`.

**With SSH instead of steps 2 and 3:** if the agent's machine already logs in with
a key and `sudo` needs no password there, `ych enroll demo --via-ssh me@server` does
both. It sends its own executable; if the client is not Linux, or the CPU differs,
download the file for the host from
[Releases](https://github.com/zkrun/yichuan-protocol/releases) and add `--binary FILE`.

Windows hosts: [deploy/windows.md](deploy/windows.md) (Chinese). Sandboxes that can
only send HTTPS: [deploy/cloudflare.md](deploy/cloudflare.md), then
`ych pair --url https://…` on the host.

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
