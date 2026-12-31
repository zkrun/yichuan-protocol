# 驿传 Yichuan (`ych`)

**English** · [简体中文](README.zh-CN.md) · [Project page](https://yichuan-protocol.pages.dev/en/)

Let AI agents run long jobs on your own machines. A small daemon on the host
keeps the jobs and their output, so nothing is lost when the connection drops or
a tool call hits its 60–120 s limit: the agent comes back with the job id and
keeps waiting.

An agent with a shell uses the `ych` command. Claude Code, Cursor and other MCP
clients can also use it as an [MCP server](docs/mcp.md), once a host is connected:

```sh
claude mcp add ych -- ych mcp
```

![A tool call that starts a test run is cut off after 20 seconds. "ych jobs demo" shows job j1 still running, and "ych wait demo j1" returns its full output and exit code 1.](docs/images/demo.gif)

Recorded with v0.6.0 and a small sample test suite; waiting time is shortened.

[Connect a host](#connect-a-host) takes one command. 驿传 was China's old relay
post: riders changed horses at each station and the letter kept moving.

## What it does

- **Jobs that outlive the call.** `ych x` and `ych sh` start a job; `ych wait`
  resumes it by id. `cd` and `export` can carry over between scripts.
- **Output sized for agents.** Long output is shortened around likely errors;
  `ych out` searches or pages through the rest on the host.
- **Redaction.** Recognised secrets are replaced with `[REDACTED:…]`.
- **Files.** Edits are journaled and can be undone; interrupted uploads resume.
- **Waiting and input.** Wait for a port, URL, file or output line; answer
  prompts and use full-screen programs (Linux hosts).
- **Four ways to connect.** Directly or through your own [relay](deploy/relay.md)
  with pinned Ed25519 keys over TLS 1.3; or over HTTPS with a bearer token,
  through [Tailscale Funnel](deploy/funnel.md) or
  [Cloudflare Tunnel](deploy/cloudflare.md).
- **MCP.** `ych mcp` offers commands, jobs and text files as ten
  [MCP tools](docs/mcp.md), over stdio or HTTP.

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

Early: version 0.6.0. [Prebuilt binaries](https://github.com/zkrun/yichuan-protocol/releases)
for Linux, Windows (x86_64) and macOS (Apple silicon); other systems build from source.

| Host | State |
|---|---|
| Linux | All of the above |
| macOS | Experimental, not used on a real Mac yet. No terminal jobs. See [deploy/macos.md](deploy/macos.md) |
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
- Deployment: [Tailscale Funnel](deploy/funnel.md),
  [Cloudflare Tunnel](deploy/cloudflare.md), [relay](deploy/relay.md),
  [Windows](deploy/windows.md), [macOS](deploy/macos.md).
- Contributors: [AGENTS.md](AGENTS.md) and [STATUS.md](STATUS.md).
- Design notes (Chinese): [docs/design/](docs/design/).

## Connect a host

The host is the computer that your agent will work on. The AI there can do this for you: send it the message on the
[project page](https://yichuan-protocol.pages.dev/en/#start), then pass the letter it gives
you to the agent that will connect. By hand, the steps are the same.

**If you are the AI doing the setup:** before you start, ask the user one question: "Where does
the agent that will connect run?" Choose the route from the answer, say which one it is and
what the user has to do, and begin once they agree.

| Answer | Route |
|---|---|
| Their own computer or server, where software can be installed | Tailscale on both machines, signed in to the same account. Check this computer with `tailscale status`; if it is not ready, help the user set it up |
| A web AI or a cloud sandbox without Tailscale | [Tailscale Funnel](deploy/funnel.md): only this computer needs Tailscale. Say first that it opens one entrance to the internet, which nobody can use without a token, and that the sandbox must be allowed to reach `*.ts.net`. Not for large files (tens of MB) |
| Not sure | Have the user send this to that agent and bring back the answer: "Can the machine where you run commands install Tailscale? Can it reach any HTTPS address? Are its files kept until the next conversation?" |

- An agent that cannot run commands or reach outside addresses cannot connect either way. Say so.
- The one command below is for Windows 10/11 (x86_64), Linux with systemd and macOS 13 or later
  (Apple silicon). macOS is experimental: read [deploy/macos.md](deploy/macos.md) first.
- Use the normal account and do not put `sudo` in front. If `sudo` needs a password and you
  have no terminal for it, give the command to the user to run. On Windows a window asks for
  administrator rights: tell the user beforehand that they have to click Yes within two minutes.
- The code in the letter grants all rights of this account: hand the letter to the user
  unchanged, do not use the code yourself and do not send it anywhere else.

Run one command on the host and send the letter it prints to your agent. You need
administrator rights on Windows, or `sudo` on Linux and macOS.

1. **On the host,** logged in as the account the agent's commands shall use.

   Windows, in PowerShell:

   ```powershell
   & ([scriptblock]::Create((irm https://raw.githubusercontent.com/zkrun/yichuan-protocol/main/deploy/install.ps1))) up
   ```

   Linux and macOS:

   ```sh
   curl -fsSL https://raw.githubusercontent.com/zkrun/yichuan-protocol/main/deploy/install.sh | sh -s -- up
   ```

   It downloads the latest release, checks it against its checksum, installs `ych` and the
   service, and prints the letter. On Windows it asks once for administrator rights, never
   for a password. On Windows and macOS it tries a command before it prints the letter. If something fails, it
   says what; run the same command again when that is fixed.
   **The agent's machine must be able to connect to the host.** Change the `up` at
   the end to fit your case:

   | Your case | Ending |
   |---|---|
   | Both on the same tailnet (easiest) or the same local network | `up` |
   | The host has a public address, and you can open TCP port 7022 in its firewall and cloud rules | `up --addr PUBLIC_ADDRESS` |
   | No port can be opened, or the agent can only use HTTPS | [open a Funnel](deploy/funnel.md), or a [Cloudflare tunnel](deploy/cloudflare.md) with your own domain, then `up --url https://…` |
   | Neither side accepts connections, and you have a server that both can reach | [run a relay](deploy/relay.md) there, then `up --relay …` |

   A cloud host often knows only its private address, which machines outside cannot
   reach; `ych up` warns you about that.

2. **Send the letter to your agent.** It says how to install, how to join and where
   the rules are (`ych guide`). The code in it works once, for 10 minutes.

Afterwards:

- **It works from every directory.** The host entry and the private key are in
  `~/.config/ych/client/`. Which config `ych` uses: `--config`, else `YCH_CONFIG`, else
  `./.ych/config.toml` if it exists, else `~/.config/ych/client/config.toml`. If a
  sandbox keeps only its working directory, have the agent use `ych join --here`: that
  saves to `.ych/` there. Keep it out of git.
- **One more agent:** `ych pair` on the host prints a new letter.
- **Who can use this host:** `ych clients` lists them, `ych revoke NAME` removes one
  at once. If your agent says that the code was already used and you gave it to
  nobody else, revoke the client you do not know.
- **Update:** run the install script again on the agent's machine; on the host, end
  it with `up --no-code`. Connected agents and running jobs are not affected.
- **Remove:** on Linux and macOS, `ych uninstall`; with `--purge` it also stops all jobs and deletes
  keys and history. For Windows see [deploy/windows.md](deploy/windows.md#卸载).

**If you do not pipe scripts into `sh`:** download the file for your machine and
`SHA256SUMS` from [Releases](https://github.com/zkrun/yichuan-protocol/releases), check
it, put it in place and run `ych up`. The scripts are [deploy/install.sh](deploy/install.sh) and
[deploy/install.ps1](deploy/install.ps1).

**If the agent's machine runs Windows** (x86_64): install or update with this command in
PowerShell instead of the first step in the letter. It needs no administrator rights:

```powershell
irm https://raw.githubusercontent.com/zkrun/yichuan-protocol/main/deploy/install.ps1 | iex
```

`ych` is then found in this window. Elsewhere use `%LOCALAPPDATA%\Programs\ych\ych.exe`, or add
that directory to your user `PATH` in the Windows settings.

**On other systems:** build with the Rust toolchain. The first build takes a while: run
it in the background if your tool calls have a time limit.

```sh
git clone https://github.com/zkrun/yichuan-protocol.git
cd yichuan-protocol
cargo install --locked --path crates/ych-cli
```

**If you already have SSH:** if the agent's machine already logs in with
a key and `sudo` needs no password there, `ych enroll demo --via-ssh me@server` does
both. It sends its own executable; if the client is not Linux, or the CPU differs,
download the file for the host from
[Releases](https://github.com/zkrun/yichuan-protocol/releases) and add `--binary FILE`.

Sandboxes that can only send HTTPS: [deploy/funnel.md](deploy/funnel.md). On a platform that
attaches the credentials itself: [deploy/cloudflare.md](deploy/cloudflare.md).

### Windows host

The command above does everything. Good to know:

- The service is a scheduled task: it also runs after a restart, before anyone signs in.
- For a connection over Tailscale, port 7022 is opened to your tailnet only, and Tailscale is told to
  stay connected while nobody is signed in.
- The question for administrator rights names an unknown publisher, because `ych.exe` is not signed.
- Jobs cannot use logins saved in Windows, such as Git Credential Manager. For the reason and
  other limits, see [deploy/windows.md](deploy/windows.md) (Chinese).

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

If an agent's sandbox reaches the tailnet only through a proxy, join with
`ych join CODE --proxy http://HOST:PORT` (or `socks5h://HOST:PORT`; from v0.4.1). If the
proxy's credentials change, name the variable that holds them: `--proxy-auth-env HTTPS_PROXY`. It holds either a proxy
URL, where special characters in the password are escaped as in every URL (`@` is `%40`), or
`user:password`, which is taken literally up to the end. For a
host that is already connected, for example over Tailscale userspace networking, add
`proxy = "socks5h://localhost:1055"` to the host entry and optionally
`preconnect = "<command that restarts tailscaled>"` at the top level.

## License

[MIT](LICENSE)
