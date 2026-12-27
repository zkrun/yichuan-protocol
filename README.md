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
→ still running, keep waiting: ych wait demo j7 --since 11241
$ ych wait demo j7 --since 11241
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
- **Four ways to connect.** Directly or through your own [relay](deploy/relay.md)
  with pinned Ed25519 keys over TLS 1.3; or over HTTPS with a bearer token,
  through [Tailscale Funnel](deploy/funnel.md) or
  [Cloudflare Tunnel](deploy/cloudflare.md).
- **MCP.** `ych mcp` offers commands, jobs and text files to an
  [MCP client](docs/mcp.md).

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

Early: version 0.4.6. [Prebuilt binaries](https://github.com/zkrun/yichuan-protocol/releases)
for Linux and Windows (x86_64); other systems build from source.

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
- Deployment: [Tailscale Funnel](deploy/funnel.md),
  [Cloudflare Tunnel](deploy/cloudflare.md), [relay](deploy/relay.md),
  [Windows](deploy/windows.md).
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
- For Windows follow [Windows host](#windows-host), for Linux with systemd the steps below;
  macOS is not tested.
- Use the normal account and do not put `sudo` in front. If `sudo` needs a password and you
  have no terminal for it, give the command to the user to run.
- The code in the letter grants all rights of this account: hand the letter to the user
  unchanged, do not use the code yourself and do not send it anywhere else.

On a Linux host, run one command and send the letter it prints to your agent. The host
needs systemd, and you need `sudo` there.

1. **On the host,** logged in as the account the agent's commands shall use:

   ```sh
   curl -fsSL https://raw.githubusercontent.com/zkrun/yichuan-protocol/main/deploy/install.sh | sh -s -- up
   ```

   It downloads the latest release, checks it against its checksum, puts `ych` in
   `~/.local/bin` and installs the service.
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
- **Remove:** `ych uninstall` on the host. With `--purge` it also stops all jobs and
  deletes keys and history.

**If you do not pipe scripts into `sh`:** download the file for your machine and
`SHA256SUMS` from [Releases](https://github.com/zkrun/yichuan-protocol/releases), check
it, put it in place and run `ych up`. The script is [deploy/install.sh](deploy/install.sh).

**If the agent's machine runs Windows** (x86_64): install or update with these commands in
PowerShell instead of the first step in the letter. They download one file, compare it
with its checksum and install it for your account:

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

`ych` is then found in this window. To keep it, add `%LOCALAPPDATA%\Programs\ych` to your
user `PATH` in the Windows settings.

**On other systems:** build with the Rust toolchain. The first build takes a while: run
it in the background if your tool calls have a time limit. macOS is not tested.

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

Windows 10/11 (x86_64). There is no `ych up` on Windows; it takes four steps. The AI on the
host can do the first three.

1. Install `ych` with the PowerShell commands above for an agent's machine that runs Windows.
2. Install the service, from the account that the agent's commands shall use. Windows asks
   for administrator rights; confirm that yourself. No Windows password is needed:

   ```powershell
   $s = "$env:TEMP\ych-install.ps1"
   Invoke-WebRequest https://raw.githubusercontent.com/zkrun/yichuan-protocol/main/deploy/windows/install.ps1 -OutFile $s -UseBasicParsing
   $ych = "$env:LOCALAPPDATA\Programs\ych\ych.exe"
   $p = Start-Process powershell -Verb RunAs -Wait -PassThru -ArgumentList "-ExecutionPolicy Bypass -File `"$s`" -Binary `"$ych`""
   $p.ExitCode
   ```

   `0` means that it is installed. After any other number, run the script directly in an
   administrator PowerShell to see the reason.
3. Connect the network and print the letter. Easiest is to have both machines on your
   tailnet; that needs no domain. Run these commands once. They keep Tailscale connected
   when nobody is signed in to Windows, make `ych` listen on the Tailscale address of this
   computer, open port 7022 in the firewall for Tailscale only (Windows asks for
   confirmation again), restart the service and print the letter:

   ```powershell
   $ych = "$env:LOCALAPPDATA\Programs\ych\ych.exe"
   tailscale set --unattended=true
   $ip = (tailscale ip -4 | Select-Object -First 1).Trim()
   Add-Content "$HOME\.config\ych\daemon.toml" "`n[[listen]]`naddr = `"${ip}:7022`"`nauth = `"key`"" -Encoding ascii
   Start-Process powershell -Verb RunAs -Wait -ArgumentList "-Command New-NetFirewallRule -DisplayName ych -Direction Inbound -Action Allow -Protocol TCP -LocalPort 7022 -RemoteAddress 100.64.0.0/10; & '$ych' daemonctl restart"
   & $ych daemonctl status
   & $ych pair
   ```

   `status` should show `"ready":true`. For one more agent, run only the last line.
4. Send the letter to the agent that will connect.

**If the agent's machine cannot install Tailscale:** do [Tailscale Funnel](deploy/funnel.md)
instead of step 3. Only this computer needs Tailscale, and no domain. **Without Tailscale on
either side,** use your own domain with Cloudflare: follow the cloudflared section of
[deploy/windows.md](deploy/windows.md) (Chinese), then run
`& "$env:LOCALAPPDATA\Programs\ych\ych.exe" pair --url https://YOUR_TUNNEL_ADDRESS`.

Jobs cannot use logins saved in Windows, such as Git Credential Manager. For the reason and
other limits, see [deploy/windows.md](deploy/windows.md).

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
