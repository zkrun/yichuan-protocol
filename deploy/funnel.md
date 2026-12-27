# Connect over Tailscale Funnel

[中文](funnel.zh-CN.md)

For an agent whose machine cannot install Tailscale, such as a web AI or a cloud sandbox.
Only the host needs Tailscale; you need no domain and no open port. The agent needs a
machine that can run `ych` and reach HTTPS addresses.

```
agent ──HTTPS──▶ Tailscale's Funnel relay ──▶ tailscaled on the host ──HTTP──▶ ych 127.0.0.1:7023
```

**Know this first:** Funnel makes this one entrance of the host reachable from the whole
internet. Without a valid token `ych` answers every request with 401. TLS ends on the host
itself, so the relay cannot read the traffic
([Tailscale](https://tailscale.com/kb/1223/funnel)). An AI that does the setup tells the
user this and waits for a yes.

## Set it up

1. **Check what is there.** `tailscale status` must show the host connected (version
   1.52 or later). `tailscale funnel status` and `tailscale serve status` should show nothing on
   port 443. If they do, ask the owner, and use another port in step 2: `--https=8443` or
   `--https=10000`. Never run `tailscale funnel reset`: it deletes the other entries too.
2. **Open the entrance** on the host:

   ```sh
   tailscale funnel --bg 7023
   ```

   The first time it prints a link; the owner opens it and agrees. If Linux refuses the
   command, put `sudo` in front. It prints the address, `https://NAME.TAILNET.ts.net` (with
   the port at the end if it is not 443). It stays on after a restart, until you turn it off.
3. **Print the letter** with that address.

   Linux and macOS (this also installs the service, if it is not there yet):

   ```sh
   curl -fsSL https://raw.githubusercontent.com/zkrun/yichuan-protocol/main/deploy/install.sh | sh -s -- up --url https://NAME.TAILNET.ts.net
   ```

   Windows, in PowerShell (the same; Windows asks once for administrator rights):

   ```powershell
   & ([scriptblock]::Create((irm https://raw.githubusercontent.com/zkrun/yichuan-protocol/main/deploy/install.ps1))) up --url https://NAME.TAILNET.ts.net
   ```

   A note that the address **could not be confirmed** from the host is normal here: the
   host reaches its own name inside the tailnet, not through Funnel. Up to v0.4.2 it reads
   "does not lead to this host yet".
4. **Check it from outside,** for example on a phone without Wi-Fi and Tailscale:
   `https://NAME.TAILNET.ts.net/v1/whoami` must show `unauthorized`. A new name can take up
   to 10 minutes to appear.
5. Send the letter to the agent. The code in it works once, for 10 minutes; `ych pair --url …`
   prints a new one.

## Turn it off

```sh
tailscale funnel --https=443 off
tailscale funnel status
ych clients
ych revoke NAME
```

The first command closes the entrance at once; agents that connect over your tailnet are not
affected. The last two remove an agent that shall not come back.

## What was tried

2026-12-27: Windows host (ych v0.4.0, Tailscale 1.104.7), Linux client without Tailscale
(ych v0.4.2). Jobs, files and `ych wait` worked. Three jobs of 52 s and three of 170 s ended
without a cut connection. Requests without a token, with a wrong token, and a used code were
refused. Not tried yet: a Linux host, and a Windows restart without signing in. Tailscale calls
Funnel a beta.

**Not for large files.** The same day, 8 MiB files with ych v0.4.5, median of three:

| Direction | Over Funnel | This host to a Cloudflare speed test |
|---|---|---|
| To the host | 0.28 MB/s | 2.6 MB/s |
| From the host | 0.10 MB/s | 0.86 MB/s |

Tailscale limits the bandwidth of Funnel and does not say to how much; the way to its relay
may be slow too, which was not measured apart. It is enough for commands, code, logs and files
of a few MB. For tens of MB and more, install Tailscale on both sides and connect directly.
