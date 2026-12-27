# Relay (`ych relay`, from v0.4.0)

[中文](relay.zh-CN.md)

For a host and an agent that can both only connect outwards. You run the relay
on a server that both can reach over HTTPS. Use Tailscale, an open port or
`ych up --url` where they work: a relay is one more service to run.

```
agent ──WSS──▶ relay ◀──WSS── host
       └──── mTLS, pinned keys, end to end ────┘
```

The relay forwards encrypted bytes. It sees who connects, when and how much; it
cannot read or forge requests (ADR-0022, spec §20).

Host, relay and agent all need v0.4.0 or later.

## 1. On the server

Install `ych` with the script from the README, without `-s -- up`. Then, with your
own domain:

```sh
ych relay init --url wss://relay.example.com/v1/relay
```

It writes `~/.config/ych/relay.toml` and prints two commands: one starts the relay
on `127.0.0.1:7024`, the other is for the host. Keep the relay running with your
service manager, and put a reverse proxy with a certificate in front of it. For
Caddy this is the whole site block:

```
relay.example.com {
    reverse_proxy 127.0.0.1:7024
}
```

Without a proxy, `relay.toml` also takes `cert` and `key` (PEM files); set `listen`
to a public address then.

## 2. On the host

Install `ych` the same way and run the printed command. The host can run Linux
(with systemd and sudo), Windows or macOS:

```sh
ych up --relay ych-relay-v1,…
```

The text after `--relay` holds both relay tokens: treat it like a password and
do not give it to the agent. The command prints a letter; send that to your agent.

## 3. On the agent's machine

The agent follows the letter (`ych join ychr1,…`). A proxy from `HTTPS_PROXY` is used
unless `NO_PROXY` lists the relay.

## More hosts and agents

- Another host: `ych relay add-room --url wss://relay.example.com/v1/relay` on the
  server, restart the relay, then step 2 with the new command. One room per host.
- Another agent for the same host: `ych pair --relay` on the host.
- Remove an agent: `ych revoke NAME` on the host. A relay token alone gives access
  to a room, never to the host.
