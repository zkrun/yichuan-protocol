# MCP Facade (`ych mcp`)

`ych mcp` exposes a thin client-side [Model Context Protocol (MCP)](https://modelcontextprotocol.io) JSON-RPC 2.0 facade over your local `ych` client configuration (`--config`, `$YCH_CONFIG`, `./.ych/config.toml`, or `~/.config/ych/client/config.toml`).

It reuses `ych-client` directly and leaves the `ychd` daemon protocol untouched.

## Exposed Tools

Only everyday execution, job inspection, and text file tools are exposed. Host administration commands (`up`, `lockdown`, `panic`, `token`, `revoke`, `secret`, etc.) are intentionally omitted.

Tool annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) are derived automatically from `ych_proto::ops::OP_SPECS` (`effects`):

| Tool | Backing op | `effects` | Purpose |
|---|---|---|---|
| `ych_hosts` | local config | `read` | List configured hosts and auth mode |
| `ych_exec` | `exec` | `mutate` | Run a command (`argv`) or script (`sh`) with bounded wait |
| `ych_wait` | `job.wait` | `read` | Resume waiting on a running job by id |
| `ych_output` | `job.output` | `read` | Read job output bytes from cursor `since` |
| `ych_lines` | `job.lines` | `read` | Slice line ranges or regex-search normalized output |
| `ych_kill` | `job.signal` | `idempotent` | Send `TERM` / `INT` / `KILL` / `HUP` to a job |
| `ych_jobs` | `job.list` | `read` | List recent jobs on a host |
| `ych_fs_read` | `fs.read` | `read` | Read a remote text file (redacted, with `sha256`) |
| `ych_fs_write` | `fs.write` | `mutate` | Atomically write a remote text file (`if_match` supported) |
| `ych_fs_list` | `fs.list` | `read` | List a remote directory |

All remote outputs and file contents are returned inside untrusted data fences.

`ych_exec` and `ych_wait` return after at most 45 seconds unless `wait_secs` is given. A job that is still running keeps running: continue with `ych_wait` and its job id.

`ych_exec` and `ych_fs_write` always return the `idempotency_key` they used, also with an error. When a result is unknown (for example a lost connection), call the tool again with that key and the same arguments: the command does not run twice.

## Local stdio (Claude Desktop / Cursor / Claude Code)

stdio is the default transport (`ych mcp` or `ych mcp --stdio`). Diagnostics go to stderr only.

Minimal MCP client config:

```json
{
  "mcpServers": {
    "ych": {
      "command": "ych",
      "args": ["mcp"]
    }
  }
}
```

To point at a specific client config file, pass `--config`:

```json
{
  "mcpServers": {
    "ych": {
      "command": "ych",
      "args": ["--config", "/path/to/config.toml", "mcp"]
    }
  }
}
```

## Streamable HTTP (Cloud Agents)

A Bearer token is always required, on loopback too: set `YCH_MCP_TOKEN` (a token given with `--token` is visible to other users of the machine in the process list).

```sh
export YCH_MCP_TOKEN="$(openssl rand -hex 32)"
ych mcp --http 127.0.0.1:8787
```

The JSON-RPC endpoint is `POST http://127.0.0.1:8787/mcp` with `Authorization: Bearer $YCH_MCP_TOKEN`. Place an HTTPS reverse proxy or tunnel (such as Caddy, Cloudflare Tunnel, or Tailscale Funnel) in front of it when connecting a cloud agent.

Requests from web pages (any `Origin` header) get `403`, and a POST that is not `application/json` gets `415`. Binding to a non-loopback interface also needs `--allow-remote`.
