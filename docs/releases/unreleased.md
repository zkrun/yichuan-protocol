**Unreleased.**

## Finished-job retention (PR #14)

After upgrading, the first daemon start deletes finished job records older than
the default retention: jobs that ended more than 30 days ago, and finished jobs
beyond the newest 500. A job that ended less than 24 hours ago is never deleted.
Set `job_retain_days = 0` and `job_retain_max = 0` in `daemon.toml` to turn
both limits off. `ych prune` uses the same defaults and the same 24-hour floor.

## MCP (PR #15)

`ych mcp` gives an MCP client ten tools for commands, jobs and text files on the
hosts in its ych config, over stdio or HTTP. See `docs/mcp.md`.

## Relay (PR #16)

`ych relay` lets a host and a client that can only connect outwards meet at a
relay you run yourself. It forwards encrypted bytes and cannot read or forge
requests (ADR-0022, spec §20). Setup: `ych relay init`, `ych up --relay`,
`ych join`. Prefer Tailscale, an open port or `ych up --url` where they work.

## First command on a host with a slow login profile (PR #17)

Reading the login environment now counts towards the wait of an `exec`. With a
short budget the first command could end with exit 255 and a timeout although
its job had started; it now ends with 75 and the job id.
