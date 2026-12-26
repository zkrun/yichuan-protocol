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
