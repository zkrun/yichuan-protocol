Fixes from the first agent that uses `ych` every day. Only the agent's machine needs the
update.

- **Errors say what happened.** A connection failure starts with its kind: cannot connect to
  the host, the proxy refused the user name and password, or the certificate does not match
  the pinned fingerprint.
- **A broken connection does not lose the job.** The error names the job and the `ych wait`
  command that continues. If `ych x` or `ych sh` got no answer at all, it says whether the
  command may have started and to look with `ych jobs`.
- **`proxy_auth_env` with `user:password`** takes the password literally. v0.4.1 cut it at an
  `@` and failed with a `/`. If you escaped such a value for v0.4.1, remove the escapes; a
  proxy URL is still escaped as before.
- **`ych wait` shows only what is new.** While a job runs, the suggested command carries
  `--since N`; copy it, and output you have seen is not repeated. More than 8 KB of new
  output still comes as the shortened view.
- **`--env NAME=VALUE` and `--env-from NAME`** for `ych x` and `ych sh`.
- `ych jobs --running` and `--last N`. `ych doctor` prints its version.
- `ych guide` now covers `put`/`get`, `doctor`, exit codes and the stable JSON fields.
- `ych join` and `ych enroll` write `[hosts.NAME]` without quotes when the name allows it.
- `install.sh` prints the full path to call when its directory is not in `PATH`.
