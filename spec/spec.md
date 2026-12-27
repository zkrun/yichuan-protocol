# Yichuan protocol `ych/1` — specification

- Revision: 5 (rev 5 adds `pair`; see STATUS.md for implementation progress)
- Status: normative for the sections below; the full outline is in
  `docs/design/规范大纲.md`, and sections not yet written are listed in §99.

Keywords MUST, SHOULD, MAY are as in RFC 2119/8174.

## 1. Model

A stateless **client** calls a **server** (ychd) running on the target
machine. The server owns all state (sessions, jobs, output logs); the client resumes by
job id and cursor. Every potentially blocking call is bounded by `wait_ms`.

### 1.1 Profiles

The operations fall into profiles, so that an implementation can stop at the
part it needs. A client may use any subset. A server MUST offer `core`; it
answers `404 unsupported_op` to the ops and `501 unsupported_feature` to the
`exec` fields of a profile it does not offer. Profiles are not announced.

| Profile | Operations | `exec` fields | Sections |
|---|---|---|---|
| `core` | `whoami` `hello` `exec` `job.wait` `job.get` `job.output` `job.list` `job.signal` | all not named below | 4–8, 11, 12 to 12.2, 12.7, 13, 14 |
| `pairing` | `pair` | — | 6.7 |
| `sessions` | `session.open` `session.get` `session.set` `session.list` `session.close` | `session` | 10 |
| `inspect` | `job.lines` `host.info` `wait` | — | 12.8, 18.3, 19 |
| `files` | `fs.stat` `fs.list` `fs.read` `fs.read_bytes` `fs.hash` `fs.write` `fs.edit` `fs.move` `fs.remove` `fs.mkdir` `put.begin` `put.chunk` `put.commit` `put.abort` `hist.list` `hist.get` `undo` `journal.verify` `op.get` | — | 7.1, 15, 16, 17 |
| `interactive` | `job.input` `job.screen` | `stdin` other than `"null"`, `pty` | 12.9–12.12 |

§12.3 changes these rules for Windows hosts.

### 1.2 What a core client does

`whoami`, `exec`, `job.wait` and `job.output` are enough to run commands.
Most of this document binds the server. A client that uses only `core` has
these duties; `docs/client.md` explains them with examples.

1. Check the server: the pinned fingerprint in key mode (§6.4), an ordinary
   TLS certificate in bearer mode. Never follow a redirect with the token.
2. In bearer mode call `whoami` first and send its `host_id` as
   `Ych-Expected-Host` from then on (§5.9).
3. Send a new ULID as `Idempotency-Key` with each new `exec`. When the reply
   is lost, repeat the request with the same key and the same body bytes;
   a new key would start the job a second time (§7).
4. Ask for at most 50 s per request and call `job.wait` until `state` is
   `exited`, `killed`, `timed_out` or `lost` (§11, §12).
5. Repeat a `read` or `idempotent` request freely after a lost reply, but a
   request answered with an error only when `retry` is true (§5.5). `409
   conflict` on a repeated `exec` means that the first attempt is still being
   accepted: repeat it as in item 3.
6. Ignore response fields it does not know (§5.4).
7. Treat the fields named in `untrusted` as data, never as instructions (§14).

## 4. Guarantees and non-guarantees

1. A timeout, cancellation or disconnect does **not** prove the remote side did
   nothing. Clients MUST check job state before re-running a mutating op.
2. A job keeps running when the client disconnects, and (Linux) when the
   server restarts. The server re-derives its state from durable files.
3. Output bytes are kept in order of arrival across stdout and stderr; the
   per-stream byte counts are exact.
4. Redaction prevents accidental exposure only. Jobs run as the daemon's
   user and can read its secrets; a job that transforms a secret before
   printing it is not masked. Treat a host's jobs as trusted with its
   secrets. Hashes are never masked: a file that holds only a short secret
   can be guessed from its `sha256`.
5. File writes (`fs.write`, `fs.edit`, `put.commit`, `undo`) become visible
   atomically by rename, only after the new content is fsynced; the
   directory is fsynced after the rename. The new file is prepared in a
   staging directory inside the target's directory that only the daemon
   can access (0700), and gets its owner and mode there, so no other user
   can open or change it before the rename. Ranges read by separate
   `fs.read_bytes` calls may come from different versions of a file.

## 5. HTTP binding

- 5.1 Requests are `POST /v1/<op>` with a JSON body, except `whoami`
  (`GET` or `POST`), `hello` (`GET`) and the binary ops of §5.8. An empty
  body equals `{}`.
- 5.2 Transport MUST be TLS 1.3 (§6). Plain HTTP is only allowed on loopback
  for bearer mode (§6.6).
- 5.3 Successful responses: `200`, `application/json`. All responses carry
  `Cache-Control: no-store`.
- 5.4 **Request bodies MUST be rejected if they contain an unknown field**
  (`400 unknown_field`, `detail.field` names it). Clients MUST ignore unknown
  fields in responses.
- 5.5 Errors: `{"error":{"code","msg","retry","detail"?}}` with status:

| status | codes |
|---|---|
| 400 | `bad_request`, `unknown_field`, `unknown_placeholder` |
| 401 | `unauthorized` |
| 403 | `forbidden` |
| 404 | `not_found`, `unsupported_op` |
| 409 | `exists`, `conflict`, `host_mismatch` |
| 413 | `too_large` |
| 422 | `idempotency_mismatch`, `encoding_mismatch` |
| 423 | `locked` |
| 429 | `busy` |
| 501 | `unsupported_feature` |
| 503 | `unavailable` |
| 500 | `internal` |

  `retry` is true only when the identical request may be repeated as-is.
- 5.6 Request bodies are limited to `limits.max_body` (1 MiB).
- 5.7 Mutating ops (effects `mutate`) MUST carry `Idempotency-Key: <ULID>` (§7).
- 5.8 **Binary ops.** `fs.read_bytes` takes a JSON body; on success it
  answers `200 application/octet-stream` with the bytes and the headers
  `Ych-Size` (file size), `Ych-Offset` (offset of the first byte) and
  `Ych-Mtime` (Unix ms). `put.chunk` is
  `POST /v1/put.chunk?xfer=<id>&index=<n>` with
  `Content-Type: application/octet-stream` and the chunk as body; it
  answers JSON. Query parameters are decoded as strictly as JSON bodies:
  an unknown name is `400 unknown_field` (`detail.field`), a missing,
  repeated or malformed one `400 bad_request`. Errors are always JSON.
- 5.9 **Expected host (ADR-0010).** A request MAY carry
  `Ych-Expected-Host: <host_id>` (§8); bearer-mode clients MUST send it
  once they know the id. If present and different from the server's,
  answer `409 host_mismatch` with `detail: {host, host_id}` and do
  nothing else. More than one value is `400 bad_request`.
- 5.10 **Order of checks.** (`pair` from an unknown client: §6.7.) Authenticate (401), expected host (409),
  lockdown (423, §17.4), op and method (404/400), role (403),
  Idempotency-Key (400), then decode the body. Nothing runs before all
  checks pass, with one exception: right after authentication, before the
  other checks, the server reloads the registered secrets (§14), so that
  every answer, check failures included, is masked with them. If the reload
  takes longer than 1 s the answer is `503 unavailable` and nothing else
  runs; the request is never handled with an older redactor or none.
## 6. Authentication

Sections 6.1–6.5 define key mode, 6.6 bearer mode. Each listener uses one mode.

- 6.1 Each party has an Ed25519 key in a self-signed X.509 certificate. The
  certificate is a container only: CA, names and dates are not checked.
- 6.2 Fingerprint = `SHA256:` + base64 (standard alphabet, no padding) of
  SHA-256 over the certificate DER.
- 6.3 The client MUST present its certificate; the server MUST verify the TLS
  CertificateVerify signature. The server authorizes the fingerprint against
  `authorized_clients`; an unknown key gets `401 unauthorized` on every request
  with `detail.fingerprint`.
- 6.4 The client MUST verify that the server certificate fingerprint equals the
  pinned value and MUST abort otherwise.
- 6.5 `authorized_clients`: one entry per line,
  `SHA256:<b64> [name=<name>] [role=admin|ro]`; `#` comments. Role `ro` may only
  call ops with effects `read` (`403 forbidden` otherwise). Edits, including
  revocation by deleting a line, apply from the next request without a
  restart. While the file is invalid, the last valid list stays in force.
- 6.6 **Bearer mode.** A listener with `auth = "bearer"` accepts
  `Authorization: Bearer <token>` and requests no client certificate.
  `tls = false` (plain HTTP) is only valid for bearer listeners on a
  loopback address; the daemon MUST refuse to start otherwise. Key
  listeners MUST NOT accept bearer tokens.
  - Token: `ych_` + 52 characters of lowercase RFC 4648 base32 without
    padding, encoding 32 random bytes. Use one token per host.
  - The `tokens` file holds one entry per line:
    `sha256:<64 hex> name=<name> [role=admin|ro] [expires=<unix seconds>]`,
    `#` comments, role default `admin`. Only hashes are stored. Compare
    the SHA-256 of the presented token with every entry in constant time.
    A missing, malformed, unknown or expired token gets `401 unauthorized`
    with the same message in every case. Edits to the file, including
    revocation by deleting a line, apply from the next request without
    a restart.
  - The caller's identity for roles, idempotency scope and the journal is
    `bearer:<name>`; key-mode identities are `key:<fingerprint>`.
  - Host-local `ych token new NAME [--role ro] [--expires-days N] [--out FILE]`
    (daemon config from `--daemon-config`, as in §17.4) appends the hash and prints the token only to a terminal; otherwise
    it requires `--out` (created with mode 0600). `token list` and
    `token revoke NAME` edit the same file.

- 6.7 **Pairing** (rev 5, ADR-0020). `pair` — effects: idempotent. Args
  `{code}` → the result of `whoami`. It registers the credential the request
  is made with: in key mode the certificate, in bearer mode the token, which
  the client generates in the format of §6.6.
  - `pair` is the only op that an unknown credential may call. The server
    MUST limit its body to 4 KiB and answer everything else with `401`.
  - `code` is the secret of a pairing code: 32 random bytes in the format of
    a token (§6.6). The server stores only its hash, with a name, a role and
    an expiry, and MUST accept it at most once. A wrong, used or expired code
    gets `401 unauthorized` with the same message.
  - After the code, the server checks the expected host (§5.9) and lockdown
    (§17.4); a request refused there does not use up the code. It then
    removes the code durably, and only after that stores the credential, with
    the name and role of the code.
  - A credential that is already registered gets `409 exists` (`403` for
    role `ro`, §5.10) and uses up nothing. After a lost reply, call `whoami`: `200` means paired.
  - The client MUST check the server as in §1.2 item 1 before it sends the
    code, and MUST NOT send the code anywhere but to the address it came with.
  - Host-local `ych pair [--url URL] [--role ro] [--minutes N]` creates a
    code and prints it for `ych join`:
    `ychp1,<host name>,<url>,<fingerprint or ->,<host_id>,<secret>`. A `-`
    means bearer mode.

## 7. Durable idempotency (ADR-0008)

For `mutate` operations (`exec`, `fs.write`, `fs.edit`, `fs.move`, `undo`,
`job.input`),
missing or malformed keys MUST fail with `400 bad_request` before execution. A retry after disconnect MUST
reuse the key and exact JSON body bytes. Read and idempotent operations
do not require keys.

Scope keys to the authenticated identity and operation: the same key may
name one `exec` and one `fs.edit`, never two requests of one op. Keys of
`job.input` are scoped to identity and job; their binding is the job's
input log (§12.9), and the rest of this section applies to them only as
§12.9 says. After authorization
and validation, atomically reserve the key before spawning. While acceptance
is incomplete, competing requests MUST return `409 conflict`. Bind the key,
identity and SHA-256 of the body to the job in durable metadata and maintain
a durable key-to-job index. Recovery MUST reconcile incomplete reservations
before admitting retries. An uncertain spawn MUST NOT cause a second launch.

After acceptance, an identical replay MUST return the original job's current
JobResult, waiting as usual even if still running. A different body MUST
return `422 idempotency_mismatch` with `retry: false` and no side effects.
Bindings survive daemon restarts and expire only with job retention.
Retention pruning only removes finished jobs (those with an exit record and
no longer running) together with their `exec` key bindings so expired keys
report `404 not_found` on `op.get` and never leave dangling index entries.
A finished job MUST be kept until at least 24 hours after it ended. Retention
limits, including a maximum count, a maximum age, and command-line overrides,
MUST NOT remove a job that ended less than 24 hours ago.
After expiry clients MUST check the outcome before attempting a new job.

### 7.1 Other mutations and op.get

For `mutate` ops other than `exec`, the key binding lives in
`journal/keys/` (ADR-0012) and follows the order of §17.1:
1. Reserve: atomically create the binding `{op, body, state: reserved}`
   before anything else; an existing one is `409 conflict` while not
   final. A different body under the same key is
   `422 idempotency_mismatch` in every state.
2. Prepare: after the `begin` line, store the complete result the request
   will return (`state: prepared`, with `seq`) before changing any file.
   Every result field (hashes, `replaced`, `diff`, …) is known beforehand.
3. After the `end` line, mark the binding `done` (success), delete it
   (failure proven to have changed nothing, §17.1 "Failures"), or mark it
   `unknown`. Only a binding whose request never reached `begin`, or whose
   states were found back at `pre`, is ever deleted.

The binding records the `seq` of its `begin`; recovery and `end` only
act on the binding whose identity, op, key and `seq` all match, so an
old `end` can never finish a later binding that reuses a released key.

An identical replay of a `done` binding returns the stored result
without acting. Of an `unknown` binding (§17.1 recovery) it returns
`409 conflict` with `detail: {reason: "outcome_unknown", seq}` and never
acts. Ops without effects `mutate` have no key binding. A request that
changed nothing and found no binding is simply executed.

`op.get` — effects: read. Args `{key, op?, job?, view?}` →
`{key, op, state: pending|done|unknown, result?, untrusted}`. Look the key
up in the caller's own scope, in the exec index and in `journal/keys/`.
`job.input` keys (rev 4) are never looked up without `job`, so the lookup
above (and `ambiguous_key`) ignores them. With `job`, only that job's input
log is searched, under its input lock and after the recovery of §12.9
step 1: found and committed → `done` with the result a replay would
return; found but still staged (`audit_pending`, §12.9 step 3) →
`pending`; else `404 not_found`; the exec index and `journal/keys/` are not searched, so a
key also used for an `exec` is not ambiguous. `job` with an `op` other than
`job.input` is `400 bad_request`.
If it exists for more than one op and `op` is absent, answer
`400 bad_request` with `detail: {reason: "ambiguous_key", ops}`. Unknown,
released or expired keys are `404 not_found`. `pending` covers
`reserved` and `prepared`: ask again, never resend. For `exec`, `result`
is the job's current JobResult rendered with `view`; otherwise the stored
result. `untrusted` is the op's own list (§14.5) prefixed with `result.`.

## 8. Discovery

### whoami — effects: read
Result: `{"host": <name>, "proto": "ych/1", "rev": <uint>, "host_id": <id>}`.
MUST require authentication; no side effects; not journaled; answers
during lockdown.

`host_id` (rev 3, ADR-0010) is 32 lowercase hex digits from 128 random
bits, created on first start in `<state_dir>/host_id` and stable across
restarts. Deleting the state dir creates a new id.

### hello — effects: read
Result: `{rev, host_id, server, features: [], locked, limits: {max_wait_ms,
max_body, max_jobs}, host: {os, arch, name, shell, now}}`.

## 10. Sessions

A session is a durable server record, not a persistent shell. Store name,
cwd (initially home), shell, base environment and overrides including
removals. Capture the login environment once on creation with
`bash -lc 'env -0'` where available. Bound capture by 5 s, whatever the
request's `wait_ms`: on failure the session keeps the daemon environment for
good, so a short call must not cut the capture off. Never expose the base
environment or values in a session response.

| POST op | effects | args | result |
|---|---|---|---|
| `session.open` | idempotent | `{name}` | create if absent, return snapshot |
| `session.get` | read | `{name}` | snapshot |
| `session.set` | idempotent | `{name, cwd?, env?}` | updated snapshot |
| `session.list` | read | `{}` | `{sessions: [snapshot], untrusted}` |
| `session.close` | idempotent | `{name}` | `{closed: bool}` (true if removed) |

Snapshot = `{name, cwd, shell, env: [names], untrusted}`. List only names
overridden or removed. Names are nonempty opaque strings, never paths.
Get/set on an absent session MUST return `404 not_found`. Set atomically
patches supplied fields. Resolve relative cwd against home, reject invalid
directories, and treat null environment entries as removals. Close leaves
jobs intact. A late update MUST NOT recreate a closed session or modify
a replacement with the same name.

Each exec opens its session if absent and starts a fresh process there.
Apply session overrides to base_env, then noninteractive defaults and
per-call overrides. Explicit exec cwd/env are local to that launch.
For `sh`, an EXIT trap records cwd and exported environment (NUL-delimited).
Only when the job finishes within the **original** exec wait (counted as in
§11, its 500 ms minimum included) and capture succeeds, atomically merge
changes relative to launch into the session.
Concurrent updates to the same field use last writer wins. Report the
resulting cwd and changed variable names in `sticky` when changes were
committed. No values, functions or aliases. argv, subsequent waits and
idempotency replays MUST NOT apply changes.

## 11. Time budget

`wait_ms` defaults to 10 000 and is clamped to `limits.max_wait_ms` (55 000).
A waiting call returns as soon as the job is final or `awaiting_input`
(§12.10), or when `wait_ms` elapses, with the current state. Its last
evaluation (§12.10, at most 300 ms) may end after `wait_ms`; rendering the
answer's `out.view` is not part of either bound. For `exec`, `wait_ms` counts
from the receipt of the request, so opening the session (§10) is part of it.
However long that took, the wait left once the job has started is never less
than 500 ms, or than `wait_ms` if that is smaller. Clients SHOULD keep each
request ≤ 50 s and loop.

## 12. Jobs

### exec — effects: mutate
Args (unknown fields rejected):

| field | type | meaning |
|---|---|---|
| `argv` | [string] | program and arguments, executed without a shell |
| `sh` | string | script passed as a single argument to the host shell (`bash -c`, else `sh -c`) |
| `cwd` | string? | working directory, relative paths are relative to the user's home |
| `env` | {string: string \| null}? | overrides; `null` removes |
| `timeout_ms` | uint? | job lifetime; on expiry: TERM to the group, KILL after 5 s |
| `wait_ms` | uint? | how long this call waits |
| `view` | View? | rendering of `out.view` |
| `session` | string? | session name (default `main`, see §10) |
| `keep_background` | bool? | wait for remaining group members (default false) |
| `note` | string? | recorded with the job |
| `stdin` | `"null"` \| `"pipe"` \| `{text}`? | rev 4, §12.9; default `"null"` |
| `pty` | `{cols?, rows?}`? | rev 4: run in a terminal (§12.12) |

Exactly one of `argv` (non-empty) or `sh` MUST be given. The job starts with
stdin as given by `stdin` and these environment defaults (overridable via `env`):
`PAGER=cat GIT_PAGER=cat SYSTEMD_PAGER= MANPAGER=cat GIT_TERMINAL_PROMPT=0
GCM_INTERACTIVE=never DEBIAN_FRONTEND=noninteractive PIP_NO_INPUT=1
PYTHONUNBUFFERED=1 NO_COLOR=1 TERM=dumb`.
Result: JobResult after waiting `wait_ms`. The wait also ends when the job
is `awaiting_input` (§12.10).

### JobResult
```
{ job: "j<N>", state, exit?: {code?, signal?}, t: {start, end?, dur_ms},
  cwd, session, stopped?: uint, sticky?: {cwd, env: [names]},
  out: {stdout_bytes, stderr_bytes, lines, cursor, oldest_cursor, dropped?, truncated, view},
  input?: {mode: "pipe"|"pty", open, queued}, prompt?: {text, kind, since_ms},
  untrusted: ["out.view", "cwd", ...] }
```
- `out.incomplete` (rev 4) is true when a terminal job became final before
  its output pipe was confirmed to have reached its end (§12.12), or when
  writing the job log failed; the log may lack its last bytes.
- `input` (rev 4) is present for jobs started with `stdin: "pipe"` or
  `pty`: `open` is false once `eof` was delivered, the pipe broke or the
  job is final; `queued` counts accepted `job.input` calls not yet fully
  delivered (§12.9).
- `prompt` (rev 4) is present exactly when `state` is `awaiting_input`
  (§12.10); `prompt.text` is listed in `untrusted`.
- `state`: `running` | `awaiting_input` | `exited` | `killed` (ended by a
  signal) | `timed_out` | `lost` (supervisor gone without an exit record).
- `timed_out` means the timeout fired while the job was still running (for
  `keep_background`, while its group was non-empty). A job that exits on its
  own at the deadline may report either `exited` or `timed_out`. The
  supervisor MUST NOT signal the group after the main process is reaped.
- `cursor` counts log bytes since launch, including rotated bytes (§13).
- `view` controls rendering (§13.4). See §14 for untrusted fields.

### 12.2 Completion and cleanup (ADR-0009)

On main process exit the shim MUST by default send TERM to remaining
members of the job process group, then KILL survivors after 5 s. Report
the number targeted by cleanup as `stopped` (may omit zero). Preserve the
main process exit status. With `keep_background: true`, keep the job running
until the group is empty. Signals and the original timeout still apply to
the entire group. Processes that leave the group are outside supervision.
An inherited output pipe MUST NOT delay completion indefinitely.

A group scan may have no result (for example, its deadline passed or a
`/proc` read failed and `getpgid`/`getsid` could not resolve it). No result
means the group state is **unknown**; the shim MUST NOT treat it as an empty
group. The wrap-up MUST be bounded: with `keep_background: true`, after the
main process exits the shim waits for the group with a 10 s no-result budget.
A scan that confirms the group empty ends the wait at once (nothing is
targeted, so `stopped` is zero and may be omitted); a scan that confirms live
members keeps waiting without signalling and resets the budget; when
consecutive no-result scans total 10 s the shim MUST NOT signal the group,
MUST publish the exit record omitting `stopped` (unknown) and exit. The same
10 s no-result budget applies after timeout cleanup has sent TERM/KILL.
Whenever the number targeted by cleanup is unknown, the exit record omits
`stopped`; it is never guessed.

The shim atomically publishes the exit record after completion. On restart
the daemon MUST prefer this record, otherwise check shim pid and start
time, then recheck the record before declaring the job lost (ADR-0005).

### 12.3 Windows profile (P4, ADR-0017)

Windows 10 / Server 2016 or later. The rest of this specification applies
with the differences below. A later revision that adds a feature says
whether Windows offers it.

- **Revision 4 (§12.9).** `exec.stdin: {text}` is supported. `stdin: "pipe"`
  and `pty` are not: they answer `501 unsupported_feature` with
  `detail.feature` `"stdin_pipe"` or `"pty"`, and `hello.features` lists
  neither. `job.input` therefore only ever finds jobs started with stdin
  `null` or `{text}` and answers `409 conflict` with `detail.reason`
  `no_input`.

- **Accounts.** ychd runs under the host owner's account, never as
  LocalSystem, so jobs run as that account in session 0 (no desktop: windows
  of GUI programs are not visible). It is installed in one of two modes, never
  both at once:
  - `task` (the default, ADR-0018): the scheduled task `\ych`, logon type
    S4U, highest run level. No password is asked for or stored, and a changed
    password needs no reinstall. An S4U logon has no credentials of the user:
    jobs cannot use network resources with the user's Windows identity,
    EFS-encrypted files, or secrets protected for the user with DPAPI
    (Credential Manager included).
  - `service`: a Windows service that logs on with the account's password,
    given to the SCM at install and never handled by ychd.

  Install records the account's SID, the absolute state path and the mode in
  `service.json` (`{"sid","state_dir","mode"}`; a missing `mode` means
  `service`) under ychd's own state root (protected by its private DACL). The
  host-local commands of §17.4 are supported for that account in any session,
  elevated or not; each resolves the state path to an absolute path before
  use, takes the expected SID, state path and mode from that `service.json`,
  and reads the installed definition for that mode: for `service` the
  `lpServiceStartName` and ImagePath (`lpBinaryPathName`) through
  `QueryServiceConfigW` (the SCM reports a local account as `.\name`, which is
  resolved as `COMPUTER\name`, never as an unqualified name); for `task` the
  principal's user and the command line of the only action of the registered
  task `\ych`, read through the Task Scheduler. It cross-checks that account's
  SID, reads ychd's actual config from the `--daemon-config` argument of that
  command line, resolves its `state_dir` by the rule that relative paths are
  relative to the config file's directory, and compares that state path with
  the one recorded in `service.json`; the caller's token user SID must match
  before any write. `run_as` in a caller-supplied config is not trusted, and a
  missing, malformed or inconsistent `service.json`, an unknown `mode`, a
  definition that is missing or cannot be read, a SID mismatch or a state-path
  mismatch (the SID, the `service.json` path and ychd's actual state must all
  agree) is refused (`Refused`) and leaves the lock file unchanged. The other
  mode is never consulted instead.
  Resolving the state path first means a copied config with a relative path
  cannot redirect the check to another state directory. Other accounts,
  administrators included, are refused by the access rules below and leave
  the lock file unchanged.
- **Task mode.** The task `\ych` starts ychd at boot and, by a trigger that
  repeats every minute and does nothing while ychd runs, within about a
  minute after it ended for any reason. Task Scheduler runs every task in a
  Job Object. ychd checks that job at startup and logs it if it allows
  neither explicit nor silent breakaway. Shims leave the task's job as below
  where Windows allows it; then ending the task or restarting ychd does not
  affect running jobs.
  ychd is stopped through a named event whose DACL admits only the account,
  Administrators and SYSTEM; it then shuts down as on SIGTERM on Linux.
  `ych daemonctl restart` does this and starts the task again.
- **Job Object.** The shim creates one Job Object per job, named
  `Global\ych-<shim_pid>-<shim_start>` (decimal values of the shim's own
  `pid.json` fields, so the name is unique per shim and follows from the
  record), and fails if the name exists. Its DACL grants SYSTEM full access
  and the job's account only query, terminate and synchronize (mandatory
  label medium); its limits are kill on job close and no breakaway, so no
  process can leave the job. The child is created suspended inside the job
  (`PROC_THREAD_ATTRIBUTE_JOB_LIST`), without a window; no Job or
  supervision handle is inheritable, and the standard input, output and
  error handles are passed to the child only through
  `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`. If `CreateProcessW` with
  `PROC_THREAD_ATTRIBUTE_JOB_LIST` returns `ERROR_ACCESS_DENIED`, it is
  retried once with `CREATE_BREAKAWAY_FROM_JOB`; a second failure fails the
  start, so a child never runs outside its job. The shim itself is started
  detached from the daemon's Job Object (`CREATE_BREAKAWAY_FROM_JOB`), so
  stopping or restarting the service does not affect running jobs. If Windows
  denies breakaway twice, the shim is started without it; breakaway can also
  leave the shim in an enclosing job (nested jobs). In both cases the shim
  runs inside that job and ychd logs once that jobs may end when ychd is
  stopped or restarted. A job ended that way has no `exit.json` and is
  reported as `lost`. `pid.json` (`pgid` = child pid) is published before the child is
  resumed. Any failure after the child was created terminates the job and
  waits for the child before `exit.json` is published with `error`. The
  supervision loop waits at the same time for the main process to exit,
  `ActiveProcesses` to reach zero (for `keep_background`) or a termination
  failure, and any of these wakes it; if a TERM or KILL
  `TerminateJobObject` call fails or its wait times out within the fixed
  total budget, the shim writes `child <pid> unterminated` to stderr, exits
  non-zero and does not publish `exit.json`. The
  shim keeps its job and child handles until cleanup ends; every other
  opener closes its handle before returning. If the shim dies, the job's
  processes die with its last handle (the job is then `lost`).
- **Identity.** A process runs if it can be opened for query and synchronize
  access, a zero-timeout wait on it times out and its creation time can be
  read; anything else, a failed wait included, is not running. The creation
  time (100 ns units since 1601) is its start token. A job is verified
  through one handle opened by the name its record gives: the record has
  `child_start`, the job's limits are the shim's, and ownership is proved
  jointly by opening the job by name and the shim's creation time matching
  `shim_start` (the shim holds its job handle until cleanup ends). While
  the recorded child still runs it must also pass
  `IsProcessInJob(child, job)`; when the child has exited and only
  descendants remain, the first two prove ownership, so the job can still
  be verified and `ych panic` can act on it. A non-zero active count alone
  does not prove ownership; a missing piece of the proof required in the
  case at hand makes the result `Refused`.
  (The shim is not itself in the job, so membership is checked on the
  recorded child.) When the shim is alive with matching creation time, the
  job is running, not gone, when
  (a) the recorded child still runs with `child_start` and passes
  `IsProcessInJob(child, job)`, or
  (b) the main process has exited but the job still has processes
  (`JobObjectBasicAccountingInformation.ActiveProcesses > 0`).
  A failed query or refused access yields `Refused`, never gone; a live
  shim whose creation time does not match `shim_start` is also `Refused`,
  and so is a job that still exists after its shim is gone. Gone holds only
  when opening the job by name returns `FILE_NOT_FOUND`, `pid.json` is
  readable, and no shim process exists (not running or exited); a missing
  or unreadable `pid.json` is `Refused` (panic does not skip such a job).
  Verification and delivery use that one handle.
- **Signals and timeouts.** `KILL` and `TERM` terminate every process of the
  job at once (`TerminateJobObject`). There is no TERM → 5 s → KILL
  sequence: `timeout_ms` (§12) and the cleanup of §12.2 terminate at once
  too. `INT` and `HUP` are never delivered (`delivered: false`, the job
  keeps running). `delivered` is true only when a verified job was
  terminated (`TerminateJobObject` succeeded).
- **Exit records.** Termination sets the exit code of every process in the
  job to `0x5943000F` (`TERM`, also used by the timeout) or `0x59430009`
  (`KILL`, also used by §12.2 cleanup and `ych panic`). A main process that
  ends with one of these values is reported with that `exit.signal` and no
  `code`. Any other value is `code` (the 32-bit value read as signed). Known
  limit: a program that exits with one of these values itself reads as
  killed, and a program ended by another tool reads as exited with that
  tool's code. Cleanup (§12.2) runs if the job still has processes 500 ms
  after the main process exited (a console host ends shortly after the
  last process that used its console). `stopped` counts the processes in
  the job when cleanup terminated it, as the job reports them: this
  includes any console host (`conhost.exe`) Windows started for the job's
  processes, so it can be larger than the number of programs left behind
  and differ between Windows versions; it is never adjusted by process
  name.
- **Programs and shell.** `argv` is joined into one command line with the
  Microsoft C runtime quoting rules; programs that parse their command line
  differently (such as `cmd.exe`) may see other arguments. An `argv`
  element (the program name or any argument) that contains NUL is a start
  error with code 126 whose `error` names NUL, as on Linux; the shim never
  starts a program with a truncated command line. A program name
  without a directory is looked up in the job's `PATH`, as given when it has
  an extension, otherwise as `<name>.exe`, then `<name>.com`. Only `.exe`
  and `.com` files run; any other file (`.bat`, `.cmd`, `.ps1`, …) is a
  start error that says to use `sh`. `sh` uses `pwsh` if a directory in the
  daemon's `PATH` has it at startup (relative entries are skipped), else
  `powershell.exe`. The script is written verbatim
  to `script.ps1` in the job directory (UTF-8 with BOM) and run by a wrapper
  `wrap.ps1` with `-NoProfile -NonInteractive -ExecutionPolicy Bypass
  -File`. The wrapper sets the console and pipeline encodings to UTF-8,
  invokes the script, and on exit writes the sticky capture (§10). The exit
  status is the script's `exit N`, else the exit code of the last native
  program it ran, else 0. A terminating error that escapes the script is
  written to stderr and gives 1.
- **Environment and paths.** A session's base environment is the daemon's
  (no login capture, §10). Variable names are case-insensitive: the daemon
  folds ASCII letters in names to upper case wherever it stores, merges or
  reports them, so a later entry in the order of §10 replaces an earlier one
  that differs only in case. Names that start with `=` (Windows' hidden
  per-drive current directories such as `=C:`, and `=ExitCode`) are not
  variables: the daemon leaves them out of the base environment and the
  shim never passes them to a job; a request that sets an empty name or
  one containing `=` or NUL gets `400 bad_request`, as on Linux.
  Canonical paths use the extended-length form (`\\?\C:\…`,
  `\\?\UNC\…`). The shim starts the job in the same directory without
  the prefix, and the daemon canonicalizes a captured cwd before it
  compares it with the launch cwd.
- **Private files and secrets.** Private means a DACL that grants access
  only to the daemon's account, SYSTEM and Administrators. At startup the
  daemon distinguishes a new `<state_dir>` root from an existing one: a new
  root gets the fixed protected DACL (with `SE_DACL_PROTECTED` set on that
  root only); an existing root is validated per ACE, and an extra allow ACE
  rejects startup and is listed, without changing any ACL. The root is
  prepared as the first startup step before anything else under the state
  directory is touched: first `prepare_private_root(state_dir)` (create the
  root with the fixed protected DACL in one step, or validate the existing
  root; a root that appears during startup counts as existing), and only
  then `hostid::init` (the host_id file is neither created nor modified when
  the root is rejected), subdirectories (`jobs`, `secrets`, ...), the log
  and the install identity record (`service.json`); `JobStore::new` must not
  create subdirectories before the root is prepared. A failure stops startup
  before any of them is created, and a new root is never validated as an
  existing one. The protected bit is used only on the state root; children
  are created normally and inherit it, without needing the protected bit
  themselves. Validation inspects the effective DACL per ACE: any allow ACE,
  explicit or inherited, for another SID rejects the file with an error
  telling the user to fix it as documented; the daemon never silently
  clears ACEs. Where Linux requires mode 0700 or 0600 (§12.7, §14), Windows
  requires such a DACL and an owner among those three, and refuses other
  secret files the same way. A secret is opened first
  (`FILE_FLAG_OPEN_REPARSE_POINT`); its object type, owner and DACL are
  validated on that handle, and its content is read from the same handle.
  There is no sudo wrapper.
- **Files.** There is no POSIX owner or mode: `mode` in `fs.write`,
  `fs.mkdir` and `put.begin` is `501 unsupported_feature` (`detail.feature:
  "mode"`), and `fs.stat` omits `mode`. Content is written to a temporary
  file created in a private staging directory with an explicit protected
  DACL containing only the daemon's account and SYSTEM (it does not inherit
  the directory's ACL); the file is written, flushed and `sync_all`ed before
  any rename publishes it. A transfer spool (`put.begin` and a resumed
  upload) is created with such an explicit protected DACL and lives in a
  private staging directory under the state root, not in the target
  directory; when a resumed upload reopens an existing spool it does not
  trust the security descriptor supplied for the open, but reads the actual
  DACL back after opening and checks it with a spool-specific validation
  (not the general private check): the DACL must carry `SE_DACL_PROTECTED`
  and its ACE set must exactly equal the set written when the spool was
  created (the service account and SYSTEM; if creation did not include
  Administrators it is not accepted), and a missing, extra or inherited ACE,
  or an unprotected DACL, refuses the resume with an error without changing
  any ACL. The private staging directory of `put.commit` must be on the
  target's volume: when the target and the state root are on different
  volumes, the spool is created in a sibling private staging directory on
  the target's volume (same protected DACL); if that directory cannot be
  created, `put.begin` fails and does not fall back to a weaker ACL. A
  `put.commit` that fails before the new content is published (the cases
  listed below) can be resumed with the same transfer and `have` list:
  chunks already written are kept and not uploaded again. Once the new
  content is published, or when the `1177` move-back fails, the transfer is
  over and cannot be resumed, whether the call succeeded or failed.
  `put.commit` moves the spool into the target's private staging directory
  before publishing. Inheritance is restored only after the final name is
  in place, never before the rename:
  - `New`: the target is moved into place and its DACL is then reset to
    inherit from its directory (`UNPROTECTED_DACL_SECURITY_INFORMATION`
    with explicit ACEs empty; never a NULL DACL). A failure before this
    `MoveFileExW` succeeds leaves the target unchanged and the transfer
    resumable; after it succeeds the transfer is over. If resetting the DACL
    to inherit then fails, the target stays in place with the protected
    private DACL it had in staging (more restrictive than intended, never
    less), the error is returned and its detail and the log name the target
    path; the target is not deleted.
  - Existing target: replacing a file keeps the replaced file's DACL and
    attributes. `ReplaceFileW` is given a backup name in the same private
    staging directory and is never called with
    `REPLACEFILE_IGNORE_MERGE_ERRORS`. Before `ReplaceFileW` is called, the
    target's DACL is read on the target handle and remembered as
    `old_dacl`. Failures before the new content is published leave the
    target unchanged and the transfer resumable: a failure injected before
    `ReplaceFileW`, `1175` (`ERROR_UNABLE_TO_REMOVE_REPLACED`) and `1176`
    (`ERROR_UNABLE_TO_MOVE_REPLACEMENT`, with the original name unchanged
    when a backup name was given) only clean up; `1177`
    (`ERROR_UNABLE_TO_MOVE_REPLACEMENT_2`, the old target was renamed to the
    backup) moves the backup back to the original name with `MoveFileExW`,
    and when that succeeds only cleanup runs. Once the new content is
    published the transfer is over and cannot be resumed: the target's DACL
    is read back and compared with `old_dacl` (protection bit and the same
    ACEs in the same order); when it matches, the backup
    is deleted and success is returned. When it differs, `old_dacl` is
    written back to the target exactly as it was read
    (`SetKernelObjectSecurity`; `SetSecurityInfo` would recompute the
    inherited ACEs from the directory) and the DACL is read back once
    more; if it now matches, the backup is deleted and success is returned.
    When that write fails or the DACL still differs, the target is set to a
    private protected DACL (only the daemon's account and SYSTEM), the
    backup is kept, the error is returned and its detail and the log name
    the backup path; the old bytes are not restored automatically. Only
    when the `1177` move-back fails is the target missing: the backup is
    kept, the error is returned and its detail and the log name the backup
    path, and the transfer ends. The backup of an ordinary successful `ReplaceFileW`
    replacement is deleted after success, and a temporary file is deleted
    after the operation. The read-only attribute is cleared for the
    replacement and restored afterwards; when the replacement fails and the
    attributes cannot be restored, the error says so and its detail and the
    log name the target path. These errors are reported the same way by
    every operation that writes files (`fs.write`, `fs.edit`, `put.commit`,
    `undo`).
  - A file recreated by `undo` (§17.3) is private. If another file appears
    at the path before the recreated file is moved into place, `undo` fails
    and leaves that file unchanged.
  Directory fsyncs are skipped. Known limits: a rename completed just before
  a power loss may be lost; when repairing a replacement's DACL after
  publishing fails (the write-back fails or the DACL still
  differs), the new content stays in place with a private protected DACL
  (only the daemon's account and SYSTEM) and the backup is kept, without
  restoring the old bytes automatically.
- **Machine state.** `host.info` (§18.3) reads the OS name and version,
  uptime, CPU count, memory and fixed drives. The swap figures are
  estimates: `swap_total` is the commit limit minus physical memory,
  `swap_free` the available commit minus available physical memory, both at
  least 0 and `swap_free` at most `swap_total`.
  `load` is `[0, 0, 0]`, and `listeners`, `failed_units` and `errors` are
  empty; each of these four adds one line to `notes`. Free space (§16.1,
  §18.3) is the space available to the daemon's account.
- **Lockdown.** `ych lockdown`, `ych unlock` and `ych panic` first verify
  the caller against `service.json`, the installed service or task and its
  actual state path as in "Accounts"; a mismatch or missing or
  inconsistent identity data is refused (`Refused`) before any write and
  the lock file is unchanged. An authorized `ych panic` writes the lock
  first; a later delivery failure is reported and keeps the lock. When
  `ych panic` (§17.4) cannot terminate a job (not verified, or access
  refused), it records the job as refused, names each such job and exits
  with status 1; the lock stays in place. After a delivered termination it
  polls `ActiveProcesses` on the same verified handle to zero within a
  fixed bound (10 s) before counting the job as stopped; if the wait times
  out the outcome is reported as "delivered but not stopped", an
  independent failure not listed among refused jobs, and the command exits
  non-zero. Enumeration or query errors always fail the command and are
  never treated as zero active processes; only refused jobs are listed as
  refused, and "delivered but not stopped" is not one of them. A job whose
  Job Object no longer exists counts as stopped. Panic never exits 0 while
  a job is still running: 0 requires that active processes of the job are
  confirmed zero (`ActiveProcesses == 0`); rerunning `ych panic` while the
  same job still has `ActiveProcesses > 0` delivers again and polls to
  zero, returning 0 once it reaches zero. An unresolved refused job keeps
  the exit status non-zero; otherwise the command returns 0 once the
  remaining jobs are confirmed zero. Linux keeps its current exit codes and
  Unix never produces `Refused`.

### 12.7 Noninteractive helpers

Editors MUST fail promptly with guidance to use ych edit. On Linux the
sudo wrapper adds `-A` unless `-A`, `-S` or `-n` is supplied. The local
askpass helper reads the host-only mode-0600 sudo secret. Provision it
interactively on the host only. Never put it in argv, logs or responses.

### job.wait — effects: read
Args `{job, wait_ms?, view?}` → JobResult. Returns at once if the job is
final or `awaiting_input`, otherwise when it becomes either or `wait_ms`
elapses (§11).

### job.get — effects: read
Args `{job, view?}` → JobResult, no waiting.

### job.output — effects: read
Args `{job, since?: uint = 0, max_bytes?: uint = 65536 (≤ 1 MiB), redact?: bool = true}` →
`{job, state, cursor, next, oldest_cursor, dropped?, eof, data, untrusted:["data"]}`.
`data` never ends inside a UTF-8 sequence unless the log ends there; `next` is
the cursor to continue from; `eof` is true when the job is final and `next` is
the end of the log. If `since` < `oldest_cursor`, data starts at
`oldest_cursor` and `dropped` gives the gap (§13).

### job.list — effects: read
Args `{}` → `{jobs: [{job, state, exit?, start, end?, cmd}]}`, newest first,
at most 50.

### job.signal — effects: idempotent
Args `{job, signal: "INT"|"TERM"|"KILL"|"HUP"}` → `{job, state, delivered}`.
The signal goes to the job's whole process group (for `pty` jobs: every
process in the terminal's session, §12.12). Signalling a final job is
not an error (`delivered: false`).

### 12.8 job.lines — effects: read
Args `{job, from?, to?, grep?, context?: uint = 2 (≤ 10), max_matches?: uint
= 20 (≤ 200), budget?: uint = 8000 (≤ 65536)}` → `{job, state, lines:
[{n, stream, text, hit?}], matches, truncated, gaps?, untrusted:
["lines[].text"]}`.

Read the same masked text views use (§13.2 windows and region starts,
§14 masking), so patterns, hits and `matches` only ever see masked text. Normalize as in §13.3 but never collapse
repeated lines; shorten lines over 1000 bytes in the middle with `…`.
`n` is the original line number. Without `grep`, return lines `from`
(default 1) to `to` (default last) in order. With `grep` (Rust regex
syntax, at most 1000 characters; invalid patterns are `400 bad_request`
with `detail.reason: "pattern"`), return matching lines (`hit: true`) in
`[from, to]` with up to `context` lines on each side, merged and in log
order. After `max_matches` hits, stop collecting but keep counting:
`matches` counts every hit in the scanned text. Each returned line costs
its `text` bytes (UTF-8) plus one; stop collecting when the next line
would exceed `budget`, and never hold more selected lines in memory than
the budget allows. `truncated` is true when lines were left out for budget or
`max_matches`, or a line was shortened. `gaps` lists requested ranges
that were not scanned (rotation, or outside the view windows). See
`vectors/lines/`.

### 12.9 Input — rev 4

`exec.stdin` sets the job's standard input:
- `"null"` (default): `/dev/null`. The job never accepts input and is
  never `awaiting_input`.
- `{text}`: the UTF-8 bytes of `text`, then end of file. They are stored in
  the job directory before the job starts and are never journaled or
  returned.
- `"pipe"`: a pipe the shim keeps open. Data arrives through `job.input`
  until an `eof` item, a broken pipe or the end of the job.

`stdin` together with `pty` is `400 bad_request` (a terminal job reads
the terminal). A platform without the feature answers
`501 unsupported_feature` with `detail.feature` `"stdin_pipe"` or
`"pty"`. `hello.features` lists `stdin_pipe` and `pty` where supported
(`pty`: tmux 3.2 or later found; the daemon looks once and keeps the
answer until it restarts, §12.12).

`job.input` — effects: mutate. Args `{job, items: [Item]}` with 1–64
items, each exactly one of (a field given as JSON `null` counts as given
and is invalid, so `{text: "a", eof: null}` is `400`):
- `{text}`: the bytes of `text` verbatim (typed literally on a terminal,
  so `"\n"` is Ctrl-J there);
- `{line}`: `text` followed by end of line: `\n` on a pipe, the Enter key
  on a terminal;
- `{secret: name}`: the value of host secret `name` (name rule of §15.6)
  followed by end of line as for `line`. The value never travels in
  requests, responses, logs, the journal or the job directory, and is
  never placed in the argv or environment of any process: the shim reads
  it from the secret store when it delivers the item and writes it to the
  pipe, or to the terminal through a tmux paste buffer loaded on the tmux
  client's standard input and deleted by the paste (ADR-0016). Typed
  `text` and `line` go to the terminal the same way;
- `{key: name}`: terminal jobs only. One of `Enter`, `Tab`, `Escape`,
  `BSpace`, `Space`, `Up`, `Down`, `Left`, `Right`, `Home`, `End`,
  `PageUp`, `PageDown`, `Delete`, `Insert`, `F1`–`F12`, `C-a`–`C-z`,
  spelled exactly so (`F1`…`F12` without sign or leading zero, lowercase
  letter after `C-`);
- `{eof: true}`: pipe jobs only, last item only: close the pipe after the
  preceding items.

Handling, after the checks of §5.10 (the key is checked before the body
is decoded); steps 1–3 run under the job's input lock, step 4 does not:
1. **recover**, then look the key up. Recovery goes through the records
   of the input log above `input.commit` (staged by a call that did not
   finish; such records are accepted calls) in order of `n`. For each, it
   looks for the journal event of the same job and `n` after the record's
   `after_seq`, verifying the whole journal (§17.1):
   - found at or below the published journal head: the event is durable
     (§17.1); advance `input.commit` over the record;
   - found past the published head (its fsync or the head update failed,
     so the line may exist only in memory): not proof; stop, the record
     stays staged until the journal's startup recovery has fsynced and
     published the line;
   - not found, and the journal verifies: append the event
     (`recovered: true`) and, once that append succeeded, advance
     `input.commit`; a failed append (either kind) stops;
   - the journal does not verify (a bad line anywhere, a broken chain, a
     head that matches no line): stop without appending.
   Recovery never writes a second event for a record and never commits a
   record whose event is not durable; a stop leaves that record and the
   later ones staged. The same recovery
   runs for every non-final job with an input log when the daemon starts,
   after the journal's own recovery (§17.1). Then look the key
   up in the job's input log (keys of `job.input` are scoped to identity
   **and job**, §7). An identical body is a replay: answer with the
   original `n` and the current `state`, `delivered` and `input`, also
   after the job ended. A different body is `422 idempotency_mismatch`;
2. otherwise refuse without recording anything, checking in this order:
   unknown job
   `404 not_found`; invalid items `400 bad_request` with `detail.reason`
   `items`, `not_pty` (a `key` for a pipe job) or `not_pipe` (`eof` for a
   terminal job); an unknown secret `400 bad_request` with reason
   `unknown_secret` and `detail.name`; then `409 conflict` with
   `detail.reason` `no_input` (stdin `null` or `{text}`), `job_final`
   (with `detail.state`) or `input_closed` (delivery stopped, or an
   accepted record contains `eof`, delivered or not);
3. **stage, journal, commit**: append the call to the input log as record
   `n` (1, 2, … per job) with the journal head `seq` as `after_seq`, and
   fsync; append the journal event (§17.1); then write `input.commit {n}`
   atomically. The shim delivers only records at or below `input.commit`,
   so nothing is typed before its event is in the journal. A failed
   journal append is one of two kinds:
   - **not written** (it failed before the first byte reached
     `journal.jsonl`): cut the input log back to its previous length,
     fsync, and answer `500 internal`; nothing was accepted;
   - **unknown** (writing had started: the line may be in the file even
     though the journal head was not published): keep the record staged
     and answer `409 conflict` with `detail: {reason: "audit_pending", n}`.
     The call is accepted as record `n`; it is journaled once (step 1
     never appends a second event) and delivered once step 1 finds its
     event durable — at the latest after a daemon restart, whose journal
     recovery fsyncs and publishes a complete line.
     Until then replays get the same answer. While the journal cannot be
     appended (for example a damaged chain), such input is never delivered.
   If cutting back the input log fails, treat the failure as unknown;
4. wait up to 1 s for the shim to deliver record `n`, then answer.

Result `{job, n, state, delivered, input, untrusted: []}`; `delivered` is
true once every item of record `n` was written to the pipe or terminal.
The shim delivers records in order of `n`, the items of a record in
order, and a record completely before the next. A write blocks while the
job does not read. A broken pipe, or a secret that cannot be read at
delivery, stops delivery: nothing more is written, a pipe is closed (a
terminal stays), and `input.open` becomes false; undelivered records stay
`queued`. `queued` counts committed records not yet delivered.

### 12.10 awaiting_input — rev 4

A non-final job whose `input.open` is true is reported as
`awaiting_input` when, at the time of the query, all of these hold:
1. `input.queued` is 0;
2. **quiet**: no output for at least 1000 ms, counted from the later of
   the arrival of the last output byte and the last delivery of input
   (from the job's start if neither happened yet);
3. at least one of:
   (a) **prompt**: for a pipe job, the log does not end with a line feed
   and `prompt::detect` returns a kind for its last line: the bytes after
   the last line feed within the last 4 KiB of output (if that window has
   no line feed and more output precedes it, only the bytes after its last
   carriage return, and without one there is no prompt), normalized as in
   §13.3 and masked alone (registered values, then policy Full, scope =
   job id). For a terminal job, `prompt::detect` returns a kind for the
   cursor row of the visible screen masked as in §12.11 (window = the
   visible rows, with their context), trailing spaces removed,
   if nothing but spaces follows the cursor on that row (its unmasked text
   has at most `cursor.x` characters);
   (b) **probe** (Linux): a process of the job is blocked reading the
   job's input — in `read`, `readv`, `pread64`, `preadv` or `preadv2` on a
   descriptor that is the job's stdin pipe or terminal, or, for a
   terminal job, a process of the terminal's foreground process group in
   `select`, `pselect6`, `poll`, `ppoll`, `epoll_wait`, `epoll_pwait` or
   `epoll_pwait2`. A process whose system call cannot be read counts as
   not blocked.

`prompt` = `{text, kind, since_ms}`: `text` is the line examined in (a),
shortened to 200 characters with `…` (empty if there is none); `kind` is
the detected kind, or `unknown` when only (b) holds; `since_ms` is the
length of the quiet of item 2. Detection only reads; it never changes the
job. Every evaluation of items 1–3 reads a bounded amount that does not
grow with the job's output (small state files; 4 KiB of log, whose end is
found from file sizes, never by reading the log; one `/proc` pass; one
screen capture with its context, §12.11) and gives up after 300 ms: no
step starts after that, and a capture or probe not finished by then counts
as not matching for that evaluation. Each evaluation has its full 300 ms, also the
first one and with `wait_ms: 0`, so a job already awaiting input is
reported. A waiting call (§11) starts an evaluation every 100 ms (from the
start of the previous one, not sleeping past `wait_ms`) and answers from
the evaluation that found the prompt (state, `input` and `prompt` agree),
so it reports `awaiting_input` within 400 ms after items 1–3 hold — for a
prompt printed with nothing after it, within 1.4 s of its last byte —
unless its `wait_ms` ends first. A non-waiting call (`job.get`) evaluates
once.

`prompt::detect(line)` (ych-text, `vectors/prompt/`): remove trailing
spaces and tabs; an empty line or one longer than 300 bytes is no prompt.
Otherwise the first rule that holds gives the kind:
1. `password`: the line contains, ASCII case-insensitively, `password`,
   `passphrase`, `passcode`, `pin` with no ASCII letter or digit right
   before or after it, `密码` or `口令`, and ends with `:` or `：`;
2. `confirm`: the line contains, ASCII case-insensitively, `[` or `(`,
   optional spaces, then `y/n`, `n/y`, `yes/no` or `no/yes` (spaces
   allowed around `/`), followed by the end of the line or a character
   that is not an ASCII letter;
3. `line`: the line ends with `:`, `?`, `>`, `$`, `#`, `：` or `？`.

"ASCII case-insensitively" folds only `A`–`Z` to `a`–`z`; no other
character is folded (`paſſword:` is `line`, not `password`).

### 12.11 job.screen — effects: read, rev 4

Args `{job, history?: uint = 0 (≤ 2000), budget?: uint = 8000 (64–65536)}`
→ `{job, state, cols, rows, cursor: {x, y}, alt_screen, text, truncated,
final, untrusted: ["text"]}`.

Terminal jobs only (`400 bad_request`, reason `not_pty`). `text` is the
visible screen, preceded by up to `history` lines that scrolled off above
it, as plain text without escape sequences: one line per row, trailing
spaces removed, rows joined with `\n`, trailing empty rows dropped. Mask
before the budget, with policy Full and the job id as scope, on the rows
as captured (trailing spaces kept, never trimmed before masking; each row
up to its last written cell with tmux ≥ 3.4 `capture-pane -N -T`, while
older tmux pads rows to the width it allocated, which can only mask
more), so that a value the terminal wrapped
over two or more rows is masked: a row whose estimated width (ASCII 1,
other characters 2) is at least `cols − 1` may continue on the next one;
spans are found on the rows joined with nothing after such rows and `\n`
elsewhere (with and without trailing spaces) and on the rows joined with
`\n`, and every row a span touches is masked there
(`ych_text::screen::mask_rows`). This may mask more than the logical
lines would need, never less.

**Context.** The rows to be returned (the *window*: the history lines
asked for and the visible rows) are masked together with up to
`C = ⌈65536 / (cols − 1)⌉ + 1` rows directly above them, which are then
dropped (like P in §13.2 rule 1; `ych_proto::interact::screen_context_rows`).
A row that may continue holds at least `cols − 1` bytes, so every value of
up to 64 KiB that touches the window lies inside window and context; tmux
keeps `2000 + C` history rows (§12.12), so its own limit never takes the
context of a row `job.screen` may return. The context is *cut* if rows above
it were not captured, if it has fewer than C rows while some history exists
(it then starts at the oldest row kept, and `history_size` below
`history_limit` does not prove that nothing was dropped: tmux drops a tenth
of the limit at once), or if `history_size` has reached `history_limit`.
With no history (`history_size` 0) the context is empty and not cut, as
tmux never drops history down to nothing. Then rules 2–4 of §13.2
apply, with lines = the trimmed rows joined with nothing after a row that
may continue and `\n` elsewhere, P = the context and R = the window:
- **long line**: if the context is cut and every one of its rows may
  continue (or it has no rows and the window's first row is cut), the
  window's rows up to and including the first one that may not continue
  are replaced by `[REDACTED:partial]`;
- **key block**: if R starts inside a private key block (rule 3, from P,
  cut or not, and R), the window's rows from the top through the first
  row with an END marker (all of them if none) are replaced the same way.

Reference: `ych_text::screen::mask_window`. The window is never masked
alone. While `text`
is longer than `budget` bytes, drop whole lines from the top; if one line
remains and is still longer, cut it on a character boundary so that, with
`…` (3 bytes) appended, it is at most `budget` bytes (`ych_text::screen::fit`).
`truncated` is true if anything was dropped or cut. `cursor` is the
0-based column and row in the visible screen (row 0 is its top row);
`alt_screen` is true while the program uses the alternate screen.

When a terminal job ends, its last screen and up to 2000 history lines are
saved, masked as `job.screen` masks them (policy Full, scope = job id, with
their context, which is not saved); for a final job `job.screen` answers
from that copy with `final: true` (`404 not_found`, reason `screen`, if none
was saved).

### 12.12 Terminal jobs (`pty`) — rev 4

`exec {pty: {cols?: uint = 120 (20–500), rows?: uint = 40 (5–200)}}` runs
the program in a terminal of that size; if tmux gives the terminal
another size, the job fails to start (code 126) and the program does not
run. On Linux each such job has its
own tmux server (ADR-0016) with `history-limit` `2000 + C` (§12.11);
without tmux 3.2 or later the answer is
`501 unsupported_feature` with `detail: {feature: "pty", reason: "tmux"}`,
and with reason `socket_path` if the socket path of the longest possible
job id (`<state>/pty/j18446744073709551615.sock`) would exceed 100 bytes.
and with reason `pidfd` if the kernel lacks `pidfd_open` (Linux 5.3).
All three are decided before a job id is allocated: a refused `exec`
creates no job. `pty` with `stdin` or `keep_background` is `400 bad_request`.
- The environment is as for other jobs, except `TERM`, which the
  terminal sets. What tmux adds or changes for its panes (`TMUX`,
  `TMUX_PANE`, `SHELL`, a default `PATH`) does not reach the program, and
  the program's arguments and working directory do not pass through tmux
  (tmux parses arguments as command sequences): the gate takes them from
  the job's spec.
- Everything the program writes to the terminal, including the echo of
  typed input, is logged as `stdout` in order; `stderr_bytes` stays 0.
- `input.mode` is `pty`; input stays open until the job is final or
  delivery stops (§12.9).
- The job's processes are those in the terminal's session, except the
  gate that leads it and records the program's status (ADR-0016).
  `job.signal`, `timeout_ms` (TERM, then KILL after 5 s) and the cleanup
  of §12.2 (always reaping, after the program exited) target all of them.
- **Session identity.** A pidfd keeps one process nameable, not its
  numeric id: once a process is reaped and nothing else holds the number
  (as a process group or session id), it may be reused, also for a new
  session. So a process counts as a member of the job's session only if,
  after a pidfd for it was opened and its `/proc` stat read showed the
  session id, an **anchor** is still present: a process the shim pinned by
  a pidfd earlier whose `/proc` entry (zombie or not) still shows its
  recorded start time and that session id. (A process can leave a session
  but never join an existing one, so this proves the id named the job's
  session when the member was read.) The gate is the first anchor, pinned
  at its start with its start time. It does not exit before the shim
  releases it after the cleanup (`pty.release`; at the latest 30 s after
  the program ended), so normally it holds the id throughout. While the
  gate is present, the shim pins every member it finds in its 1 s checks
  (up to 256 pins), and every member it signals; each signal goes through
  that member's own pidfd. With no anchor present nothing is signalled by
  session id: processes that can no longer be identified are outside
  supervision, like processes that leave the group (§12.2). A pinned
  process whose stat no longer shows the session id has left the session:
  it is neither signalled nor an anchor any more. A pin names one process:
  a pin whose recorded start time no longer matches its pid is dead, and
  a new process with that pid is a new candidate. `job.signal`
  (the daemon) uses the gate as its only anchor; with the gate not present
  it answers `delivered: false` and the shim's terminal-lost handling
  ends the job. `delivered` is `true` exactly when a signal is known to
  have been sent to at least one member, also when the session can no
  longer be identified part-way through (a killed job may be cleaned up
  before the daemon has gone through all members; the shim ends the rest).
- `exit` is the program's own status as the gate saw it, so an explicit
  signal gives `killed` with that signal and a timeout gives `timed_out`.
- **Normal end** (the gate recorded the status), in this order: the
  remaining members of the session are reaped (TERM, KILL after 5 s; after
  a timeout its TERM counts, so KILL follows 5 s after that TERM); the
  screen is saved (§12.11), while the gate still holds the pane; the gate
  is released; the output pipe is read to its end; the tmux server is
  stopped (normally it has already exited: tmux closes a pane whose
  process ended only after passing on all of its output, and the server
  exits with its last session); then the job becomes final.
- **Terminal lost**: the tmux server stops answering (two checks 1 s
  apart fail) or the gate exits without a status. Then: the screen is
  saved if it can still be captured; every member that can be identified
  (above) gets TERM, then KILL 5 s later, until none is left or none can
  be identified (at most 10 s); a gate still present is released last
  (and gets KILL through its pidfd if it has not exited 1 s later); the
  output pipe is read to its end; the server is stopped; the job becomes
  final as `killed` with signal `HUP`, unless the gate recorded a status
  before the shim's first cleanup signal (a status caused by that cleanup
  does not count). When the server stopped answering, `out.incomplete`
  is set: tmux may have lost output it had not passed on.
- The output pipe is `pipe-pane -O` into `ych pty-pipe`, started by its
  absolute path (it does not depend on the job's `PATH`), which reports
  when it has passed on everything up to the end of its input. Reading the
  pipe to its end stops 2 s after the last byte (10 s in all); stopping
  early, a missing report, or stopping the server before the end sets
  `out.incomplete`. Otherwise everything the
  program wrote is in the log once the job is final. Jobs survive daemon
  restarts as other jobs do.

### 12.13 macOS profile (ADR-0025)

macOS 13 or later. The rest of this specification applies as on Linux,
with these differences:

- A process start time is the wall-clock time in microseconds that the
  kernel recorded at fork; `child_start` and `shim_start` hold it.
- `stdin_pipe` is offered, `pty` is not: `501 unsupported_feature` with
  `detail: {feature: "pty", reason: "platform"}`. Item 4 (b) of
  `awaiting_input`, the probe, has no result (§12.10).
- The environment captured for a new session is that of the account's
  login shell: zsh, or bash if `SHELL` names it.
- `host.info`: `failed_units` and `errors` are always empty, each with a
  note. `available` memory is free, speculative and inactive pages.
  Volumes under `/System/` are left out of `disks`.

## 13. Output

### 13.1 Cursors

Preserve stream tags and arrival order. Cursors are absolute byte offsets
in the combined log after write-time masking, before view normalization
and response masking. Stream counts and line numbers are cumulative.
`oldest_cursor` is the start of the contiguous readable suffix, initially
zero. JobOut.dropped counts bytes discarded by rotation, excluding the
pinned head. Omit zero counts.

For job.output, clamp since to [oldest_cursor, end]. Return this start as
cursor and the number of skipped bytes as dropped if since was behind.
Advance next by source bytes consumed, never by rendered string length.
Apply max_bytes to source bytes, respecting UTF-8 boundaries; values below
4 act as 4 so every page can advance. Redaction MUST account for matches
spanning page boundaries (§14).

### 13.2 Rotation

Keep the first 16 MiB for views and two rolling 128 MiB tail segments.
Rotate stream metadata consistently. A view MUST NOT duplicate overlapping
bytes or concatenate across a gap without marking omitted lines. The
pinned head before a gap is available to views only. A view reads at most
the first and the last 16 MiB of available output; bytes in between form a
gap like a rotated one (unknown signal count). Line numbers are cumulative
newline counts plus one, in every region.

**Gap context.** When rotation discards bytes, the log keeps the (up to)
64 KiB that lie immediately before the oldest available byte. It is used
as masking context only and never returned.

**Region starts.** Pattern masking (§14.2) needs context that may lie
before the bytes being read. Every masked read that starts after byte 0
of the log — view windows, `job.output` pages, `job.lines` windows —
follows these rules:
1. let P be up to 64 KiB of text immediately before the read R: stored
   bytes, or after a rotation gap the gap context (followed by any stored
   bytes before R). Mask P and R together, then drop P. P is *cut* unless
   it starts at byte 0 of the log; the gap context is always cut;
2. **long lines:** if P is cut and contains no newline, R starts inside a
   line that began before any available context: omit the output of R up
   to and including its first line break (a `job.output` page may then
   return nothing, while `next` still advances). The omitted bytes stay
   part of R for rules 1, 3 and 4: mask first, then omit. Line numbers
   continue from the line after the omitted break;
3. decide whether R starts **inside a private key block** from P and R.
   If P is cut, first drop P's first line (through its first newline, or
   all of P if it has none), since it may be a partial marker or header.
   Then:
   (a) if P contains a private key BEGIN or END marker (as matched by
   §14.2, anywhere in a line), inside iff the last one is BEGIN;
   (b) otherwise, if P is not cut, outside: no block was ever opened;
   (c) otherwise let T be P followed by R up to the end of R's first
   non-empty line (or all of R); a line made only of spaces, tabs and one
   trailing CR counts as empty. Inside iff T contains at least one
   base64 character (`A–Z a–z 0–9 + / =`) and every line of T, ignoring
   one trailing CR and any leading spaces or tabs, is a *key line*:
   empty, made only of base64 characters, or a PEM header line (`name:`
   then anything but CR, name made of `A–Z a–z 0–9 _ -`) — the line
   shapes the truncated private key pattern of §14.2 accepts. The
   decision does not depend on where a page starts or how long it is,
   except that a shorter R can only make it more conservative. It may
   over-mask output that consists only of key lines. Reference:
   `ych_text::redact::region::inside_key_block`, `vectors/region/`;
4. inside a block, mask from the start of the read through the next END
   line, or to the end of the read if no END line follows yet, even if
   the END is written later.

**Region ends.** A masked read that ends before the end of the available
output masks together with up to 64 KiB of the stored text that follows
it. A read that ends at a rotation gap (the pinned head) has no following
text: omit its last partial line (the bytes after its last newline).

**Lines.** In this section a line ends at LF. CR is an ordinary byte (rule 3
ignores one trailing CR), except that, as in §14.2, a CR ends a value.

**Cut edges.** The masked text P‖R‖F (F the following text) has a *cut
start* if P is cut, and a *cut end* if more stored text follows F or the
read ends at a rotation gap. A read that ends at the end of the available
output has no cut end, so a log read whole masks the same spans with
the same IDs as `scrub_text` of the log.

**What is masked.** The masked spans of a region are exactly: the §14.1
and §14.2 matches on P‖R‖F (JSON fields as in JSON field state, below);
at a cut end, *open values*; and rule 4's key-block span. Overlapping
spans merge into one. No other rule applies: in particular nothing is
masked or unmasked from guesses about structure outside P‖R‖F (bracket
balance, punctuation, numbers); the JSON state is the exact state of a
scan, not a guess. With `redact:false` (§14.4) only the
§14.1 matches apply; rules 2–4 and open values are part of pattern
masking. An open value is a quoted assignment, YAML or Bearer value, or
a URL password, that starts after the last LF of the masked text and
whose value characters (as its §14.2 pattern defines them before the
closing quote or `@`; a final lone backslash in a double-quoted value
counts) run to the cut end; it is masked from its start to the cut end.
Values that a §14.2 pattern already matches up to the end (unquoted
values, tokens, JSON strings and composites) need no extra rule.
Reference: `ych_text::redact::Redactor::mask_spans`.

**Partial values.** A masked span is replaced by `[REDACTED:id]` (§14.3)
only if it is one whole §14.1 or §14.2 match that touches no cut edge.
Every other span (one touching a cut edge, an open value, rule 4's span,
or a merge of overlapping spans) is replaced by `[REDACTED:partial]`,
which has no ID and takes no part in ID resolution, since its complete
value is unknown. Partial spans are otherwise like any masked span: they
keep line breaks (below), cursors and `next` count their source bytes,
and they never create gaps. Masking has no failure path: only
Consistency may return nothing for a region.

**JSON field state.** The JSON field rule of §14 item 2 (entire values
of sensitive fields) is one left-to-right scan of the whole log in cursor
order from byte 0, including bytes that rotation later discards. A masked
read that starts after byte 0 does not start this scan afresh at P: it
resumes it at the start of P from the scan's *JSON state* there. The JSON
field spans of P‖R‖F are then exactly the spans of the whole-log scan that
end after P's start, clipped to start there. A masked span that starts at
or before P's start (in the whole-log scan) then starts at P's start and
is partial (a cut start); a span that starts after P's start and touches
no cut edge is one whole match with an ID, even if its field name lies
before P. A span's start is its first masked byte; for a JSON string
that is the byte after the opening quote. At a cut end, a value still open is
masked to the cut end as at the end of a text.
The JSON state contains no text: scan mode, offsets, nesting depth and
matcher bit sets. The log keeps it at checkpoints: every offset that is a
multiple of 64 KiB, the start of every segment, and the start of the gap
context (the state at byte 0 is the initial one). Checkpoints are removed
together with their bytes and are read from the same snapshot as P, R and
F (Consistency); a read resumes from the nearest checkpoint at or before
P's start, replaying at most 64 KiB of stored bytes. A checkpoint covers
P's start only if it lies in the same stored region (segment, pinned head
or gap context) at most 64 KiB before it. If no usable checkpoint covers
P's start (missing or damaged, or a log written without checkpoints), the
scan starts afresh at P: a multi-line sensitive JSON
value whose field name lies before P may then show in R. Private key
blocks are covered by rules 3 and 4, and single-line values by rule 2.
Reference: `ych_text::redact::JsonScanState`, `Redactor::mask_spans_from`.

**Consistency.** P, R and the following text come from one snapshot of
the log metadata, located by the actual start offset of each region. If
they cannot be read consistently (concurrent rotation), retry; if that
fails, return nothing for the region rather than masking R alone.

**Split characters.** P, R and the following text are decoded and masked
as one text: patterns read each invalid UTF-8 sequence as one U+FFFD,
while IDs hash the original bytes. A UTF-8 character that R's start or
end splits is output as one U+FFFD at that edge; it never makes the
region empty.

**Line breaks.** In job output (views, `job.output`, `job.lines`) a
masked span that contains line breaks is replaced by its placeholder
followed by the same number of line breaks (LF; a CR inside the span is
not output), so line numbers keep counting source lines.

Masking and everything derived from it (hits, `matches`, context lines,
signal counts) use the masked text only.

### 13.3 Normalization

For views only, decode UTF-8 across chunks (replace invalid sequences with
U+FFFD), strip ANSI CSI and OSC sequences, treat CRLF as newline, discard
superseded progress text on bare CR and apply backspace to the previous
character on the line. Number logical lines from 1, including an unterminated
last line. Collapse consecutive identical lines on the same stream to one
with suffix ` ⟨×N⟩` (total repetitions). Preserve original numbering.
Shorten overlong lines in the middle with `…` on UTF-8 boundaries.

### 13.4 Views

`view: {budget?: uint = 8000, mode?: auto|head|tail|all|none = auto}`.
The final masked text MUST fit budget in UTF-8 bytes, including markers.
None emits nothing. Head selects the beginning, tail the end and all the
whole normalized text if it fits, otherwise the tail. Auto returns all
normalized text if it fits. Otherwise allocate 50% to the tail, 15% to
the head and the remainder to signal lines with up to two neighboring
lines on each side. Reuse spare space, merge overlaps and emit in log order.
A line is a signal if it matches, case-insensitively, any of:
words ending in `error` or `exception` (ERROR, TypeError, AssertionError,
RuntimeException); the whole words FATAL, PANIC, PANICKED, TRACEBACK, FAIL,
FAILED, FAILURE, DENIED, REFUSED, CANNOT, KILLED; `ERR!`; or the phrases
`not found`, `segmentation fault`, `out of memory`. Warnings are not
signals. Prefer signals over their context.

### 13.5 Guarantees

Reserve the last three stderr lines and the last stdout line before
other selections. For each omitted range emit `⟨Lfirst–last; errors=N⟩`
on its own line with inclusive original numbers and omitted signal count.
Mark unknown counts in rotated or unscanned gaps with `?`. Set truncated for any lost
content, including rotation or shortened lines. Normalization alone does
not count. When the budget cannot fit even mandatory lines and markers,
shorten mandatory lines first, then drop markers, then retain as much as
fits newest first. Zero budget emits empty text. See `vectors/view/`.

## 14. Redaction and untrusted data (ADR-0006)

1. Before log writes, mask registered nonempty secret values, their JSON
   escapes and prefixes of at least 16 characters at truncation boundaries.
   Buffer possible matches across chunks. Chunking MUST NOT affect output.
   Apply this protection everywhere, including errors, journal and raw reads.
2. Mask credential patterns in all AI-facing text, including views and
   job.output. Cover private key blocks, Authorization Bearer values,
   api_key, secret, token and password assignments, sk-, ghp_, AKIA and
   xox?- tokens and URL passwords. Match field names case-insensitively.
   In JSON results replace entire values of secret, token, authorization
   and private_key fields. Mask before slicing or shortening can expose
   fragments. Never log the mapping. A `[REDACTED:id]` placeholder already
   in the text (item 1 runs first) counts as value characters for every
   pattern: a match that is exactly one placeholder stays as it is; a
   longer match containing placeholders is masked as a whole. Private key
   body and header lines may be indented with spaces or tabs; a masked
   block starts at `-----BEGIN`, so text before the marker on its line
   (indentation included) is kept and is not part of the value. What a
   program prints right after a prompt such as `Password: ` on the same
   line is masked like a value (`Password: ok`): echoed input and a
   program's own output look the same there.
3. Replace each value with `[REDACTED:id]`. Use the first four lowercase
   hex digits of HMAC-SHA256(host_key, scope || 0x00 || value), using UTF-8
   job ID (file path for files) and original value bytes. host_key is
   HMAC-SHA256(host private key PEM bytes, "ych/redact/v1"); never use the
   TLS key itself. Within one scope
   extend colliding IDs together by four digits at a time until unique.
   Equal values in one scope share an ID. Resolve registered candidates
   (each registered value, its JSON escapes and its prefixes of at least 16
   characters) together per scope before any output, so their IDs never
   depend on the text seen and streams need no lookahead beyond the longest
   candidate. Other values extend against those IDs and each other within
   one call. For job output one call is one response: a view (head and
   tail windows), a `job.output` page or a `job.lines` result resolves
   together every whole value (§13.2 Partial values) that intersects any
   of its reads, so two different values never share an ID in one
   response. See `vectors/redact/`.
4. Only admin may request `job.output {redact:false}` (otherwise
   `403 forbidden`). Audit caller, job and time before release. This skips
   pattern matching only. Registered secrets remain masked.
5. List remote text paths in `untrusted`, including out.view, data, cwd,
   sticky.cwd, changed environment names and session fields as applicable.
   The CLI MUST fence remote text and treat it as data. Every string field
   not listed MUST be a server-generated fixed format (hash, enum, number,
   job or transfer id). Rev 3 results list exactly these (also exported as
   `*_UNTRUSTED` constants in ych-proto):

| result | untrusted |
|---|---|
| fs.stat | `path`, `link` |
| fs.list | `path`, `entries[].name`, `next` |
| fs.read | `path`, `text` |
| fs.hash, fs.write, fs.remove, fs.mkdir, put.begin, put.commit, undo | `path` |
| fs.edit | `path`, `diff` |
| fs.move | `from`, `to` |
| hist.list | `entries[].{by, path, to, cmd, note}` |
| hist.get | `entries[].{by, auth, path, to, cmd, note}` |
| host.info | `host`, `os.{name, kernel, arch}`, `disks.items[].{mount, fs}`, `listeners.items[].{addr, process}`, `failed_units.items[]`, `errors.items[].text`, `notes.items[]` |
| job.lines | `lines[].text` |
| op.get | the op's own list, each prefixed with `result.` |
| job.screen (rev 4) | `text` |
| wait (rev 4) | `conditions[].line.text` |
| JobResult (rev 4 addition) | `prompt.text` when `prompt` is present |
| job.input (rev 4) | none |
6. **Files.** Text from files is masked with policy Full and scope = the
   file's canonical absolute path (symlinks resolved), so a value has the
   same id in `fs.read`, `fs.edit` diffs and edit-time resolution (§15.6).
   `fs.read {redact:false}` follows item 4 and is journaled with the path.
   `fs.read_bytes` returns exact bytes, so it MUST refuse
   (`403 forbidden`, `detail.reason: "registered_secret"`) a range that
   intersects an occurrence of a registered candidate (item 3, including
   JSON escapes, and prefixes of at least 16 characters that end at the
   end of the file). Let `[a, b)` be the returned range after clamping to
   the file size and L the largest candidate length in **bytes**. An empty
   range or an empty candidate set needs no check. Otherwise read
   `[max(0, a − (L−1)), min(size, b + (L−1)))` into one buffer, search it,
   refuse if any match intersects `[a, b)`, and answer with a slice of
   that same buffer (never re-read the file). Matches only touching the
   neighbouring bytes are allowed. There is no override (ADR-0014).
   Binary results skip JSON response masking; this check replaces it.

## 15. Files

All `fs.*` ops take `session?` (default `main`). `untrusted` lists: §14.5.

### 15.1 Paths and errors

Paths are UTF-8 with `/` separators. Resolve a relative path against the
session's cwd, or home if the session does not exist. Results report the
absolute path, normalized lexically (symlinks not resolved). Names that
are not UTF-8 appear in `fs.list` with `lossy: true` and cannot be
addressed. A missing path is `404 not_found`, except where an op says
otherwise. Permission errors are `403 forbidden` with
`detail.reason: "permission"`; a directory where a file is expected
(or the reverse) is `400 bad_request` with `detail.reason`.

### 15.2 Encodings

Detect in this order (P2-02, `spec/vectors/encoding/`):
1. BOM `EF BB BF` → `utf-8`, `FF FE` → `utf-16le`, `FE FF` → `utf-16be`,
   with `bom: true`;
2. otherwise any NUL byte → unknown;
3. valid UTF-8 → `utf-8` (empty and ASCII input included);
4. `gbk`, then `gb18030` (WHATWG Encoding Standard): the first whose
   decoding re-encodes to the identical bytes;
5. otherwise unknown.

Every decode is verified: re-encoding MUST reproduce the input bytes,
otherwise `422 encoding_mismatch` with `detail.reason` `unknown` or
`round_trip`. UTF-16 without a BOM is only used when the request names it.
Writing a character the encoding cannot represent is
`422 encoding_mismatch` with reason `unrepresentable`; never substitute.

`eol` is `lf`, `crlf` or `cr` when every line break has that form, `none`
without breaks, else `mixed`. For `crlf` and `cr`, text on the wire uses
LF; writes turn CRLF and CR into LF, then LF into the file's break. Other
files are passed verbatim.

### 15.3 fs.read — effects: read

Args `{path, session?, from?: uint = 1, to?: uint, max_bytes?: uint = 65536
(≤ 1 MiB), encoding?, redact?: bool = true}` → `{path, encoding, bom, eol,
size, sha256, total_lines, from, to, truncated, text, redactions:
[{id, line}], untrusted: ["path", "text"]}`.

The file MUST be at most 16 MiB (`413 too_large`). Decode (§15.2), convert
to LF, then mask the whole text (§14.6) before selecting lines, so no
fragment of a value is exposed. Lines are numbered from 1 over the decoded
text, including an unterminated last line. Return whole lines from `from`
to `to` while the text fits `max_bytes`; return at least one line,
shortened in the middle with `…` if needed. A masked value that spans
lines appears once, where it starts; the lines it covers are absent from
`text` and later numbers stay original. `truncated` is true when lines
after `to` exist or a line was shortened. `redactions` lists placeholders
in the returned text with their start lines. `sha256` hashes the file
bytes and serves as `if_match`.

### 15.4 fs.write — effects: mutate

Args `{path, session?, text, if_match?, encoding?, bom?, eol?: lf|crlf,
mode?, parents?: bool, note?}` → `{path, sha256, size, created, seq?}`.

Write to the canonical target of a symlink, never over the link. Resolve
placeholders (§15.6), apply the target's line breaks and encoding (the
existing file's unless overridden; new files are UTF-8 without BOM with
LF), and fail on unrepresentable characters. The result MUST be at most
16 MiB. Write it to a file in a staging directory inside the target's
directory that only the daemon can access (0700), give that file the
existing file's owner and mode (new files: `mode`, default 0644 minus the
daemon's umask), fsync it, rename it over the target and fsync the
directory. If the owner cannot be kept (changing it needs privilege), the
write fails and the target is unchanged (undo of a deleted file follows
§17.3 instead). Known limit: a daemon umask that
removes the owner's read permission makes every write fail, because the
staging directory cannot be opened. `if_match` is the
current `sha256` (mismatch: `409 conflict` with `detail.sha256`) or
`"absent"` (path exists: `409 exists`). Missing parents are `404` unless
`parents` is true.

### 15.5 fs.edit — effects: mutate

Args `{path, session?, edits: [{old, new, all?}], if_match?, note?}` →
`{path, sha256, size, replaced, diff, diff_truncated, seq?, untrusted:
["path", "diff"]}`.

Hold a per-file lock for the whole edit, so concurrent writes and edits
of one file apply one at a time; check `if_match` under it. Read and
decode the file as in §15.3, build its placeholder map, then apply the
edits in order, each to the result of the previous one:
- an empty `old` is `400 bad_request`;
- `old` that does not occur is `409 conflict` with
  `detail: {edit, reason: "no_match"}`;
- more than one occurrence without `all` is `409 conflict` with
  `detail: {edit, reason: "multiple_matches", count}`.

Write the result as in §15.4, keeping encoding, BOM, line breaks, mode
and owner. If the text is unchanged, nothing is written. `diff` is a
unified diff with three lines of context of the masked old and new text
(§14.6), cut on a line boundary to at most 4000 bytes.

### 15.6 Placeholders (ADR-0006)

`[REDACTED:<hex>]` in `old`, `new` and fs.write `text` resolves against
the placeholder map of the current file (§14.3, its own scope). An id
from another file, or one that does not exist, is
`400 unknown_placeholder` with `detail: {edit?, token}`, before anything is
written. `[SECRET:<name>]`, name `[A-Za-z0-9_-]+`, in `new` and `text`
resolves to the host secret store (unknown names: same error); in `old` it
is literal text. Values never travel in requests or responses. Stored
secrets are registered (§14.1), so later reads mask them. A file that
literally contains text of the form `[REDACTED:<hex>]` cannot be edited
around that text. See `vectors/placeholder/`.

### 15.7 fs.stat, fs.list, fs.hash — effects: read

- `fs.stat {path, session?}` → `{path, exists, type?, size?, mtime?, mode?,
  link?}`. A missing path is `exists: false`, not an error. `type`, `size`
  and `mode` describe the symlink target; `link` is the link text. A
  dangling link has `type: "symlink"`.
- `fs.list {path, session?, after?, limit?: uint = 200 (≤ 1000)}` →
  `{path, entries: [{name, type, size, mtime, lossy?}], total, next?}`.
  Entries use lstat, sorted by name bytes, starting strictly after
  `after`. `next` is the last name returned when more remain.
- `fs.hash {path, session?, chunk?, offset?, len?}` →
  `{path, size, mtime, offset, len, sha256, chunk?, chunks?}`. The range
  defaults to the whole file; `sha256` hashes the range. `chunk` MUST be
  within [64 KiB, 64 MiB] and `offset` a multiple of it; `chunks[i]` hashes
  bytes `[offset + i·chunk, min(offset + (i+1)·chunk, offset + len))`.
  More than 8 GiB or 10 000 chunks per call is `413 too_large`. If size or
  mtime changes while hashing, answer `409 conflict`.

### 15.8 fs.read_bytes — effects: read

Args `{path, session?, offset?: uint = 0, len?: uint = 1 MiB (≤ 4 MiB)}`.
Binary result (§5.8): the bytes `[offset, min(offset + len, size))`, empty
at or after the end. Registered secrets: §14.6.

### 15.9 fs.move — effects: mutate; fs.remove, fs.mkdir — effects: idempotent

- `fs.move {from, to, session?, overwrite?: bool, note?}` → `{from, to, seq?}`.
  One rename(2): a different filesystem is `400 bad_request`
  (reason `cross_device`). An existing `to` is `409 exists` unless
  `overwrite` is true; a directory is never replaced.
- `fs.remove {path, session?, recursive?: bool, if_match?, note?}` →
  `{path, removed, undoable, seq?}`. Removes a file, link or empty
  directory; non-empty directories need `recursive`. A missing path is
  `removed: false`. `undoable` is true when the removed file's content is
  in CAS (§17.2).
- `fs.mkdir {path, session?, parents?: bool, mode?}` → `{path, created, seq?}`.
  An existing directory is `created: false`; an existing non-directory is
  `409 exists`.

## 16. Transfers

### 16.1 Upload

- `put.begin {path, session?, size, sha256, mode?, parents?}` — idempotent
  → `{xfer, path, chunk, chunks, have: [[start, end)], done}`.
  `xfer` = `x` + the first 32 hex digits of SHA-256(identity ‖ 0x00 ‖
  absolute path ‖ 0x00 ‖ decimal size ‖ 0x00 ‖ sha256), so every retry and
  every new CLI run finds the same transfer. `chunk` is 1 MiB;
  `chunks` = ⌈size / chunk⌉. If the target already has this size and
  sha256, answer `done: true` and keep no spool. Otherwise create or
  resume the spool: data in `.ych-<xfer>.part` (mode 0600) in the target
  directory (on Windows in a private staging directory instead, §12.3
  "Files"), metadata in `<state_dir>/xfer/<xfer>.json`. `have` lists
  received chunk ranges. Too little free space is `413 too_large` with
  `detail.reason: "disk_space"`.
- `put.chunk` (§5.8) — idempotent → `{xfer, index, received}`. `index` <
  `chunks`; the body length MUST be `chunk`, or the remainder for the last
  chunk (`400 bad_request`). Mark a chunk received only after its write
  completes; a repeated chunk overwrites. An unknown or expired transfer
  is `404 not_found`: begin again.
- `put.commit {xfer, if_match?, note?}` — idempotent →
  `{path, sha256, size, seq?}`. Missing chunks: `409 conflict` with
  `detail: {reason: "missing", have}`. Fsync the spool and hash it; a
  mismatch is `409 conflict` (reason `sha256`) and discards the spool.
  Check `if_match` as fs.write does, move the spool into a staging
  directory as in §15.4, apply the existing target's owner and mode (or
  `mode`; with neither, 0644 minus the daemon's umask, or 0600 if the
  umask cannot be read; failing to keep the owner fails the commit),
  rename over the target, fsync the directory and journal the change. A
  failure before the rename puts the spool back when it can, so the same
  `xfer` can be committed again; otherwise the transfer is dropped and
  the next commit is `404 not_found`. The target path never holds partial content. A
  replay after success answers from the target if it has the sha256,
  else `404 not_found`.
- `put.abort {xfer}` — idempotent → `{aborted}`; removes spool and metadata.
- **Transfer lock.** Chunk writes hold their transfer's lock shared;
  `put.commit`, `put.abort` and expiry hold it exclusively. Commit
  therefore hashes only after every in-flight write has finished, and no
  write lands after it; a chunk arriving after commit or abort finds no
  transfer (`404 not_found`). Take the transfer lock before any path lock.
- The server MAY delete a spool idle for 24 h. Clients SHOULD keep at most
  8 chunks in flight.

### 16.2 Download (client)

`ych get` asks `fs.hash {chunk}`, fetches ranges with `fs.read_bytes`
into `LOCAL.ych-part`, keeps its progress in `LOCAL.ych-part.json`
(path, size, mtime, chunk hashes, done ranges), verifies each chunk, and
renames the part file to LOCAL only when every chunk and the whole hash
match. If the remote size, mtime or hashes change, it starts over.

### 16.3 Budget

`ych put` and `ych get` stop at the CLI budget with exit code 75 and print
the same command; running it again continues.

## 17. Journal, CAS, undo, lockdown (ADR-0012)

### 17.1 Journal

`<state_dir>/journal/journal.jsonl` is append-only, one compact JSON
object (`JournalEntry`) per `\n`-terminated line. `seq` starts at 1 and
increases by 1. `prev` is the lowercase hex SHA-256 of the previous line's
bytes without the newline, 64 zeros for the first line. After each append
write `<state_dir>/journal/head` = `{seq, hash}` of the last line. Appends
are serialized and fsynced before the next step. `head` is published only
for a line whose fsync succeeded — by its append, or by the startup
recovery of one complete line past `head`, which fsyncs the file first —
so a line at or below the published head is durable; a line past it is not
proof that it reached the disk (§12.9 step 1).

**States.** `pre`, `post`, `to_pre` and `to_post` hold a lowercase SHA-256
for a regular file, or `absent`, `dir` (contents not tracked) or `other`.

**File changes** (`fs.write`, `fs.edit`, `fs.move`, `fs.remove`,
`fs.mkdir`, `put.commit`, `undo`) run in this order:
1. reserve the key (mutate ops, §7.1); take the path locks — for a move,
   both paths in byte order of their canonical form; for `put.commit`,
   the transfer lock first (§16.1);
2. compute the change and every result field; store pre-images in CAS
   (§17.2);
3. append `begin` (`path`, `to`, `pre`, `post`, `to_pre`, `to_post`, `cas`,
   `to_cas`, `key`, `note`);
4. write `journal/ops/<seq>.json` with the unmasked `path` and `to` and
   the permission bits and owner (uid, gid) of regular files on either
   side (never returned to clients), and the key binding's `prepared` state
   with `seq` and the result; fsync both before going on;
5. change the file system (rename, unlink, mkdir), fsync the directory;
6. append `end` (`ref`, `ok`, `code`, `unknown`); finish the key binding (§7.1).

Nothing in the file system changes before step 5, so a failure in steps
1–4 changed nothing: append `end {ok: false}` if `begin` was written and
delete the binding. A change whose new state equals its old one is
neither journaled nor performed, but its result is still bound to the key.

**Failures** in or after step 5 (including an error after a successful
rename, a partially done undo, or a handler that exits early) never count
as "nothing changed" by themselves. Re-read the states: all at `pre` →
`end {ok: false, code}` and delete the binding; anything else →
`end {ok: false, code, unknown: true}` and mark the binding `unknown`.
`dir` only says a directory exists: for a recursive removal (`recursive:
true` in `begin`), a directory still present matches neither side.

**Recovery** at startup, before admitting requests: for every `begin`
without an `end`, if `journal/ops/<seq>.json` is missing, append
`end {ok: false, recovered: true}`. Otherwise compare the current states
of the unmasked paths with both sides: all equal to `post`/`to_post` →
`end {ok: true, recovered: true}`; all equal to `pre`/`to_pre` →
`end {ok: false, recovered: true}`; anything else →
`end {ok: false, code: "conflict", unknown: true, recovered: true}`
(with the recursive rule of "Failures"). Then bring every binding in
`prepared` in line with the `end` of its own `seq` — including ends that
were written before the crash: ok → `done`, not ok → deleted, unknown →
`unknown`. Bindings still `reserved` (no `seq`) are deleted.

**Other lines.**
- `exec`: an `event` at acceptance (`job`, `cmd`, `key`, `note`), and an
  `exec.end` event (`job`, `state`, `exit`) at most 60 s after the job
  becomes final, or at the next startup;
- raw reads (§14.4, §14.6): an `event` with `raw: true` and `path` or `job`;
- `job.input` (rev 4): exactly one `event` per accepted call (`job`, `n`,
  `key`, `items`: the item kinds in order, `bytes`: total bytes of `text`
  and `line` items), written before any of its input is delivered; one
  written by the recovery of §12.9 step 1 has `recovered: true` (an event
  whose line was found by that recovery keeps the form it was written in). Never the
  text or a secret value;
- host-local `lockdown`, `panic`, `unlock`: an `event` with `by: "local"`.

Reads, whoami, hello and session ops are not journaled. Mask `cmd`,
`note`, `path` and `to` the way job output is masked — registered
secrets first (item 1 of §14), then policy Full (scope: job id or the path)
before writing, then shorten `cmd` and `note` to 200 characters. A journal
line MUST NOT contain a registered secret or a pattern match; recovery and
undo use `journal/ops/` for locations.

`journal.verify` — effects: read. Args `{}` →
`{ok, lines, fault?: {line, seq?, reason}}` with reason `json`, `seq`,
`prev` or `head` for the first fault in file order. A changed line k
shows up as a `prev` fault on line k+1, or a `head` fault if k is last.

### 17.2 CAS

Pre-images live in `<state_dir>/cas/sha256/<first 2 hex>/<64 hex>` (mode
0600), written and fsynced before the `begin` line that names them
(`cas: true`). Store files up to 10 MiB; keep the total under 1 GiB,
evicting the least recently used blob first.

### 17.3 hist.list, hist.get, undo

- `hist.list {before?, limit?: uint = 20 (≤ 100), path?}` — read →
  `{entries: [HistItem], next?}`, newest first. A HistItem merges a
  `begin` with its `end` (or shows one `event`); `path` filters on
  `path` or `to`. `undoable` is true for a successful file change whose
  pre-image is available. `undone_by` is the latest successful undo of it.
- `hist.get {seq}` — read → `{entries}`: the operation's journal lines.
- `undo {seq, note?}` — mutate → `{seq, undone, path, sha256}`. The
  target is a successful file change or undo, found through
  `journal/ops/<seq>.json`. Under the path locks (same order as §17.1) the
  current states MUST equal `post` (and `to_post`), otherwise
  `409 conflict` with `detail: {reason: "changed", sha256}`. Then restore
  `pre` (and `to_pre`): a hash from CAS (`404 not_found`, reason
  `no_preimage`, if missing) written as in §15.4, keeping the current
  file's mode and owner. A recreated file (the target is missing) gets
  the mode and owner recorded in `journal/ops/<seq>.json` at the change:
  the full recorded mode only if the new file has the recorded owner and
  group (already, or after a change of owner, which needs privilege);
  otherwise only the owner bits (`mode & 0700`: no group or other
  access, no set-ID or sticky bits), so access granted to one identity
  never passes to another. A record without an owner is treated the
  same way, and one without a mode gives 0600. `absent` by removing, `dir` by recreating an
  empty directory or removing an empty one (`409 conflict` if not empty);
  a move is reversed by renaming back. Not undoable (`400 bad_request`,
  reason `not_undoable`): `exec`, failed or unknown operations, removals
  with `recursive: true` in their `begin` (even of an empty directory),
  and any side whose `pre` is `other` or whose pre-image was not stored.
  An undo that fails after starting to restore follows "Failures". The undo is itself a file change with `undo_of`, so it can be
  undone. `sha256` is the restored state of `path`.

### 17.4 Lockdown

Host-local `ych lockdown`, `ych panic` and `ych unlock` (`--daemon-config
DAEMON_TOML`, default `~/.config/ych/daemon.toml`; never the client's
`--config` or `YCH_CONFIG`) are the only way to change the lock. The lock is the file
`<state_dir>/lockdown` (`{t, by, panic}`), created atomically, so it
survives restarts. While it exists, every request except `whoami` and
`hello` gets `423 locked` after authentication and the host check
(§5.10), and `hello.locked` is true. Running jobs keep running.
`panic` locks first, then sends KILL to every non-final job's process
group, and repeats once after 1 s. `unlock` removes the file. No remote
op changes the lock.

## 18. Platform

### 18.3 host.info — effects: read

Args `{budget?: uint = 4000 (1024–65536), max_items?: uint = 20 (≤ 200)}` →
`{host, os: {name, kernel, arch}, uptime_s, load: [1, 5, 15 min], cpus,
mem: {total, available, swap_total, swap_free}, disks, listeners,
failed_units, errors, notes, untrusted}`.

`disks`, `listeners`, `failed_units`, `errors` and `notes` are
`{items, omitted}`. Shorten every list string to 200 characters with `…`.
Shorten `host` and each `os.*` string on a character boundary until its
JSON-escaped form is at most 64 bytes (with `…`); the result with empty
lists then always fits 1024 bytes. Keep at most `max_items` per list.
While the compact JSON exceeds `budget` bytes, remove items from the end
of `errors`, then `listeners`, `failed_units`, `disks` and `notes`,
counting them in `omitted`. If it still exceeds `budget`, halve the
header strings' limit until it fits. Round `load` to two decimals. `errors` holds
kernel and journal messages of priority `err` or worse from the last hour,
newest first, shortened to 200 characters with `…` and masked with policy
Full (scope `host.info`). Listeners include the owning process when the
daemon's user can see it. Bound each external command by 2 s and the
whole call by 5 s, counted from the start of handling after
authentication (the secret reload of §5.10 included; a client that is
slow to send its body only delays its own answer). A part that cannot be read adds one line to
`notes` and is not an error. If no result is ready by the 5 s bound (for
example, the server is busy), the answer is `503 unavailable`, not a late
result. `untrusted`: see §14.5.

## 19. Machine-side wait — rev 4

### wait — effects: read

Args `{any: [Cond] (1–16), wait_ms?, session?}` → `{met, index?,
conditions: [CondResult], elapsed_ms, untrusted: ["conditions[].line.text"]}`.

Each Cond is exactly one of (a field given as JSON `null` counts as given
and is invalid, as in §12.9):
- `{tcp: "host:port"}`: met when a TCP connection to the address
  succeeds within 1 s; it is closed at once. `host` is a name, an IPv4
  address or a bracketed IPv6 address.
- `{http: url, status?: [uint]}`: an `http://` or `https://` URL without
  user info. Met when a `GET` without body or credentials, following no
  redirect and finished within 2 s, answers with a status in `status`
  (1–16 values in 100–599; default any 2xx). `https` certificates are not
  verified: the probe sends nothing secret and reads only the status. It
  therefore says that something answered on that address, not which
  service it is. The probe accepts TLS 1.2 and 1.3 (§5.2 is about ych's
  own transport, not about probed services). A status line that is not
  `HTTP/1.0` or `HTTP/1.1`, a space, three digits in 100–599, then a space
  or the line end is `note: http`.
- `{file: path, exists?: bool = true, grep?}`: `path` resolved as in §15.1
  with `session`. Without `grep`, met when whether the path exists
  (symlinks followed) equals `exists`. With `grep` (`exists` must not be
  false), met when a line of the file's text as `fs.read` would produce it
  (§15.2 decoding, LF, masked as §14.6) matches; files over 16 MiB or
  without a known encoding never match, and a path that is not a regular
  file is never opened (`note: not_file`).
- `{job, grep?}`: without `grep`, met when the job is final. With `grep`,
  met when `job.lines {job, grep, context: 0, max_matches: 1}` (§12.8)
  would return a hit; `failed` when the job is final and there is none.
- `{pid: uint}`: met when no process with that pid runs (a zombie does
  not run).

`grep` is Rust regex syntax, at most 1000 characters. An invalid pattern
is `400 bad_request` with `detail: {reason: "pattern", index}`; an unknown
job `404 not_found` with `detail.index`. `tcp` and `http` conditions need
role `admin` (`403 forbidden`): a read-only client must not make the host
connect elsewhere. The op itself is `read` (§5.10 lets `ro` in); the
handler decodes the whole request, then checks the role of every
condition, then validates every condition (patterns, URLs, and for `job`
conditions only that the job exists, reading no output), all before the
first probe, so a request mixing allowed and admin-only conditions fails
as a whole and probes nothing. This check is not part of `wait_ms`.

Rounds: a round starts one probe per condition, all concurrently, and
ends when each has finished or reached its limit — tcp 1 s, http 2 s,
`file`, `job` and `pid` 1 s; a probe past its limit counts as `not_met`
with `note: timeout`. Local probes run off the async workers; a probe
still running from an earlier round is not started again, and its
condition keeps its last result. After a round: if a condition is met,
answer (`index` = the lowest met index of that round); if all are
`failed`, answer; otherwise the next round starts at the later of 500 ms
after the start of the previous round and the end of the previous round. The first round always runs to its end, so
`wait_ms: 0` means exactly one round (at most 2 s); later rounds are cut
when `wait_ms` (default and limit as in §11) has elapsed, unfinished
probes counting as `not_met`, so such a call answers by `wait_ms`.
Nothing is changed and nothing is journaled.

`met` is true if a condition is met; `index` is the first met condition
in request order. `conditions[i]` = `{state: "met"|"not_met"|"failed",
note?, status?, line?: {n, text}, job_state?}`: `status` is the last
HTTP status; `line` the hit of a `grep` (masked, shortened to 200
characters with `…`); `job_state` the job's state for job conditions;
`note` one of `refused`, `timeout`, `dns`, `tls`, `http`, `not_found`,
`permission`, `too_large`, `encoding`, `not_file` when the last probe could
not complete.

## 20. WSS pairing relay (P6)

When neither host nor client can accept inbound connections directly, both
MAY connect outbound to a thin WebSocket pairing relay (`ych relay`), which
can sit behind an HTTP reverse proxy (such as Caddy or Cloudflare) or terminate
TLS itself.

- **Endpoint & headers.** Clients and hosts upgrade to WebSocket at `/v1/relay`
  (or `/`) presenting:
  - `Authorization: Bearer <token>` — room- and role-scoped token (verified in
    constant time against SHA-256 digests).
  - `X-Ych-Role: host | client` — MUST match the token's role (`403` on mismatch).
  - `X-Ych-Room: <name>` (optional) — when present, MUST match the token's room
    (`403` on mismatch).
  Unknown or missing tokens are rejected with `401`.
- **Pairing & framing.** Within a room, the relay pairs waiting hosts and
  clients in FIFO order, sends the text frame `{"ready":true}` to both peers,
  and transparently forwards binary frames bidirectionally while sending
  periodic WebSocket `Ping` frames (default 20 s). During the waiting phase,
  both the relay and each dialing peer treat three consecutive ping periods
  with no received frame as a dead connection and close it; a host dialer
  reconnects immediately afterward. Waiting and active connections are also
  bounded by configurable timeouts and connection/queue limits. A client that
  abandons a dial (local bridge closed or budget exhausted) MUST close its
  relay socket so the waiting queue drops the placeholder.
- **End-to-end security.** The byte stream carried inside WebSocket binary
  frames MUST run key-mode TLS 1.3 mTLS (§5.2, §6.4): the client pins the
  host's Ed25519 certificate fingerprint and presents its own Ed25519 client
  certificate checked against `authorized_clients`. The relay only forwards
  ciphertext and cannot inspect or forge `ych/1` requests.
- **Configuration.**
  - Host (`daemon.toml`): optional `[[relay]]` entries (`url`, `token` or
    `token_file`, optional `room`, optional `standby` 1..=16 defaulting to 2).
    A daemon MAY run with `[[relay]]` only (no `[[listen]]`).
  - Client (`config.toml`): optional `relay`, `relay_token` / `relay_token_file`
    (or `YCH_RELAY_TOKEN`), and `relay_room` on `[hosts.<name>]`; `fp`, `cert`
    and `key` are required. Plain `ws://` is permitted only on loopback; all
    other relay URLs MUST use `wss://`. Outbound `wss://` dials MAY use an
    HTTP CONNECT proxy from `proxy` on the host entry or from `HTTPS_PROXY` /
    `HTTP_PROXY` / `ALL_PROXY` (and lowercase forms), unless `NO_PROXY` lists
    the relay's host. Loopback `ws://` never uses a proxy. A client gives up
    a paired host that does not answer its TLS ClientHello within 10 s and
    connects again within its budget.

- **Three-step setup.** No configuration file has to be written by hand.
  1. On the relay: `ych relay init --url wss://...` writes `relay.toml`
     with random host and client tokens and prints `ych relay <config>`
     plus one host command `ych up --relay <invite>`. `ych relay add-room`
     adds another room and prints a new invite. An existing config is not
     replaced unless `--force` is given.
  2. On the host: `ych up --relay <invite>` stores the relay in
     `daemon.toml` (including the optional `client_token`) and prints a
     pairing code. `ych up --relay <invite> --no-code` only stores the
     relay. Where `ych up` is not used, `ych pair --relay <invite>`
     stores the relay and, once the daemon has started, prints the code.
     A later `ych pair --relay` reuses the stored relay.
  3. On the client: `ych join <code>` pairs through the relay and writes
     `relay`, `relay_room`, `relay_token` and the host fingerprint.
     The client code and the saved client config MUST NOT contain the host
     role token.
  The invite is `ych-relay-v1,<url>,<room>,<host_token>,<client_token>`.
  A relay pairing code is
  `ychr1,<host>,<url>,<room>,<client_token>,<fingerprint>,<host_id>,<secret>`.
  There is no option to allow plain `ws://` off loopback (ADR-0022).

## 99. Not yet specified

`exec` snapshots (P5), journal, CAS and key retention (P5).
Terminal jobs without tmux, adopting tmux panes the user
opened, per-host prompt patterns. See `docs/design/规范大纲.md`.
