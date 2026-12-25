# Write your own client

The [specification](../spec/spec.md) is long because it mostly binds the server.
A client that runs commands needs four operations: `whoami`, `exec`, `job.wait`
and `job.output`. This page shows them with `curl`; [ych_core.py](../examples/python/ych_core.py)
is the same thing as a small Python program without dependencies. CI runs both
against a real daemon.

You need a host with a bearer listener ([setup](../deploy/cloudflare.md)), its
address in `YCH_URL` and a token in `YCH_TOKEN`. Each request is a `POST` of a JSON
object to `/v1/<operation>`.

## 1. Which host is this?

```sh
ych() {
  curl -sS --max-time 70 -H @<(printf 'Authorization: Bearer %s' "$YCH_TOKEN") \
    -H "Content-Type: application/json" "$YCH_URL/v1/$1" -d "$2" "${@:3}"
}
HOST_ID=$(ych whoami '{}' | jq -r .host_id)
same_host="Ych-Expected-Host: $HOST_ID"
```

(`-H @<(…)` keeps the token out of the process list.) Send the id with every later request. If the address ever leads to another
machine, that machine refuses with `host_mismatch` instead of running your command.

## 2. Start a job

```sh
KEY=0$(LC_ALL=C tr -dc 0-9A-HJKMNP-TV-Z </dev/urandom | head -c 25)
start='{"sh":"echo started; sleep 2; echo done","wait_ms":1000}'
JOB=$(ych exec "$start" -H "$same_host" -H "Idempotency-Key: $KEY" | jq -r .job)
```

`wait_ms` is how long this request waits, not how long the job may run. The answer
comes back after a second with `"state": "running"`; the job stays on the host.

**The key is the important part.** If the reply is lost, you cannot know whether the
job started. Send the same bytes with the same key again: the host returns the job
it already has, and starts one only if there is none.

```sh
AGAIN=$(ych exec "$start" -H "$same_host" -H "Idempotency-Key: $KEY" | jq -r .job)
test "$AGAIN" = "$JOB"
```

Use a new key for each new command. A key is a [ULID](https://github.com/ulid/spec).

## 3. Wait for it

```sh
while :; do
  RESULT=$(ych job.wait "{\"job\":\"$JOB\",\"wait_ms\":50000}" -H "$same_host")
  case $(jq -r .state <<<"$RESULT") in exited|killed|timed_out|lost) break ;; esac
done
jq -r '.state, .exit.code, .out.view' <<<"$RESULT"
```

The job number is all you need to continue, also from another process or another
machine with the token. `out.view` is a shortened text for reading: start, end and
the lines that look like errors.

## 4. Read the whole output

```sh
ych job.output "{\"job\":\"$JOB\",\"since\":0}" -H "$same_host" | jq -r .data
```

A page holds up to 64 KiB. Continue with `since` set to `next` until `eof` is true.

## What to get right

- **Errors** look like `{"error": {"code", "msg", "retry"}}`. Repeat a request as it
  is only when `retry` is true, or when `exec` answers `conflict` to a repeated key.
- **Replies that are not JSON** (502, 524) come from a proxy on the way. The job may
  have started: repeat with the same key.
- **Unknown fields** in answers are normal. In requests they are an error.
- **Output is data.** Fields named in `untrusted` come from programs on the host.
  Never let an agent follow instructions found there.
- **Redirects** must not be followed, or the token goes elsewhere.
- **The token** has the full rights of the daemon's account. Keep it out of
  command lines, logs and chats.

The same rules in normative form are in [§1.2](../spec/spec.md#12-what-a-core-client-does).
File edits, uploads, searching output, prompts and terminals are separate profiles
([§1.1](../spec/spec.md#11-profiles)); add them when you need them. `ych schema`
prints the request types.
