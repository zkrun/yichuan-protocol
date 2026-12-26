#!/bin/sh
# smoke.sh YCH: run a release binary end to end on this machine: daemon and
# client in key mode on 127.0.0.1, a finished job, a job that outlives its
# call, a script on stdin, MCP over stdio, the same host through a relay.
# POSIX sh only; it also runs in minimal containers.
set -eu
ych=$1
export HOME="${HOME:-/root}"
d=$(mktemp -d)
pid=
relay_pid=
trap 'for p in $pid $relay_pid; do kill "$p" 2>/dev/null || :; done; rm -rf "$d"' EXIT
fail() { echo "smoke: $1" >&2; cat "$d/daemon.log" "$d/relay.log" >&2; exit 1; }

"$ych" --version
hfp=$("$ych" keygen --out "$d/host" --name host)
cfp=$("$ych" keygen --out "$d/client" --name client)
echo "$cfp name=smoke role=admin" > "$d/host/authorized_clients"
cat > "$d/host/daemon.toml" <<EOF
name = "local"
state_dir = "state"
cert = "host.cert.pem"
key = "host.key.pem"
authorized_clients = "authorized_clients"
[[listen]]
addr = "127.0.0.1:17022"
EOF

# The relay's own setup writes its config and prints the invite for the host.
relay_url=ws://127.0.0.1:17024/v1/relay
invite=$("$ych" relay init --url "$relay_url" --listen 127.0.0.1:17024 --config "$d/relay.toml" |
    sed -n 's/^ *ych up --relay //p')
room=$(echo "$invite" | cut -d, -f3)
host_token=$(echo "$invite" | cut -d, -f4)
client_token=$(echo "$invite" | cut -d, -f5)
[ -n "$client_token" ] || { echo "smoke: no relay invite" >&2; exit 1; }
cat >> "$d/host/daemon.toml" <<EOF
[[relay]]
url = "$relay_url"
room = "$room"
token = "$host_token"
EOF
"$ych" relay "$d/relay.toml" > "$d/relay.log" 2>&1 &
relay_pid=$!
cat > "$d/client/config.toml" <<EOF
cert = "client.cert.pem"
key = "client.key.pem"
[hosts.local]
url = "https://127.0.0.1:17022"
fp = "$hfp"
[hosts.relayed]
relay = "$relay_url"
relay_room = "$room"
relay_token = "$client_token"
fp = "$hfp"
EOF
"$ych" daemon "$d/host/daemon.toml" > "$d/daemon.log" 2>&1 &
pid=$!
export YCH_CONFIG="$d/client/config.toml"
n=0
until "$ych" jobs local > /dev/null 2>&1; do
    n=$((n + 1))
    [ "$n" -lt 20 ] || fail "daemon did not answer"
    sleep 0.5
done

out=$("$ych" x local -- uname -m) || fail "ych x failed"
case "$out" in *"exit=0"*"$(uname -m)"*) ;; *) fail "unexpected output: $out";; esac

rc=0
out=$("$ych" x local --no-wait -- sh -c 'sleep 2; echo late; exit 7') || rc=$?
[ "$rc" = 75 ] || fail "--no-wait: exit $rc, want 75"
job=$(printf '%s\n' "$out" | sed -n '1s/^[^ ]* local \(j[0-9]*\) .*/\1/p')
[ -n "$job" ] || fail "no job id in: $out"
rc=0
out=$("$ych" wait local "$job") || rc=$?
[ "$rc" = 7 ] || fail "wait: exit $rc, want 7"
case "$out" in *late*) ;; *) fail "output lost: $out";; esac

out=$(printf 'cd /\nexport SMOKE=kept\n' | "$ych" sh local) || fail "ych sh failed"
out=$(printf 'echo "$PWD $SMOKE"\n' | "$ych" sh local) || fail "second ych sh failed"
case "$out" in *"/ kept"*) ;; *) fail "cd/export not carried over: $out";; esac

out=$("$ych" x relayed -- sh -c 'echo relay-$((20 + 4))') || fail "ych x through the relay failed"
case "$out" in *relay-24*) ;; *) fail "unexpected output through the relay: $out";; esac

out=$("$ych" mcp <<'EOF'
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"smoke","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ych_exec","arguments":{"host":"local","sh":"echo mcp-$((20 + 3))"}}}
EOF
) || fail "ych mcp failed"
case "$out" in *mcp-23*) ;; *) fail "unexpected MCP answer: $out";; esac
echo "smoke ok"
