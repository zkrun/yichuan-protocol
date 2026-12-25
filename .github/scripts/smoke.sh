#!/bin/sh
# smoke.sh YCH: run a release binary end to end on this machine: daemon and
# client in key mode on 127.0.0.1, a finished job, a job that outlives its
# call, a script on stdin. POSIX sh only; it also runs in minimal containers.
set -eu
ych=$1
export HOME="${HOME:-/root}"
d=$(mktemp -d)
pid=
trap 'if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; fi; rm -rf "$d"' EXIT
fail() { echo "smoke: $1" >&2; cat "$d/daemon.log" >&2; exit 1; }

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
cat > "$d/client/config.toml" <<EOF
cert = "client.cert.pem"
key = "client.key.pem"
[hosts.local]
url = "https://127.0.0.1:17022"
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
echo "smoke ok"
