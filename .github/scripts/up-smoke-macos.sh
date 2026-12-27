#!/usr/bin/env bash
# `ych up` on this Mac, then `ych join` as a client that has never seen it,
# with real launchd and sudo. Changes the machine: for CI runners only.
set -euo pipefail
ych=$(realpath "$1")
root=$(cd "$(dirname "$0")/../.." && pwd)
test "${CI:-}" = true || { echo "CI runners only" >&2; exit 1; }
dir=$HOME/.config/ych
plist=/Library/LaunchDaemons/io.github.zkrun.ychd.plist
test ! -e "$plist"
trap 'test $? = 0 || { tail -20 "$dir/state/ychd.log"; sudo launchctl print system/io.github.zkrun.ychd | head -40; } >&2' EXIT
work=$(mktemp -d)
cd "$work"

# Each client has a directory, and so a key, of its own.
as() { # CLIENT ARGS...
    mkdir -p "$1"
    (cd "$1" && shift && "$ych" "$@")
}
code() { jq -r .code "$1"; }

# Through install.sh, with this build in place of a release. It must refuse a
# file that does not match SHA256SUMS.
release=$(mktemp -d)
asset=ych-macos-aarch64
cp "$ych" "$release/$asset"
export YCH_DOWNLOAD_BASE="file://$release" YCH_BIN_DIR="$release/bin"
echo "$(printf 0%.0s $(seq 64))  $asset" > "$release/SHA256SUMS"
if sh "$root/deploy/install.sh"; then echo "installed a file with a wrong checksum" >&2; exit 1; fi
test ! -e "$release/bin/ych"
(cd "$release" && shasum -a 256 "$asset" > SHA256SUMS)
sh -s -- --json up --addr 127.0.0.1 --host-name runner < "$root/deploy/install.sh" > up.json
cmp "$ych" "$release/bin/ych"
as one join --here "$(code up.json)"
as one x runner -- id -un | grep -Fx "$(id -un)"
if as two join --here "$(code up.json)"; then echo "a code worked twice" >&2; exit 1; fi

# The service belongs to root, the daemon runs as this account, and both
# the files and the login environment of the account are there.
test "$(stat -f '%Su:%Sg %Lp' "$plist")" = "root:wheel 644"
test "$(ps -o user= -p "$(pgrep -f 'ych daemon ')")" = "$(id -un)"
as one sh runner <<< 'test "$HOME" = ~ && command -v brew && ulimit -n' | grep -F 10240

# Nothing to do: no second installation.
"$ych" --json up --addr 127.0.0.1 --host-name runner > again.json 2> again.err
if grep -F Installing again.err; then echo "installed twice" >&2; exit 1; fi
as two join --here "$(code again.json)"

# A public address (here loopback), and the runner's own address.
"$ych" --json up --url http://127.0.0.1:7023 --host-name runner > url.json
as three join --here "$(code url.json)"
as three x runner -- echo "over https" | grep -F "over https"
"$ych" --json up --host-name runner > lan.json
as four join --here "$(code lan.json)"
as four x runner -- echo "over the network" | grep -F "over the network"

# A relay.
"$ych" relay init --url ws://127.0.0.1:7024/v1/relay --config "$work/relay.toml" > relay.txt
"$ych" relay "$work/relay.toml" & relay=$!
invite=$(awk '/ych up --relay/ { print $NF }' relay.txt)
"$ych" --json up --relay "$invite" --host-name runner > relay.json
as five join --here "$(code relay.json)"
as five x runner -- echo "through the relay" | grep -F "through the relay"

# An update keeps the clients and the running jobs, and makes no code. The
# changed program stands for a newer version.
as one --json x runner --no-wait -- sh -c 'sleep 20; echo survived' > job.json || test $? = 75
before=$(pgrep -f 'ych daemon ')
cp "$ych" newer
codesign --force --sign - --identifier ych-newer newer
./newer up --no-code | grep -F "is now ych"
cmp newer "$dir/ych"
test "$(pgrep -f 'ych daemon ')" != "$before"
as one wait runner "$(jq -r .job job.json)" | grep -F survived

# launchd starts it again after a crash.
pkill -9 -f 'ych daemon '
for _ in $(seq 60); do as one whoami runner > /dev/null 2>&1 && break; sleep 0.5; done
as one whoami runner

"$ych" revoke "$(jq -r .name again.json)"
if as two whoami runner; then echo "a revoked client got in" >&2; exit 1; fi

# Uninstalling keeps the data; `ych up` takes it up again; --purge deletes it.
"$ych" uninstall
test ! -e "$plist"
test ! -e "$dir/ych"
if as one whoami runner; then echo "the daemon still answers" >&2; exit 1; fi
"$ych" --json up --addr 127.0.0.1 --host-name runner > /dev/null
as one whoami runner
"$ych" uninstall --purge
test ! -e "$dir" || test "$(ls -A "$dir")" = client
kill "$relay"
echo "up smoke: ok"
