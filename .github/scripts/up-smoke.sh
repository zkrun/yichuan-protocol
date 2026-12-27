#!/usr/bin/env bash
# `ych up` on this machine, then `ych join` as a client that has never seen
# it, with real systemd and sudo. Changes the machine: for CI runners only.
set -euo pipefail
ych=$(realpath "$1")
test "${CI:-}" = true || { echo "CI runners only" >&2; exit 1; }

# Through install.sh, with this build in place of a release. It must refuse a
# file that does not match SHA256SUMS.
root=$(cd "$(dirname "$0")/../.." && pwd)
release=$(mktemp -d)
asset=ych-linux-$(uname -m)
cp "$ych" "$release/$asset"
export YCH_DOWNLOAD_BASE="file://$release" YCH_BIN_DIR="$release/bin"
echo "$(printf 0%.0s $(seq 64))  $asset" > "$release/SHA256SUMS"
if sh "$root/deploy/install.sh"; then echo "installed a file with a wrong checksum" >&2; exit 1; fi
test ! -e "$release/bin/ych"
(cd "$release" && sha256sum "$asset" > SHA256SUMS)
sh -s -- --json up --addr 127.0.0.1 --host-name runner < "$root/deploy/install.sh" > up.json
cmp "$ych" "$release/bin/ych"
code=$(jq -r .code up.json)
client=$(mktemp -d)
cd "$client"
"$ych" join "$code"
"$ych" x runner -- echo "it works" | grep -F "it works"
test ! -e .ych  # the host is in the config of the user, not of this directory
mkdir other
if (cd other && "$ych" join --here "$code"); then echo "the code worked twice" >&2; exit 1; fi

# Again on an installed host: the client stays, and a new code works.
"$ych" --json up --addr 127.0.0.1 --host-name runner > up2.json
"$ych" x runner -- echo "still works" | grep -F "still works"
(cd other && "$ych" join --here "$(jq -r .code ../up2.json)" && "$ych" whoami runner)

# A public address, here only loopback: the bearer listener is added.
"$ych" --json up --url http://127.0.0.1:7023 --host-name runner > up3.json 2> up3.err
if grep -F "could not confirm" up3.err; then exit 1; fi
mkdir sandbox
(cd sandbox && "$ych" join --here "$(jq -r .code ../up3.json)" && "$ych" x runner -- echo "over https" | grep -F "over https")

# Without --addr: the runner's own address is private (trial T-01).
"$ych" --json up --host-name runner > up4.json 2> up4.err
grep -F "is a private address" up4.err
mkdir lan
(cd lan && "$ych" join --here "$(jq -r .code ../up4.json)" && "$ych" x runner -- echo "over the network" | grep -F "over the network")
"$ych" x runner -- echo "key mode still works" | grep -F "key mode still works"
systemctl is-enabled ychd.service

# An update keeps the clients and the running jobs, and makes no code.
"$ych" --json x runner --no-wait -- sleep 60 > job.json || test $? = 75
job=$(jq -r .job job.json)
"$ych" up --no-code | grep -F "is now ych"
"$ych" --json jobs runner | grep -F "\"$job\"" > /dev/null
"$ych" clients

# A revoked client is refused, the others are not.
"$ych" revoke "$(jq -r .name up2.json)"
if (cd other && "$ych" whoami runner); then echo "a revoked client got in" >&2; exit 1; fi
"$ych" whoami runner

# Uninstalling keeps the data; `ych up` takes it up again; --purge deletes it.
"$ych" uninstall
test ! -e /etc/systemd/system/ychd.service
test ! -e ~/.config/ych/ych
if "$ych" whoami runner; then echo "the daemon still answers" >&2; exit 1; fi
"$ych" --json up --addr 127.0.0.1 --host-name runner > /dev/null
"$ych" whoami runner
"$ych" uninstall --purge
test "$(ls -A ~/.config/ych)" = client
test -s ~/.config/ych/client/config.toml
echo "up smoke: ok"
