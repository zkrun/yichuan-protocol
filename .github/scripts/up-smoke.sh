#!/usr/bin/env bash
# `ych up` on this machine, then `ych join` as a client that has never seen
# it, with real systemd and sudo. Changes the machine: for CI runners only.
set -euo pipefail
ych=$(realpath "$1")
test "${CI:-}" = true || { echo "CI runners only" >&2; exit 1; }

"$ych" --json up --addr 127.0.0.1 --host-name runner > up.json
code=$(jq -r .code up.json)
client=$(mktemp -d)
cd "$client"
"$ych" join "$code"
"$ych" x runner -- echo "it works" | grep -F "it works"
mkdir other
if (cd other && "$ych" join "$code"); then echo "the code worked twice" >&2; exit 1; fi

# Again on an installed host: the client stays, and a new code works.
"$ych" --json up --addr 127.0.0.1 --host-name runner > up2.json
"$ych" x runner -- echo "still works" | grep -F "still works"
(cd other && "$ych" join "$(jq -r .code ../up2.json)" && "$ych" whoami runner)

# A public address, here only loopback: the bearer listener is added.
"$ych" --json up --url http://127.0.0.1:7023 --host-name runner > up3.json 2> up3.err
if grep -F "does not lead" up3.err; then exit 1; fi
mkdir sandbox
(cd sandbox && "$ych" join "$(jq -r .code ../up3.json)" && "$ych" x runner -- echo "over https" | grep -F "over https")

# Without --addr: the runner's own address is private (trial T-01).
"$ych" --json up --host-name runner > up4.json 2> up4.err
grep -F "is a private address" up4.err
mkdir lan
(cd lan && "$ych" join "$(jq -r .code ../up4.json)" && "$ych" x runner -- echo "over the network" | grep -F "over the network")
"$ych" x runner -- echo "key mode still works" | grep -F "key mode still works"
systemctl is-enabled ychd.service
sudo systemctl disable --now ychd.service
echo "up smoke: ok"
