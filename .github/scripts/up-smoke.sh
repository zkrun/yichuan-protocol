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
systemctl is-enabled ychd.service
sudo systemctl disable --now ychd.service
echo "up smoke: ok"
