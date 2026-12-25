#!/usr/bin/env bash
# Regression for the 60 000-byte limit (card W0-05): a table whose detail rows
# alone exceed 60 000 bytes must keep its full total, the failed rows, and the
# failed-test list while omitting passing rows. No big fixture is committed.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
summary="$here/../check-summary.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

log="$tmp/long.log"
details="$tmp/details.txt"
expected_passed=1198
expected_failed=2
expected_ignored=0

: > "$log"
: > "$details"
{
  echo "== fmt"
  echo "== clippy"
  echo "== test"
} >> "$log"

for i in $(seq 1 1200); do
  name="$(printf 'conformance_generated_binary_%04d' "$i")"
  src="tests/${name}.rs"
  bin="target/debug/deps/${name}-1a2b3c4d5e6f7a8b"
  echo "     Running $src ($bin)" >> "$log"
  echo "running 1 test" >> "$log"
  if [ "$i" = 600 ] || [ "$i" = 1200 ]; then
    test_name="$(printf 'generated_fail_%04d' "$i")"
    echo "F" >> "$log"
    echo >> "$log"
    echo "failures:" >> "$log"
    echo >> "$log"
    echo "---- $test_name stdout ----" >> "$log"
    echo "generated failure $i" >> "$log"
    echo >> "$log"
    echo "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s" >> "$log"
    echo "| $name ($src) | 0 | 1 | 0 |" >> "$details"
  else
    echo "." >> "$log"
    echo >> "$log"
    echo "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s" >> "$log"
    echo "| $name ($src) | 1 | 0 | 0 |" >> "$details"
  fi
  echo >> "$log"
done

detail_bytes="$(wc -c < "$details")"
if [ "$detail_bytes" -le 60000 ]; then
  echo "FAIL: generated table details are only $detail_bytes bytes (need > 60000)" >&2
  exit 1
fi

got=0
env -u HEAD_SHA -u GITHUB_SERVER_URL -u GITHUB_REPOSITORY -u GITHUB_RUN_ID \
  bash "$summary" "$log" failure > "$tmp/out.md" || got=$?
if [ "$got" != 0 ]; then
  echo "FAIL: check-summary.sh exited $got" >&2
  exit 1
fi

bytes="$(wc -c < "$tmp/out.md")"
if [ "$bytes" -gt 60000 ]; then
  echo "FAIL: output is $bytes bytes (> 60000)" >&2
  exit 1
fi

total_count="$(grep -c '^| \*\*total\*\* |' "$tmp/out.md" || true)"
if [ "$total_count" != 1 ]; then
  echo "FAIL: expected one total row, got $total_count" >&2
  exit 1
fi
if ! grep -qxF "| **total** | $expected_passed | $expected_failed | $expected_ignored |" "$tmp/out.md"; then
  echo "FAIL: total row does not match full-log counts" >&2
  exit 1
fi
if ! grep -qE '^\| …省略 [0-9]+ 个测试二进制（total 含它们） \| \| \| \|$' "$tmp/out.md"; then
  echo "FAIL: missing omitted-binaries line" >&2
  exit 1
fi
if ! grep -qxF "| conformance_generated_binary_0600 (tests/conformance_generated_binary_0600.rs) | 0 | 1 | 0 |" "$tmp/out.md"; then
  echo "FAIL: missing failed row for binary 600" >&2
  exit 1
fi
if ! grep -qxF "| conformance_generated_binary_1200 (tests/conformance_generated_binary_1200.rs) | 0 | 1 | 0 |" "$tmp/out.md"; then
  echo "FAIL: missing failed row for binary 1200" >&2
  exit 1
fi
if ! grep -qxF -e "- conformance_generated_binary_0600 (tests/conformance_generated_binary_0600.rs): generated_fail_0600" "$tmp/out.md"; then
  echo "FAIL: missing failed-test entry for binary 600" >&2
  exit 1
fi
if ! grep -qxF -e "- conformance_generated_binary_1200 (tests/conformance_generated_binary_1200.rs): generated_fail_1200" "$tmp/out.md"; then
  echo "FAIL: missing failed-test entry for binary 1200" >&2
  exit 1
fi

echo "ok long-test ($bytes bytes, details $detail_bytes bytes)"
