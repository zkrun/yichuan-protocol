#!/usr/bin/env bash
# Render one `./check` log as the sticky PR comment body (card W0-05).
# Usage: check-summary.sh LOG OUTCOME
# OUTCOME is the `Run ./check` step outcome (success/failure/cancelled/skipped).
# Only bash and awk; output is Markdown on stdout.
set -euo pipefail

if [ "$#" -lt 2 ]; then
  echo "usage: check-summary.sh LOG OUTCOME" >&2
  exit 2
fi

log="$1"
outcome="$2"

head_sha="${HEAD_SHA:-unknown}"
server="${GITHUB_SERVER_URL:-}"
repo="${GITHUB_REPOSITORY:-}"
run_id="${GITHUB_RUN_ID:-}"
if [ -n "$server" ] && [ -n "$repo" ] && [ -n "$run_id" ]; then
  run_url="$server/$repo/actions/runs/$run_id"
else
  run_url="local"
fi

if [ -r "$log" ]; then
  input="$log"
else
  input="/dev/null"
fi

LC_ALL=C awk -v head_sha="$head_sha" -v run_url="$run_url" \
  -v outcome="$outcome" '
function max_tildes(s,    i, c, run, best) {
  run = 0
  best = 0
  for (i = 1; i <= length(s); i++) {
    c = substr(s, i, 1)
    if (c == "~") {
      run++
      if (run > best) best = run
    } else {
      run = 0
    }
  }
  return best
}

function fence_len(ts,    i, m, k) {
  m = 0
  for (i = ts; i <= ntail; i++) {
    k = max_tildes(tail_lines[i])
    if (k > m) m = k
  }
  if (m < 3) m = 3
  return m + 1
}

function render(    s, i, fl, ft) {
  s = ""
  for (i = 1; i <= nh; i++) {
    s = s h[i] "\n"
  }
  for (i = 1; i <= nrows; i++) {
    if (!row_removed[i]) {
      s = s "| " row_label[i] " | " row_p[i] " | " row_f[i] " | " row_i[i] " |\n"
    }
  }
  if (removed_rows > 0) {
    s = s "| …省略 " removed_rows " 个测试二进制（total 含它们） | | | |\n"
  }
  s = s "| **total** | " tot_p " | " tot_f " | " tot_i " |\n"
  if (nfail > 0) {
    s = s "\n### Failed tests\n"
    for (i = 1; i <= fail_shown; i++) {
      s = s "- " fail_bin[i] ": " fail_name[i] "\n"
    }
    if (fail_shown < nfail) {
      s = s "- …另有 " (nfail - fail_shown) " 个失败测试未列出\n"
    }
  }
  if (status_has_log && log_mode == 1) {
    fl = fence_len(log_ts)
    ft = ""
    for (i = 1; i <= fl; i++) {
      ft = ft "~"
    }
    s = s "\n### Log tail\n" ft "text\n"
    for (i = log_ts; i <= ntail; i++) {
      s = s tail_lines[i] "\n"
    }
    s = s ft "\n"
  } else if (status_has_log && log_mode == 2) {
    s = s "\n（日志片段因长度省略，见运行链接）\n"
  }
  return s
}

function bin_label(line,    s, src, path, base) {
  s = line
  sub(/^[[:space:]]*Running[[:space:]]+/, "", s)
  sub(/[[:space:]]+$/, "", s)
  if (!match(s, /\([^()]*\)$/)) return ""
  src = substr(s, 1, RSTART - 1)
  sub(/[[:space:]]+$/, "", src)
  path = substr(s, RSTART + 1, RLENGTH - 2)
  gsub(/\\/, "/", path)
  if (path !~ /\/(deps|out)\//) return ""
  base = path
  sub(/^.*\//, "", base)
  if (base !~ /-[0-9a-fA-F]+(\.exe)?$/) return ""
  sub(/\.exe$/, "", base)
  sub(/-[0-9a-fA-F]+$/, "", base)
  if (src == "" || base == "") return ""
  return base " (" src ")"
}

BEGIN {
  stage = "before fmt"
  last_nonempty = ""
  has_results = 0
  bad_results = 0
  nrows = 0
  nfail = 0
  bin = ""
  total_lines = 0
  max_tail = 150
  cap = 60000
  tot_p = 0
  tot_f = 0
  tot_i = 0
}

{
  line = $0
  sub(/\r$/, "", line)

  total_lines++
  tail[total_lines % max_tail] = line
  if (line != "") {
    last_nonempty = line
  }

  if (line == "== fmt" || line == "== clippy" || line == "== test") {
    stage = substr(line, 4)
    next
  }

  if (line ~ /^[[:space:]]*Running[[:space:]]+/) {
    label = bin_label(line)
    if (label != "") bin = label
    next
  }

  if (line ~ /^[[:space:]]*Doc-tests[[:space:]]+[^[:space:]]+[[:space:]]*$/) {
    s = line
    sub(/^[[:space:]]*Doc-tests[[:space:]]+/, "", s)
    sub(/[[:space:]]+$/, "", s)
    bin = s " (doc-tests)"
    next
  }

  if (line ~ /^[[:space:]]*test result:/) {
    t = line
    sub(/^[[:space:]]+/, "", t)
    n = split(t, f, /[[:space:]]+/)
    if (n >= 9 && f[1] == "test" && f[2] == "result:" && f[3] ~ /^(ok|FAILED)\.$/ && f[4] ~ /^[0-9]+$/ && f[5] == "passed;" && f[6] ~ /^[0-9]+$/ && f[7] == "failed;" && f[8] ~ /^[0-9]+$/ && f[9] == "ignored;") {
      has_results = 1
      nrows++
      row_label[nrows] = (bin == "" ? "unknown" : bin)
      row_p[nrows] = f[4] + 0
      row_f[nrows] = f[6] + 0
      row_i[nrows] = f[8] + 0
      tot_p += f[4] + 0
      tot_f += f[6] + 0
      tot_i += f[8] + 0
    } else {
      bad_results++
    }
    next
  }

  if (line ~ /^---- .* stdout ----$/) {
    nfail++
    fail_bin[nfail] = (bin == "" ? "unknown" : bin)
    fail_name[nfail] = substr(line, 6, length(line) - 17)
    next
  }
}

END {
  ntail = total_lines < max_tail ? total_lines : max_tail
  if (ntail > 0) {
    start = total_lines - ntail + 1
    j = 0
    for (i = start; i <= total_lines; i++) {
      j++
      tail_lines[j] = tail[i % max_tail]
    }
  }

  code = 0
  status_has_log = 0
  if (outcome == "success") {
    reason = ""
    if (last_nonempty != "OK") {
      reason = "no final OK"
    } else if (!has_results || bad_results > 0) {
      reason = "no test results"
    } else if (tot_f > 0) {
      reason = tot_f " failed"
    }
    if (reason == "") {
      status_line = "✅ ./check passed"
    } else {
      status_line = "❌ ./check exited 0 but the log does not confirm it (" reason ")"
      code = 1
      status_has_log = 1
    }
  } else if (outcome == "failure") {
    status_line = "❌ ./check failed at " stage
    status_has_log = 1
  } else {
    status_line = "❌ ./check did not finish (" outcome ")"
    status_has_log = 1
  }

  log_mode = status_has_log ? 1 : 0
  log_ts = 1
  fail_shown = nfail
  removed_rows = 0

  nh = 0
  nh++; h[nh] = "<!-- ych-check -->"
  nh++; h[nh] = status_line
  nh++; h[nh] = ""
  if (run_url == "local") {
    nh++; h[nh] = "Commit: `" head_sha "` · Run: local"
  } else {
    nh++; h[nh] = "Commit: `" head_sha "` · Run: [" run_url "](" run_url ")"
  }
  nh++; h[nh] = ""
  nh++; h[nh] = "| test binary | passed | failed | ignored |"
  nh++; h[nh] = "|---|---:|---:|---:|"

  out = render()
  if (length(out) > cap && status_has_log && log_mode == 1) {
    while (length(out) > cap && log_ts < ntail) {
      log_ts++
      out = render()
    }
    if (length(out) > cap) {
      log_mode = 2
      out = render()
    }
  }
  if (length(out) > cap) {
    for (i = nrows; i >= 1 && length(out) > cap; i--) {
      if (row_f[i] == 0 && !row_removed[i]) {
        row_removed[i] = 1
        removed_rows++
        out = render()
      }
    }
  }
  if (length(out) > cap) {
    while (length(out) > cap && fail_shown > 0) {
      fail_shown--
      out = render()
    }
  }
  if (length(out) > cap) {
    for (i = nrows; i >= 1 && length(out) > cap; i--) {
      if (row_f[i] != 0 && !row_removed[i]) {
        row_removed[i] = 1
        removed_rows++
        out = render()
      }
    }
  }

  printf "%s", out
  exit code
}
' "$input"
