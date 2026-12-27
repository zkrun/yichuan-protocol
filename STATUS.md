# STATUS

Update this file in the same commit as the work it describes (AGENTS.md).
Legend: ✅ done · 🚧 in progress · ⬜ not started · ⚠️ partial

## Current phase: P4 complete (2026-12-25), P3 complete (2026-12-24) (W0-04 #48, W-00 #50, P3-01 #58, P3-09 #59, P2-23 #60, P3-11 #62, P3-12 #63, P3-10 #65, P3-03 #66, W-01 #68, P3-06 #69, P3-04 #70, P3-05 #71, P3-13 #72, P2-25 #73, P3-07 #74, P3-14 #76, W-05c #77, P2-24 #78, W-02 #75, P3-15 #81, W-05 #82, P3-08 #79, W-03 #80, W-04 #83, W-05b #84, W-07 #89, W-07a/b/c #90 merged)

Repo: github.com/zkrun/yichuan-protocol (public, primary since 2026-12-25). Development up to P4 happened in the private repo zkrun/yichuan: PR numbers up to #90, their comments and the commit ids from that time refer to it, not to this repo. P1b complete (2026-12-15), P2 complete (2026-12-18), P3 complete (2026-12-24). Semi-automatic since 2026-12-20 (#51): the owner dispatches by hand, the integrator merges, at most 2 review rounds per PR. W0-04 (P3 contracts, spec rev 4, ADR-0016) merged after its final review; the keep_background bounded wrap-up from the final must-fix list went to card P2-22 (the fix round's implementation was reverted, see the end of the W0-04 card). **P4 closed with #90 (2026-12-25); no card is open for dispatch.** P2-21 … P2-25, P3-01 … P3-07, P3-09 … P3-15, W0-06, W-01 … W-05, W-05b and W-05c are merged; P3-08 closed P3 (graph and file ownership in docs/tasks/README.md). W-00 (Windows profile contract, spec §12.3, ADR-0017) merged (#50): **Windows line starts with W0-06** (Windows CI; integrator merges), then W-01; W-05c after W-01 + P2-21; W-02 after W-01 + P3-01; the rest per docs/tasks/README.md. Test-writing rule: docs/tasks/README.md rule 2.

| Phase | Scope (design §6) | State |
|---|---|---|
| P1a | Skeleton, HTTPS + key mode, whoami/hello/exec/job.*, shim, CLI with budget | ✅ |
| P1b | Sessions + sticky state, auto view + dropped, durable Idempotency-Key (ADR-0008), reap background by default (ADR-0009), sudo shim, redaction, `doctor` `schema` `enroll`, systemd, AGENT guide, spec rev 2 | ✅ |
| P2 | Bearer + Cloudflare + host ID (ADR-0010), files with encoding round-trip check, transfers, journal, undo, op.get/pending, lockdown, bounded `host.info` machine state, `job.lines` | ✅ (win host accepted in P4, #89) |
| P3 | stdin and `job.input`, `awaiting_input`, tmux terminal jobs and `job.screen`, machine-side `wait` (ADR-0016, spec rev 4) | ✅ (2026-12-24; C1–C3 on mini and oci; the trial record stays in the private repo) |
| P4 | Windows | ✅ (#50 … #90, spec §12.3, ADR-0017, ADR-0018); laptop acceptance 11/11 (#89) |
| P5 | Hardening: job retention, log statistics, `out.incomplete` on log write errors | ✅ #14 (2026-12-26); key retention for `fs.*`, journal and CAS retention still open |
| P6 | Optional relay `ych relay` (ADR-0022) | ✅ #16 (spec §20) |
| P7 | MCP facade `ych mcp` | ✅ #15 (docs/mcp.md) |

## Tasks (cards in docs/tasks/, rules in docs/tasks/README.md)

Claim by editing the row in your branch's first commit. Fill **Implementer** / **Reviewer** with the model ID (rules: docs/tasks/README.md "留名规则"). Integrator: claude-opus-5-5.

| Card | Title | Depends on | State | Implementer | Reviewer |
|---|---|---|---|---|---|
| R-00 | Independent review of P1a code (no code changes) | — | ✅ #2 | — | gemini-4-neon via T3 Code |
| R-01 | P1a hardening (R-00 medium/low findings) | R-00 | ✅ #13 | gpt-6.3-astra via Codex | claude-opus-5-5 |
| W0-01 | P1b contracts, spec rev 2, test skeletons | — | ✅ #1 | gpt-6.3-astra via Codex | claude-opus-5-5 |
| W0-02 | P2 contracts, spec rev 3, test skeletons | W0-01 | ✅ #19 | claude-opus-5-5 | gpt-6.3-astra via Codex |
| W0-03 | Platform trait (Windows prep) | W0-01 | ✅ #43 (3 review rounds); Windows details → W-00 contract (P4) | claude-opus-5-5 | zerocat/gpt-6.2-sol via Claude Code |
| W0-04 | P3 contracts, spec rev 4, ADR-0016, test skeletons | P2, W0-05 | ✅ #48 (8 review rounds; M1(b) implementation → P2-22) | claude-opus-5-5 | zerocat/gpt-6.2-sol via Claude Code / OpenChamber |
| W0-05 | Linux CI: GitHub Actions runs `./check` on every PR and posts the result as one PR comment | — | ✅ #49 | deepseek-v4.1-flash via OpenChamber | gpt-6.2-sol via OpenChamber |
| W-00 | Windows profile contract: spec §12.3, ADR-0017, cards W0-06 … W-06 | W0-03 | ✅ #50 (6 review rounds; final wrap-up by the integrator) | claude-opus-5-5 | gpt-6.2-sol via OpenChamber / Codex |
| W0-06 | Windows CI: `windows` job in check.yml, Windows test triage, `conformance_win` skeleton (integrator merges: `.github/**`) | W-00 | ✅ #53 (1 review round) | deepseek-v4.1-flash via Claude Code | gpt-6.2-sol via Codex |
| W-01 | Windows module layout, `windows-sys`, process identity, detached spawn, security descriptors | W0-06 | ✅ #68 (2 review rounds; 2 integrator stops: beaee55, ee4eebe) | deepseek-v4.1-flash via Claude Code | gpt-6.2-sol via Codex |
| W-02 | Windows shim: Job Object, suspended start, command line, pipes, timeout, cleanup, exit records | W-01, W0-04 (#48), P3-01 | ✅ #75 (2 review rounds; 1 integrator stop: c35b8a2) | deepseek-v4.1-flash via Claude Code | gpt-6.2-sol via Claude Code |
| W-03 | PowerShell dialect, sticky capture, upper-case env names, AGENT.md Windows section | W-02 | ✅ #80 (2 review rounds) | deepseek-v4.1-flash via Claude Code | gpt-6.2-sol via Claude Code |
| W-04 | `signal_job` outcome (`Delivery`), Windows termination, `ych panic` reports refused jobs | W-02 | ✅ #83 (2 review rounds; 1 integrator stop: 0223682) | deepseek-v4.1-flash via Claude Code | gpt-6.2-sol via Claude Code |
| W-05 | Private state dir and Windows secret store (`ych secret set`, shim lock) | W-02 | ✅ #82 (2 review rounds) | deepseek-v4.1-flash via Claude Code | gpt-6.2-sol via Claude Code |
| W-05b | Windows file writes: keep DACL (`ReplaceFileW`), `mode` → 501, undo recreates private | W-05 | ✅ #84 (2 review rounds; 2 integrator stops: 9bca388, fcc18e9) | deepseek-v4.1-flash via Claude Code | gpt-6.2-sol via Claude Code |
| W-05c | `host.info` and `disk_free` on Windows | W-01, P2-21 | ✅ #77 (1 review round; 1 integrator stop: 1d3947f; `swap_free` capped on main 2026-12-24) | deepseek-v4.1-flash via Claude Code | gpt-6.2-sol via Claude Code |
| W-06 | Windows service (SCM), install/uninstall scripts | W-03, W-04, W-05b, W-05c | ✅ #85 (code and Windows CI; the laptop acceptance incl. P2-10 win moved to W-07) | deepseek-v4.1-flash via Claude Code | gpt-6.2-sol via Claude Code |
| W-07 | Password-free install as a scheduled task (default), `ych daemonctl`, laptop acceptance incl. P2-10 win (needs-hark); contract #86, ADR-0018 | W-06 | ✅ #89 (2 review rounds; laptop acceptance 11/11 on d2f7bb1) | deepseek-v4.1-flash via Claude Code | gpt-6.2-sol via Claude Code |
| W-08 | Test: timeout_terminates_job judged by the job's own duration (Windows CI flake on main 894c2bd, run 51730694132) | — | ✅ #88 (1 review round) | deepseek-v4.1-flash via Claude Code | gpt-6.2-sol via Claude Code |
| W-07a | Test: the task fixture tells a missing task from a failed query (follow-up of #89 round 2, test-only) | W-07 | ✅ #90 (1 review round) | claude-opus-5-6 via Claude Code | Grok bot (no specific model name) |
| W-07b | install.ps1 / uninstall.ps1 stop with an error when the task query fails, instead of treating it as not installed | W-07, W-07a | ✅ #90 (1 review round) | claude-opus-5-6 via Claude Code | Grok bot (no specific model name) |
| W-07c | `ych token new --out` creates a private file on Windows (current account + SYSTEM); install hints name the token | W-07 | ✅ #90 (1 review round) | claude-opus-5-6 via Claude Code | Grok bot (no specific model name) |
| P1b-01 | Error-aware view algorithm | W0-01 | ✅ #3 | gpt-6.3-astra via Codex | claude-opus-5-5 |
| P1b-02 | Redaction engine | W0-01 | ✅ #4 | gemini-4-neon via T3 Code | claude-opus-5-5 |
| P1b-02b | Registered IDs fixed up front (no stream deferral) | P1b-02 | ✅ #14 | gemini-4-neon via T3 Code | claude-opus-5-5 |
| P1b-03 | Durable idempotency | W0-01 | ✅ #10 | gpt-6.3-astra via Codex | claude-opus-5-5 |
| P1b-04 | Log rotation / dropped | W0-01 | ✅ #5 | gemini-4-neon via T3 Code | claude-opus-5-5 |
| P1b-05 | Reap background processes | W0-01 | ✅ #8 | workbuddy/deepseek-v4.1-flash via T3 Code | claude-opus-5-5 |
| P1b-06 | Sessions + sticky state | W0-01 | ✅ #11 | workbuddy/deepseek-v4.1-flash via T3 Code | claude-opus-5-5 |
| P1b-07 | Secrets, sudo shim, askpass | W0-01, P1b-02b | ✅ #15 | gpt-6.3-astra via Codex | claude-opus-5-5 |
| P1b-02c | Stream redaction holds back only possible secret prefixes | P1b-02b | ✅ #18 | gemini-4-neon via T3 Code | claude-opus-5-5 |
| P1b-08 | Wire view + redaction into results | P1b-01, 02, 04 | ✅ #12 | workbuddy/deepseek-v4.1-flash via T3 Code | claude-opus-5-5 |
| P1b-09 | CLI doctor / schema | W0-01 | ✅ #7 | deepseek-v4.1-flash via T3 Code | claude-opus-5-5 |
| P1b-10 | enroll + systemd | W0-01 | ✅ #6 | gpt-6.3-astra via Codex | claude-opus-5-5 |
| P1b-11 | AGENT.md for using agents | P1b-* | ✅ #16 | gpt-6.3-astra via Codex | claude-opus-5-5 |
| P2-01 | Bearer listener, tokens, host ID | W0-02 | ✅ #22 | gemini-4-neon via T3 Code | claude-opus-5-5 |
| P2-02 | Encoding detection + round-trip | W0-02 | ✅ #20 | workbuddy/deepseek-v4.1-flash via T3 Code | claude-opus-5-5 |
| P2-03 | fs read ops | W0-02, P1b-02, P2-02 | ✅ #32 (2 review rounds) | workbuddy/deepseek-v4.1-flash via T3 Code | gemini-4-neon via T3 Code |
| P2-04 | fs write/edit + placeholders | P2-03 | ✅ #34 (2 review rounds) | workbuddy/deepseek-v4.1-flash via T3 Code | gemini-4-neon via T3 Code |
| P2-05 | Journal, CAS, undo | W0-02 | ✅ #27 (4 tests await P2-04) | gpt-6.3-astra via Codex | claude-opus-5-5 |
| P2-06 | Resumable transfers | W0-02 | ✅ #26 (B1/B2 measurement after P2-10) | gemini-4-neon via T3 Code | claude-opus-5-5 |
| P2-07 | op.get + pending | P1b-03 | ✅ #25 (`op_get_key_scope_per_op` pending) | workbuddy/deepseek-v4.1-flash via T3 Code | claude-opus-5-5 |
| P2-08 | lockdown / panic | W0-02 | ✅ #23 | workbuddy/deepseek-v4.1-flash via T3 Code | claude-opus-5-5 |
| P2-09 | host.info machine state (bounded) | W0-02, P1b-02 | ✅ #21 | workbuddy/deepseek-v4.1-flash via T3 Code | claude-opus-5-5 |
| P2-10 | Cloudflare deploy + proxy measurements | P2-01 | ✅ #44 mini + oci (bearer via tunnel, platform-injected whoami 200); win ✅ in the W-07 acceptance (#89) | hark | claude-opus-5-5 |
| P2-11 | job.lines: line ranges and grep over output | W0-02 | ✅ #30 (via P2-11b, supersedes #24/#28) | gemini-4-neon via T3 Code | claude-opus-5-5, gpt-6.3-astra via Codex |
| P2-11b | Region masking: gap context, long lines, region ends, line numbers (#28 review) | P2-11 | ✅ #30 (10 review rounds; known limit → P2-12) | workbuddy/deepseek-v4.1-flash via T3 Code | gemini-4-neon via T3 Code, gpt-6.3-astra via Codex |
| P1b-02d | Placeholders inside credential patterns; journal masks like output (#29 review) | P2-11b | ✅ #31 (2 review rounds) | workbuddy/deepseek-v4.1-flash via T3 Code | gemini-4-neon via T3 Code |
| P2-12 | Log checkpoints of the JSON scan state (JSON values beyond 64 KiB context, spec §13.2 JSON field state) | P2-11b, P2-13, contract ✅ #35 | ✅ #37 (7 review rounds; breaker decisions 2b08545, 18271b8, 4dd027b, 58040ea) | workbuddy/deepseek-v4.1-flash via T3 Code | gpt-6.2-sol via Codex |
| P2-13 | Split jobs/store.rs by responsibility, no behaviour change | P2-11b | ✅ #33 | workbuddy/deepseek-v4.1-flash via T3 Code | gemini-4-neon via T3 Code |
| P2-14 | Make four flaky P2 conformance tests deterministic (tests only) | — | ✅ #36 (4 review rounds) | workbuddy/deepseek-v4.1-flash via T3 Code | gemini-4-neon via T3 Code, gpt-6.2-sol via Codex |
| P2-15 | Fill the seven unblocked ignored conformance_p2 tests (tests only) | P2-14 ✅ #36 | ✅ #38 (2 review rounds) | workbuddy/deepseek-v4.1-flash via T3 Code | gpt-6.2-sol via Codex |
| P2-16 | Split conformance_p2.rs into one file per module (move only) | P2-12 ✅ #37, P2-15 ✅ #38 | ✅ #41 (1 review round) | workbuddy/deepseek-v4.1-flash via Claude Code | zerocat/gpt-6.2-sol via Claude Code |
| P2-17 | Private staging for every file write (fs.write/edit, put.commit, undo): attrs set inside a 0700 dir, one rename | #29 ✅ | ✅ #42 (4 review rounds) | workbuddy/deepseek-v4.1-flash via Claude Code | zerocat/gpt-6.2-sol via Claude Code |
| P2-18 | enroll.sh labels the binary bin_t on SELinux hosts (203/EXEC, P2-10) | — | ✅ #45 (2 review rounds; accepted on oci by hark) | workbuddy/deepseek-v4.1-flash via Claude Code | zerocat/gpt-6.2-sol via Claude Code |
| P2-19 | `--daemon-config` for token/lockdown/panic/unlock; empty `YCH_CONFIG` ignored (P2-10) | — | ✅ #46 (2 review rounds) | workbuddy/deepseek-v4.1-flash via Claude Code | zerocat/gpt-6.2-sol via Claude Code |
| P2-20 | `ych enroll` keeps an existing daemon.toml / unit (adds a key listener if needed) | P2-18 | ✅ #47 (4 review rounds; accepted on oci by hark) | claude-opus-5-5 | zerocat/gpt-6.2-sol via Claude Code |
| P2-21 | Pre-routing secret refresh bounded (1 s → 503) and counted in host.info's 5 s (#50 review 5 follow-up) | — | ✅ #56 (2 review rounds; rest → P2-23) | deepseek-v4.1-flash via Claude Code | gpt-6.2-sol via Codex |
| P2-22 | keep_background wrap-up bounded on no-result scans; a timeout TERM always reaches KILL; default cleanup hands off before `reap_group` (#48 review 8 follow-up) | W0-04 | ✅ #54 (2 review rounds; red-light evidence in #55) | deepseek-v4.1-flash via Claude Code | gpt-6.2-sol via Codex |
| P2-23 | Secret reload back before the §5.10 checks; check-failure answers masked too (#56 review 2 follow-up) | P2-21 | ✅ #60 (2 review rounds) | deepseek-v4.1-flash via Claude Code | gpt-6.2-sol via Codex |
| P2-24 | CLI: quiet exit 141 when stdout's pipe closes (no panic), `outln!` everywhere (#70 Hark note) | P3-05, P3-07 | ✅ #78 (1 review round) | deepseek-v4.1-flash via Claude Code | gpt-6.2-sol via Claude Code |
| P2-25 | Test: put_resumes_without_partial_target byte bound (30 MiB gate, stable `have`, bound remaining + one window) — Windows CI flake on #72 | — | ✅ #73 (1 review round) | deepseek-v4.1-flash via Claude Code | gpt-6.2-sol via Claude Code |
| P3-01 | stdin (`{text}`, `pipe`) and `job.input`; input log as key binding; op.get by job | W0-04, P2-22 (shim.rs) | ✅ #58 (2 review rounds; rest → P3-11) | deepseek-v4.1-flash via Claude Code | gpt-6.2-sol via Codex |
| P3-02 | `prompt::detect` (pure, `vectors/prompt/`) | W0-04 | ✅ #52 (2 review rounds) | deepseek-v4.1-flash via Claude Code | gpt-6.2-sol via Codex |
| P3-03 | `awaiting_input` for pipe jobs; Linux `/proc` probe (C1, C3) | P3-01, P3-02 | ✅ #66 (2 review rounds) | deepseek-v4.1-flash via Claude Code | gpt-6.2-sol via Codex |
| P3-04 | Terminal jobs on a per-job tmux server; `ych pty-gate`; `pty::capture` with context and the saved screen (needs-hark on oci, tmux 3.2a) | P3-01, P3-09, P3-10 | ✅ #70 (2 review rounds; needs-hark passed on oci 418546c; follow-ups → P3-13) | deepseek-v4.1-flash via Claude Code | gpt-6.2-sol via Codex |
| P3-05 | `job.screen`, terminal prompt row and tty probe, `ych screen` (C2) | P3-03, P3-04, P3-10 | ✅ #71 (2 review rounds) | deepseek-v4.1-flash via Claude Code | gpt-6.2-sol via Claude Code |
| P3-06 | Machine-side `wait` (tcp, http, file, job, pid) | W0-04 | ✅ #69 (2 review rounds; rest → P3-14) | deepseek-v4.1-flash via Claude Code | gpt-6.2-sol via Codex |
| P3-07 | CLI `ych in`, `ych wait` conditions, pending for `job.input` | P3-03, P3-04, P3-06 | ✅ #74 (1 review round; host quoting → P2-24) | deepseek-v4.1-flash via Claude Code | gpt-6.2-sol via Claude Code |
| P3-08 | AGENT.md interaction rules, fresh-agent trial, C1–C3 on mini/oci | P3-01…07 | ✅ #79 (2 review rounds; 2 host runs: 70e65e7 failed the trial, f7993cf passed) | deepseek-v4.1-flash via Claude Code; AGENT.md rules 5–7 by claude-opus-5-6 | gpt-6.2-sol via Claude Code |
| P3-09 | Terminal session identity: anchors, `proc::Session`, `PidFd::exited` via the pidfd (Linux) | W0-04 | ✅ #59 (2 review rounds; follow-ups → P3-12) | deepseek-v4.1-flash via Claude Code | gpt-6.2-sol via Codex |
| P3-10 | `ych_text::screen::mask_window`: context rows, cut long lines, key blocks (pure) | W0-04 | ✅ #65 (2 review rounds) | deepseek-v4.1-flash via Claude Code | gpt-6.2-sol via Codex |
| P3-11 | job.input wrap-up: first-staging dir sync keyed on empty log, recover_all ReadDir errors, rollback event count, EOF-then-exit test (#58 review 2 follow-up) | P3-01 | ✅ #62 (1 review round) | deepseek-v4.1-flash via Claude Code | gpt-6.2-sol via Codex |
| P3-12 | Session pin table: prune stale anchors before each scan; `Unidentified` docs (#59 review 2 follow-up) | P3-09 | ✅ #63 (2 review rounds) | deepseek-v4.1-flash via Claude Code | gpt-6.2-sol via Codex |
| P3-13 | Terminal job wrap-up: two-probe loss check at normal end, reap loop `None` vs no anchor (KILL before scan), bounded wait after kill, log write errors → incomplete (#70 review 2 follow-up) | P3-04 | ✅ #72 (2 review rounds) | deepseek-v4.1-flash via Claude Code | gpt-6.2-sol via Codex |
| P3-14 | Machine-side wait wrap-up: no session store per request (no writes), last local probe judged by completion under a gate, stronger cancel test (#69 review 2 follow-up) | P3-06 | ✅ #76 (1 review round; 1 integrator stop: c35b8a2) | deepseek-v4.1-flash via Claude Code | gpt-6.2-sol via Claude Code |
| P3-15 | Trial follow-ups: terminal size honoured on tmux 3.2a (or start error), `ych x/sh --no-wait`, `ych wait --timeout` (#79 host run) | P3-07, P3-13 | ✅ #81 (1 review round; its one must-fix was withdrawn by the integrator: the STATUS paragraph came from main e820590) | claude-opus-5-6 via Claude Code (owner-authorized) | gpt-6.2-sol via Claude Code |
| P3-16 | Test: wait for `input.ack` after recovered delivery (Linux CI flake on #86, run 51723526768) | — | ✅ #87 (1 review round) | deepseek-v4.1-flash via Claude Code | gpt-6.2-sol via Claude Code |

## Acceptance (P1)

| Case | What | State | Test |
|---|---|---|---|
| A1 | argv byte-identical | ✅ | `argv_is_not_reinterpreted` |
| A2 | cd/venv persist across calls | ✅ | `sticky_cd_and_venv` |
| A3 | every call ≤ budget; job unaffected by client kill | ✅ | `budget_and_daemon_restart` |
| A3b | job survives daemon restart, real exit code | ✅ | `budget_and_daemon_restart` |
| A4 | 200k lines, error line kept in view, dropped | ✅ | `auto_keeps_middle_error` (plus `output_by_cursor`) |
| A5 | exec retried after disconnect runs once | ✅ | `idem_retry_after_disconnect` |
| A6 | unknown key / wrong pin refused | ✅ | `rejects_unknown_key_and_bad_pin` |
| A7 | RSS idle < 20 MB, 20 jobs < 40 MB | ⚠️ release: daemon 5.8 MB; each shim ~3.6 MB RSS (mostly shared pages; measure PSS before judging the 20-job target) | — |
| A8 | no hangs on prompts/pagers/editors | ✅ | `noninteractive_defaults`, `noeditor_fails_fast` |
| A9 | tailscaled reaped → preconnect hook | ✅ | `doctor_preconnect` |
| A10 | sudo works, password never visible | ✅ | `sudo_secret_never_visible` + password-required sudo on disposable Debian 13 |
| A11 | whoami | ✅ | `whoami` |
| A12 | unknown_field | ✅ | `unknown_field_rejected` |
| — | kill / timeout | ✅ | `kill_and_timeout` |

## Acceptance (P3)

| Case | What | State | Test |
|---|---|---|---|
| C1 | `[y/N]` prompt → `awaiting_input` within 2 s; `ych in j y` finishes the job | ✅ conformance (#66); mini + oci (#79) | `awaiting::confirm_prompt_reported_within_2s` (+ P3-08 on hosts) |
| C2 | tmux backend: `htop` screen, `q` quits; still usable after a daemon restart | ✅ conformance (#70, #71); mini + oci (#79) | `pty::survives_daemon_restart`, `screen::screen_after_daemon_restart` (+ P3-08 htop on hosts) |
| C3 | `sleep 150` with stdin=null is never `awaiting_input` (start returns `running`, then `exited` on time) | ✅ conformance (#66); mini + oci (#79) | `awaiting::null_stdin_never_awaits` (+ P3-08 on hosts) |

P3-08 follow-up done 2026-12-25: AGENT.md says to run `ych wait HOST JOB` after `ych in`.

## W0-04 P3 contracts (2026-12-18, in review)

- Review 3 (breaker, 2 high + 4 medium) → revised: session identity by anchors (a pidfd does not reserve a pid; the gate holds the session id until released after cleanup; nothing is signalled without an anchor) → card P3-09, `proc::signal_session`/`PidFd::exited` withdrawn; screens masked with ~64 KiB of context rows above the window (tmux keeps 2000 + context rows of history), §13.2 rules 2–4 at a cut context → card P3-10; `joblog::tail` finds the end from file sizes (no scan; 64 GiB sparse test); `job.input` events count only at or below the published journal head (`InputAudit`), startup adoption fsyncs first; tmux ≥ 3.2 (verified on oci 3.2a); C3 steps split into a short-budget start and a long wait. Linux results will come from W0-05's CI.
- Review 2 (breaker) → revised: three-state journal append (`audit_pending` when the line may exist; recovery decides from lines after `after_seq`); bounded prompt line (last 4 KiB) and a fixed 100 ms check cadence with a full 300 ms per evaluation; pidfd-pinned gate, race-free session signals and a "terminal lost" end path (`out.incomplete` when the FIFO drain stops early); screens masked across soft wraps (`screen::mask_rows`); `wait` round timeline and `JobStore::status`. Integrator-implemented with tests: `journal/input.rs`, `joblog::tail`, `jobs/lastline.rs`, `proc::{PidFd, signal_session}`, `screen::mask_rows`.
- Review 1 (breaker) → revised: terminal text only via tmux paste buffers loaded on stdin (never argv/env); `job.input` stages → journals → commits, recovery journals each accepted call exactly once; one bounded snapshot per `awaiting_input` check; client stops polling on `awaiting_input`; `capture` moved to P3-04, signals spare the pty gate, fixed end-of-job order; `pty` 501 before an id exists; `wait` role/limit/round rules; strict key names, no `null` in items/conditions, screen budget ≥ 64. Done by the integrator in W0-04: `proc::{stat, group_members, session_members}`, `ych_text::screen::fit`.

- Decisions in docs/tasks/W0-04-p3-contracts.md (owner may override): tmux only (no plain PTY / VT emulator in P3), input log doubles as the `job.input` key binding (keys scoped per job), secret values read by the shim at delivery, `awaiting_input` computed by the daemon on demand, `wait` replaces exec `until`, `tcp`/`http` conditions admin-only.
- Scaffolding: stub modules per card, routes, hooks in `result()`/`wait()`, exec validation for `pty`, CLI flags and subcommands, `conformance_p3` (4 contract tests run, 82 ignored slots after review 3), `vectors/prompt/` (41 cases, checked against a Python reference and a throwaway Rust implementation).
- `PidInfo` is no longer `Copy` (new `input: Option<InputRef>`); ych-platform depends on ych-proto directly.

## Known gaps / notes

- Test flake "daemon did not start" (#2, run 51803003975), addressed 2026-12-25: test ports now come from 20000–31999, once per process (`tests/util/port.rs`), so no parallel connection can take one before the daemon binds it. The cause was inferred, not reproduced; the P2/P3 harness now prints the daemon's exit status and stderr if it happens again.
- Pairing (2026-12-25, owner request, no card): `ych pair` on the host, `ych join` on the client, op `pair`, spec §6.7 (rev 5), ADR-0020. `ych up` installs the daemon on the host itself (enroll.sh, run locally) and prints a code; CI does it for real (`.github/scripts/up-smoke.sh`). It needs systemd and sudo. Next: a public HTTPS address without Cloudflare setup (Tailscale Funnel; needs a trial on a real host).
- Core profile (2026-12-25, owner request, no card): spec §1.1–§1.2, `docs/client.md`, `examples/python/ych_core.py`; no wire change, rev stays 4. New ops must be added to the table in §1.1 (`every_op_has_one_profile`).
- `job.signal` on a terminal job (run 51806503311: `delivered: false` although the job was killed), changed 2026-12-25: `delivered` is true once a signal was sent to a member, also when the session is cleaned up part-way (spec §12.12; replaces private PR #70 ruling 2).
- Windows: `crates/ych-cli/build.rs` reserves 8 MiB of main-thread stack; the debug build overflowed 1 MiB when `ych up --url` was added (run 51817344583).
- `ych up --url` (2026-12-25, for v0.3.0): a bearer listener on 127.0.0.1:7023 for any public HTTPS address the owner forwards there; no vendor is built in. Trial by another AI: `docs/tasks/T-01-setup-trial.md`; Tailscale Funnel is recommended in the docs since T-03 part B passed.
- Trial T-01 part A, first run (2026-12-25, v0.2.0): install and `ych up` worked in seconds, then `ych join` waited 35 s for the host's private address and failed; steps 4–6 were not run. Changed for v0.3.0: `ych up` and `ych pair` warn when they choose a private address, `ych join` tries the port first (at most 10 s) and says what is missing, `ych up --addr` with a translated public address no longer listens on the Tailscale address; the README and the page put the choice of address first. Steps 4–6 are still open.
- Trial T-01, Windows client against a Linux host (2026-12-25, main 648d8b4): a script piped from PowerShell ran from 1 to 90 across a 21 s network cut. Three findings → card `docs/tasks/T-02-trial-findings.md` (✅ #12, claude-opus-5-6; laptop acceptance passed): empty scripts and `--stdin` files are errors; CRLF; a Windows binary in the release.
- Help and guide (2026-12-26, trial feedback, no card, after v0.3.0): `ych --help` lists the commands by purpose, `x sh wait out jobs` first (`crates/ych-cli/src/help.rs`; a new command must be added to a group there, a test checks it). `docs/AGENT.md` starts with an example of those five; the rules are the same, under headings.
- Test flake `transfer::put_resumes_without_partial_target` on Windows (main bb9c0ae job 160729016854, main d553dc8 job 160943685462; the same trees passed in their PRs): 12 and 11 MiB were sent again, the test allows one window (8 MiB) and 1 MiB of overhead. The file arrived intact. Probable cause, inferred and not reproduced: the test proxy retried a write after a 100 ms timeout, and on Windows such a write may already have sent part of the data, which breaks the connection once more. The proxy no longer does that; the bound is unchanged.
- Transfers over a slow way (2026-12-27, trial over Tailscale Funnel: 4 files at once were 1.7 to 5 times as fast as one after the other; under HTTP/2 all chunks of a file shared one connection): `ych put` and `ych get` spread their chunks over up to 4 connections (not through a relay). In the same trial three uploads ended with `404 unknown or expired transfer` although the host had committed the files; the client had counted 45 s where 826 s passed on the host, so its sandbox was probably suspended or restored in between (not reproduced). `ych put` now asks the host once more before it reports that, and a host that cannot read a transfer record answers `unavailable` instead of `not_found`. Measured with 8 MiB files, three rounds, v0.4.2 against this change: median 44 s → 19 s up, 166 s → 59 s down, each round faster (1.3 to 10.6 times). One run of the old client got no chunk done in its whole budget, as all 8 in flight were incomplete at its end: v0.4.4 started with 4 chunks and fell back to one after two thirds of the budget; on a simulated line of 160 KB/s with a 20 s budget it got 0 of 8 chunks done in three runs, v0.4.3 got 2 to 3. Since v0.4.5 the first chunk goes alone and then as many as the speed so far can finish in time; conformance tests let 1.5 MiB through per run.
- Connection places (2026-12-27): a bearer listener has 64 of its own, so a flood through a public entrance (Funnel, tunnel) no longer locks out key mode. There is still no limit per source address: behind Funnel and cloudflared every connection comes from this machine.
- v0.4.5: transfers make progress on very slow ways again; notes in `docs/releases/v0.4.5.md`.
- Test flake `reap_background::inherited_pipe_does_not_hang` on macOS (first release run of v0.6.0, job 161252771707, nothing was published): the script gave the background process 0.3 s to leave the process group, and starting perl took longer. It now waits until the process has left.
- v0.6.0 (2026-12-27): macOS as a host, experimental (#32, #33, #34; test fix #35); notes in `docs/releases/v0.6.0.md`. Published on the second run; the tag was moved from eccb3d1 to f941871 before anything was published under it. Not seen yet, for want of a real Mac: the sudo question, the application firewall, a restart, Tailscale.
- macOS as a host (2026-12-27, owner request, ADR-0025, spec §12.13), in three PRs: 1. processes, secrets and `host.info`, with the full test suite on `macos-15` in CI; 2. `ych up` and `ych uninstall` through launchd (ADR-0026, `.github/scripts/up-smoke-macos.sh`); 3. `ych-macos-aarch64` in the release, `install.sh`, `deploy/macos.md`, for v0.6.0. Nobody here has a Mac, so it stays "experimental" in the documentation. Without terminal jobs.
- v0.5.0 (2026-12-27): `ych up` on Windows (#30, ADR-0024) and one command for Windows hosts (`deploy/install.ps1`, #31); notes in `docs/releases/v0.5.0.md`. CI runs every route in `.github/scripts/up-smoke-windows.ps1`. Trial on a real computer with the release build: install, self-check, firewall rule and a command from an agent on another tailnet machine worked, the old pairing stayed. Not seen yet: the administrator question (that computer elevates without asking) and a declined one.
- v0.4.6: Windows jobs run where they cannot leave an outer Job Object, and #28; notes in `docs/releases/v0.4.6.md`.
- Windows, jobs that cannot leave an outer Job Object (2026-12-27, one user's machine: the task install worked, every job failed with 126 "shim inside an inherited job"): they now run inside it instead of being refused (ADR-0023). Not yet tried on that machine; what creates the outer job is not known.
- v0.4.4 (2026-12-27): faster and steadier `ych put` / `ych get` over slow ways, no false `unknown or expired transfer` (#26); notes in `docs/releases/v0.4.4.md`.
- v0.4.3 (2026-12-27): Tailscale Funnel documented (`deploy/funnel.md`) and recommended for agents without Tailscale; `ych pair --url` no longer claims that such an address is wrong; `ych doctor` without a name; notes in `docs/releases/v0.4.3.md`.
- Trial T-03 part B (2026-12-27, Windows host v0.4.0, Linux client v0.4.2 without Tailscale): passed, 52 s and 170 s three times each without a cut. The host resolved its own Funnel name to its tailnet address, where IIS answered 404, hence a false warning (fixed in v0.4.3). Still open in T-03: reboot without a login, network cut.
- v0.4.2 (2026-12-27): #22, #23; notes in `docs/releases/v0.4.2.md`.
- v0.4.1 (2026-12-27): `ych join --proxy`, `proxy_auth_env`, late last answer (#20, #21); notes in `docs/releases/v0.4.1.md`.
- Feedback of the first daily agent (2026-12-27; proxy, new sessions and a 90 s job confirmed on v0.4.1): plain connection errors, job id kept when the connection breaks, literal `user:password` in `proxy_auth_env`, unquoted host tables, full path from `install.sh`; second round: `ych wait --since`, `--env`/`--env-from`, `ych jobs --running/--last`, guide section on files, doctor, exit codes and JSON; released in v0.4.2.
- First agent on another machine against a Windows host (2026-12-27, v0.4.0): join, exec and a 90 s job worked. Two findings, fixed in v0.4.1: `ych join` had no proxy option, so an agent whose sandbox reaches the tailnet only through a proxy had to write its own forwarder (now `--proxy`; its proxy credentials change in every session, hence `proxy_auth_env`); when the answer to the last poll came late, the client reported a timeout (255) instead of `running` (75).
- Setup by the AI on the host (2026-12-26, owner request, no card): the page and both READMEs start with a message for that AI; new README section "Windows host" (release binary, `install.ps1` through UAC, a key listener on the Tailscale address or a tunnel, `ych pair`). PR #19. The four Windows steps worked on a real computer with v0.4.0 (2026-12-27): 7022 only on the Tailscale address, 7023 only on loopback; join and exec were run from the same computer, another tailnet machine only opened the port. Still open in `docs/tasks/T-03-windows-trial.md`: reboot without a login, network cut.
- v0.4.0 (2026-12-26): retention (#14), `ych mcp` (#15), `ych relay` (#16), exec wait (#17), grouped help (#13); notes in `docs/releases/v0.4.0.md`, relay guide in `deploy/relay.md`. The smoke test of the release binaries covers MCP and the relay on Linux. Neither has been tried on a real network yet.
- v0.3.0: notes in `docs/releases/v0.3.0.md`; README, page and T-01 describe it.
- Easier setup (2026-12-25, owner request, no card, for v0.3.0): `ych up` and `ych pair` print a whole letter for the agent; `deploy/install.sh` installs a release in one line (works with v0.2.0 too); `ych guide` prints the agent guide of the same version; without `--config` and `./.ych/config.toml` the client uses `~/.config/ych/client/`, where `ych join` and `ych enroll` now save unless `--here` is given.
- Clients of a host (2026-12-25, owner request, no card, for v0.3.0): `ych clients` lists keys, tokens and unused codes, `ych revoke` removes one. The daemon reads `authorized_clients` at each request (spec §6.5), as it did with `tokens`. Linux: `ych up --no-code` updates the daemon, `ych uninstall [--purge]` removes it; CI runs all of it with real systemd (`up-smoke.sh`).
- v0.2.0 (2026-12-25): pairing (`ych up`, `ych pair`, `ych join`), spec rev 5; notes in `docs/releases/v0.2.0.md`.
- Test flake `input::tests::delivers_two_thousand_records_in_order` on Windows (runs 51896213995, 51896558476): 2000 synced writes took longer than its 60 s on slow runner disks; it now fails only when nothing is acknowledged for 30 s.
- Test flake `argv::cleanup_after_main_exit` on Windows (main 8f2d776): cleanup could come before the background ping had written; the main process now stays for two seconds. Its limit is 10 s since #28 (one run took 6.8 s of 5).
- Test flake `pairing::proxy_credentials_are_read_at_every_run` (#29): it looked for the password `p2` in the config, and a random fingerprint contained `p2`; it now looks for `u2:p2`.
- Test flake `config::tests` on Windows (#29): two tests named their directory after the same clock tick; the name now has a counter.
- v0.1.0 is published (2026-12-25, tag on f128939); the aarch64 file was downloaded and smoke-tested on a real host.
- Releases (2026-12-25, ADR-0019): a tag `vX.Y.Z` publishes static Linux binaries for x86_64 and aarch64 (`.github/workflows/release.yml`; AGENTS.md "Releasing"). From v0.3.0 also `ych-windows-x86_64.exe` (ADR-0021).
- Project page (2026-12-25): `site/`, plain static, Cloudflare Pages project `yichuan-protocol` (build command empty, output directory `site`, watch path `site/*`). Chinese at `/`, English at `/en/`; change both, and `README.md` with `README.zh-CN.md`, together.
- What `ych` prints is English only since 2026-12-25 (fences, hints; the prompt keywords `密码`/`口令` stay). The agent guide is `docs/AGENT.md` (English) and `docs/AGENT.zh-CN.md`, line for line the same rules; `agent_guide_smoke` checks both. Older cards and reviews quote the former Chinese text.
- Linux only; Windows builds compile-gate the shim and signals (P4).
- `authorized_clients` is read at startup only (reload: restart the daemon).
- `job.wait` polls the job dir every 100 ms.
- Wave-2 merge order for shared files (rule 4): `jobs/store.rs` P2-07 → P2-11 (P2-05 no longer touches it); `ych-server/src/lib.rs` only P2-01; `ych-cli/src/main.rs` subcommands are additive, integrator resolves; everything else is per-card files created by W0-02.
- W0-02 also fixed a P1b leak: truncated encrypted private keys were only masked up to `Proc` (058485c, vector `pem_truncated_encrypted`).
- Remove the `#[allow(dead_code)]` scaffolding markers in ych-server/src/lib.rs once P2-03/04/05/06 use those modules.
- W0-02 decided (owner delegated, 2026-12-15): ADR-0014 `fs.read_bytes` stays byte-exact and refuses ranges that overlap a registered secret, no override; ADR-0013 approves `encoding_rs`; `job.lines` (line ranges and grep, P1b-11 trial) added to P2 as P2-11; exec snapshots and journal/CAS/key retention go to P5.
- Not yet tried on the real hosts (mini / oci / win) or through the sandbox SOCKS path.

## Review follow-ups from wave 1

- Fixed by the integrator in #9 (reviewed by gpt-6.3-astra via Codex, 3 rounds): R-00 #1 (client http/redirects), #2 (shim timeout race), #3 (stale wait_ms), #4 part (pgid 0/1), #12 (tiny pages); P1b-05 /proc polling; P1b-09 socks5h DNS.
- Carded: R-00 remaining medium/low → R-01; P1b-02 stream deferral → P1b-02b (spec §14.3 decided); P1b-04 view memory, P1b-01 line numbering, R-00 #11 fence → added to P1b-08 (spec §13.2 decided).
- Not carded (minor, P1b-10): remote login shell must be POSIX; ssh stderr is discarded; URL from an ssh_config alias may be unreachable.
- From the P1b-11 fresh-agent trial (#16): fold markers `⟨L…⟩` carry no byte offsets and `ych out` cannot search, so agents fetch output and search locally (→ P2-11 `job.lines`); the CLI status line says `KB` for KiB.
- AGENT.md polish from the second trial (#16), done 2026-12-25: later calls use the saved cwd and env, "result unclear" is defined, and the CLI no longer claims that the omitted part is always at the start. Still open: saved `ych out` files start and end with a fence line, so file line numbers are original + 1.

## P4 Windows line (W-00 #50, 2026-12-19, in review; fix round 2026-12-20)

- Contract: spec §12.3 Windows profile, ADR-0017 (proposed), ADR-0015 status updated; card `docs/tasks/W-00-windows-profile.md` (the old draft, rewritten). The integrator merges W-00 after its review.
- Batch, in order (graph and file ownership: docs/tasks/README.md “Windows 线”): W0-06 first (Windows CI; integrator merges it because it changes `.github/**`) → W-01 → W-05c and, once **#48 (W0-04 rev 4)** and **P3-01** (`{text}` bytes written to `<job>/stdin`) also merge, W-02 → W-03, W-04, W-05 → W-05b → W-06 (laptop acceptance, `needs-hark`, host win; also closes P2-10's win part). W-02 is not dispatched before #48 and P3-01 both merge (`ShimStdin` from #48; the real `exec` `{text}` end-to-end test needs P3-01).
- Owner confirmed (2026-12-20): ychd on Windows runs as an SCM service under the owner's own account (password given to the SCM at install, never handled or written by ych).
- Fix round 2 for the integrator ruling on #50 (cards + spec §12.3 only, no product code; ruling 7871646808 + supplement 7871748453; superseded where it differs by fix round 3 below): spool created/reopened with an explicit protected `SECURITY_ATTRIBUTES` DACL under a private staging directory in the state root (not the target directory), inheritance only after the final name on commit, second-account denial before commit; `ReplaceFileW` backup in the same staging dir with states 1176/1177/move-back failure (keep backup, log path)/DACL mismatch (reverse-replace via `ReplaceFileW`, keep backup on further failure), fault keys `replace_1176`, `move_back_fail`, `replace_dacl_mismatch`; shim supervision waits on main exit, active count zero and termination failure together, bounded TERM/KILL failure writes `child <pid> unterminated`, non-zero, no `exit.json`, additive `YCH_TEST_SHIM_FAIL=start,terminate`; ownership proved jointly (open job by name + shim start matches + `IsProcessInJob(child)`), active count alone never suffices, shim gone with job existing → `Refused`; panic polls `ActiveProcesses` to zero (10 s) after delivery, timeout = delivered-but-not-stopped (not refused), enumeration/query errors never 0, rerun delivers again and confirms, separate tests; install writes SID + absolute state path to `service.json` (private DACL), lockdown/unlock/panic use it with `QueryServiceConfigW` `lpServiceStartName` cross-check, `run_as` untrusted, relative-path config cannot redirect, existing config not overwritten, rerun updates credentials only; new vs existing state root (new gets fixed protected DACL; existing validated per ACE, extra allow ACE refused, listed, ACL unchanged; protected bit only on root); W-02 depends on P3-01 too, real `exec` `{text}` end-to-end after P3-01, pipe and PTY each a valid request yielding 501; W-05c one total deadline for the request, disk query uses remaining budget, finite worker pool (≤2, reused), consecutive-timeout test asserts worker count stable and request within the spec cap; W-06/ADR-0015 std-only `ServiceCtl` (`on_stop: Box<dyn Fn() + Send>`, `set_ready`, `set_stopped(code)`) with server closure sending on a Tokio watch channel, CI never impersonates LocalSystem (test-only `service.json` with current token SID plus non-matching SID refusal), laptop uses `sc qc` and a `schtasks /ru SYSTEM` one-shot; Microsoft-account host (PIN) note (password not PIN) and repeatable credential-only install after a password change.
- Fix round 3 for the integrator ruling on #50 (cards + spec §12.3 + W-00/STATUS summary only, no product code; ruling 7873490074): Win32 real error mapping `1175` (target in place, cleanup only)/`1176` (original unchanged with backup name, cleanup only)/`1177` (old target renamed to backup, moved back with `MoveFileExW`); DACL mismatch is not reverse-replaced with `ReplaceFileW` but restored by `MoveFileExW(backup, target, REPLACE_EXISTING)` from the backup and read back (old bytes + old DACL) before the backup is deleted, failure keeps the backup, returns an error and logs its path, backups deleted only after confirmed recovery or success; fault keys `replace_1175`, `replace_1176`, `replace_mid`, `move_back_fail`, `replace_dacl_mismatch`, `restore_fail`, `spool_dir_fail`; reopened spool reads back its actual DACL (not private → resume refused without changing ACL), `put.commit` staging dir on the target's volume (cross-volume spool in a sibling private staging dir on that volume, `put.begin` fails without fallback and can be resumed); TERM delivery confirmation bounded at 5 s, timeout = unterminated (log, non-zero, no `exit.json`), `YCH_TEST_SHIM_FAIL=term_never_zero`; ownership = open job by name + shim alive/matching `shim_start`, `IsProcessInJob(child)` only while the recorded child still runs, child exited with only descendants left still verifiable and panic-able, shim gone with job existing → `Refused`, rerun delivers again on a real unstopped job (`YCH_TEST_SIGNAL_NOT_STOPPED`) and returns 0 once zero, unresolved refused keeps non-zero; `service.json` SID and state path cross-checked against `QueryServiceConfigW` `lpServiceStartName` and the service's actual state from the ImagePath `--daemon-config` config (relative to the config file's directory), any mismatch → `Refused` before writing, same-SID different-path refused; startup order: `prepare_private_root` first (new root applies fixed protected DACL, existing validated per ACE without ACL changes, new root never treated as existing), only then subdirectories, log and `service.json`, `JobStore::new` cannot create subdirectories earlier; W-05c total request bound 5 s including `notes` and `bound_result`, disk worker budget 4 s leaving 1 s to finish, no 6 s wording; W-06 stop bridge subscribes first then marks ready with a stateful watch (reads current value, STOP at the ready boundary is not lost), credential recovery on the registered service only calls `ChangeServiceConfigW` (no delete/recreate, no binary copy; “existing config not overwritten” applies only to a different service's first install), laptop steps 8/9 update credentials before uninstall, PowerShell 5.1 uses `sc.exe`; spec §99, STATUS “Current phase” and the rev-4 merge note stay for the integrator.
- At the merge of W-00 or #48 (W0-04), whichever is second: drop “Windows profile” from spec §99, add the rev-4 line to §12.3 (no `stdin_pipe`/`pty` on Windows; `stdin: {text}` supported), and combine the “Current phase” line for P3 and P4.

## P2 wrap-up (2026-12-18: #43 W0-03, #44 P2-10, #45 P2-18, #46 P2-19)

- All P2 cards merged; P2-10's win host waits for P4 (W-07). Next Windows step: the W-00 Windows profile contract (integrator) before any W card.
- `ych enroll` on hosts with hand-written configs (oci, mini): card P2-20 keeps an existing `daemon.toml` (adds a key listener on the SSH address if none covers it) and accepts an existing unit with the right User/ExecStart/KillMode.

## P2-17 merge (2026-12-18, #42)

- fs.write/edit, undo Restore and put.commit publish through `ych_platform::fsx`: the file is prepared in a daemon-owned 0700 staging directory inside the target directory and renamed once (spec §4 item 5, §15.4, §16.1 synced). put.commit uses `SpoolCommit` (one fd for verify + hash, spool put back through the held fd on failures before the final rename). Replacing a file whose owner cannot be kept is an error for every write path; a umask without owner read is a known limit (§15.4).
- Breaker decisions in the card (rounds 1 and 2: A–J). `ych-platform` has a `test-hooks` feature (inert unless set), enabled only as a dev-dependency of `ych-server`.
- Merge check (Linux): fmt, diff check, clippy OK; full workspace 409 pass, 0 fail, 4 ignored (`--no-fail-fast`), non-root. As uid 0 in a user namespace mapping the subuid range (`/tmp/nsroot.sh` pattern: unshare -U + newuidmap/newgidmap): fsx 10 (old-owner window test and umask-0400 root branch ran), ych-server xfer/cas/fs 14, conformance_p2 fs_write/journal/transfer 32, all pass.
- Open: P2-10 (owner's environment), W0-03. Flake seen once under the full parallel workspace run on the W0-03 branch (2026-12-18): `conformance_p2 lines::multiline_masked_span_keeps_line_numbers` (no processes involved; 5/5 alone, conformance_p2 3/3); not investigated. Windows `conformance_p1a` 7 failures seen by the reviewer (job `lost`, CLI 255) pass on Linux; not investigated.

## Wave-2 follow-ups + P2-16 merge (2026-12-18, #41 → #39 → #29 → #40)

- #41 P2-16: `conformance_p2` is now `tests/conformance_p2/main.rs` + `p2_harness.rs` + 11 module files (largest 1,211 lines). New tests go into the module file; card file scopes name module files.
- #39 client URL user info and default headers; #29 host key from `State`, `ych pending HOST`, undo mode/owner; #40 host.info errors (omitted counting, digest-bounded pairing). #29/#39 tests were migrated into the module files by rerunning the P2-16 split on the merged monolith (only `bearer`, `journal`, `pending` differ from #41).
- #40 breaker (machine.rs 1,540 lines): integrator moved its tests to `machine/tests.rs`, move only (`72a96f6`); machine.rs 1,166 lines.
- Merge check (Linux, tree identical to the merged result): fmt, diff check, clippy OK; full workspace 398 pass, 0 fail, 4 ignored (`--no-fail-fast`); `conformance_p2` 88 tests.
- Open: P2-17 (low, ready); P2-10 (owner's environment); W0-03. Windows-only `op_get_key_scope_per_op` `lost` (#38) still unexplained. `conformance_p1b.rs` (2,396 lines) and `jobs/store.rs` (3,7xx lines) stay over 1,500 (pre-existing, exempt).

## #29 split (2026-12-17, after review 4 breaker)

- #29 narrowed to host key from `State`, `ych pending HOST`, undo mode/owner (head 67be30c); #39 client URL user info + default headers; #40 host.info errors. Review 4 high 1 / medium 1 fixed in #39, medium 3 / 4 in #40. Linux: each branch fmt + clippy OK; the three merged together: 392 pass, 0 fail, 4 ignored.
- Review 4 medium 2 (staging file reachable by the old owner before rename) is the same pattern spec §15.4 prescribes for fs.write and put.commit → card P2-17 (low: a mismatch only makes a later undo answer 409).
- #29 and #39 touch `conformance_p2.rs` (`mod journal`, `mod pending`, `mod bearer`); P2-16 rebases on whichever merges first.

## P2-12 merge (2026-12-17, #37)

- Job logs keep JSON scan state checkpoints (`.jsck`, `head.jsck`, `gap_json`); the 18 P2-12 conformance tests run. Rotation rules settled across the breaker decisions in the card: nothing the old meta references changes before the `log.json` commit; post-commit steps (head checkpoint publish, evicted and old-gap cleanup) are best effort; a `write_json_atomic` error is treated as uncommitted and the rotation is redone byte-identically. The pre-existing rotation-retry bugs (old head tail read, `head.idx` duplication) are fixed here (card §2a).
- Integrator low note before merge: the post-rename test asserts that disk `log.json` is already the new meta, the Writer still holds the old one, and the old gap and evicted files survive until the redo.
- Merge check (Linux): fmt, diff check, clippy OK; full workspace tests 381 pass, 0 fail, 4 ignored (`--no-fail-fast`); `ych-platform joblog` (46) and `conformance_p2 json_state` 3 runs each, all pass.
- Next: card P2-16 splits `conformance_p2.rs` into `tests/conformance_p2/<mod>.rs` (same target name and test names). Dispatch now: P2-16. #29 (integrator) touches the same file and rebases after P2-16.

## P2-15 merge (2026-12-17, #38)

- All seven formerly ignored `conformance_p2` tests now run. Integrator low notes before merge: `bearer_auth` (journal, pending, lockdown) propagates a `tokens` read error; `ambiguous_key` compares the sorted JSON array exactly.
- Merge check (Linux): fmt, diff check, clippy OK; full workspace tests 328 pass, 0 fail, 22 ignored (`--no-fail-fast`). Each of the seven tests 5 runs with `--exact`: all `1 passed`. `pending::op_get_key_scope_per_op`, which failed on Windows (exec state `lost`), passes 10/10 on Linux; not investigated further.
- `conformance_p2.rs` is about 6.9k lines; the split card waited for P2-12 (#37 touches `mod json_state`).
- P2-12 (#37): 4-round breaker; decision 4dd027b moves evicted `.jsck` deletion back after the `log.json` commit. Round 5 by the same implementer.

## P2-14 merge (2026-12-17, #36)

- `ThrottleProxy::gated(port, dir, k)` (byte gate, one proxy per run, quota and FIN ordered under one mutex) is in `conformance_p2` `mod transfer`; P2-15 reuses it for `get_resumes_part_file`.
- Merge check (Linux): `./check` OK, 321 pass, 0 fail, 29 ignored. Stress: the four P2-14 tests and the gate self-test, 20 rounds each with 5 CPU busy loops on 4 cores: all 20/20.
- `conformance_p2.rs` is about 6.3k lines. Breaker rule clarified (README): only a PR that makes a file cross 1500 lines trips it. Splitting this file is a future integrator card, after P2-15.
- Dispatch now: P2-15.

## P2-12 contract merge (2026-12-17, #35)

- Integrator contract: ych-text `JsonScanState` (resumable §14.2 JSON field scan, 64-byte encoding with SHA-256 digest, unreachable states rejected) and `Redactor::mask_spans_from`; spec §13.2 "JSON field state" replaces the known limit; cards P2-12, P2-14, P2-15.
- Review: 5 rounds (gemini-4-neon round 1; gpt-6.2-sol rounds 2–5, approved). Rounds 2–4 tripped the breaker on the card's checkpoint storage rules (valid prefix, head pin and gap context under a rotation retry, byte-gate proxy isolation); the card now opens with "宁可没有，不能不一致" so unlisted crash timings fall back instead of being enumerated.
- Dispatch now: P2-12, P2-14. P2-15 after P2-14 merges.
- Merge check (Linux, full workspace `--no-fail-fast`): 318 pass, 29 ignored, 2 fail: `pending::op_get_by_key` and `pending::pending_resolves_killed_exec`. The whole `conformance_p2` binary then passed 5/5 alone. Root cause found (test assumes `done` once the remote command starts; the server publishes job metadata after the shim starts, so `op.get` is correctly `pending` in between, spec §7.1). `op_get_by_key` added to card P2-14 (tests only).

## P2-04 merge (2026-12-16, #34)

- `joblog.rs` rotation retry (found in #35 rounds 3–4): `rotate` reads the old head's tail from `head.log`'s physical end, and `pin_head_from_segment` copies the whole old `head.idx`. After a rotation that exits before committing `log.json`, the retry builds a non-contiguous gap context and duplicates `head.idx` records. Both fixes (bound every read of the old head by the old meta's `head_len`) are in card P2-12 §2a.

## P2-11b merge (2026-12-16, #30 → main 8728d3b)

- Masking now runs on `ych_text::redact::{mask_spans, resolve_ids}` (spec §13.2 Cut edges / What is masked / Partial values, §14.3 one ID call per response). `jobs/store.rs` 6041 → 4520 lines; split → P2-13.
- Known limit (spec §13.2) replaced by "JSON field state" (integrator contract: `ych_text::redact::JsonScanState`, `Redactor::mask_spans_from`); the 18 `#[ignore = "P2-12: …"]` tests are closed by P2-12 (log checkpoints).
- Low items from round-4 review: fixed in P2-13 (#33). Integrator added `round10_original_inputs` (the verbatim round 10 reproductions).

## Wave 2 review (2026-12-15, reviewer claude-opus-5-5, all branches run on Linux)

- Merged: #20 P2-02, #23 P2-08, #26 P2-06 (+ integrator fsync of `xfer/<id>.json`).
- Changes requested: #22 P2-01 (bearer connection stays open after 401 → permit lockout, reproduced), #21 P2-09 (`dmesg --time-format=raw` unsupported on util-linux 2.37; kernel lines duplicated with journald), #25 P2-07 (pending record needs `host`), #27 P2-05 (undo restore loses mode/owner).
- #24 P2-11: implementation approved; integrator adds `starts_mid_line` to joblog segments so only a mid-line rotation drops the first line after a gap (keeps P1b rotation tests), and updates `agent_guide_smoke`.
- Integrator at merge: `Journal::open(state_dir, host_key)` and `fs/read.rs` `host_key_for` (drop both argv lookups; read the key from `State`) and share the host-keyed redactor with machine.rs; `host_id`/`name` into `State`; one `Client` header helper so `put.chunk`/`fs.read_bytes` send `Ych-Expected-Host`/`YCH_TOKEN`; `block_in_place` → `spawn_blocking` in journal/xfer; shared ULID check for op.get.
- Spec edits pending: §18.3 `errors` newest first; §17.3 undo keeps mode and owner; §13.2 rule 2 wording (markers unanchored like §14.2, one trailing CR, header lines without CR).
- Minor, not carded: `lockdown::is_locked` fails open on I/O errors; `put.chunk` writes are not fsynced (commit hashes; a crash may discard the spool); `hist.*` rescans the whole journal (P5 retention).

## P2-10 notes (2026-12-18)
- mini (x86_64 Debian) and oci (aarch64 Oracle Linux) run ychd as the login user, bearer listener 127.0.0.1:7023 tls = false, reached through each host's existing remote-managed tunnel. whoami via platform-injected Bearer: 200 on both; exec ok; wrong Ych-Expected-Host gives 409 host_mismatch.
- Proxy: a request held 105 s still returns 200; 130 s gets Cloudflare 524 at ~125 s. exec wait_ms 55 000 returns at ~55 s. MAX_POLL 50 s needs no change. WebSocket upgrade passes (101).
- Found: on SELinux hosts systemd cannot exec ~/.config/ych/ych (config_home_t, 203/EXEC); needs bin_t label. enroll.sh does not handle it → card P2-18. `ych token new|list|revoke` (spec §6.6) exists since P2-01 (9ed5bf9, verified at merge); it reads daemon.toml through the global `--config`, whose default is the client's `YCH_CONFIG` → card P2-19.
