# P3-05 job.screen 与终端作业的提示检测

- 阶段 / 波次：P3 / 3
- 依赖：P3-03、P3-04、P3-10
- 执行者：`yichuan-implementer`（难度：中等以上）
- 预估：3 h

## 目标
`job.screen` 返回终端作业当前（或结束时保存的）屏幕纯文本、光标、尺寸和备用屏状态，打码后按预算裁剪；终端作业也能报告 `awaiting_input`（看光标所在行，并探测前台进程组）；`ych screen` 打印屏幕。

## 必读
- spec §12.10（3(a) 的终端分支、3(b) 的终端部分）、§12.11、§14 第 1–3 条
- docs/adr/0016-interactive-jobs.md
- 源码：`ych_platform::pty::capture`（P3-04 实现）、`ych_text::screen::{mask_window, fit}`（带上下文的窗口打码由 P3-10 实现；预算规则 `fit` 由 W0-04 实现）、`ych_proto::interact::screen_context_rows`、`RawScreen`、`jobs/screen.rs`（桩）、`jobs/awaiting.rs`（P3-03 实现后）、`probe.rs`（P3-03 实现后）、`crates/ych-cli/src/interact/screen.rs`（桩）

## 可改
- crates/ych-platform/src/probe.rs：只加 `InputRef::Tty` 分支
- crates/ych-server/src/jobs/screen.rs
- crates/ych-server/src/jobs/awaiting.rs：只加终端分支
- crates/ych-cli/src/interact/screen.rs
- crates/ych-cli/tests/conformance_p3/screen.rs

## 不可改
- crates/ych-proto/**、spec/**、docs/adr/**、crates/ych-platform/src/pty*（采集由 P3-04 提供；发现缺陷在 PR 里写“待集成者决策”）、proc.rs、jobs/store.rs、jobs/state.rs、routes.rs、main.rs
- 不新增依赖

## 已定的做法
1. **采集**：只用 `pty::capture(pty, history, deadline)`（P3-04：返回的 `RawScreen` 前面带 `context` 行上下文，`top_cut` 表示上下文是否被截断）；`job.screen` 给 `now + 2 s`，提示检测给 `awaiting()` 收到的 `deadline`。
2. **job.screen**（在阻塞线程里做）：校验 `history ≤ 2000`、`64 ≤ budget ≤ 65536`（否则 400）；不是终端作业 → `400 not_pty`；作业未结束 → 现场 capture，失败（server 刚好没了）就退到 `screen.json`；已结束 → `screen.json`（`final: true`），没有 → `404`（`reason: screen`）。拼文本：现场采集用 `mask_window(redactor, 作业 id, &raw.lines, raw.context, raw.cols, raw.top_cut, Policy::Full)`（返回去掉上下文、去掉行尾空格的窗口行）；`screen.json` 已经按同样方式打过码（P3-04），直接用它的 `lines`。然后 `\n` 连接，去掉末尾空行，`fit(text, budget)`。**不要**只拿窗口行打码、先按行打码或先去掉行尾空格再打码——那样跨行、跨滚动边界的值会漏掉（spec §12.11 “Context”）。`untrusted` 用 `SCREEN_UNTRUSTED`。
3. **终端提示**：`awaiting()` 的终端分支用和管道一样的第 1、2 条（`queued == 0`、静默 1000 ms），3(a) 的“最后一行”换成光标行：`capture(pty, 0, deadline)`（超时就当 3(a) 不成立），**整屏加上下文** `mask_window(.., raw.context, .., raw.top_cut, Policy::Full)` 后取可见区第 `cursor_y` 行；只有未打码的那一行去掉行尾空格后字符数 ≤ `cursor_x`（光标后面只有空格）时才用它（spec §12.10）。3(b) 用探测（同一个 `deadline`）。
4. **tty 探测**：`proc::stat(child_pid).tpgid` 得到前台进程组，`proc::group_members(tpgid, deadline)` 里的进程（返回 `Option<Vec<u32>>`：`None` 是扫描没有结果，按这一步不成立处理，规则同 P3-03），读类系统调用的 fd 指向 `InputRef::Tty.path`，或处在选择类调用（x86_64：select 23、poll 7、pselect6 270、ppoll 271、epoll_wait 232、epoll_pwait 281、epoll_pwait2 441；aarch64：pselect6 72、ppoll 73、epoll_pwait 22、epoll_pwait2 441）→ 阻塞。返回值规则同 P3-03。
5. **CLI**：`ych screen HOST JOB [--history N]`：第一行 `▣ HOST JOB COLSxROWS cursor=X,Y [alt] [final]`，下面是放在不可信围栏里的屏幕文本；`--json` 原样输出。

## 要跑的命令（在 Linux 上；共享 target 目录，见 AGENTS.md “Building and testing”）
```sh
cargo test -p ych-cli --test conformance_p3 screen::
cargo test -p ych-text --lib screen
./check
```
这些都只能在 Linux 上得到完整结果（conformance 测试要起真正的 daemon 和 shim）。PR 的“Linux 上的完整 `./check`”一节贴每个测试二进制的 passed / failed / ignored 汇总。

## 完成标准
- [ ] conformance_p3 `mod screen` 的 13 个测试（`wrapped_secret_masked_everywhere` 和 `value_split_by_scrolling_is_masked` 断言的是秘密的任何 6 个字符的片段都不出现，不是只查完整值）去掉 `#[ignore]` 并通过
- [ ] Linux 上 `./check` 通过（结果贴进 PR）；PR 列出 linux-only 的改动
- [ ] STATUS.md：只改本卡那一行（C2 的自动测试部分由集成者在合并时打勾；真机 htop 由 P3-08 做）

## 不在范围内
- 颜色、属性、宽字符对齐以外的终端语义；VT 模拟器

## PR #71 第 1 轮裁决（集成者 2026-12-21，覆盖上文冲突处）
- **M1 已结束作业的 `history`（中）**：第 2 条“`screen.json` 直接用它的 `lines`”改为：先截取再拼文本。`screen.json` 保存的是可见区上方 `saved.history` 行历史加 `saved.rows` 行可见区（P3-04 用 `capture(pty, 2000, …)` 存，已打码、不含上下文）。返回时只留可见区（最后 `saved.rows` 行）和它正上方 `min(args.history, saved.history)` 行历史；`saved.lines.len() != saved.history + saved.rows` → `500 internal`（存档不一致，不猜）。现场采集失败退回 `screen.json` 的那条路径用同一个截取。写成纯函数，例如 `fn final_rows(saved: &RawScreen, history: u32) -> ApiResult<&[String]>`，放在 `jobs/screen.rs`。截取不需要重新打码：保存时打码的窗口包含截取出的所有行，触到这些行的值都已打过码，只会多不会少。
- **契约问题 `top_cut`（不改代码）**：`capture.rs` 里 `S > 0 && c < need` 一律 `top_cut = true` 是 PR #48 最终裁决 M2 和 PR #70 裁决定下的保守规则：tmux 在 `history_size` 达到 `history_limit` 时一次淘汰 `limit/10` 行，之后 `S < L`，所以 `S < L` 不能证明从没丢过历史（`S = 0` 例外：tmux 不会把历史淘汰到一行不剩）。spec §12.11 “Context” 一段的措辞没跟上，已在 main 上改成与代码一致（本节同一提交）。本卡不动 `pty/**`。
- **必加测试**：
  - 单测 `final_rows_honours_history`：`saved.history = 5`、`saved.rows = 3`：`history = 0` → 只有 3 行可见区；`history = 2` → 可见区正上方 2 行 + 3 行；`history = 9` → 5 + 3 行；长度不一致 → `Err`（`internal`）。
  - conformance `final_copy_after_exit` 加断言（或新增 `final_copy_honours_history`）：终端作业先打印带编号的 `L1`…`L40`（行数多于 `rows`）再退出，等到 `final: true`：`history: 0` 的 `text` 里最上面一行就是可见区第一行（它上面的编号都不出现）；`history: 5` 恰好多出可见区正上方的 5 个编号，且按顺序。
- CI：`b789b54` 的 Linux、Windows 机器人评论都是绿的（run 50812921894）；修复轮后要同一 head 两边都绿。
