# W0-04 P3 契约：stdin、job.input、awaiting_input、终端作业、job.screen、wait

- 阶段 / 波次：P3 / 波次 0
- 依赖：P2 全部合并
- 建议执行者：**集成者**
- 预估：5 h

## 目标
定好 P3 全部接口和测试骨架，让第 3 波可以并行。

## 必读
- 设计文档 v0.5 变更表“主机侧等待”、§3.1、§3.4、§3.7“检测与应答”“PTY”、§6 P3 验收

## 可改（逐项列出；第 1 轮审查后补全，第 3 轮审查后更新）
- 协议与决定：crates/ych-proto/**（`interact` 模块（含 `screen_context_rows`、`tmux_history_limit`）、`hist.rs` 的 `JournalEntry` 字段、`lib.rs`、`ops.rs`）、spec/spec.md、spec/vectors/prompt/**、docs/adr/0016-interactive-jobs.md
- 纯函数：crates/ych-text/src/{lib.rs, prompt.rs（桩）, screen.rs（`fit`、`mask_rows`，已实现；`mask_window` 归 P3-10）, lines.rs（`Pattern`）, view.rs（导出 `normalize_line`）}、crates/ych-text/tests/prompt_vectors.rs
- 平台：crates/ych-platform/Cargo.toml（直接依赖 ych-proto）、src/lib.rs（类型与文件名）、src/os.rs（`input_waiting` 签名）、src/proc.rs（`stat`、`group_members`、`session_members`、`group_alive`、`count_group_members`（后四个返回 `Option`：`Some` 是完整结果，`None` = 扫描无结果）、`PidFd::{open, signal}`、`pidfd_supported`，已实现；`signal_session` 和 `PidFd::exited` 第 3 轮撤回，会话身份归 P3-09）、src/joblog.rs + src/joblog/tail.rs（`tail`（按文件大小定位末尾）、`end_cursor`，已实现）、src/lib.rs 的 `RawScreen.{context, top_cut}` 与 `PTY_RELEASE`、src/input.rs、src/probe.rs、src/pty.rs、src/shim.rs（桩与文档；`ExitInfo.output_incomplete` 字面量）
- 服务端：crates/ych-server/src/jobs/{mod.rs, input.rs, awaiting.rs, pty.rs, screen.rs（桩）, exec.rs（`stdin_kind`/`pty_check` 在分配 id 前）, state.rs（`wait` 循环）, store.rs（`snapshot`/`result_from`，`render_masked` 可见，`out.incomplete`）, lastline.rs（有界的最后一行，已实现）, state.rs 的 `status`}、src/journal.rs（`append_checked` 三态；启动恢复先 fsync 再发布 head）+ src/journal/input.rs（`head_seq`、`input_accepted`、`find_input_event -> InputAudit`，已实现）、jobs/store.rs 的 `snapshot`（过了截止时间不开始提示检测）、src/wait.rs（桩）、src/routes.rs（三个新 op）、src/lib.rs（启动时 `input::recover_all`）
- 客户端：crates/ych-client/src/lib.rs（`wait_loop` 遇 `awaiting_input` 停止 + 单元测试）
- CLI：crates/ych-cli/src/main.rs、src/interact/**
- 测试：crates/ych-cli/tests/conformance_p3/**（新）；P1a/P2 回归跟随改动：tests/conformance_p1a.rs（`PidInfo` 不再是 `Copy`）、tests/conformance_p2/contract.rs（rev 4）、tests/conformance_p1b.rs、tests/conformance_p2/{lines,json_state}.rs（`ExitInfo` 新字段的字面量）、tests/conformance_p2/lockdown.rs（三态适配：`proc::group_alive(..) == Some(false)`）、tests/conformance_p2/p2_harness.rs（共享 harness，新增 `Opts.daemon_env`、`set_daemon_env`）
- 文档：AGENTS.md（地图里 ych-platform 一行）、STATUS.md、docs/tasks/README.md、docs/tasks/W0-04 与 P3-01 … P3-08、Cargo.lock（ych-platform → ych-proto）

## 决定（2026-12-18，集成者；负责人可推翻）
1. **范围**：stdin（`null`/`pipe`/`{text}`）、`job.input`、`awaiting_input`、tmux 终端作业、`job.screen`、机器侧 `wait`（含 `--any`）。不做：没有 tmux 时的普通 PTY、VT 模拟器（和 P4 的 ConPTY 一起考虑）、接管用户已开的 tmux pane、按主机配置提示正则、exec 的 `until`（被 `wait {job, grep}` 取代）。
2. **输入日志 = 键绑定**：`job.input` 是 mutate；接受的调用追加到 `<job>/input.jsonl` 并 fsync 后才回答，同一文件就是幂等绑定（键按身份 + 作业分域）；shim 读这个文件投递，`input.ack` 记进度。`op.get` 加 `job` 参数查它。重放永远不会再打一次。
3. **秘密只在投递时读**：`{secret: name}` 只记名字，shim 投递时从 `<state>/secrets/` 读值；值不进请求、响应、日志、journal、作业目录。journal 只记条目种类和字节数，不记文本。
4. **awaiting_input 由 daemon 在查询时计算**：输入开着、全部已投递、静默 ≥ 1000 ms，再加“最后一行像提示”（纯函数 `prompt::detect`，41 个向量）或“Linux 探测到有进程阻塞在读作业输入”（`/proc/<pid>/syscall`）。stdin=null 永远不会（C3）。`exec`/`job.wait` 看到就返回。
5. **终端作业**：每个作业一个 tmux server（3.2 起，第 3 轮审查后），pane 里跑 `ych pty-gate`，等 `pipe-pane` 接好再启动程序并自己记录退出状态（tmux 3.2a 不报信号），清理完才退出。信号、超时、清理覆盖整个终端会话；结束时保存最后一屏再关 server。没有 tmux → `501`。
6. **wait**：条件 `tcp`/`http`/`file`/`job`/`pid`，`any` 1–16 条，每 500 ms 一轮，到期必返回；`tcp`/`http` 只允许 admin（防只读客户端借主机连别处）；https 不校验证书（只看状态码，不发秘密）；文件按 `fs.read` 的打码文本匹配，作业按 `job.lines` 匹配。

## 结果
- spec rev 4：§7（键作用域、op.get `job`）、§11、§12 exec `stdin`/`pty`、JobResult `input`/`prompt`、§12.9–§12.12、§14.5 表、§17.1 事件、§19、§99
- proto：`interact` 模块（`Stdin` 手写反序列化以保留 `unknown_field`；条目与条件用扁平结构 + `kind()`）、`REV = 4`、三个新 op、`OpGetArgs.job`、合同测试 8 个；`JournalEntry` 加 `n`/`items`/`bytes`（修订）
- ADR-0016；ych-platform 直接依赖 ych-proto
- 平台：`ShimStdin`、`ShimPty`、`InputRef`、`InputRecord`、`InputAck`、`RawScreen`、文件名常量、`PidInfo.input/pty`（`PidInfo` 不再是 `Copy`）、`os::input_waiting`（Linux 委托 `probe`）、`input::{Sink, run}`、`pty::{socket_path, parse_tmux_version, find_tmux, gate, capture}`
- ych-text：`prompt::detect` 桩 + 向量 `prompt/`（4 个文件 41 例，已用 Python 参考实现和临时 Rust 实现各验证一次）；`lines::Pattern`（`wait` 的文件匹配复用）
- 服务端桩：`jobs/{input,awaiting,pty,screen}.rs`、`wait.rs`；路由；`result()` 和 `wait()` 已接 `input_state`/`awaiting`；exec 校验 `pty` 组合与范围，未实现的 stdin/pty 返回 `501`；`hello.features` 走 `JobStore::features()`
- CLI：`interact/` 模块；`ych x/sh --pipe/--stdin/--pty` 已可用；`ych in`、`ych screen`、`ych wait` 条件参数已定义（桩）；`render_job` 显示提示；隐藏子命令 `pty-gate`
- 测试：`tests/conformance_p3/`（共用 `p2_harness`，新增 `Opts.daemon_env`）：契约 4 个可运行、83 个 ignored 槽位（第 4 轮裁决修复后）
- 任务卡 P3-01 … P3-10（P3-09、P3-10 是第 3 轮审查拆出来的）

## 第 1 轮审查后的修订（2026-12-18，审查者 zerocat/gpt-6.2-sol via Claude Code，熔断）
1. **秘密不进 argv**：终端上所有用户文本（`text`/`line`/`secret`）走 `tmux load-buffer -`（客户端 stdin）+ `paste-buffer -d -r`；`send-keys` 只收键名（spec §12.9、ADR-0016）。新增 `typed_text_never_in_tmux_argv_or_env`（包装 tmux 记录 argv/env）与 `saved_screen_masks_secrets`。
2. **接受、审计、投递闭合**：暂存（fsync，带 `after_seq`）→ journal → `input.commit`；shim 只投递已提交记录；锁内恢复（每次 `job.input`、`op.get {job}`、启动时），按 `after_seq` 之后查找，同一 (job, n) 至多一条事件，恢复写的带 `recovered: true`；journal 失败截回并 `500`。`JournalEntry` 加 `n`/`items`/`bytes`，`InputRecord` 加 `after_seq`/`client`。§7.1：无 `job` 不查输入日志，有 `job` 只查该作业。已接受 `eof` 后新键即 `input_closed`。故障注入与恢复槽 6 个。
3. **等待钩子**：`snapshot`（一次、阻塞线程、300 ms 上限）+ `result_from`（不重算）；`render_masked` 可见；`awaiting`/`input_waiting`/`capture` 带截止时间。spec 保证条件成立后 500 ms 内（提示末字节后 1.5 s），测试 2 s。
4. **CLI**：`ych-client` 的 `wait_loop` 遇 `awaiting_input` 停止（W0-04 已改 + 单元测试）；P3-07 依赖改为 P3-03、P3-04、P3-06；P3-08 的 C2 改为 `ych in … q --raw`。
5. **终端生命周期**：`capture` 归 P3-04；信号不发给闸门（闸门记真实状态），超时 `timed_out`、tmux 消失才是 `HUP`；收尾顺序 状态 → 回收 → 存屏 → kill-server → FIFO 读到 EOF（≤ 2 s）→ `exit.json`；`pty_check` 在分配 id 前（按最长 id 算套接字路径）。
6. **wait**：先解码、再整组角色检查、再校验，全部在第一次探测前；每条探测有上限（本地 1 s），本地探测在阻塞线程，未结束不重起；第一轮总跑完（`wait_ms: 0` = 一轮），之后按 `wait_ms` 截断；`index` = 该轮最小满足下标；https 不验证服务身份写进 spec；新增 `not_file` 注记。
7. **wire 边界**：`F+1`/`F01` 不是键；`InputItem`/`WaitCond` 里显式 `null` 无效；`job.screen` 预算 64–65536，截断规则 `ych_text::screen::fit`（含测试）。
8. **范围与所有权**：本卡可改列表补全（上面）；`proc.rs` 的辅助函数由本卡实现，P3-03/04 不再改它；README 写明共享文件的唯一归属与 STATUS 落笔规则；并行度重算仍为 3。
9. **黑盒断言**：缺键测试加非 JSON 体并断言 HTTP 400；`revision_four` 同时查 hello；`prompt_vectors` 严格区分 `null`、缺失和非法 kind。

## 第 2 轮审查后的修订（2026-12-18，同一审查者，熔断）
1. **审计**：journal 追加分三态（`AppendError::{NotWritten, Unknown}`）。只有确定没写才截回输入记录（`500`）；不确定就保留暂存，回 `409 conflict {reason: audit_pending, n}`，`op.get {job}` 答 `pending`，由恢复对照 `after_seq` 之后的完整行决定写或不写——包括 head 没发布的行，所以不会出现孤儿事件，也不会重复。journal 坏了的话输入永不投递。`journal/input.rs` 由 W0-04 实现，P3-01 不再改 journal。`op.get` 的恢复引用改为第 1 步；启动恢复限定为“未结束、有输入日志”的作业，spec 与 ADR 一致。新增槽 `journal_outcome_unknown_is_audit_pending`，回滚槽改为用不可读的 head 制造“确定没写”。
2. **时限**：pipe 作业的最后一行只读日志末尾 4 KiB（`joblog::tail` + `JobStore::last_line`，已实现），不再渲染视图；检查按“上一次开始 + 100 ms”的节拍开始，睡眠不越过截止；每次评估都给满 300 ms，所以 `wait_ms: 0` 和 `job.get` 不会漏报；答复的 `out.view` 渲染明确不计入时限（§11）。新增长日志与零预算槽。
3. **终端回收**：shim 从一开始用 pidfd 钉住闸门（pid 和会话 id 不会被复用），所有信号经成员自己的 pidfd 发出（`proc::signal_session`，有测试）；“终端丢失”（`has-session` 连续两次失败，或闸门已退出而没有状态）单列一个分支：存屏 → 对整个会话（含闸门）TERM，5 s 后 KILL，直到没人 → 关 server → 排空 → `killed HUP`。排空规则改为距上一个字节 2 s 或总共 10 s，提前停止时置 `out.incomplete`（新的 JobOut 字段）。内核没有 pidfd → `501 reason: pidfd`。槽里留下的成员会忽略 HUP，并断言它已经退出。
4. **屏幕打码**：采集保留行尾空格（`capture-pane -N`，与 `display` 在同一次 tmux 调用里）；`ych_text::screen::mask_rows` 在三种拼接上找匹配——宽度估计（ASCII 1、其他 2，只会高估）达到 `cols − 1` 的行与下一行之间不加换行，分别做去不去行尾空格两种，再加一种全部用换行拼接——然后把匹配映射回每一行。所以跨软换行的值一定会被遮住，最多多遮一些。已测：跨行的登记秘密、宽字符留下的填充格、跨行的凭据、短行不被拼接。屏幕、`screen.json` 和终端提示都走它；终端提示只在光标后面只剩空格时才取光标所在行。新增 `wrapped_secret_masked_everywhere`（断言秘密的任何 6 个字符的片段都不出现）和慢采集槽。
5. **wait**：下一轮在“上一轮开始 + 500 ms”和“上一轮结束”两者中较晚的时刻开始；预检查（只看作业是否存在）不算进 `wait_ms`、不读输出；`JobStore::status` 作为不做提示检测的入口。新增轮次时间轴、同一轮最小下标、后续轮被截断三个槽。
6. **范围**：README 写明 `ych-client/src/lib.rs` 只有 P3-07 那几行例外；P3-08 只交验收证据，由集成者打勾；harness 加 `set_daemon_env`，故障注入槽在同一个状态目录里重启。

## 第 3 轮审查后的修订（2026-12-19，审查者 zerocat/gpt-6.2-sol via OpenChamber/opencode，熔断）
原则：oci 上不编译（AGENTS.md），所以这一轮只留能靠读代码确认的小改动；需要在 Linux 上反复跑的实现拆成新卡，接口和验收先写死在 spec 和卡里。
1. **会话身份（高）**：pidfd 不保留数字 id，审查者说得对。spec §12.12 新增 “Session identity”：成员必须在“先开 pidfd、再读 stat”之后仍有锚点在（闸门或之前钉住的成员，启动时间和会话 id 都对得上）才算；闸门清理完收到 `pty.release` 才退出（最多程序结束后 30 s），所以平时一直占着会话 id；闸门在时每 1 s 钉住新成员（最多 256 个）；没有锚点就不按会话 id 发任何信号，认不出的进程按 §12.2 算脱离监管；daemon 的 `job.signal` 只用闸门当锚点。W0-04 撤回了有缺陷的 `proc::signal_session` 和按数字 pid 判断的 `PidFd::exited`（连同测试），实现和单测拆到 **P3-09**（含“没有锚点时同 id 的新进程不被碰”的测试）；P3-04 改为只经 `Session` 发信号，依赖 P3-09；新增槽 `gate_held_until_cleanup`，`gate_killed_cleans_up_session` 写明成员要先被钉住。
2. **屏幕滚动边界（高）**：spec §12.11 新增 “Context”：窗口连同上面 `⌈65536 / (cols − 1)⌉ + 1` 行一起打码再丢掉上下文（与日志的 64 KiB 上下文一致），tmux `history-limit` = 2000 + 上下文行数，所以返回的行永远有完整上下文；上下文被截断时套用 §13.2 第 2–4 条（长行、私钥块，整行换成 `[REDACTED:partial]`）。保存的副本改为按 `job.screen` 的方式（Full + 上下文）打码。W0-04 加了 `ych_proto::interact::{SCREEN_CONTEXT_BYTES, screen_context_rows, tmux_history_limit}`（有单测）和 `RawScreen.{context, top_cut}`；纯函数 `mask_window` 拆到 **P3-10**；P3-04 的 `capture` 取上下文、P3-05 改用 `mask_window`；新增槽 `value_split_by_scrolling_is_masked`（`history: 0` 和终端提示）与 `saved_screen_masks_value_cut_by_the_history_window`（2000 行边界）。
3. **尾读（中）**：`joblog::tail` 改为用 `end_cursor`（只看文件大小）定位末尾，再只读那 4 KiB，不再调用会读完整个活动段的 `stats`；新增单测 `tail_cost_does_not_grow_with_the_log`（64 GiB 稀疏活动段，2 s 内返回）。`snapshot` 过了截止时间就不再开始提示检测；spec §12.10 写明读取量不随输出增长、过了 300 ms 不再开始任何一步。P3-03 卡的 500 ms 改为 spec 的 400 ms，并写明不许调用 `stats`。
4. **审计耐久（中）**：spec §17.1 写明 head 只为 fsync 成功的行发布（启动恢复采纳 head 之后的那一行前先 fsync 文件，代码已改）。`find_input_event` 改为返回 `InputAudit`：在已发布 head 之内 = `Durable`（提交）；在文件里但在 head 之后 = `Unpublished`（fsync 失败或 head 没写成，不算证据，留着暂存，等启动恢复）；没有且校验通过 = `Absent`（追加）；校验不过 = `Damaged`（什么都不做）。单测覆盖 head 未发布（与 fsync 失败同一状态）、坏尾、head 超前；spec §12.9 第 1 步、P3-01 卡按四种结果改写。
5. **tmux 最低版本（中）**：`capture-pane -N` 3.1 才有；最低版本统一为 **3.2**（`TMUX_MIN_VERSION`、spec、ADR、卡、测试注释），3.2a 在 oci 上由 P3-04 的真机验收（`needs-hark`）和 P3-08 的 C1–C3 覆盖，CI 是 3.4。
6. **C3 步骤（中）**：P3-08 改为 `sleep 150`：第一段 `ych x` 在默认 90 s 预算用完时返回 `running`（不是 `awaiting_input`），第二段 `ych wait` 等到它按时 `exited`（`t.dur_ms ≥ 150000`），两段都没有 `prompt`；另加一步在最低版本上送以 `-` 开头的文本。
7. **Linux 结果**：本 PR 的 Linux `./check` 由 W0-05 的 CI 提供，W0-05 合并前本 PR 不合并。

## 第 4 轮裁决后的修订（2026-12-20，集成者裁决，修复轮）
1. **P3-04 capture 同源（高）**：`S`、`L`、窗口尺寸/光标和 `capture-pane` 放进同一次 tmux 客户端调用序列，不再单独先跑 `display`；先按 `history + screen_context_rows(pty.cols)` 多取历史，再从同一次输出算 `h`、`c`、丢掉顶部多出的行，`top_cut = (c + h < S) || S >= L`（用同一次输出里的 `S`）。P3-04 卡第 7 条与 `pty::capture` 文档改写，完成标准加 `capture` 单元测试（假 tmux 脚本：两次采集之间滚动，断言 `lines`/`context`/`top_cut` 与那次 `S` 自洽；秘密首行被滚走时 `top_cut` 为真或该行仍在 `lines`）。
2. **`mask_rows` 混合硬/软换行（高）**：W0-04 本 PR 修 `crates/ych-text/src/screen.rs` 的 `mask_rows`：除原有三种全屏拼接外，对每个起始行 `s` 从 `s` 到第一个不可续行（含，最多 64 行）做 untrimmed、trimmed 和“续行去掉行首空格”（YAML 折行缩进）三种拼接，spans 并入并集，只允许多遮、不许少遮；新增（a）满宽硬换行行 + 跨两行软换行 `password: <登记秘密>`、（b）YAML 缩进续行、（c）2000 行满宽行 ≤ 300 ms 三个测试，现有测试原样通过。P3-10 卡“不可改”措辞改为“现有测试原样通过，只允许多遮、不许少遮”。
3. **恢复停住后新键不得越过（高）**：持 `input.lock` 做完恢复后仍有 `n > input.commit.n` 的暂存记录时，新请求不得暂存、写 journal 或提交，直接返回 `409 conflict`，`detail {reason: "audit_pending", n: <第一条停住的 n>}`；`input.commit.n` 只推进到所有 `n ≤ 它` 的记录都已 `Durable` 或刚 `Ok` 的连续前缀，不得跨过未确认记录。P3-01 卡第 3 步与完成标准更新，新增槽 `stalled_recovery_blocks_new_keys`。
4. **300 ms 时限落实到扫描（中）**：`proc::live_matching` 及所有 `/proc` 扫描接收 `deadline`，每 64 个条目检查一次，过期停止并返回“无结果”（`group_members(pgid, deadline)`、`session_members(sid, deadline)`、`group_alive`、`count_group_members`；调用方按该步不成立处理）；`JobStore::input_state(dir, state, deadline)` 只读小状态文件，不扫 journal、不读日志，`snapshot` 传同一个 `eval_deadline`。P3-01/P3-03/P3-05/P3-09 卡跟着改；`proc.rs` 加 `expired_deadline_scan_is_empty_and_fast`，P3-01 卡加 `input_state` 时限单测，P3-03 卡加单次 awaiting 总耗时要求，P3-09 卡加 `session_members(sid, 1 s)` 无结果规则与测试要求。

## 第 5 轮裁决后的修订（2026-12-20，集成者裁决，第 5 轮熔断修复）
1. **扫描三态与 shim 清理（高）**：`proc::live_matching` 与 `group_members`/`session_members`/`group_alive`/`count_group_members` 改为 `Option`：`Some` 是 deadline 前完整结束的结果（`Some(vec![])`/`Some(false)`/`Some(0)` = 确认空），`None` = 扫描没有结果（不得当成空）；返回结果前再查一次 `deadline`，批内到期也丢弃已收集的匹配（`proc.rs` 加 `mid_scan_expiry_discards_collected_matches` 与 `confirmed_empty_scan_is_some_zero`；原 `expired_deadline_scan_is_empty_and_fast` 改名 `expired_deadline_scan_has_no_result_and_is_fast`）。`shim.rs` 的 `keep_background` 超时线程只在 `Some(false)` 时跳过，`None` 按仍在运行处理（TERM，宽限后 KILL）；`reap_group` 对 `None` 在 10 s 总预算内重试，预算耗尽仍无结果时照样 TERM→等待→KILL，不跳过清理（只有确认空组 `Some(0)` 才跳过；计数始终未知时 `stopped` 省略）；注入假扫描器的单测覆盖无结果与确认空两条路径。P3-03/P3-05/P3-09 卡按 `Option` 改写。
2. **P3-04 capture 上界（中）**：选方案 (a)：不再按配置列宽 `pty.cols` 预取；同一次 tmux 客户端调用里用 `capture-pane -S - -E -` 取 tmux 现有的全部历史作为可靠上界，用同一次输出的 `S`、`L` 和实际 `pane_width` 算 `h`、`c` 并在同一快照内校验（`S ≤ L`、历史行数 ≥ `h+c`、可见行数 = `rows`），不一致就返回 `InvalidData`，绝不返回 `top_cut: false` 的不完整快照。P3-04 卡第 7 条、完成标准与 `pty::capture` 文档改写。

## 第 6 轮裁决后的修订（2026-12-20，集成者裁决，第 6 轮熔断修复）
0. **`reap_group` 预算耗尽（回答 Lead 的问题）**：10 s 重试预算耗尽且扫描始终没有结果时，清理照做（TERM→等待→KILL），`reap_group` 返回 `None`，退出记录/事件里 `stopped` 省略（表示“未知”），不得编造数字；只有确认空组 `Some(0)` 才跳过清理。卡片写明；测试 `reap_group_exhausted_budget_omits_stopped_but_signals_term_then_kill` 断言该情形下 `stopped` 缺省且 TERM/KILL 已发出。
1. **扫描错误不得当“空”（高）**：`/proc/<pid>/stat` 按字节读取（不用 `read_to_string`），`comm` 取第一个 `(` 与最后一个 `)` 之间的字节，非 UTF-8 不算错误；单个 pid 只有 `NotFound`/`ESRCH`（进程已消失）才跳过，其他读取/解析错误以及目录项/目录迭代错误使整次扫描返回 `None`，不是 `Some(空)`。测试：非 UTF-8 截断 comm 的 stat 夹具仍匹配（`stat_with_non_utf8_comm_still_matches_members`）、注入非 NotFound 读取/解析/目录错误返回 `None`（`stat_read_failure_is_no_result_not_empty`）、注入 NotFound 跳过该 pid 且其余正常（`gone_pid_is_skipped_and_rest_are_returned`）。
2. **P3-04 capture 上下文完整（中）**：`need = screen_context_rows(实际 pane 宽)`；`h + c < need`（现存历史取完仍不足 `need`，包括 `S < L` 时 tmux 批量淘汰所致）时 `top_cut = true`；无法判断时也取 `true`（或返回 `InvalidData`），绝不 `false`。P3-04 卡第 7 步与完成标准写入此规则，假 tmux 回归加入“pane 变窄、历史被批量淘汰后 `S < L` 仍缺上下文”；`pty::capture` 文档同步。
3. **目录遍历受 deadline 约束（中）**：`/proc` 直接从 `read_dir` 迭代器流式处理，不再先 collect；开始、每 64 项、返回前各查 `deadline`，到期返回 `None`。测试 `directory_iteration_stops_mid_way_on_expiry` 注入迭代器（第 10 项后时钟越过 deadline），断言在索引 64 的批检查处中止（只拉取 65 项）并返回 `None`，不是读完后才丢弃。
4. **范围清单**：`crates/ych-cli/tests/conformance_p2/lockdown.rs` 的三态适配（`group_alive(..) == Some(false)`）补列进本卡“可改”的测试清单。

## 最终必改清单（M1、M2）裁决后的修订（2026-12-20，集成者裁决，修复轮）
1. **M1(a) 减少 `None`：`EACCES`/`EPERM` 走 `getpgid`/`getsid`（高）**：`/proc/<pid>/stat` 读取遇到 `EACCES`/`EPERM`（`hidepid=1` 下读别的用户的进程）不再让整次扫描作废，而是用 `getpgid(pid)`（组扫描）或 `getsid(pid)`（会话扫描）判断身份：`ESRCH` → 进程已不在，跳过；组号或会话号与目标不同 → 不是成员，跳过；相同 → 算活成员；`getpgid`/`getsid` 遇到其他错误 → 整次扫描仍返回 `None`。`live_matching_with` 注入 `pgid_of`/`sid_of`。测试（Linux，`proc.rs`）：`eacces_same_group_is_counted_as_member`（EACCES/EPERM + 同组计入成员）、`eacces_different_group_is_skipped`（不同组跳过）、`eacces_getpgid_failure_is_no_result`（getpgid 失败返回 `None`）、`eacces_session_scan_uses_getsid`（会话扫描与 ESRCH 跳过）。**已知限制**：走 `getpgid`/`getsid` 兜底时读不到 `/proc/<pid>/stat` 的状态字段，分不清该进程是不是僵尸，同组/同会话的僵尸也会当作活成员计数。
2. **M1(b) `keep_background` 有界收尾（高）**：`None` 仍然表示“未知”，不得当成确认空组。主进程退出后组扫描与 `reap_group` 共用同一个 10 s 常量 `NO_RESULT_BUDGET`：`Some(false)`（确认空组）立即写 `exit.json`（没有清理目标，`stopped` 为 0，按 §12.2 可省略零）；`Some(true)` 继续等待、不发信号，并把无结果预算清零重新计；连续 `None` 累计满 10 s 不发任何信号，写 `exit.json` 并省略 `stopped`（未知），shim 退出；超时线程已发过 TERM/KILL 的路径在 KILL 宽限期结束后套用同一规则。测试（`shim.rs`）：`keep_background_no_result_scans_end_at_budget_without_signals`（主进程已退出、扫描持续 `None`，预算后写 `exit.json` 无 `stopped` 键、未发 TERM/KILL）、`keep_background_after_timeout_term_kill_is_bounded_and_omits_stopped`（超时线程已发 TERM/KILL 后扫描持续 `None`，同样有界收尾）、`keep_background_some_true_keeps_waiting_past_budget` 与 `keep_background_some_true_resets_no_result_budget`（`Some(true)` 不被无结果预算误触发并清零预算）、`keep_background_confirmed_empty_returns_at_once`（确认空组立即结束）。spec §12.2 写明：`None` 表示未知；收尾有界；`exit.json` 用省略 `stopped` 表示计数未知。
3. **M2 capture `top_cut` 只看窗口前的上下文 `c`（中）**：`need = screen_context_rows(实际 pane 宽)`；`top_cut = (c < need) || (h + c < S) || (S >= L)`，只要 `c < need` 一律 `true`（不看 `h`；第 6 轮第 2 条按 `h + c < need` 比较的写法由本条取代），`h + c < S`、`S >= L` 保留为额外必为 true 的条件；只有 `c >= need` 且 `h + c >= S` 且 `S < L` 时 `top_cut` 才为 `false`。`pty::capture` 文档、P3-04 卡第 7 步与完成标准同步，并写入三例假 tmux 回归验收（500 列 `need = 133`、`L = 2133`、`S = 1921`、`h = 1921`、`c = 0` → `true`；`S < L`、`h + c >= need` 但 `c < need` → `true`；`c >= need`、`S < L` 且没有触发淘汰条件 → `false`）。

## 第 8 轮（最终轮）审查后的集成者收尾（2026-12-20，不再派修复轮）
1. **M1(b) 实现撤回，改到 P2-22（高）**：`4867c69` 有两个问题。一是 `None` 预算用完时主线程会发出 `done_tx`，这可能取消超时线程还没发出的 KILL。二是默认路径把 `finished`/`done_tx` 移到了 `reap_group` 之后，超时线程和 `reap_group` 会同时清理，这是回归。本 PR 用 revert 撤回这个提交，`shim.rs` 回到它之前的行为：默认路径的交接正确；keep_background 在扫描一直 `None` 时仍不设上限，这是 main 上原有的问题，M1(a) 已经让它很少出现。spec §12.2 的规则（`None` = 未知、收尾有界、计数未知时省略 `stopped`、TERM/KILL 之后同样有 10 s 预算）保留，由后续卡 **P2-22** 实现。卡里写死了交接规则：超时线程发出 TERM 之后，主线程不得取消它，要 join 它，再从 KILL 之后重新计预算。收尾路径抽成一个可注入的函数，测试经真实线程驱动，其中两条在 `4867c69` 上必须失败。上面“最终必改清单”第 2 条列的测试名作废，以 P2-22 为准。
2. **M1(a) 探针错误（低）**：探针遇到 `ENOENT`/`NotFound` 也会跳过，裁决要求只跳过 `ESRCH`。`proc.rs` 归 P3-09，这一条作为验收项 `eacces_probe_only_esrch_skips` 写进 P3-09。
3. **M2**：闭合。
