# P3-04 终端作业（tmux 后端）与屏幕采集

- 阶段 / 波次：P3 / 3
- 依赖：P3-01（输入投递的 `Sink` 和 `input::run`）、P3-09（会话身份 `proc::Session`）、P3-10（`ych_text::screen::mask_window`）
- 执行者：`yichuan-implementer`（难度：高（进程、会话、信号、tmux））
- 预估：6 h

## 目标
`exec {pty: {cols, rows}}` 在一个独立的 tmux server 里运行程序：输出进日志，`job.input` 往终端里打字和按键（用户文本**绝不**进任何进程的 argv 或环境），真实退出码，信号和超时覆盖整个终端会话（只对能证明属于本会话的进程发信号），daemon 重启不影响，作业结束时按固定顺序收尾、保存最后一屏并关掉 server。屏幕采集原语 `pty::capture`（带打码上下文）也在本卡（P3-05 在它上面做 `job.screen`）。

## 必读
- spec §12.9（`key`、`line`、`secret` 在终端上的含义）、§12.12（整节，尤其“Session identity”和“End of a job”的顺序）、§12.2、§12.11（“Context”和最后一段：保存最后一屏）
- docs/adr/0016-interactive-jobs.md、0005、0009
- 源码：`ych_platform::pty`（`socket_path`、`longest_socket_path`、`find_tmux`、`gate`、`capture` 桩）、`lib.rs` 的 `ShimPty`、`PidInfo.pty/input`、`RawScreen`（含 `context`、`top_cut`）、`PTY_GO`/`PTY_EXIT`/`PTY_RELEASE`/`SCREEN_FILE`；`shim.rs`；`input.rs`（P3-01 实现后）；`os.rs` 的 `signal_job`；`proc.rs` 的 `stat`、`PidFd`、`pidfd_supported` 和 P3-09 的 `Session`；`ych_proto::interact::{screen_context_rows, tmux_history_limit, TMUX_MIN_VERSION}`；`ych_text::screen::mask_window`（P3-10）；`crates/ych-server/src/jobs/pty.rs`（`pty_check` / `pty_spec` 桩，exec.rs 已在分配作业 id 之前调用 `pty_check`）；`main.rs` 的 `Cmd::PtyGate`（已接好）

## 可改
- crates/ych-platform/src/pty.rs（可以改成 `pty/` 目录）
- crates/ych-platform/src/shim.rs（只加“`spec.pty` 存在就交给 pty 模块”的分派）
- crates/ych-platform/src/os.rs（只改 Unix 的 `signal_job`：`pid.pty` 时的分支）
- crates/ych-server/src/jobs/pty.rs
- crates/ych-cli/tests/conformance_p3/pty.rs
- （PR #70 第 1 轮裁决起）crates/ych-cli/src/main.rs：只加隐藏子命令 `pty-pipe <dir>`、把 `pty-gate` 改成只收 `<dir>`；crates/ych-platform/src/lib.rs：只给 `ShimPty` 加 `#[serde(default)] pub tmux_version: (u32, u32)`

## 不可改
- crates/ych-proto/**、spec/**、docs/adr/**、input.rs 的 `Sink` 定义、proc.rs（会话身份归 P3-09）、ych-text（`mask_window` 归 P3-10）、jobs/exec.rs、jobs/store.rs、jobs/input.rs、p2_harness.rs
- 不新增依赖

## 已定的做法（ADR-0016）
1. **daemon（jobs/pty.rs）**：`find_tmux()` 结果（路径 + 版本，`ShimPty.tmux_version` 带给 shim）用 `OnceLock` 缓存；`tmux -V` 最多 2 s，超时杀子进程、当作没找到（缓存）；可测的 `find_tmux_in(path, timeout)`；`pty_feature()` 据此返回 `Some("pty")`。`pty_check`（没有副作用，在分配作业 id 之前调用）：没有 tmux ≥ 3.2 → `501`（`feature: pty, reason: tmux`）；`!proc::pidfd_supported()` → `501`（`reason: pidfd`）；`pty::longest_socket_path(state_dir)` 超过 `PTY_SOCKET_MAX` 字节 → `501`（`reason: socket_path`）；成功返回 `PtyPlan`。`pty_spec(plan, id)`：建好 `<state>/pty`（0700），返回 `ShimPty`（只剩 I/O 错误）。只在 Linux 支持，其他平台一律 `reason: tmux`。`JobStore::input_state` 对 `spec.pty` 作业返回 `mode: pty` 已由 P3-01 写好；`job.input` 对终端作业的校验（允许 `key`、拒绝 `eof`）也在 P3-01。
2. **shim 启动**：
   - 写 `<dir>/tmux.conf`：`set -g status off`、`set -g remain-on-exit off`、`set -s exit-empty on`、`set -g history-limit <tmux_history_limit(cols)>`（= 2000 + 上下文行数，spec §12.12）。remain-on-exit **关**（PR #70 裁决）：闸门退出后 tmux 先把 pipe-pane 缓冲送完（`window_pane_destroy_ready`）再关 pane，server 随最后一个会话退出——这是“日志完整”的依据；也不会有 dead-pane 文字改屏；
   - 建 FIFO `<dir>/pty.fifo`（0600）。shim 先以 `O_RDONLY | O_NONBLOCK` 打开读端，再另开一个写端 fd 保持 FIFO 存活（只为在 `pipe-pane` 接上前不出现 EOF），读线程把字节经登记秘密打码后以 `STDOUT` 写进日志（和管道作业同一个 `scrub_stream`）；
   - 用 `env_clear` + `spec.env` 启动 `tmux -S <socket> -f <dir>/tmux.conf new-session -d -s ych -x <cols> -y <rows> -- <当前 ych 可执行文件> pty-gate <dir>`（**不带** `-c`、不带程序参数：tmux 会把以 `;` 结尾的参数当命令分隔符；参数个数 > 1，tmux 直接 execvp 不经 shell）；
   - `tmux pipe-pane -O -t ych 'exec <ych 可执行文件> pty-pipe <dir>'`（两个路径都用单引号括起，`'` 写成 `'\''`；不用 `cat`，不依赖作业 `PATH`）。`ych pty-pipe <dir>`（`pty::pipe`）：阻塞打开 `<dir>/pty.fifo` 写端，把 stdin 原样拷过去；读到 stdin EOF 后先创建 `<dir>/pty.piped`，再关 FIFO、退出 0；任何错误不建 `pty.piped`、退出非 0；
   - 读 `#{pane_pid}`、`#{pane_tty}`；记下闸门的启动时间，**立即** `proc::Session::pin_gate(pane_pid, start)`（P3-09）并在 shim 退出前一直持有；开闸门 pidfd；写 `pid.json`：`child_pid = pgid = pane_pid`（闸门），`child_start` = 它的启动时间，`pty: true`，`input: Tty { path }`。**这些全部在创建 `pty.go` 之前**（闸门此时只在等 `pty.go`，任何一步失败 = `kill-server` 后返回错误，程序从未启动）；`pty.go` 之后不再有提前返回的出错分支，只有两条收尾路径；
   - 最后创建 `pty.go`，超时从这里算。
3. **输入（终端 sink）**：起一个线程跑 `input::run`。
   - `bytes(data)`：`tmux -S <socket> load-buffer -b ych-in -`，**`data` 从这个 tmux 客户端的 stdin 写入**，然后 `tmux -S <socket> paste-buffer -d -r -b ych-in -t ych`。`-r` 保留 LF（`{text: "\n"}` 就是 Ctrl-J），`-d` 粘贴后删除缓冲区。用户文本、行、秘密值**一律**走这条路，绝不作为参数或环境变量；
   - `end_of_line` → `send-keys -t ych Enter`；`key` → `send-keys -t ych <tmux 键名>`（`PageUp`→`PPage`、`PageDown`→`NPage`、`Delete`→`DC`、`Insert`→`IC`，其余同名）；`send-keys` 的参数只会是这些键名；
   - `close` 什么也不做（终端不关；秘密读不出时 `input::run` 会调用它）。
4. **闸门 `pty::gate(dir)`**：等 `pty.go`（每 10 ms 看一次，最多 10 s，超时返回错误，main 以 126 退出）；从 `<dir>/spec.json` 读 `program`、`env`、`cwd`，`Command::new(program[0]).args(&program[1..]).env_clear().envs(spec.env).current_dir(cwd)`，再把 `TERM` 设成闸门自己环境里的 `TERM`（tmux 设的；没有就移除）——`TMUX`、`TMUX_PANE`、tmux 改过的 `SHELL`/补的 `PATH` 都不会到程序（spec §12.12）；启动程序（继承终端，不改 stdio）；启动之后闸门自己忽略 INT、QUIT、TSTP、HUP、TERM；等程序结束，原子写 `pty.exit`（`ExitInfo` 的 code/signal/end_ms）；**然后等 `pty.release` 出现（每 10 ms 看一次，从程序结束算起最多 30 s）再立即退出**（没有额外宽限），退出码同程序。闸门在这期间一直占着会话 id（spec §12.12 “Session identity”）；它自己不判断终端是否丢失。
5. **信号**（只经 P3-09 的 `Session`，绝不按 pid 或会话 id 直接发）：
   - daemon 的 `signal_job`（`pid.pty`）：`Session::pin_gate(child_pid, child_start)`（失败 = 闸门已不在 → `delivered: false`，由 shim 的“终端丢失”分支收尾），然后 `signal(sig, spare_gate: true)`，`Ok(n)` 且 `n > 0` 才算 `delivered`；`Err(Unidentified)`（哪怕已发出一部分）= `delivered: false`（spec §12.12，PR #70 裁决）。闸门因此能记下 `killed TERM` 之类的真实状态；
   - shim：每 1 s 检查时，闸门还在就调用一次 `pin_members()`（把新出现的成员钉成锚点）——**不论**这次 `has-session` 成没成功；自己发信号也只用 `signal`。
6. **等结束与收尾**（spec §12.12，一步都不能换）。shim 每 100 ms 看一次：`pty.exit` 是否出现、闸门是否已退出（`PidFd::exited`，P3-09）；每 1 s 用 `tmux -S <socket> has-session -t ych`（最多 1 s）确认 server 还在，并 `pin_members()`。
   - **超时**：`timeout_ms` 到了：记下 `timed_out` 和 TERM 时刻 `t0`，`signal(TERM, spare_gate: true)`，`t0 + 5 s` `KILL`；之后按正常结束走（闸门会记下状态）。正常结束第 1 步若超时的 TERM 已发：**不再重发 TERM、不重开 5 s**，KILL 在 `t0 + 5 s`（已过就立即）。
   - **正常结束**（`pty.exit` 出现）（PR #70 裁决后的顺序，spec §12.12）：
     1. 回收会话里剩下的成员（闸门除外；TERM，5 s 后 KILL，循环到 `members_left(spare_gate: true)` 为 `Some(0)`，最多 10 s，**从第一次 TERM 之前起算**；`None` 是认不出成员或扫描无结果 = 这一步不成立，继续留在循环里直到 10 s 预算用完，不提前当成清空；总是回收）；
     2. 存屏（闸门还在、pane 还活着）：`capture(pty, 2000, now + 2 s)` → `ych_text::screen::mask_window(redactor, 作业 id, &raw.lines, raw.context, raw.cols, raw.top_cut, Policy::Full)`（P3-10；`raw.lines` **原样**传入，shim 不去行尾空格）→ 原子写 `screen.json`：`lines` = 打码后的窗口行，`context: 0`，`top_cut: false`，其余字段照抄（失败就不写）；
     3. 创建 `pty.release`（闸门随即退出；tmux 送完 pipe 缓冲后关 pane，server 自行退出，`pty-pipe` 读到 EOF）；
     4. 读 FIFO 到底（第 8 条）；
     5. `kill-server`（通常 server 已经没了，忽略错误）；
     6. 写 `exit.json`：状态来自 `pty.exit`，超时时 `timed_out: true`；`output_incomplete: true` 当且仅当：没读到 EOF，或 EOF 时 `pty.piped` 不存在，或日志线程没在时限内结束。
   - **终端丢失**（`has-session` 连续两次失败，或闸门已退出而没有 `pty.exit`）：
     1. 能采集就照上面第 2 步存屏；
     2. 读一次 `pty.exit`（这是最后一次：清理信号之后才出现的状态是清理造成的，不算）；
     3. `signal(TERM, spare_gate: true)`，5 s 后 `KILL`，循环到 `members_left(spare_gate: true)` 为 `Some(0)`，最多 10 s（从第一次 TERM 之前起算；`None` 同上）；
     4. 闸门还在：创建 `pty.release`，1 s 后还没退出就经它的 pidfd 发 `KILL`；
     5. 读 FIFO 到底；
     6. `kill-server`（忽略错误）；
     7. 写 `exit.json`：第 2 步读到了 `pty.exit` 就用它，否则 `signal: "HUP"`；`output_incomplete` 同正常结束的条件，另外**因 `has-session` 失败而进入本分支时一律 `true`**（server 可能丢了没送出的输出）。
   - 不论哪条路，`exit.json` 写好之前 shim 一直持有 `Session`。
7. **`capture(pty, history, deadline)`**：**一次** tmux 客户端调用里依次执行 `display -p -t ych '#{history_size} #{history_limit}'`、`display -p -t ych '#{pane_width} #{pane_height} #{cursor_x} #{cursor_y} #{alternate_on}'` 和 `capture-pane -p -N -t ych -S - -E -`（命令之间用单独的 `;` 参数分隔；`-N` 保留行尾空格）；`pty.tmux_version >= (3, 4)` 时再加 `-T`（每行只到最后一个写过的格子，不含 tmux 分配的填充；3.2a/3.3 没有 `-T`，行被填充到分配宽度，只会多打码——PR #70 裁决，spec §12.11）。tmux 服务端单线程，同一客户端调用的命令序列之间不会处理 pane 输出，所以 `S`、`L`、窗口尺寸/光标和屏幕行来自同一个瞬时，不会出现 `S` 取自滚动前而 `lines` 取自滚动后的错位（PR #48 裁决 4-1）。**采集上界选方案 (a)：同一次快照的可靠上界 + 校验，不按配置列宽 `pty.cols` 预取**（PR #48 裁决 5-2）：`-S -` 从历史起点取到可见屏底，拿到 tmux 现有的全部历史（最多 `L` 行），这就是可靠上界；用同一次输出里的 `S`、`L` 和**实际** `pane_width`（记为 `cols`，不是 `pty.cols`）算 `h = min(history, S)`、`c = min(screen_context_rows(cols), S − h)`，`need = screen_context_rows(cols)`（实际 pane 宽的上下文行数）；**`S > 0` 且 `c < need` 时一律 `top_cut=true`**（只看窗口之前的上下文 `c`，不看 `h`：`h` 是返回的历史，即使 `h + c >= need`，`S < L` 时 tmux 批量淘汰仍可能让窗口前缺上下文，无法确认时保守为 `true`，宁可多打码截断标记，不可漏；PR #48 最终裁决 M2）。无法判断时也取 `true`（或返回 `InvalidData`），绝不 `false`。输出按行切开（末尾换行不算一行）后，最后 `rows` 行是可见屏，前面是历史行，只留最后 `h + c` 行历史加可见行。**同一快照内校验**：`S ≤ L`、输出总行数**恰好** `S + rows`（`-S -` 取全部历史；`rows` = 同一次的 `pane_height`）；任何一项不一致就返回明确的错误（`InvalidData`），绝不把不完整的结果当完整快照返回（这样 `top_cut: false` 永远不会对应缺行）。每个 tmux 命令最多 `min(2 s, deadline − now)`：截止时刻在 spawn **之前**算一次；读 stdout/stderr 的线程经通道等到这个截止时刻，到时还没结束（例如输出 fd 被别的进程继承）就不 join、杀子进程、返回 `TimedOut`。shim 里所有有界 tmux 调用（`has-session`、`display`、`kill-server`、`new-session`、`pipe-pane`）用同一个帮手。返回的 `RawScreen`：`lines` 不去掉行尾空格；`context = c`、`history = h`；`top_cut = (S > 0 && c < need) || (h + c < S) || (S >= L)`（用同一次输出里的 `S` 和 `cols`；窗口之前的上下文不足 `need` 行、上面还有没取的行，或 tmux 已经丢过历史。`S = 0` 例外（PR #70 裁决，取代 #48 M2 在 `S = 0` 时的结论）：窗口上方没有任何行，tmux 每次淘汰 `L/10` 行、永远不会自己把历史淘汰到 0，所以没有被丢的上下文）。不打码（调用方用 `mask_window`）。
8. **排空 FIFO `pty::drain`**（新增 `pub fn`，可做单元测试）：关掉 shim 自己的写端 fd，然后读到 EOF；距上一次读到字节 2 s 仍无 EOF、或总共 10 s（**每次循环都检查，包括刚读到字节的那次**），就停止并返回“未到 EOF”。单元测试：另一个线程持有写端不关 → 2 s 后返回“未到 EOF”；写完就关 → 返回“到 EOF”且字节齐全。

## 要跑的命令（在 Linux 上；共享 target 目录，见 AGENTS.md “Building and testing”）
```sh
tmux -V   # 必须 ≥ 3.2；CI（ubuntu-24.04）是 3.4，最低版本 3.2a 在 oci 上验收（见下）
cargo test -p ych-cli --test conformance_p3 pty::
cargo test -p ych-platform --lib pty
./check
```
这些都只能在 Linux 上得到完整结果（conformance 测试要起真正的 daemon 和 shim）。Linux 结果看 CI 评论 `<!-- ych-check -->`（W0-05）。

## 真机验收（PR 打 `needs-hark`；在 oci 上，tmux 3.2a = spec 的最低版本）
前置：oci 上装好本 PR 头提交的 `ych` 并重启 `ychd`（不在 oci 上编译）；客户端配置里有 `oci`。
```sh
ych x oci -- tmux -V                                        # 预期：tmux 3.2a
echo '{}' | ych call oci hello | grep -o '"pty"'            # 预期：打印 "pty"
ych x oci --pty 40x10 -- sh -c 'read a; printf "got:[%s]\n" "$a"; exit 3'   # 记下作业号 J（退出码 75）
echo '{"job":"J","items":[{"line":"-n x"}]}' | ych call oci job.input       # 预期：delivered true
ych wait oci J                                              # 预期：输出含 got:[-n x]，退出码 3
ych x oci -- sh -c 'test -s "$1/jobs/J/screen.json" && echo saved' _ STATE   # STATE = oci 上 daemon.toml 的 state_dir；预期：saved
```
不改主机配置，无需恢复。Hark 把输出贴成评论，第一行“真机验收：通过 / 不通过”，第二行写测的提交号。

## 完成标准
- [ ] conformance_p3 `mod pty` 的 18 个测试去掉 `#[ignore]` 并通过（测试机上要有 tmux ≥ 3.2；没有就让测试失败，不要跳过——除了 `tmux_missing_is_unsupported`，它用 `Opts.daemon_env` 换掉 `PATH`）
- [ ] `terminal_gone_is_killed_hup` 和 `gate_killed_cleans_up_session` 里留下的会话成员忽略 HUP；断言有界结束（≤ 10 s）**并且**该成员已退出
- [ ] `saved_screen_masks_value_cut_by_the_history_window`：值的前一行恰好在保存的 2000 行历史之上（是上下文），`screen.json` 里没有它任何 6 个字符的片段
- [ ] `pty::drain` 的两个单元测试
- [ ] `capture` 的单元测试（假 tmux 脚本）：两次采集之间模拟滚动，断言返回的 `lines`、`context`、`top_cut` 与那一次输出里的 `S` 自洽；秘密首行被滚走后 `top_cut` 为真，或该行仍在 `lines` 里（PR #48 裁决 4-1）。另测实际 `pane_width` 小于配置 `pty.cols` 且历史被截的情形：要么拿全 `h + c` 行（`S >= L` 时 `top_cut` 为真），要么返回错误，绝不返回 `top_cut: false`（即 `truncated: false`）的不完整快照（PR #48 裁决 5-2）；快照数字对不上（如返回的历史行少于 `h + c`、`S > L`）时返回 `InvalidData`；假 tmux 回归验收（PR #48 最终裁决 M2，`need = screen_context_rows(cols)`，`top_cut = (c < need) || (h + c < S) || (S >= L)`）：(i) 500 列、`need = 133`、`L = 2133`，淘汰 213 行再滚入一行后 `S = 1921`，请求 `history = 2000` 得 `h = 1921`、`c = 0` → `top_cut = true`（绝不 `false`）；(ii) `S < L`、`h + c >= need` 但 `c < need` → `top_cut = true`；(iii) `c >= need`、`S < L`、且没有触发淘汰条件（`h + c >= S`） → `top_cut = false`
- [ ] `typed_text_never_in_tmux_argv_or_env`：包装脚本放在测试自己的临时目录，`PATH` 里排在真 tmux 前面；断言日志里没有秘密值和测试文本，同时程序收到了它们
- [ ] `load-buffer -` + `paste-buffer -d -r` 能原样送出以 `-` 开头的文本和 LF（写成测试；CI 上是 3.4，3.2a 由上面的真机验收覆盖）
- [ ] （PR #70 第 1 轮裁决加的测试，见该 PR 的“集成者裁决：”评论 T1–T10）
- [ ] Linux CI 绿；PR 列出 linux-only 的改动；真机验收通过
- [ ] STATUS.md：只改本卡那一行

## 不在范围内
- 会话身份的判定（P3-09）、窗口打码规则（P3-10）、`job.screen` 的请求处理与渲染、终端作业的 `awaiting_input` 和 tty 探测（P3-05）、接管用户已有的 tmux pane、无 tmux 时的普通 PTY（spec §99）

## 备注
- tmux 3.2a 的 `#{pane_dead_signal}` 是空的，所以退出状态必须来自闸门，不要读 tmux 的 dead 状态来定退出码。
- `capture-pane -N` 从 tmux 3.1 才有，所以最低版本是 3.2（我们能验收的最老版本）。
- 新建 tmux server 继承的是启动它的进程的环境；一定用 `env_clear` + `spec.env`，否则 daemon 的环境会漏进作业。
- `paste-buffer` 不带 `-p`，所以不会发括号粘贴序列。
