# P3-13 终端作业收尾：失联判定、回收循环的 `None`、kill 后的等待上界、日志写入失败

- 阶段 / 波次：P3 / 3（PR #70 第 2 轮终审未闭合的 M2、M6、M8 与“转后续”）
- 依赖：P3-04（#70）
- 执行者：`yichuan-implementer`（难度：中）
- 预估：2 h

## 目标
P3-04 合并时留下四处收尾瑕疵（终审评论 7910061284）：正常收尾一次 `has-session` 超时就判输出不完整；回收循环把“扫描无结果”的 `None` 和“已无锚点”的 `None` 混为一谈，gate 不在时可能跳过仍可送达的 KILL；有界调用到期 `kill()` 后无上界地 `wait()`；日志线程忽略 `Writer::append` 的错误。本卡逐条改掉，行为与 spec §12.12 一致，不改契约。

## 必读
- spec §12.12（“Session identity”、“Normal end”、“Terminal lost”、output pipe 一段）
- docs/tasks/P3-04-pty-tmux.md 第 5、6、7 条
- PR #70 的集成者裁决（评论 7908352540）M2、M6、M8 与终审（评论 7910061284）
- 源码：`crates/ych-platform/src/pty/shim.rs`（`reap_session`、正常收尾、日志线程）、`pty/bounded.rs`、`proc/session.rs`（`identified`、`members_left`）

## 可改
- crates/ych-platform/src/pty/shim.rs
- crates/ych-platform/src/pty/bounded.rs
- crates/ych-platform/src/proc/session.rs（**只**把 `Session::identified` 改成 `pub`（去掉 `#[cfg(test)]`）并补文档；`Core` 与其他函数不动）
- STATUS.md 本卡一行

## 不可改
- crates/ych-proto/**、spec/**、docs/adr/**、joblog.rs 与 `joblog/**`（`Writer` 归集成者）、proc.rs 的其他公开接口
- `SCAN_BUDGET`（1 s）、`MAX_ANCHORS`、10 s 回收预算、5 s KILL 间隔
- 不新增依赖

## 已定的做法
1. **正常收尾的失联判定（M2）**：删掉“存屏后一次 `has-session` 失败就 `force_incomplete`”。改为在创建 `pty.release` **之前**按失联的同一规则判：`has-session` 失败（含超时）后隔 1 s 再查一次，两次都失败才置 `force_incomplete = true`；第一次成功就不再查。之后照常 release → 读 FIFO → kill-server。`output_incomplete` 仍是 `!EOF || !pty.piped || !日志线程按时结束 || force_incomplete || 日志写入失败`（第 4 条）。
2. **回收循环（M6）**：每一轮的顺序固定为：
   1. `now >= deadline` → 返回；
   2. `!killed && now >= kill_at` → `signal(KILL, spare_gate)`，`killed = true`（**在扫描之前**）；
   3. `members_left(spare_gate)`：`Some(0)` → 返回；`Some(_)` → 继续；`None` 且 `!session.identified()`（没有任何锚点还在：spec 的“none can be identified”）→ 返回；`None` 且 `session.identified()`（扫描无结果，会话仍可识别）→ 继续，不论 gate 在不在；
   4. 睡 `min(50 ms, deadline − now)`。
   一次扫描最多 1 s（P3-09 定的），所以 KILL 最多晚一次扫描、返回最多越过 `deadline` 一次扫描，这是允许的容差（≤ 1.1 s）。
3. **kill 后的等待上界（M8）**：有界帮手到期、子进程未退出时：`kill()`，然后每 5 ms `try_wait()`，最多到 `deadline + 100 ms`；还没回收就把 `Child` 交给一个分离线程去 `wait()`（不留僵尸），当前调用立即返回超时。把“kill 后等到上界”写成一个可单测的函数，对子进程用一个小 trait（`try_wait`/`kill`/`wait`），单测用永远不退出的假子进程。
4. **日志写入失败（转后续）**：日志线程把写入写成可单测的函数，例如 `fn log_chunks(chunks, append: impl FnMut(&[u8]) -> io::Result<()>) -> bool`：第一次 `append` 出错后不再写（继续消费通道直到关闭，不阻塞读线程），返回 `false`；shim 据此把 `output_incomplete` 置 `true`。`Writer` 本身不改。

## 要跑的命令（在 Linux 上；共享 target 目录，见 AGENTS.md “Building and testing”）
```sh
cargo test -p ych-platform --lib pty
cargo test -p ych-platform --lib proc::session
cargo test -p ych-cli --test conformance_p3 pty::
./check
```
Linux 结果看 CI 评论 `<!-- ych-check -->`。

## 完成标准
- [ ] 单测 `normal_end_single_probe_failure_is_not_lost`：把“两次失败才算失联”写成纯函数（参数为探测闭包与睡眠闭包），探测序列 `[false, true]` → 不失联，`[false, false]` → 失联，`[true]` → 只探测一次
- [ ] 单测 `reap_none_with_anchor_keeps_killing`：用 `Session` 的测试后端（P3-09 的 `Core` 测试设施）让 gate 已不在、另有一个钉住的锚点、`members_left` 先返回 `None` 再返回 `Some(1)`：KILL 仍在 `kill_at` 发出，循环不在 `None` 时返回；另一个用例没有任何锚点 → 第一次 `None` 就返回。若测试后端不能从 shim 里直接用，把回收循环抽成以 trait 为参数的函数再测
- [ ] 单测 `kill_wait_is_bounded`：假子进程 `try_wait` 永远 `None`：函数在 `deadline + 100 ms` 内（允许 +50 ms 调度）返回，且调用过一次 `kill`
- [ ] 单测 `log_write_error_marks_incomplete`：`append` 第 2 次返回错误 → 函数返回 `false`，第 3 块以后不再调用 `append`，通道里的块全部被取走
- [ ] 原有 24 个 `pty::` conformance 测试和 P3-04 的单测全部保留并通过
- [ ] Linux CI 绿；STATUS.md 只改本卡一行

## 不在范围内
- `Writer` 的错误类型和 joblog 格式；扫描预算；P3-05 的 `job.screen`
