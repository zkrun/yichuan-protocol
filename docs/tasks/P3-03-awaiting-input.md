# P3-03 awaiting_input（管道作业）

- 阶段 / 波次：P3 / 3
- 依赖：P3-01、P3-02
- 执行者：`yichuan-implementer`（难度：中等以上）
- 预估：3 h

## 目标
管道作业在等输入时报告 `state: awaiting_input` 和 `prompt {text, kind, since_ms}`，`exec` / `job.wait` 一看到就返回。验收 C1（`[y/N]` 后 2 s 内返回）和 C3（`sleep 60`、stdin=null 不误报）。

**保证分两层**：spec §12.10 保证“条件成立后 400 ms 内报告，即提示最后一个字节后 1.4 s 内”；测试和 C1 用宽松的 2 s。

## 必读
- spec §11、§12.10（整节）、§13.3、§13.4 的 `tail`
- docs/adr/0016-interactive-jobs.md
- 源码：`jobs/awaiting.rs`（桩）、`jobs/store.rs` 的 `snapshot` / `result_from` / `render_masked`（`pub(super)`，同目录可直接调用）、`jobs/state.rs` 的 `wait()`（W0-04 已改成每 100 ms 在阻塞线程里取一次快照，命中就用同一份快照作答，不再重算）、`ych_platform::probe`（桩）、`os.rs` 的 `input_waiting(pid, deadline)`、`proc.rs` 的 `group_members(pgid, deadline)`（已实现）、`joblog.rs`

## 可改
- crates/ych-server/src/jobs/awaiting.rs
- crates/ych-platform/src/probe.rs
- crates/ych-cli/tests/conformance_p3/awaiting.rs

## 不可改
- crates/ych-proto/**、spec/**、docs/adr/**、jobs/store.rs、jobs/state.rs、jobs/lastline.rs、jobs/input.rs、joblog.rs 与 joblog/**、os.rs、proc.rs
- 不新增依赖

## 规则（spec §12.10，逐条实现，不要加别的判断）
`awaiting(dir, meta, state, input, deadline)` 只在下面全部成立时返回 `Some(prompt)`，并且**在 `deadline` 前返回**（调用方总是给满 `AWAIT_EVAL_MS` = 300 ms，第一次检查和 `wait_ms: 0` 也一样）；某一步来不及就当作这一步不成立。所有读取都有界、且不随日志变长：只用小状态文件、`self.last_line`（日志末尾 4 KiB；末尾位置按文件大小算，不扫日志，W0-04 已实现并测过 64 GiB 稀疏日志）和一次 `/proc` 扫描，**不要**渲染输出视图，也不要调用 `joblog::stats`（它读完整个活动段）；每一步开始前先看 `deadline`，过了就不再开始：
1. `state` 未结束，`input` 存在且 `open`，`input.mode == Pipe`（终端作业由 P3-05 加分支，这里返回 `None`），`queued == 0`；
2. 静默：`now − max(LastLine.last_ms, input.ack.t)` ≥ `QUIET_MS`。两者都没有时，从 `meta.start_ms` 起算；
3. (a) `LastLine.ends_with_lf` 为假，并且 `LastLine.text` 存在、`prompt::detect(text)` 有结果（`text` 已按 §13.3 归一化、已打码）；或者 (b) `os::input_waiting(&pid, deadline)` 为 `Some(true)`（`pid` 来自 `pid.json`）。
- `text`：(a) 的那一行按字符截到 `PROMPT_TEXT_CHARS`，超出加 `…`；只有 (b) 成立时也取这一行（没有输出就是空串）。`kind`：(a) 的结果，只有 (b) 时 `Unknown`。`since_ms`：第 2 条的静默时长。
- **按代价从低到高检查**：先 1，再 `last_line`（第 2、3(a) 条共用一次），不行才探测 `/proc`。`wait()` 每 100 ms 开始一次检查，未静默时必须几乎零开销。

## 探测（Linux，`probe::input_waiting`）
- 只处理 `pid.input == Some(InputRef::Pipe { ino })`；`Tty` 留给 P3-05，返回 `None`。
- 进程集合：`proc::group_members(pid.pgid, deadline)`（返回 `Option<Vec<u32>>`：`Some` 是完整结果，`Some(vec![])` 是确认没有成员，`None` 是扫描没有结果）；扫描在开始、每 64 个条目和返回结果前都查 `deadline`，过期就丢掉已收集的匹配并返回 `None`；这里按这一步不成立处理，`input_waiting` 返回 `None`。
- 对每个进程读 `/proc/<p>/syscall`：第一个字段是系统调用号（`running` 或读不出 → 这个进程算“没阻塞”）；号属于读类（x86_64：read 0、pread64 17、readv 19、preadv 295、preadv2 327；aarch64：read 63、readv 65、pread64 67、preadv 69、preadv2 286）时，第二个字段（十六进制）是 fd，`readlink /proc/<p>/fd/<fd>` 等于 `pipe:[ino]` 就是阻塞在读作业输入。其他架构返回 `None`。
- 有一个阻塞 → `Some(true)`；至少读到一个进程且都没阻塞 → `Some(false)`；一个都读不到 → `None`。

## 要跑的命令（在 Linux 上；共享 target 目录，见 AGENTS.md “Building and testing”）
```sh
cargo test -p ych-cli --test conformance_p3 awaiting::
cargo test -p ych-platform --lib probe
./check
```
这些都只能在 Linux 上得到完整结果（conformance 测试要起真正的 daemon 和 shim）。PR 的“Linux 上的完整 `./check`”一节贴每个测试二进制的 passed / failed / ignored 汇总。

## 完成标准
- [ ] conformance_p3 `mod awaiting` 的 12 个测试去掉 `#[ignore]` 并通过；时间断言只写宽松上界（C1 的 2 s），不要写比 1000 ms 静默更紧的下界
- [ ] probe 的单元测试：`cat` 读管道 → `Some(true)`，`sleep` → `Some(false)`，不存在的进程组 → `None`
- [ ] 时限测试：一次 `awaiting` 的总耗时不超过 300 ms + 一个检查间隔（`state.rs` 的 100 ms）的抖动（在 64 GiB 稀疏日志、10 万行 `input.jsonl` 的作业目录上也成立；每一步开始前查 `deadline`，超时步骤不再开始）
- [ ] Linux 上 `./check` 通过（结果贴进 PR）；PR 列出 linux-only 的改动
- [ ] STATUS.md：只改本卡那一行；验收表 C1、C3 由集成者在合并时打勾

## 不在范围内
- 终端作业的光标行与 tty 探测（P3-05）、按主机配置提示正则（spec §99）

## 备注
- `yama ptrace_scope = 1` 的主机上，daemon 重启后可能读不到 `/proc/<p>/syscall`；这时只剩 (a) 规则，属于 spec 允许的情况，不要绕。
