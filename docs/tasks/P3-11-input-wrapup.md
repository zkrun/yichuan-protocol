# P3-11 job.input 收尾：首条暂存的目录同步、启动恢复的枚举错误、两处测试

- 阶段 / 波次：P3 / 3（PR #58 第 2 轮终审转来的后续卡）
- 依赖：P3-01（#58）
- 执行者：`yichuan-implementer`（难度：低）
- 预估：1 h

## 目标
关掉 #58 终审（评论 7902972452）留下的两处实现缺口，补回一条变弱的断言，并加上终审建议的 EOF 竞争测试。

## 必读
- spec §12.9
- `crates/ych-server/src/jobs/input.rs`：`recover_all`、`job_input_blocking` 的暂存段
- `crates/ych-cli/tests/conformance_p3/input.rs`：`journal_failure_rolls_back`、`eof_closes_pipe_then_input_closed`
- #58 的集成者裁决（评论 7901970039）M1、M2

## 可改
- crates/ych-server/src/jobs/input.rs：只改 `recover_all` 和 `job_input_blocking` 的暂存段
- crates/ych-cli/tests/conformance_p3/input.rs
- STATUS.md 本卡一行

## 不可改
- crates/ych-proto/**、spec/**、docs/adr/**、journal.rs 与 journal/**、ych-platform（投递循环已闭合）、p2_harness.rs
- 不新增依赖

## 已定的做法
1. **首条暂存的目录同步（#58 裁决 M1 的剩余部分）**：触发目录 `sync_all` 的条件，从“这次新建了文件”（`created && previous_len == 0`）改为“追加前日志为空”（`previous_len == 0`），去掉 `created` 变量。原因：目录同步失败时，日志会被截回 0，留下一个空的 `input.jsonl`；同键重试时文件已经存在，按现在的条件会跳过目录同步，直接写 journal。改成按长度判断后，第一条记录写进日志之前一定同步过目录。只有第一条记录多一次 fsync。
2. **启动恢复的枚举错误（#58 裁决 M2 的剩余部分）**：`recover_all` 枚举 `jobs/` 的循环里，`let Ok(entry) = entry else { continue };` 改回 `let entry = entry?;`。枚举中途出 I/O 错误，和打不开 `jobs/` 根目录一样处理：返回 `Err`，daemon 不带着没扫完的作业启动。单个作业的错误（加锁、读日志、解析）仍然只记一行日志，继续下一个作业，这部分不变。
3. **回滚测试的事件总数（终审发现的断言减弱）**：`journal_failure_rolls_back` 在恢复权限、同键重试成功之后，断言该作业的 `job.input` 事件**总数为 2**（n=1 和 n=2 各一条），不能只数 `n=2` 的那一条。
4. **EOF 后立即退出（终审的“转后续”）**：新测试 `eof_then_exit_counts_delivered`。作业命令是 `cat`（读到 EOF 就退出，不加 sleep），`stdin: "pipe"`。调用一次 `job.input {items: [{line: "x"}, {eof: true}]}`，等作业 final，然后断言：`input.queued == 0`；`input.ack` 的 `n == 1` 且 `closed == "eof"`；同键重放得到 `n: 1, delivered: true`；输出恰好是 `x\n`。在同一个测试里用 3 个作业各跑一遍，以覆盖 ack 落盘和 shim `finish` 之间的竞争。

## 要跑的命令（在 Linux 上；共享 target 目录，见 AGENTS.md “Building and testing”）
```sh
cargo test -p ych-cli --test conformance_p3 input::
cargo test -p ych-server --lib jobs::input
./check
```
Linux 结果看 CI 评论 `<!-- ych-check -->`。

## 完成标准
- [ ] 做法 1、2 按上面改完；第 1 项不要求掉电测试，复审看代码
- [ ] `journal_failure_rolls_back` 断言事件总数为 2
- [ ] `eof_then_exit_counts_delivered` 新增，在 Linux 上运行，Windows 上和同文件其他测试一样 `cfg_attr(windows, ignore = "unix-only: ...")`
- [ ] 原有 `input::` 测试全部通过，没有被削弱
- [ ] Linux 和 Windows CI 都绿；STATUS.md 只改本卡一行

## 不在范围内
- #58 裁决 M4 的剩余部分（读 ack 成功、定位日志失败后，下一轮重新读 ack）：不改。投递开始前，只有这个线程会写 ack，重读得到的是同一个值，失败时也不会退回 n=0，行为上和复用第一次读到的值一样。
