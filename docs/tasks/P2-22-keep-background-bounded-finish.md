# P2-22 keep_background 有界收尾与超时线程交接

- 阶段 / 波次：P2 收尾（PR #48 第 8 轮审查转来的后续卡）
- 依赖：W0-04
- 执行者：`yichuan-implementer`（难度：中等以上（两个线程的收尾竞态））
- 预估：3 h

## 目标
落实 spec §12.2 已写好的规则：扫描无结果（`None`）是“未知”。`keep_background` 的收尾必须有界，而且**超时线程一旦发出 TERM，KILL 一定会发出，主线程不能把它取消**。默认作业的清理保持现在的交接：主进程退出后先撤销定时器，再由 `reap_group` 独自清理。

PR #48 的修复轮实现过一版（`4867c69`），第 8 轮审查发现两个问题，合并前已撤回：
1. 主线程在 `None` 预算用完后设 `finished` 并发出 `done_tx`。如果超时线程这时正在 TERM 之后的 5 s 等待里，它会提前结束等待并跳过 KILL，忽略 TERM 的成员在 `exit.json` 发布后还活着。
2. 默认路径把 `finished`/`done_tx` 移到了 `reap_group` 之后，于是超时线程的 KILL 和 `reap_group` 的 TERM→KILL 会同时进行。

## 必读
- AGENTS.md
- spec/spec.md §12（`exec.timeout_ms`）、§12.2（整节，尤其 “A group scan may have no result” 一段）
- docs/adr/0009-*.md
- `crates/ych-platform/src/shim.rs`：`run`（从定时器线程到写 `exit.json`）、`timeout_cleanup`、`reap_group_with`、`wait_group_gone`、`reap_and_finish`
- `crates/ych-platform/src/proc.rs`：`group_alive(pgid, deadline)`、`count_group_members`（只调用，不改）
- `git show 4867c69`（撤回的那一版，可复用其中的 `GroupWait` 和测试思路，但不能照搬收尾顺序）

## 可改
- crates/ych-platform/src/shim.rs
- STATUS.md 本卡一行

## 不可改
- crates/ych-proto/**、spec/**、docs/adr/**
- crates/ych-platform/src/proc.rs（归 P3-09）
- 不新增依赖

## 已定的做法
1. **常量**：`NO_RESULT_BUDGET = 10 s`，`reap_group` 和 keep_background 的等待共用这一个常量。
2. **有界等待 `wait_group_gone_with(pgid, budget, scan, now, sleep) -> GroupWait { Empty, Unknown }`**：
   - `Some(false)`：返回 `Empty`。
   - `Some(true)`：继续等，不发信号，并把无结果连续计时清零。
   - `None`：从这一串 `None` 的第一次扫描起算。`start + budget` 之后**不再开始新的扫描**，而且每次扫描的截止时间取 `min(at + 1 s, start + budget)`。这样连续 `None` 时，从 `start` 到返回 `Unknown` 最多用 `budget` 加一次扫描检查截止时间的粒度（每 64 项一次）。
3. **主进程退出后的交接**（主线程，`wait_exit_unreaped` 返回 `Ok` 之后）：
   - **默认作业**：持 `finished` 锁设 `finished = true`，再发 `done_tx`，然后才调用 `reap_group`，即 `4867c69` 之前的顺序。超时线程如果已发过 TERM，它的 KILL 因 `finished` 而被跳过，清理交给 `reap_group` 一家。
   - **keep_background**：定时器在等待期间保持有效（§12.2：原超时仍对整组生效）。`wait_group_gone` 返回后：
     - `Empty`：持锁设 `finished`，发 `done_tx`，结束（`stopped` 省略零）。即使超时线程正在 TERM 宽限期内也一样，因为组已确认为空，KILL 没有目标。
     - `Unknown`：持锁读 `timed_out`。
       - 超时线程**还没发** TERM：设 `finished`，发 `done_tx`，结束，`stopped` 省略。
       - 超时线程**已发** TERM：**不设** `finished`，**不发** `done_tx`，释放锁，`join` 超时线程。它会走完 `CLEANUP_GRACE`，并在 `finished` 仍为假时发出 KILL。然后**从 join 返回时起**重新跑一次 `wait_group_gone`，预算还是 `NO_RESULT_BUDGET`：`Empty` 或 `Unknown` 都设 `finished`、发 `done_tx`，`stopped` 省略。这一步不再发信号。
   - 判断“已发 TERM”和设 `finished` 必须在**同一次**持锁内完成。`timeout_cleanup` 也在这把锁内检查 `finished`、设 `timed_out`、发 TERM，两边不会交错。
4. **可测的收尾**：把“主进程退出之后，直到得出 `(stopped, timed_out)`”这一段从 `run` 里抽成一个函数（例如 `finish_group`），扫描、发信号、时钟、睡眠和计时常量（`NO_RESULT_BUDGET`、`CLEANUP_GRACE`、`KILL_GRACE`、超时时长）都通过参数注入。超时线程用**真实线程**跑生产代码 `timeout_cleanup`，不能在测试里先单独调用它。`run` 用真实依赖调用同一个函数，并用它的结果写 `exit.json`。

## 要跑的命令（在 Linux 上；共享 target 目录，见 AGENTS.md “Building and testing”）
```sh
cargo test -p ych-platform --lib shim
./check
```
Linux 结果看 CI 评论 `<!-- ych-check -->`。

## 完成标准（`shim.rs` 单元测试，都走第 4 条的同一个收尾函数，用缩短的计时，例如预算 400 ms、TERM 宽限 200 ms、KILL 宽限 100 ms；每条都断言**记录到的信号序列**、**写出的 `exit.json`**（真实 `write_json_atomic` 写出后再解析）和**结束时刻**的先后）
- [ ] `keep_no_result_ends_at_budget_without_signals`：无超时，扫描一直 `None`。信号序列为空；`exit.json` 没有 `stopped` 键；从主进程退出到结束的时长 ≥ 预算，且 < 预算 + 一个轮询间隔 + 100 ms
- [ ] `keep_timeout_term_during_no_result_still_kills`：扫描一直 `None`，超时在无结果预算走到约 80% 时触发。信号序列恰为 `[TERM, KILL]`，KILL 在 TERM 之后 ≥ TERM 宽限；`exit.json` 在 KILL 之后 ≥ 预算才写出，`timed_out` 为真，没有 `stopped` 键。**这一条在 `4867c69` 上必须失败**（PR 里写明怎样确认的）
- [ ] `keep_empty_during_term_grace_finishes_at_once`：超时 TERM 之后，下一次扫描得到 `Some(false)`。信号序列为 `[TERM]`，没有 KILL；在 TERM 宽限结束前就结束
- [ ] `keep_some_true_resets_budget`：`None` 持续 70% 预算，然后 `Some(true)`，再 `None` 持续 70% 预算，然后 `Some(false)`。不发信号，不提前返回 `Unknown`，结果为 `Empty`
- [ ] `keep_no_scan_starts_past_budget`：假时钟。每次扫描都把时钟推进到它收到的截止时间并返回 `None`。断言没有一次扫描在 `start + budget` 或之后开始，也没有一次截止时间晚于 `start + budget`
- [ ] `default_timeout_then_exit_single_cleanup`：默认作业，超时 TERM 之后主进程随即退出，组里还有一个忽略 TERM 的成员（假扫描一直 `Some(1)`/`Some(true)`）。超时线程**不再**发 KILL。信号序列恰为 `[TERM（超时线程）, TERM（reap_group）, KILL（reap_group）]`。**这一条在 `4867c69` 上必须失败**
- [ ] 现有 `reap_group_*`、`timeout_cleanup_*` 测试不改断言，照样通过
- [ ] Linux CI 绿；STATUS.md：只改本卡一行

## 不在范围内
- `/proc` 扫描本身（`proc.rs`，P3-09）
- 终端作业的收尾顺序（P3-04）
- 修改 spec §12.2 的文字；如果实现时发现规则本身有缺口，停下来在 PR 里提问，交给集成者
