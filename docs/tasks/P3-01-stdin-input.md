# P3-01 stdin 与 job.input（管道作业）

- 阶段 / 波次：P3 / 3
- 依赖：W0-04、P2-22（两张卡都改 `shim.rs`，P2-22 先合并）
- 执行者：`yichuan-implementer`（难度：中等以上（进程、并发、幂等））
- 预估：4 h

## 目标
`exec {stdin: {text}}` 把文本作为作业的标准输入；`exec {stdin: "pipe"}` 保持一根管道，之后用 `job.input` 往里送数据、送登记秘密、关闭输入。重放同一个请求绝不会把输入打两次。

## 必读
- spec §7（键的作用域）、§7.1（op.get 的 `job`）、§12.9、§12 JobResult 的 `input`、§17.1（job.input 事件）
- docs/adr/0016-interactive-jobs.md、0005、0008
- 源码：`crates/ych-server/src/journal/input.rs`（W0-04 已实现并测试：`head_seq`、`input_accepted(&InputEvent) -> Result<seq, AppendError>`、`find_input_event(after_seq, job, n) -> InputAudit`（`Durable` / `Unpublished` / `Absent` / `Damaged`，第 3 轮审查后）；`AppendError::{NotWritten, Unknown}`）、`crates/ych-platform/src/lib.rs`（`ShimStdin`、`InputRecord`（含 `after_seq`）、`InputCommit`、`InputAck`、`InputRef`、文件名常量）、`crates/ych-platform/src/input.rs`（`Sink`、`run` 的签名）、`shim.rs`、`crates/ych-server/src/jobs/input.rs`（桩）、`jobs/exec.rs`（已调用 `stdin_kind` / `prepare_stdin`）、`opget.rs`、`journal.rs` 的 `exec_accepted`

## 可改
- crates/ych-server/src/jobs/input.rs
- crates/ych-server/src/opget.rs（只加 `job` 分支）
- crates/ych-platform/src/input.rs、crates/ych-platform/src/shim.rs
- crates/ych-cli/tests/conformance_p3/input.rs

## 不可改
- crates/ych-proto/**、spec/**、docs/adr/**、routes.rs、lib.rs、journal.rs 与 journal/**（需要的 journal 接口已在 W0-04 写好；缺什么在 PR 里写“待集成者决策”）、jobs/exec.rs、jobs/store.rs、p2_harness.rs
- 不新增依赖

## 接口（W0-04 已定）
- `input::stdin_kind(&ExecArgs) -> ApiResult<ShimStdin>`：在作业目录创建之前调用，不能有副作用。`{text}` → `File`，`"pipe"` → `Pipe`（只在 Linux；其他平台 `501`，`detail.feature: "stdin_pipe"`）。
- `input::prepare_stdin(dir, args, kind)`：`File` 时写 `<dir>/stdin`（0600，fsync）。
- `input::feature()` → Linux 上 `Some("stdin_pipe")`（进 `hello.features`）。
- `JobStore::input_state(dir, state, deadline) -> Option<JobInput>`：`spec.json` 里 `stdin == Pipe` 时 `mode: pipe`，`pty` 存在时 `mode: pty`（P3-04 之前不会出现这种作业，但分支现在就写好）；`open` = 作业未结束且 `input.ack.closed` 为空；`queued` = `input.commit.n − input.ack.n`（只算已提交的）。只读 `input.commit`、`input.ack`、`spec.json`、`pid.json` 这类小状态文件，不扫 journal、不读日志；过了 `deadline` 直接返回 `None`（PR #48 裁决 4-4）。
- `input::recover_all(jobs, journal)`：daemon 启动时、监听开始前调用一次（lib.rs 已接好），对每个未结束且有 `input.jsonl` 的作业做第 3 步开头的恢复（journal 自己的启动恢复在它之前已经跑完）。
- `ych_platform::input::run(dir, state_dir, sink, stop)` 和 `Sink`：照签名的文档实现。P3-04 会加一个终端 sink，**不要改 `Sink` 的方法**。

## 实现要点
1. **shim**：`File` → 子进程 stdin 打开 `<dir>/stdin`；`Pipe` → `Stdio::piped()`，shim 持有写端，`pid.json` 写 `input: Some(InputRef::Pipe { ino })`（写端 fstat 的 `st_ino`，与 `/proc/<child>/fd/0` 的 `pipe:[ino]` 相同；P3-03 的探测要用）。另起一个线程跑 `input::run`，sink 把字节写进管道，`end_of_line` 写 `\n`，`close` 关掉写端，`key` 返回错误（daemon 不会发）。作业结束时让 `stop()` 返回 true。
2. **投递**：每 ≤ 50 ms 看一次 `input.commit` 和 `input.jsonl`；只处理 `n ≤ input.commit.n` 的记录（行完整但未提交的**绝不**投递）；按 `n` 顺序，一条记录写完才写下一条，写完后原子写 `input.ack {n, t, closed?}`。EPIPE → `closed: "broken"` 并关管道；秘密读不出（`sudo::read_secret`，在 `sudo::private_dir` 的共享锁下）→ `closed: "secret"` 并关管道；`eof` 写完 → `closed: "eof"`。之后不再投递。
3. **job.input 处理顺序**（spec §12.9，一步都不能换）：`dir()`（404）→ 在 `spawn_blocking` 里对 `input.lock` 加排他锁 →
   - **恢复**（spec §12.9 第 1 步）：`input.jsonl` 里 `n > input.commit.n` 的每条记录按 `n` 顺序，看 `journal.find_input_event(rec.after_seq, job, n)`：
     - `Durable`（事件在已发布的 head 之内，已 fsync）→ 提交；
     - `Absent`（没有这条事件，journal 校验通过）→ `input_accepted(&InputEvent { recovered: true, .. })`，`Ok` 再提交；
     - `Unpublished`（事件在文件里但在 head 之后：它的 fsync 或 head 更新失败过，不算证据）、`Damaged`（journal 校验不过）、或 `input_accepted` 失败（两种都算）→ **停在这条，它和后面的记录都留着暂存**，不追加任何东西。`Unpublished` 要等 daemon 重启时 journal 自己的恢复把那一行 fsync 并发布 head，之后它就是 `Durable`。
     提交 = 原子写 `input.commit {n}`。**只有这里列的两种情况可以提交**，不要自己读 journal 判断。日志最后一行不完整（崩在写入中途）就先截掉并 fsync，它不算接受过（它的 journal 事件不可能已经写过）；
     - **只推进连续前缀**：`input.commit.n` 只能推进到“所有 `n ≤ 它` 的记录都已 `Durable` 或刚 `Ok`”的最大 n，任何时候不得跨过未确认的记录；水位推进只由这条规则驱动。
     - **停住时新键不得越过**：恢复做完后如果仍有 `n > input.commit.n` 的暂存记录（停住了），新请求不得暂存、不得写 journal、不得提交，直接返回 `409 conflict`，`detail {reason: "audit_pending", n: <第一条停住的 n>}`；不要依赖“追加会失败”（追加只校验尾行，恢复校验全链，两者不等价）。同键重放按原有规则（已提交才 `done`，仍暂存就 `pending`/`audit_pending`）。
   - 扫描日志找同一身份同一键：同 body 哈希就重放，不同就 422；
   - 校验（条数 1–64、`InputItem::kind()`、`eof` 只能在最后、终端作业才允许 `key`、管道作业才允许 `eof`、秘密存在、`no_input`、`job_final` 带 `detail.state`、`input_closed`：投递已停止，**或**已接受的记录里有 `eof`——不论是否已投递）；
   - **暂存**：记下文件长度 L；追加一行（`after_seq = journal.head_seq()`，一次 `write_all` + fsync，文件 0600）；
   - **journal**：`input_accepted(&InputEvent { recovered: false, .. })`：
     - `Err(NotWritten)` → 把 `input.jsonl` 截回 L 并 fsync，返回 `500 internal`；截断失败就按下一条处理；
     - `Err(Unknown)` → **不截断**，记录留着暂存，返回 `409 conflict`，`detail {reason: "audit_pending", n}`（客户端会保留 pending 记录）；
     - `Ok` → 提交。
   - 重放时如果记录仍未提交（恢复又失败了），同样返回 `409 audit_pending`；
   - **提交**：原子写 `input.commit {n}`；
   - 放锁 → 不持锁地轮询 `input.ack` 最多 `INPUT_DELIVERY_WAIT_MS`。
   - 身份用和 exec 键绑定相同的身份字符串（`key:<指纹>` / `bearer:<名字>`），记在 `InputRecord.by`；客户端名记在 `InputRecord.client`（恢复时写 journal 的 `by`/`auth` 用这两个）。
   - 重放的结果：原来的 `n`，当前的 `state`、`delivered`、`input`。作业结束后照样重放。
   - **故障注入**（只在 `cfg(debug_assertions)` 下编译）：环境变量 `YCH_TEST_CRASH=input.staged` 在暂存 fsync 之后、journal 之前 `std::process::abort()`；`=input.journaled` 在 journal 之后、提交之前 abort。测试用 `Opts.daemon_env` 启动，崩溃后 `h.set_daemon_env(vec![])` 再 `h.restart_daemon()`（同一个状态目录）。
4. **op.get**：`job` 存在时，`op` 必须为空或 `job.input`（否则 400）；持 `input.lock`、先做第 3 步开头的恢复（第 1 步），再只在该作业的输入日志里查键 → 已提交：`done` + 重放结果（`untrusted` 为空表）；仍暂存：`pending`（无 `result`）；查不到 404。此时不查 exec 索引和 `journal/keys/`，所以同一个键也用于 exec 时不报 `ambiguous_key`。没有 `job` 时行为不变（不查输入日志）。
5. **journal**：只调用 W0-04 的 `input_accepted(&InputEvent)`：`client`/`auth` 来自 `InputRecord.client`/`by`，`items` 是 `InputKind::name()` 列表，`bytes` 是 text 与 line 的字节数之和。**不写文本，不写秘密值。** 重放和被拒绝的请求不写。每个已接受的调用恰好一条：唯一的去重依据是 `find_input_event`；只有 `Durable` 或刚刚 `Ok` 的追加才算审计已落盘。

## 要跑的命令（在 Linux 上；共享 target 目录，见 AGENTS.md “Building and testing”）
```sh
cargo test -p ych-cli --test conformance_p3 input::
cargo test -p ych-server --lib jobs::input
cargo test -p ych-cli --test conformance_p2 pending
./check
```
这些都只能在 Linux 上得到完整结果（conformance 测试要起真正的 daemon 和 shim）。PR 的“Linux 上的完整 `./check`”一节贴每个测试二进制的 passed / failed / ignored 汇总。

## 完成标准
- [ ] conformance_p3 `mod input` 的 22 个测试全部去掉 `#[ignore]` 并通过（每个测试的文档注释就是它要断言的 spec 条文）
- [ ] `jobs/input.rs` 单元测试：`input_state` 在 64 GiB 稀疏日志、10 万行 `input.jsonl` 的状态目录上仍在 50 ms 内返回；`deadline` 已过时直接返回 `None`（不读文件）
- [ ] Linux 上 `./check` 通过（结果贴进 PR）；PR 里列出所有 `#[cfg(target_os = "linux")]` / `#[cfg(unix)]` 下改动的代码
- [ ] STATUS.md：只改本卡那一行（✅、实现者）；验收表和“当前阶段”由集成者在合并时改
- [ ] PR 描述按模板填写，逐个测试写明对应 spec 哪一句

## 不在范围内
- `awaiting_input`（P3-03）、终端作业和 `key`（P3-04）、CLI `ych in` 与 pending 记录带 `job`（P3-07）

## 备注
- 测试里需要固定 `Idempotency-Key` 时，走 bearer 监听的 `http_plain`（参照 conformance_p2 `pending`）。
- 秘密测试：在 `<state>/secrets/<name>` 直接写 0600 文件（参照 conformance_p2 `journal` 里的 `secrets/sample`）；作业只打印读到内容的 SHA-256，测试比较哈希。
- 遇到只能靠猜测才能满足的要求，停下来在 PR 里写“待集成者决策”（README “熔断与升级”）。
