# P3-14 机器侧 wait 收尾：不建会话目录、末项按时完成不误判超时、取消测试

- 阶段 / 波次：P3 / 3（PR #69 第 2 轮终审未闭合的 M8、M9、T7 与“转后续”）
- 依赖：P3-06（#69）
- 执行者：`yichuan-implementer`（难度：中）
- 预估：2 h

## 目标
P3-06 合并时留下三处收尾问题（终审评论 7913622467）：每个 `wait` 请求都新建一个 `SessionStore`，纯 tcp/http/job/pid 和绝对路径请求也会 `create_dir_all`，相对路径读取又绕开 daemon 的会话锁；末项本地探测在截止前完成、但 handler 在截止后才收到消息时，会被判成 `timeout`；取消测试不够强。本卡逐条改掉，行为与 spec §19 一致，不改契约。

## 必读
- spec §19（“no writes”、单项上限、`wait_ms` 与截止判定）、§15.1（相对路径按会话 cwd 解析，会话不存在用 home）
- docs/tasks/P3-06-machine-wait.md 与 PR #69 的集成者裁决（评论 7911288036）M8、M9、T7、T8，终审（评论 7913622467）
- 源码：`crates/ych-server/src/wait/mod.rs`（`resolve_file_paths`、轮次循环、`deliver_probe_result`、`judge_result`）、`wait/probe.rs`、`fs/mod.rs`（`resolve`、`normalize`）、`session.rs`（`SessionStore::new`、`get`）、`lib.rs`（`State`）

## 可改
- crates/ych-server/src/wait/mod.rs、crates/ych-server/src/wait/probe.rs
- crates/ych-server/src/lib.rs：**只**把 `State::sessions` 改成 `Arc<SessionStore>`，构造处改成 `Arc::new(SessionStore::new(&cfg.state_dir)?)`（集成者文件的例外，别处不动；其他代码靠自动解引用照常编译，个别编译不过的调用点只加 `&*` 或 `.as_ref()`，不改逻辑）
- crates/ych-cli/tests/conformance_p3/wait.rs
- STATUS.md 本卡一行

## 不可改
- crates/ych-proto/**、spec/**、docs/adr/**、`session.rs`、`fs/**`（`fs::resolve` 和 `normalize` 只调用，不改）
- TCP 1 s / HTTP 2 s 单项上限、轮次间隔、`MAX_WAIT_CONDS`
- 不新增依赖

## 已定的做法
1. **路径解析不碰会话存储以外的东西（M8）**：`wait/` 里不再出现 `SessionStore::new`，也不构造影子 `State`。
   - 没有 `file` 条件，或所有 `file` 路径都是绝对路径：不起 `spawn_blocking`，不读会话；绝对路径直接在 async 线程上做 `fs::resolve` 的同一检查（空串 / 含 NUL → 400，与 `fs::resolve` 同一错误）后 `fs::normalize`。可以直接调用 `fs::resolve(call.state, …)`：绝对路径分支不读会话。
   - 至少一个相对路径：起**一次** `spawn_blocking`，把 `call.state.sessions` 的 `Arc` 克隆进去，调用一次 `sessions.get(session 或 "main")`（走 daemon 自己的锁），`NotFound` → home，其他错误原样作为预检查错误返回（与 `fs::resolve` 相同）；然后用这个 cwd 对每个相对路径 `normalize(cwd.join(p))`。仍属于预检查，不计入 `wait_ms`，错误语义不变。
   - 整个 `wait` 请求不创建、不写任何文件或目录（spec §19 “no writes”）。
2. **末项按时完成不误判（M9）**：本地探测（`spawn_blocking` 那条路径）和网络探测都通过一个帮手上报结果，例如 `fn report(gate: &Mutex<()>, tx, idx, generation, result)`：**持锁**取 `completed = Instant::now()` 并 `send`，然后放锁。handler 每次要把计时项判为 `timeout` 时：**持同一把锁** → 读 `now` → `try_recv` 把通道里已有的消息全部交给 `deliver_probe_result` → 对仍在 `pending` 里、`deadline <= now` 的计时项判 `timeout` → 放锁（持锁期间不 `await`）。这样任何探测要么在 handler 取锁前完成并已在通道里（按 `completed` 判定），要么在 handler 放锁后才取完成时刻（`completed > now >= deadline`，判 `timeout` 正确）。把“取锁、读时刻、排空、过期”写成一个可单测的函数（参数里时刻可注入）。最后一轮（总截止到达）也走同一个函数；轮次结束、汇总之前不需要再排空。
3. **取消测试（T7）**：`client_disconnect_closes_probe_connection` 在看到 accept 后**再等 300 ms** 才 `kill` CLI 进程，断言 `kill()` 返回 `Ok`、`wait()` 返回 `Ok`；记录服务端把结果分成三种：读到 `Ok(0)` → `eof`，其他非超时读错误 → `error(<kind>)`，到时未见 → 无记录；测试断言 accept 后 2.5 s 内恰好记录到 `eof`（不是 `error`）。其他用到这个记录服务端的测试照旧只看自己的断言，不要因为新分类而放宽。
4. **测试收尾（转后续，低）**：`open_regular_rejects_fifo_without_holding_a_reader` 把打开调用放进一个线程，主线程用 `recv_timeout(100 ms)` 等结果，超时直接断言失败（不卡住测试进程；超时时往 FIFO 写端打开一次让线程退出）；`hanging_dns_is_not_restarted_between_rounds` 把放行阻塞解析器的信号放进 drop guard，断言失败时也会放行。

## 要跑的命令（在 Linux 上；共享 target 目录，见 AGENTS.md “Building and testing”）
```sh
cargo test -p ych-server --lib wait
cargo test -p ych-server --lib fs::read
cargo test -p ych-cli --test conformance_p3 wait::
./check
```
Linux 结果看 CI 评论 `<!-- ych-check -->`，Windows 看 `<!-- ych-check-windows -->`；合并要同一 head 两边都绿。

## 完成标准
- [ ] conformance `wait_writes_nothing`：daemon 启动后删掉 `<state_dir>/sessions` 目录（测试里先确认它是空目录或只含 `sessions.json`），依次发 tcp、job、pid、绝对路径 file、相对路径 file 五个 `wait` 请求 → 都是 200（相对路径按 home 解析，用 home 下事先建好的文件命中），之后 `<state_dir>/sessions` 仍不存在
- [ ] `git grep -n 'SessionStore::new' crates/ych-server/src` 只剩 `lib.rs` 和 `session.rs` 自己的测试
- [ ] 单测 `relative_paths_use_the_shared_session_store`：同一个 `SessionStore` 里设好会话 cwd，相对路径解析成 `cwd/…`；会话不存在 → home；没有相对路径时解析函数不调用 `sessions.get`（用计数或注入闭包证明）
- [ ] 单测 `result_sent_before_expiry_is_judged_by_completion`：一项本地探测的消息（`completed < deadline`）在本轮开头的 `try_recv` 之后、过期函数之前才送进通道，以 `now >= deadline` 调过期函数 → 该项按消息判定（met），不是 `timeout`；另一例消息的 `completed > deadline` → `timeout`
- [ ] 单测 `report_takes_completion_time_under_the_gate`：测试先持锁，启动调用 `report` 的线程，50 ms 后读 `now` 再放锁 → 收到的 `completed >= now`
- [ ] T7 按第 3 条加强后通过；第 4 条两个测试按要求改写后通过
- [ ] 原有 13 个 `wait::` conformance 测试与 P3-06 的单测全部保留，断言不放宽
- [ ] Linux 与 Windows CI 在同一 head 上绿；STATUS.md 只改本卡一行

## 不在范围内
- spec §19 的条件种类与上限；`fs.read` 的行为；CLI `ych wait`（P3-07）

## PR #76 待集成者决策（集成者 2026-12-21，覆盖上文冲突处；不算审查轮）
- **`fs/read.rs` 那个测试**：卡片自相矛盾（第 4 条要改 `open_regular_rejects_fifo_without_holding_a_reader`，“不可改”却列了 `fs/**`），是集成者写错了。**允许改** `crates/ych-server/src/fs/read.rs` 里这一个 `#[cfg(test)]` 测试函数（按第 4 条：打开放进线程，主线程 `recv_timeout(100 ms)`，超时就以写端打开 FIFO 一次让线程退出，再断言失败），同一文件的其他代码一行不动。
- **`SessionStore::new` 的检查**：完成标准的本意是**生产代码**里不构造 `SessionStore`。测试模块里需要真实的 store 当夹具时，直接写 `crate::session::SessionStore::new(...)`，不要用 `type SharedStore = …` 这类别名绕开 `git grep`。去掉别名；完成标准相应改为：`git grep -n 'SessionStore::new' crates/ych-server/src` 中，除 `lib.rs`、`session.rs` 的测试外，只允许出现在 `#[cfg(test)]` 模块里。
- 卡上“原有 13 个 `wait::` conformance 测试”按当前 main 的实际数目（20 个）算，全部保留。
