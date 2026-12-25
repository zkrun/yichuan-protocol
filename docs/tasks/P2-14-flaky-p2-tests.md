# P2-14 四个偶发失败的 P2 conformance 测试

- 阶段 / 波次：P2 / 3
- 依赖：无（只改测试）
- 建议执行者：任意
- 预估：2–3 h

## 目标
下面四个测试在 Linux 上跑完整 `./check` 时偶尔失败，单独运行总是通过。把它们的时序依赖改成确定性的同步，让结果不再受机器负载影响。

- `conformance_p2` `transfer::put_resumes_without_partial_target`
- `conformance_p2` `pending::pending_resolves_killed_exec`
- `conformance_p2` `pending::pending_routes_by_recorded_host_and_legacy_falls_back`
- `conformance_p2` `pending::op_get_by_key`（2026-12-17 合并 #35 时在完整 `./check` 中失败，单独跑整份 `conformance_p2` 5 轮都通过）

## 已知情况（集成者 2026-12-16）
- 出现条件：2026-12-16 在 4 核 Linux 机器上跑完整 `./check`，同时还有别的 cargo 构建在跑。三个都失败过，单独重跑都通过。失败输出没有留下来。
- 之后尝试复现，**都没有失败**：只跑这三个测试 6 轮（另开 5 个 CPU 满载进程）；整份 `conformance_p2` 12 轮；整份 `conformance_p2` 加 5 个 CPU 满载进程 6 轮。
- **2026-12-17 拿到了失败输出**，两个 pending 测试是同一个原因：
  - `op_get_by_key`：`conformance_p2.rs` 在 marker 出现（远端命令已开始）后立即断言 `op.get` 的 `state == "done"`，实际得到 `{"state":"pending",…}`；
  - `pending_resolves_killed_exec`：`ych pending` 输出 `exec pending - ask again; do not resend`，没有 job id；
  - 根因：服务器先发布 exec 索引，再启动 shim，shim 启动后才发布任务元数据（`jobs/exec.rs`）。远端命令可能在元数据发布之前就开始运行，这段时间里 `op.get` 按 spec §7.1 返回 `pending`（`opget.rs`：“acceptance is still incomplete, so ask again”）。这是产品的正确行为。测试里“marker 出现就意味着已经 `done`”的假设是错的。改法：用 `wait_for` 等 `op.get` 或 `ych pending` 给出 `done` 或 job id（带上限），不要以 marker 为准。只对明确的 `state == "pending"` 重试；CLI 启动、传输或 JSON 解析出错时直接返回错误，不要用 `.ok()?` 吞掉后一直等到超时（#29 第 2 轮审查意见）。#29 里原先对 `op_get_by_key` 的修复（`654dcf7`）已经撤回，统一由本卡处理。
- 其余情况本卡**不要求先拿到失败输出**。按下面列出的时序耦合逐个改成确定性同步；如果改的过程中复现出了失败，把输出贴进 PR。

## 可改
- `crates/ych-cli/tests/conformance_p2.rs` 里 `mod transfer` 和 `mod pending` 的这四个测试，以及它们用到的测试内辅助（`ThrottleProxy`、`write_proxy_config`、`wait_for`、`spawn_cli` 等）
- `STATUS.md`（认领行；完成后删掉 “P2-11b merge” 一节里的 flaky 说明）

## 不可改
- 任何非测试代码（`crates/*/src/**`）。如果查到是产品代码的 bug（例如 `ych pending` 或 `put` 的预算处理），**停下来报告**，不在本卡修
- `spec/**`、`crates/ych-proto/**`、ADR
- 测试断言的含义：可以调整怎么等、怎么制造中断，但被测的性质不能变（目标路径从不出现半截内容、续传只发送剩余部分、命令只执行一次、待决记录按主机路由）

## 要做的事
1. **`put_resumes_without_partial_target`**：现在用 6 MiB/s 限速配 2 s 预算，靠墙钟时间制造“部分完成”。机器一忙，CLI 启动、TLS 握手和对 40 MiB 算哈希就会吃掉大半预算，`have_chunks` 可能是 0，也可能根本没超时。改法：
   - 首轮用一个**按字节数卡住**的代理 A：在客户端→服务器方向放行 K = **12 MiB** 后停止转发。不再按速率限速；
   - **K 为什么是 12 MiB**（写进测试注释）：chunk 是 1 MiB（`PUT_CHUNK`），CLI 最多 8 个 chunk 同时在传（`MAX_INFLIGHT`），chunk 正文是二进制（`application/octet-stream`）。通过闸门的字节 = 完整 chunk + 正在传、还没传完的 chunk（合计少于 8 MiB）+ 协议开销（TLS 握手、`put.begin`、HTTP 头、TLS 分帧，这条路径上远小于 1 MiB）。所以至少有 3 个完整 chunk 通过闸门，最多 12 个，一定落在 0 和 40 之间，与机器负载无关。不要为了“快一点”把 K 调小到 8 MiB 左右：8 个并发 chunk 加开销就可能把 8 MiB 用完，却一个都没传完；
   - 预算设成 **15 s**，保证 12 MiB 在负载下也能先到达闸门。卡住之后预算必然到期，CLI 以 75 退出。加一条断言：首轮结束时闸门确实卡住过（例如 `proxy.stalled()`），失败信息要说明“预算在到达闸门之前就用完了”；
   - 首轮结束后读服务器的 `have`：用 `wait_for` 等它非空（带上限，因为服务器记录收到的 chunk 和 CLI 退出之间没有先后保证），再断言 `0 < have_chunks ≤ 12`；
   - **每轮一个代理**：首轮 CLI 退出后 drop 代理 A（见下），第二轮另起一个不卡的新代理 B，用 `write_proxy_config` 写一份指向 B 端口的配置，`drop_once_after` 设在 B 上。续传字节数读 B 的 `bytes_c2s`。B 是新对象，计数从 0 开始，首轮的任何连接都碰不到它，所以不需要清零，也不存在“首轮残留数据混入第二轮”的问题；
   - 第二次运行、断点注入（`drop_once_after`）和续传字节数的断言不变。
   - **字节闸门的接口**（P2-15 的 `get_resumes_part_file` 也要用，所以由本卡一次做全）：
     - 给 `ThrottleProxy` 新增一个构造函数，例如 `ThrottleProxy::gated(backend_port, dir, k)`，其中 `dir` 是“客户端→服务器”或“服务器→客户端”。**两个方向都要实现**：上传方向给本卡的 `put_resumes…` 用，下载方向给 P2-15 用；
     - K 是这个方向上所有连接合计放行的字节数。正好转发到第 K 个字节为止，然后这个方向停止转发（不关连接）；另一个方向始终不受限。闸门一旦卡住就不再打开，**没有 `release()`**；
     - `stalled()`：闸门是否已经到达 K；
     - **drop 代理时**：关闭监听端口（还在排队、没被 accept 的连接随之被内核拒绝），对它的每条连接两个方向都 `shutdown`，丢弃没转发的数据，并且等它的所有线程退出后才返回。drop 之后，这个代理的任何连接都不会再向后端转发一个字节。现有 `ThrottleProxy` 的 `Drop` 只设停止标志，要按这条补全；
     - 计数器 `bytes_c2s` / `bytes_s2c` 只统计实际转发出去的字节；
     - 原来的 `start(backend_port, bytes_per_sec)` 签名和行为保留（`bytes_per_sec = 0` 表示不限速，可以直接用作第二轮的代理 B），保证目前 ignored 的 `get_resumes_part_file` 照样能编译；
     - 闸门自测：下载方向本卡没有测试用到，所以在 `mod transfer` 里加一个小测试，用普通 TCP 对端（不需要 daemon）覆盖两个方向。在代理 A 上开两条连接：一条传到闸门卡住，另一条先确认已经接通到对端（对端 accept 到了它），然后保持空闲。断言：对端收到的正好是 K 字节，`stalled()` 为真；drop A 之后，空闲那条连接沿**不受闸门限制的方向**发一个探针，对端收不到；新建代理 B，单独核对 B 的计数从 0 开始、只统计经过 B 的连接，并且能完整传输。
2. **pending 测试**（`op_get_by_key` 按上面“已知情况”的根因改：等 `op.get` 给出 `done`，不以 marker 为准；下面两个原有的 pending 测试同理）：远端脚本里的 `sleep 1` 让“CLI 被杀”“`ych pending` 查询”“任务结束”三件事的先后取决于负载。改法：
   - 远端命令改成等测试放行，不再按时间结束：例如先 `echo start`，再循环等一个由测试创建的文件出现，然后 `echo end`。测试在需要的时间点创建这个文件；
   - 想清楚 `ych pending` 应在任务结束前还是结束后运行，测试里显式保证这个顺序，并在注释里写明依据的 spec 条款（§7.1 / §5.10 的 op 状态）；
   - `wait_for` 的 15 s 上限保留，但超时信息要打印当时的状态（待决目录列表、marker 内容），方便以后定位。
3. 每个测试改完后，在 Linux 上用下面任一方式至少跑 20 轮，全部通过：
   - `for i in $(seq 20); do cargo test -q -p ych-cli --test conformance_p2 -- <测试名> || break; done`，同时另开 4–5 个 `sh -c 'while :; do :; done'` 占满 CPU（跑完记得结束这些进程）；
   - 或者在另一个终端跑 `cargo build --workspace --release` 的同时，跑整份 `conformance_p2`。

## 完成标准
- [ ] 四个测试不再依赖墙钟时间来决定被测事件的先后（`wait_for` 这类“等条件、带上限”的写法可以保留）
- [ ] PR 里写明压力循环的方式、轮数和结果；没在 Linux 上跑过就写没跑
- [ ] Linux 上 `./check` 通过
- [ ] STATUS.md：本任务标 ✅，删掉 flaky 说明
- [ ] 每个提交以 `Model: <id>` 结尾

## 不在范围内
- 其他测试的偶发失败（例如 P1a 计时测试在多个构建并行时）不在本卡；发现了就记进 STATUS
- 产品代码里的预算或超时处理

## 第 2 轮审查后的集成者决定（2026-12-17，PR #36）
1. **熔断不成立。** 第 2 轮以“`conformance_p2.rs` 超过 1500 行”熔断，但这个文件在本卡开始前就有 5,672 行，本卡也只许改它。README 的规则已改为“本 PR 让文件跨过 1500 行”才算；已经超过的测试文件以后由集成者另开拆分卡。下一轮照常派修复。
2. **中 1（`op_get_by_key` 查询早于 exec 索引）：按审查建议改。** 先有界等待 marker 出现（marker 由远端命令写出，出现就说明 exec 已发布），再用 `wait_op_get_done` 等 `done`。只重试显式的 `pending`，`not_found` 仍立即报错。
3. **中 2（共享配额被归还后数据丢失）：删掉 `release()`，回到本卡原来的定义。** 配额一经预留就不退：
   - 预留累计到 K 即 `stalled()`；
   - 预留后写失败的那部分字节作废，计数器照旧只统计实际写出的字节，所以出现写失败时实际转发可能少于 K；
   - 闸门卡住后，受限方向不再转发任何东西：已读但没拿到配额的字节直接丢弃，对端发来 FIN 也**不转发**（不对后端做写侧 `shutdown`），转发线程只等 `stop`。闸门不会再打开，所以丢掉的字节不会造成“之后续传有缺口”；
   - `put_resumes_without_partial_target` 判断首轮卡住只看 `stalled()`，不再等 `bytes_c2s == K`（自测里的健康连接仍断言正好 K）；
   - 删掉 `release()` 之后不需要新增并发争用测试。
4. **低 1、低 2：可选。** 低 1 如果容易做，就给每次 `op.get` 调用传剩余的等待预算。

## 第 3 轮审查后的集成者决定（2026-12-17，PR #36）
第 3 轮的中 1（受限方向在闸门卡住后仍可能转发 FIN）与第 2 轮中 2 同根，触发熔断。同步方案定为下面这样，第 4 轮只做这一项加低 2，其他不动：

- `Gate` 的剩余配额改成 `Mutex<u64>`（不用 `AtomicU64` 加 CAS）。`take(want)` 在锁内扣减，扣到 0 时也在锁内置 `stalled`。
- 加一个方法，例如 `fn forward_fin(&self, dst: &TcpStream) -> bool`：在**同一把锁内**检查剩余配额，大于 0 才调用 `dst.shutdown(Write)` 并返回 `true`；等于 0 就不调用，返回 `false`。
- `copy_paced` 里受限方向读到 EOF（`Ok(0)`）后只走 `forward_fin`，返回 `false` 就进入现有的“等 `stop`”循环。函数末尾那处 `shutdown(Write)` 只留给不受限的方向。
- 这样“最后一笔预留”和“转发 FIN”被同一把锁排成先后：FIN 先拿到锁，就是在卡住之前转发的，合法；预留先拿到锁，FIN 就不再转发。不需要再用 `budget_empty()` 做第二次检查。
- 不需要为这个竞态加测试（时序无法在测试里稳定复现），现有闸门自测保持全绿即可。
- **低 2（PR 描述与代码不符）：必须改。** 改成先等 marker、再 `wait_op_get_done`；K 是**预留**上限，写失败时实际转发可能少于 K；上传续传补上 spec §16.1、§16.3。
- **低 1：可选。** 不做的话在 PR 里写一句原因。

本卡已到第 4 轮。第 4 轮仍未通过时，按“累计 4 轮”熔断，交回集成者。
