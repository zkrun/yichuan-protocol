# P2-25 测试：`put_resumes_without_partial_target` 的续传字节上界

- 阶段 / 波次：P2 收尾（PR #72 的 Windows CI run 50802187670 失败，文件未改）
- 依赖：无
- 执行者：`yichuan-implementer`（难度：低）
- 预估：1 h

## 目标
`conformance_p2::transfer::put_resumes_without_partial_target` 断言第二轮经代理发出的字节数 `sent_second < 40 MiB`，这个断言取决于机器负载，在 Windows CI 上失败过（transfer.rs:693）。原因：第一轮 12 MiB 闸门只保证服务端至少有 3 块；第二轮要发 `40 − have` 块，另外 4 MiB 处注入的断线会让最多 `MAX_INFLIGHT` = 8 块（8 MiB）重发，再加协议开销。`have` 小的时候总数就会超过 40 MiB，而客户端的行为其实是对的。本卡把测试改成任何负载下都成立，同时仍能证明“确实是续传，而不是全部重发”。

## 必读
- `crates/ych-cli/tests/conformance_p2/transfer.rs`：`put_resumes_without_partial_target`、`ThrottleProxy`
- `crates/ych-client/src/transfer.rs`：`PUT_CHUNK`、`MAX_INFLIGHT`
- spec §16.1、§16.3

## 可改
- crates/ych-cli/tests/conformance_p2/transfer.rs（只改这一个测试和它的注释）
- STATUS.md 本卡一行

## 不可改
- 产品代码；其他测试；`ThrottleProxy` 的行为（可以加只读的计数接口）

## 已定的做法
1. 第一轮闸门 K 从 12 MiB 改成 **30 MiB**：通过闸门的字节 = 完整的块 + 在途的块（合计不到 8 MiB）+ 开销（不到 1 MiB），所以完整的块至少 21 块、最多 30 块。照这个算式重写注释。
2. 读 `have` 时不只等它非空：等它**连续 1 s 不变**（服务端记账和 CLI 退出之间没有先后保证），再取 `have_chunks`。断言改为 `21 <= have_chunks <= 30`。
3. 第二轮（4 MiB 处断线一次）：断言 `sent_second <= (40 − have_chunks) × PUT_CHUNK + MAX_INFLIGHT × PUT_CHUNK + 1 MiB`，即剩下的块、加上断线时最多重发的一个在途窗口、再加开销。因为 `have_chunks >= 21`，这个上界最多是 19 + 8 + 1 = 28 MiB，小于 40 MiB，所以它同时证明了是续传而不是全部重发。失败信息里写出 `have_chunks`、`sent_second` 和上界。
4. 第一轮的 15 s 预算照旧；如果 30 MiB 在 Windows CI 上压线，可以把第一轮的预算放宽到 25 s，并在注释里写明原因。

## 要跑的命令
```sh
cargo test -p ych-cli --test conformance_p2 transfer::put_resumes_without_partial_target
./check
```

## 完成标准
- [ ] 本测试在 Linux 和 Windows CI 上都通过；连续推 3 次空提交（或手动重跑 3 次）Windows job 都绿，在 PR 里列出 run 号
- [ ] 其他测试不变；STATUS.md 只改本卡一行

## 备注
- PR #70 第 2 轮时 Windows 首轮另有一次 `transfer::get_resumes_part_file` 的 TLS `close_notify` 错误，重跑通过（run 50783899035 第 1 次尝试）。不在本卡范围；再出现就把日志附到 STATUS，另开卡。
