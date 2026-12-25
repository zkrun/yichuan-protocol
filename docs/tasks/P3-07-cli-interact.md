# P3-07 CLI：ych in、ych wait 条件、pending

- 阶段 / 波次：P3 / 3
- 依赖：P3-03、P3-04、P3-06（端到端测试要真实的提示检测、终端作业和 wait；P3-01 经 P3-03 / P3-04 传递）
- 执行者：`yichuan-implementer`（难度：低到中等）
- 预估：2.5 h

## 目标
`ych in` 回答等待输入的作业；`ych wait` 支持 `--until/--any/--port/--url/--file/--pid`；`job.input` 中断后 `ych pending` 能查清结果而不重发。`ych x/sh` 的 `--pipe/--stdin/--pty`、提示的渲染，以及客户端轮询在 `awaiting_input` 时立即停止（`ych-client` `wait_loop`，有单元测试）已由 W0-04 接好，本卡补端到端测试。

## 必读
- spec §12.9、§19、§7.1（op.get 的 `job`）
- 源码：`crates/ych-cli/src/interact/{mod,input,wait}.rs`（参数结构已定义）、`main.rs` 的 `render_job`、`run_pending`、`crates/ych-client/src/pending.rs`、`ych-client` 的 `call`
- docs/AGENT.md（输出风格：不可信内容放进带随机标记的围栏）

## 可改
- crates/ych-cli/src/interact/input.rs、crates/ych-cli/src/interact/wait.rs
- crates/ych-client/src/pending.rs（`PendingRecord` 加 `job: Option<String>`，`#[serde(default)]`，旧记录照常读；本卡的 ych-client 单元测试写在这个文件的 `#[cfg(test)] mod tests` 里）
- crates/ych-client/src/lib.rs：只在记录 pending 时，对 `job.input` 从请求体取出 `job` 写进记录（README“共享文件”里的唯一例外；其余部分归集成者）
- crates/ych-cli/src/main.rs：只改 `run_pending`（对 `job.input` 记录传 `job`）和 `render_job`（如需调整提示的文字）
- crates/ych-cli/tests/conformance_p3/cli.rs

## 不可改
- crates/ych-proto/**、spec/**、docs/adr/**、服务端所有文件、main.rs 的其他部分（参数结构在 `interact/*.rs` 里，可以改）

## 已定的做法
1. **`ych in HOST JOB [TEXT]`**：条目顺序：TEXT（`{line}`，`--raw` 时 `{text}`）或 `--secret NAME`（`{secret}`），然后每个 `--key`，最后 `--eof`。一个条目都没有 → 本地报错（255）。发 `job.input`；打印一行 `✎ HOST JOB n=<n> delivered|queued` 和当前状态；退出码：投递成功 0，未投递 75，API 错误按现有规则。
2. **`ych wait` 条件**：JOB + `--until RE` → `{job, grep}`；每个 `--any J` → `{job: J}`；`--port` → `{tcp}`；`--url`（`--status` 应用到所有 URL）→ `{http, status?}`；`--file`（`--grep` / `--absent` 应用到所有文件）→ `{file, grep?, exists?}`；`--pid` → `{pid}`；只给 JOB 而没有其他条件时不会进到这里（main 已走 `job.wait`）。每次请求 `wait_ms` 不超过剩余预算和 50 s，在预算内循环。退出码：满足 0（打印是哪一条，作业命中时打印围栏里的那一行），预算用完 75（打印续接命令），全部 `failed` 1。`--json` 输出最后一次结果。
3. **pending**：`call` 在记录 pending 时，`op == "job.input"` 就把请求体里的 `job` 存进记录；`run_pending` 对这种记录调用 `op.get {key, op: "job.input", job}`。旧记录（没有 `job`）按现在的方式处理。

## 要跑的命令（在 Linux 上；共享 target 目录，见 AGENTS.md “Building and testing”）
```sh
cargo test -p ych-cli --test conformance_p3 cli::
cargo test -p ych-client --lib
./check
```
这些都只能在 Linux 上得到完整结果（conformance 测试要起真正的 daemon 和 shim）。PR 的“Linux 上的完整 `./check`”一节贴每个测试二进制的 passed / failed / ignored 汇总。

## 完成标准
- [ ] conformance_p3 `mod cli` 的 5 个测试去掉 `#[ignore]` 并通过
- [ ] ych-client 单元测试（在 `pending.rs` 里）：旧格式的 pending 记录（无 `job`）能读；`job.input` 记录带 `job`
- [ ] Linux 上 `./check` 通过（结果贴进 PR）；STATUS.md：只改本卡那一行

## 不在范围内
- `ych screen`（P3-05）、AGENT.md（P3-08）
