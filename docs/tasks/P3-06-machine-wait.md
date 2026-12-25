# P3-06 机器侧 wait

- 阶段 / 波次：P3 / 3
- 依赖：W0-04
- 执行者：`yichuan-implementer`（难度：中等）
- 预估：3 h

## 目标
新 op `wait {any: [条件], wait_ms?, session?}`：在主机上等端口可连、URL 返回指定状态、文件出现/消失/包含某行、作业结束或输出匹配、进程退出，任一满足就返回。

## 必读
- spec §19（整节）、§11、§12.8、§14.6、§15.1–§15.3、§6.5（角色）
- 源码：`crates/ych-server/src/wait.rs`（桩）、`JobStore::status`（W0-04：作业是否存在、不做提示检测的状态、日志末端游标；只读小文件）、`ych_proto::interact`（`WaitArgs`、`WaitCond::kind()`、`CondResult`、`CondNote`、`WAIT_*` 常量）、`fs/mod.rs` 的 `resolve`、`fs/read.rs`、`JobStore::lines`、`ych_text::lines::Pattern`

## 可改
- crates/ych-server/src/wait.rs（可以改成 `wait/` 目录）
- crates/ych-server/src/fs/read.rs：只新增一个 `pub(crate)` 函数，返回文件按 `fs.read` 规则解码、转 LF、打码后的全文（或 `too_large` / `encoding` / `not_found` / `permission`），并让 `fs.read` 自己也用它，避免两份逻辑
- crates/ych-cli/tests/conformance_p3/wait.rs

## 不可改
- crates/ych-proto/**、spec/**、docs/adr/**、routes.rs、lib.rs、jobs/**
- 不新增依赖（HTTP 探测自己写 HTTP/1.1 GET；https 用已有的 tokio-rustls）

## 已定的做法
1. **解析与校验**（全部在第一次探测之前，按这个顺序）：解码整个请求（`null` 字段已由 proto 拒绝）→ **角色**：任何一条是 `tcp`/`http` 而调用者不是 admin → 整个请求 `403 forbidden`，一条也不探测 → `any` 1–16 条，每条 `kind()` → `grep` 用 `Pattern::new`（错误 → `400`，`detail {reason: pattern, index}`）→ `http` 的 URL 只接受 `http://`、`https://`，不能带用户信息，否则 `400` → `job` 条件的作业不存在（`JobStore::status` 返回 404）→ `404`，`detail.index`。预检查不算进 `wait_ms`，也不读输出。注册表里 `wait` 是 `read`，所以 `ro` 能进 handler，条件级的角色检查是 handler 的事。
2. **一轮检查**：每条条件起一个探测，全部并发；`tcp`/`http` 是 async 任务，`file`/`job`/`pid` 用 `spawn_blocking`。每个探测有自己的上限：`WAIT_TCP_MS` / `WAIT_HTTP_MS` / `WAIT_LOCAL_MS`（第一轮之后再取它和剩余时间的较小者）。上限到了还没完成 → 这一轮该条 `not_met`、`note: timeout`；阻塞任务停不下来，就让它在后台跑完，但**上一轮的探测还没结束时，下一轮不再为这条起新探测**，该条沿用上一次的结果（每条最多一个在跑的探测）。一轮在所有探测完成或到上限时结束。
   - `tcp`：`tokio::net::lookup_host` + `TcpStream::connect`，连上立即关闭；错误映射到 `dns` / `refused` / `timeout`。
   - `http`：连上后发 `GET <path?query> HTTP/1.1`、`Host`、`Connection: close`、`User-Agent: ych`，只读到状态行为止；`https` 用不校验证书的 rustls 客户端配置（注释写清楚：不发送任何秘密，只看状态码；这只说明那个地址有东西应答，**不验证服务身份**）。`status` 缺省时 200–299 算满足。错误映射到 `dns` / `refused` / `timeout` / `tls` / `http`（状态行解析失败）。结果带最后一次的 `status`。
   - `file`：`fs::resolve(state, session, path)`；无 `grep` 时用 `std::fs::metadata`（跟随符号链接）判断存在；有 `grep` 而不是普通文件 → `not_met`、`note: not_file`；有 `grep` 时取第 1 条新增函数的全文，`Pattern::first_line` 找第一行，命中时 `line {n, text}`（文本按字符截到 200，超出加 `…`）。
   - `job`：用 `JobStore::status`（不要用 `result()`：它会做提示检测）；无 `grep` 时作业结束即满足，带 `job_state`；有 `grep` 时调用 `JobStore::lines`（`context: 0`、`max_matches: 1`），有命中即满足；作业已结束且无命中 → `failed`。同一次调用里，`status` 返回的游标和状态都没变就复用上一轮结果，不再调 `lines`。
   - `pid`：`/proc/<pid>/stat` 不存在或状态为 `Z` 即满足（非 Linux：`note: not_found` 且不满足）。
3. **循环**：第一轮立即执行并且**总是跑完**（所以 `wait_ms: 0` = 恰好一轮，最多 2 s）；一轮结束后：有满足的 → 返回（`index` = 这一轮满足的最小下标）；全部 `failed` → 返回；否则下一轮在“上一轮开始后 `WAIT_ROUND_MS`”和“上一轮结束”两者中**较晚**的时刻开始。第二轮起，到了 `wait_ms`（缺省 10 000，上限 `MAX_WAIT_MS`）就截断：没完成的探测算 `not_met`，立即返回，所以这样的调用在 `wait_ms` 内返回（加上调度误差）。
4. **结果**：`met`、`index`（请求顺序里第一个满足的）、每条的 `CondResult`、`elapsed_ms`、`untrusted: WAIT_UNTRUSTED`。不写 journal。

## 要跑的命令（在 Linux 上；共享 target 目录，见 AGENTS.md “Building and testing”）
```sh
cargo test -p ych-cli --test conformance_p3 wait::
cargo test -p ych-cli --test conformance_p2 fs_read
./check
```
这些都只能在 Linux 上得到完整结果（conformance 测试要起真正的 daemon 和 shim）。PR 的“Linux 上的完整 `./check`”一节贴每个测试二进制的 passed / failed / ignored 汇总。

## 完成标准
- [ ] conformance_p3 `mod wait` 的 13 个测试去掉 `#[ignore]` 并通过（“慢的本地条件”：只在 `cfg(debug_assertions)` 下编译的钩子，daemon 环境变量 `YCH_TEST_SLOW_FILE=<绝对路径>` 让这个路径的 `file` 探测先睡 5 s；FIFO 等非普通文件按 `fs.read` 的预检查直接 `note: not_file`，绝不打开）
- [ ] `fs.read` 的 conformance_p2 测试（`mod fs_read`）仍全部通过
- [ ] Linux 上 `./check` 通过（结果贴进 PR）；STATUS.md：只改本卡那一行

## 不在范围内
- CLI `ych wait` 的条件参数（P3-07）、`all` 组合、重定向跟随、代理

## 备注
- 测试里的 HTTP 401 直接用 harness 的 bearer 监听（`/v1/whoami` 不带 token），不需要自己起服务器；“永不应答”的地址用测试里一个只 `listen` 不 `accept` 的本地端口，不要依赖外网。

## PR #69 第 1 轮裁决（集成者 2026-12-21，覆盖上文冲突处）
- **可改范围追加**：`crates/ych-server/Cargo.toml`：`rustls` 的 features 加 `"tls12"`（这个 feature 不带依赖，不新增 crate；ych 自己的传输在 ych-auth / ych-server / ych-client 里都显式只用 TLS 1.3，不受影响）；`crates/ych-cli/Cargo.toml` 的 `[dev-dependencies]` 可加 `rustls`、`tokio-rustls`（与 ych-server 同版本、同 features，锁文件里已有，只给测试起 TLS 1.2 / 1.3 服务端用）；`fs/read.rs` 里共享函数打开文件的方式（第 3 条）。
- **https**：探测用 TLS 1.2 和 1.3（spec §19 已写明）；`NoVerify::verify_tls12_signature` 用 `rustls::crypto::verify_tls12_signature`。
- **状态行**：必须是 `HTTP/1.0` 或 `HTTP/1.1`、一个空格、100–599 的三位数字、然后空格或行尾，否则 `note: http`（spec §19）。
- **打开文件（Linux）**：`open(path, O_PATH | O_CLOEXEC)`（跟随符号链接）→ `fstat` 这个 fd，不是普通文件 → `not_file`（O_PATH 不会为读写打开 FIFO，也不会放行阻塞在 open 上的写端）→ 是普通文件就 `open("/proc/self/fd/<n>", O_RDONLY | O_CLOEXEC)` 重新打开**同一个 inode**，再读。路径预检查可以保留，但类型判定以 fd 为准。其他平台保持现状（W 线再看）。`fs.read` 共用这段，同样受益。
