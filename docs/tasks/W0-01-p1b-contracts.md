# W0-01 P1b 契约：类型、规范 rev 2、测试骨架

- 阶段 / 波次：P1b / 波次 0（串行）
- 依赖：无
- 建议执行者：**集成者**
- 预估：5 h

## 目标
把 P1b 所有任务要用到的接口一次定死，让第 1 波可以并行开工、互不改接口。

## 必读
- AGENTS.md；设计文档 v0.5 变更表与 §3.2–3.7；ADR-0005、0008、0009
- crates/ych-proto/**、crates/ych-cli/tests/conformance_p1a.rs

## 可改
- crates/ych-proto/**、spec/**、docs/adr/**、新建 crates/ych-text（只放空实现和公开签名）
- crates/ych-cli/tests/conformance_p1b.rs（新建）、spec/vectors/**

## 要定下来的东西
1. **ych-proto**：
   - `ExecArgs` 加 `keep_background`；`JobResult` 加 `stopped`、`sticky`；
   - 会话 op：`session.open/get/set/list/close`；
   - 错误码：422 对应的 `idempotency_mismatch`；
   - `View` 的 `auto` 语义保持不变；
   - `OP_SPECS` 补齐；`REV` 升为 2。
2. **新 crate `ych-text`（ADR-0011）**：纯函数，没有 I/O，不依赖 tokio。公开签名：
   - `view::render(log: &LogSlice, budget, mode) -> Rendered`；
   - `redact::Redactor::{new(secrets, host_key), scrub_stream, scrub_text}`；
   - `encoding::{detect, decode_verified, encode_verified}`（P2 才实现，签名现在先定）。
   - 依赖 `regex`、`hmac`、`sha2`，要在 ADR 里写明。
3. **把 `ych-server/src/jobs.rs` 拆成模块**：`jobs/{mod,store,state,exec,signal}.rs`，只搬代码，行为不变，避免第 1 波多张卡同改一个文件。
4. **spec rev 2**：写 §7（持久幂等）、§10（会话）、§12（清理后台进程，替换 rev 1 里“后代进程继续运行”的说法）、§13（auto 视图、滚动、dropped）、§14（打码）的规范文字。
5. **测试骨架**：
   - `conformance_p1b.rs` 里每张 P1b 卡至少一个 `#[ignore]` 测试，名字写进对应卡片；
   - 在 `spec/vectors/view/`、`spec/vectors/redact/` 各放 3 个起始向量（输入 + 期望输出）。

## 完成标准
- [ ] `./check` 通过（新测试都是 ignored）
- [ ] 每张 P1b 卡“完成标准”里点名的测试都存在
- [ ] ADR-0011 已合并
- [ ] STATUS.md 打开第 1 波
