# P2-21 路由前的秘密刷新计入请求时限

- 阶段 / 波次：P2 收尾（PR #50 第 5 轮审查转来的后续卡）
- 依赖：—
- 执行者：yichuan-implementer
- 预估：2 h

## 目标
`handle_authorized` 在路由前刷新已登记秘密（`JobStore::refresh_secrets`），这一步现在不限时，也不算进任何 op 自己的时限（例如 `host.info` 的“whole call by 5 s”，spec §18.3）。做完后：刷新有固定上限，超时不带旧打码器去路由；`host.info` 的 5 s 从请求进入 `handle_authorized` 起算，包括刷新。

## 必读
- AGENTS.md
- spec/spec.md §14（打码）、§18.3（host.info 时限）
- crates/ych-server/src/lib.rs `handle_authorized`
- crates/ych-server/src/routes.rs `Call`
- crates/ych-server/src/machine.rs（`host.info` 的入口和时限）
- crates/ych-server/src/jobs/store.rs `refresh_secrets` / `refresh_redactor`

## 可改
- crates/ych-server/src/lib.rs：只改 `handle_authorized`
- crates/ych-server/src/routes.rs：`Call` 加一个字段
- crates/ych-server/src/machine.rs：时限起点
- crates/ych-cli/tests/conformance_p2/machine.rs、crates/ych-cli/tests/conformance_p2/p2_harness.rs（只加测试钩子用的环境变量）
- STATUS.md 本卡一行

## 不可改
- crates/ych-proto/**、spec/**、docs/adr/**
- 打码规则本身（`ych-text`、`secrets::mask_response`）
- 不新增依赖

## 已定的做法
1. `handle_authorized` 第一行记下 `let started = Instant::now();`，经 `Call` 新字段 `started: Instant` 传给所有处理函数。
2. 刷新限时 **1 s**：`tokio::time::timeout(REFRESH_LIMIT, state.jobs.blocking(JobStore::refresh_secrets))`。超时 → 不路由，回 `503 unavailable`，消息 `secret refresh timed out`；后台的阻塞任务照常跑完，结果丢弃。**绝不在超时后用旧的打码器或不打码去路由**（不放松 §14）。其余分支（`Ok(Some)`、`Ok(None)`、`Err`）不变。
3. `host.info` 的整请求截止时间改为 `call.started + 5 s`（原来从 `machine::handle` 内部起算），各段只用剩余时间；原有“每个外部命令 2 s”不变。
4. 测试钩子（只在 debug 构建）：环境变量 `YCH_TEST_SLOW_REFRESH_MS=<n>` 让 `refresh_secrets` 先睡 n ms。

## 完成标准
- [ ] 新测试 `machine::slow_refresh_counts_toward_host_info_budget`：`YCH_TEST_SLOW_REFRESH_MS=800`，登记一个秘密，`host.info` 从发出到收到 ≤ 5 s，结果照常打码。
- [ ] 新测试 `machine::refresh_timeout_is_unavailable_not_unmasked`：`YCH_TEST_SLOW_REFRESH_MS=3000`，登记一个秘密，任意读 op（`host.info` 和一个 `fs.read`）在 2 s 内得到 `503 unavailable`，响应里没有秘密明文。
- [ ] `host_info_bounded` 等现有测试原样通过。
- [ ] 要跑的命令：`cargo test -p ych-cli --test conformance_p2 machine::` 和 `./check`（Linux；CI 给结果）。
- [ ] STATUS.md 本卡标 ✅。

## 不在范围内
- Windows 上的刷新（W-05 用同一个 `handle_authorized` 分支；W-05c 的入口时限改为从 `call.started` 起算，见 #50 裁决）。
