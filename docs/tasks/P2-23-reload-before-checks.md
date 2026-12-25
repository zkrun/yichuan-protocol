# P2-23 秘密刷新回到检查之前，检查失败的回答也打码

- 阶段 / 波次：P2 收尾（PR #56 第 2 轮审查转来的后续卡）
- 依赖：P2-21（#56）
- 执行者：yichuan-implementer
- 预估：1.5 h

## 目标
落实 spec §5.10 修订后的规则（main，集成者 2026-12-20）：服务端在**认证之后、其他检查之前**刷新已登记秘密，所有回答都用刷新后的打码器打码，检查失败的回答（409、423、404/400、403）也不例外；刷新超过 1 s 就回 `503 unavailable`，后面什么都不运行。

背景：#56 第 1 轮之后，集成者把刷新裁定到了检查之后。修复轮照做了，结果 expected-host 的 409 被移出了打码：如果 daemon 名称登记为秘密，`error.detail.host` 会返回明文（第 2 轮，高）。另外，刷新放在检查之后、正文解码之前，也和 §5.10 的解码顺序冲突（第 2 轮，M1）。所以规则改回刷新优先，与 #56 第 1 轮的实现顺序相同。

## 必读
- AGENTS.md
- spec/spec.md §5.10、§14、§18.3
- `crates/ych-server/src/lib.rs`：`handle_authorized`、`handle`
- `crates/ych-cli/tests/conformance_p2/machine.rs`（#56 的四条测试）
- `git show fa22e619 -- crates/ych-server/src/lib.rs`（#56 第 1 轮“刷新在最前”的写法，可参考）

## 可改
- crates/ych-server/src/lib.rs：只改 `handle_authorized` 和 `handle`
- crates/ych-cli/tests/conformance_p2/machine.rs
- STATUS.md 本卡一行

## 不可改
- crates/ych-proto/**、spec/**、docs/adr/**
- `machine.rs` 的截止时间逻辑（#56 已定，不动）
- 打码规则本身；不新增依赖

## 已定的做法
1. `handle_authorized`：第一行记 `started`，紧接着做 1 s 限时刷新（`secret refresh timed out` → 503）。成功后才进入 §5.10 的其余检查和路由。检查失败与路由结果走**同一个**打码出口，这个出口用这次刷新得到的打码器；任何分支都不能绕过它。
2. `handle`：去掉 #56 修复轮挪进来的刷新，检查顺序恢复为 §5.10 的原样。

## 要跑的命令（在 Linux 上；共享 target 目录，见 AGENTS.md “Building and testing”）
```sh
cargo test -p ych-cli --test conformance_p2 machine::
./check
```
Linux 结果看 CI 评论 `<!-- ych-check -->`。

## 完成标准（都在 `conformance_p2/machine.rs`，HTTP 状态码都在线级断言）
- [ ] `refresh_after_checks_lockdown_wins` 改名为 `refresh_timeout_beats_lockdown`：`YCH_TEST_SLOW_REFRESH_MS=3000`，处于 lockdown，读 op 在 2 s 内得到 HTTP `503`，`secret refresh timed out`
- [ ] `refresh_after_checks_host_mismatch_wins` 改名为 `refresh_timeout_beats_host_mismatch`：同样的慢刷新，`Ych-Expected-Host` 填错，2 s 内得到 HTTP `503`
- [ ] 新测试 `host_mismatch_detail_is_masked`：把 daemon 名称登记为秘密，`Ych-Expected-Host` 填错，得到 HTTP `409 host_mismatch`，`detail.host` 是打码后的值，不是名称明文
- [ ] 判断“响应里没有秘密明文”统一用一个辅助函数：**既**在响应原文里找，**也**把 JSON 解码后递归检查每个字符串值。`refresh_timeout_is_unavailable_not_unmasked`、`slow_refresh_counts_toward_host_info_budget` 和上一条都改用它（#56 第 2 轮 M4）
- [ ] #56 的 `host_info_stall_is_unavailable_by_deadline`、`slow_refresh_counts_toward_host_info_budget` 和既有的 `host_info_*` 原样通过
- [ ] Linux CI 绿；STATUS.md 只改本卡一行

## 不在范围内
- 正文还在接收时的 5 s 界限，以及成功路径上序列化和打码的耗时（#56 第 2 轮 M2 的剩余部分）：spec §18.3 已写明 5 s 从认证后开始处理时起算，客户端慢发正文只拖慢它自己的回答；序列化和打码是不超过 64 KiB 的有界 CPU 工作。不改。
