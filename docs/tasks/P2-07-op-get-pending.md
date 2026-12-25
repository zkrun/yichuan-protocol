# P2-07 op.get 与 ych pending

- 阶段 / 波次：P2 / 2
- 依赖：P1b-03
- 建议执行者：任意
- 预估：2 h

## 目标
服务端按 `Idempotency-Key` 查结果；客户端在 `.ych/pending/` 记录未决请求，`ych pending` 把它们逐个查清楚。

## 必读
- spec §7、§7.1（`op.get`）；设计文档 §3.11

## 可改
- crates/ych-server/src/opget.rs（填 `handle`）、crates/ych-server/src/jobs/store.rs（只在文件末尾加 exec 键查询）
- crates/ych-client/src/pending.rs、crates/ych-cli/src/main.rs（只加 `pending`）
- crates/ych-cli/tests/conformance_p2.rs 的 `mod pending`

## 完成标准
- [ ] 验收 B7：exec 途中杀掉 CLI，`ych pending` 能查明作业号，且不会重新执行
- [ ] conformance_p2 `mod pending` 全部通过：`op_get_by_key`、`pending_resolves_killed_exec`、`op_get_key_scope_per_op`
- [ ] `./check` 通过

## 契约要点（W0-02）
- exec 键查 `jobs/exec/`；非 exec 键调 `state.journal.lookup_key`（P2-05 合并前返回空）。两边都有且没给 `op` → 400 `ambiguous_key`。
- `op_get_key_scope_per_op` 在 P2-05 合并后补齐。
- `.ych/pending/<key>.json` 是客户端私有格式：只记 op、key、请求体哈希和时间，**不记请求体**（请求体里可能有敏感文本）。
- 路由、模块入口、journal 钩子、`fs::{resolve, canonical, lock}`、`ych_platform::disk_free` 都由 W0-02 建好，**不要改 lib.rs 的请求入口和 routes.rs**；需要新接口就在 PR 里写明，交给集成者。
