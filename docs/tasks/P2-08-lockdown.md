# P2-08 lockdown / panic / unlock

- 阶段 / 波次：P2 / 2
- 依赖：W0-02
- 建议执行者：任意
- 预估：2 h

## 目标
主机本地的总开关：锁定后，除 `whoami`、`hello` 外的远程请求一律返回 423；`panic` = 锁定 + 杀掉所有作业；没有任何远程解锁途径。

## 必读
- spec §5.10、§17.4；设计文档 §3.10

## 可改
- crates/ych-server/src/lockdown.rs（填 `is_locked`，并加主机本地的 lock/panic/unlock 函数；已接在请求入口和 `hello.locked`）
- crates/ych-cli/src/main.rs（只加 `lockdown`/`panic`/`unlock` 入口，带 `--config`）
- crates/ych-cli/tests/conformance_p2.rs 的 `mod lockdown`

## 完成标准
- [ ] 验收 B6 通过
- [ ] 锁定状态落盘，daemon 重启后仍然锁定
- [ ] conformance_p2 `mod lockdown` 全部通过：`lockdown_423_except_whoami_hello`、`lockdown_survives_restart`、`panic_kills_jobs`、`check_order_priority`
- [ ] `./check` 通过

## 契约要点（W0-02）
- 检查位置已按 spec §5.10 接好（host 检查之后、op 查找之前，`put.chunk` 也会 423），本卡不改 lib.rs。
- 本地事件调用 `ych_server::journal::local_event`（P2-05 合并前是空操作）。
- `check_order_priority` 在 P2-01 合并后补齐。
- 路由、模块入口、journal 钩子、`fs::{resolve, canonical, lock}`、`ych_platform::disk_free` 都由 W0-02 建好，**不要改 lib.rs 的请求入口和 routes.rs**；需要新接口就在 PR 里写明，交给集成者。
