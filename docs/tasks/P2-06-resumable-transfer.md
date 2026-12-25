# P2-06 断点续传（服务端持有进度）

- 阶段 / 波次：P2 / 2
- 依赖：W0-02
- 建议执行者：中等以上
- 预估：6 h

## 目标
`put.begin/chunk/commit/abort`，xfer ID 是确定性的；下载用 part 文件加分块哈希；CLI 的 `put`/`get` 在预算用完时以 75 退出，重跑同一条命令就继续。

## 必读
- 设计文档 §3.9；spec §5.8、§16；ADR-0012（spool 位置）；crates/ych-client/src/lib.rs

## 可改
- crates/ych-server/src/xfer.rs（填 `handle`）
- crates/ych-client/src/transfer.rs、crates/ych-cli/src/main.rs（只加 `put`、`get`）
- crates/ych-cli/tests/conformance_p2.rs 的 `mod transfer`

## 完成标准
- [ ] 验收 B1：500 MB 文件分多次 ≤ 90 s 的调用完成上传和下载，中途断网一次，sha256 一致，目标路径上从未出现过不完整的文件
- [ ] 验收 B2：在同一条路径上，吞吐 ≥ 裸 TCP 的 80%（手工测，结果附在 PR 里）
- [ ] conformance_p2 `mod transfer` 全部通过：`put_begin_deterministic_xfer`、`put_resumes_without_partial_target`、`get_resumes_part_file`、`put_commit_rejects_bad_hash`、`put_commit_waits_for_inflight_chunks`
- [ ] `./check` 通过

## 契约要点（W0-02）
- `put.chunk` 的参数在 query 里，严格解码（`PutChunkQuery`）；入口已保证只有它能带 query。
- 传输锁（本卡自己实现）：写块共享，commit/abort/过期独占；先拿传输锁再拿 `state.locks` 路径锁（spec §16.1、§17.1）。
- commit 按 §17.1 调用 journal 钩子（P2-05 合并前是空操作）；磁盘空间用 `ych_platform::disk_free`。
- 下载依赖 P2-03 的 `fs.hash`/`fs.read_bytes`：`get` 的测试在 P2-03 合并后补齐。
- 路由、模块入口、journal 钩子、`fs::{resolve, canonical, lock}`、`ych_platform::disk_free` 都由 W0-02 建好，**不要改 lib.rs 的请求入口和 routes.rs**；需要新接口就在 PR 里写明，交给集成者。
