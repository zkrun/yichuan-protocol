# P2-03 文件读取类操作

- 阶段 / 波次：P2 / 2
- 依赖：W0-02、P1b-02（打码）、P2-02（编码）
- 建议执行者：中等以上
- 预估：4 h

## 目标
`fs.stat` / `fs.list`（分页）/ `fs.read`（文本：默认打码，返回 encoding/eol/bom/redactions）/ `fs.read_bytes` / `fs.hash`（含分块哈希）。

## 必读
- 设计文档 §3.8、§3.7.1；spec §5.8、§14.6、§15.1–15.3、§15.7、§15.8；ADR-0014

## 可改
- crates/ych-server/src/fs/read.rs（填 `handle`）
- crates/ych-cli/src/main.rs（只加 `cat`、`ls`）
- crates/ych-cli/tests/conformance_p2.rs 的 `mod fs_read`

## 完成标准
- [ ] conformance_p2 `mod fs_read` 全部通过：`read_redacts_env_file`、`read_reports_crlf_bom`、`read_gbk_roundtrip`、`read_line_ranges`、`hash_chunks_match`、`list_paginates`、`read_bytes_refuses_registered_secret`、`cat_hides_secrets`、`untrusted_lists_complete`
- [ ] `ych cat HOST .env` 的输出里看不到任何秘密值
- [ ] `./check` 通过

## 契约要点（W0-02）
- 打码作用域 = `fs::canonical(path)`，策略 Full（spec §14.6）。先对全文打码，再按行选取。
- `fs.read_bytes`：按 §14.6 一次读入扩展区间、检查、从同一缓冲区切片返回；不能检查后重读。
- `redact:false`：先调用 `state.journal.raw_read`，出错就不返回任何数据（P2-05 合并前是空操作）。
- 非 JSON 响应已由 W0-02 设为绕过 `secrets::mask_response`，所以 `fs.read_bytes` 必须自己做 §14.6 的检查。
- 结果的 `untrusted` 用 `ych_proto::fs::*_UNTRUSTED` 常量。
- 路由、模块入口、journal 钩子、`fs::{resolve, canonical, lock}`、`ych_platform::disk_free` 都由 W0-02 建好，**不要改 lib.rs 的请求入口和 routes.rs**；需要新接口就在 PR 里写明，交给集成者。
