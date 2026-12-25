# P2-04 文件写入、编辑、占位符还原

- 阶段 / 波次：P2 / 3
- 依赖：P2-03
- 建议执行者：中等以上（安全相关）
- 预估：5 h

## 目标
- `fs.write`、`fs.edit` 都是原子写入，支持 `if_match`，保持 EOL、BOM 和编码。
- 编辑时把 `old` 里的占位符还原后再匹配；`new` 里保留的占位符写回原值；`[SECRET:name]` 从密钥库取值替换。
- 加上 `fs.move`、`fs.remove`、`fs.mkdir`。

## 必读
- ADR-0006；设计文档 §3.7.1、§3.8；spec §15.4–15.6、§15.9；spec/vectors/placeholder/

## 可改
- crates/ych-text/src/edit.rs（实现已定的签名）、crates/ych-text/tests/placeholder_vectors.rs（只填 `placeholder_vectors`）
- crates/ych-server/src/fs/{write,edit}.rs（填 `write::handle`，edit 由它分派）
- crates/ych-cli/src/main.rs（只加 `edit`）
- crates/ych-cli/tests/conformance_p2.rs 的 `mod fs_write`

## 完成标准
- [ ] `placeholder_vectors` 通过（12 个向量）；跨文件的 id、编造的 id 都返回 `unknown_placeholder`
- [ ] 验收 B3：并发编辑同一文件，后到的返回 `conflict`
- [ ] conformance_p2 `mod fs_write` 全部通过：`edit_around_secret_keeps_value`、`secret_ref_writes_value`、`cross_file_placeholder_rejected`、`edit_preserves_crlf_bom`、`edit_unrepresentable_char_fails`、`concurrent_edit_conflict`、`write_atomic_keeps_mode`、`move_remove_mkdir`
- [ ] `./check` 通过

## 不在范围内
- journal 和 CAS 的实现（P2-05）；本卡只调用 `crate::journal` 的钩子

## 契约要点（W0-02）
- 纯逻辑放在 `ych_text::edit`；错误映射：`NoMatch`/`MultipleMatches` → 409 conflict，`UnknownPlaceholder` → 400 unknown_placeholder，`EmptyOld` → 400。
- **现在就按 spec §17.1 的顺序调用 journal 钩子**：`state.journal.reserve` → `state.locks.lock`（canonical 路径）→ 计算结果和 `FileState` → `journal.begin(change, key, result)` → 落盘 → `txn.end`。P2-05 合并前这些是空操作，之后自动生效，本卡和 P2-05 互不改对方文件。
- move 覆盖目标时 `save_to_pre: true`；递归删除设 `recursive: true`、`save_pre: false`。
- `begin` 之后的任何失败都交给 `txn.end(Err(code))`（或让 `Txn` 被丢弃），**不要自己判断“没改动”**；journal 会按 spec §17.1 “Failures” 核对现场。`begin` 之前的失败直接返回即可（丢弃 `KeyGuard` 会释放键）。
- 路由、模块入口、journal 钩子、`fs::{resolve, canonical, lock}`、`ych_platform::disk_free` 都由 W0-02 建好，**不要改 lib.rs 的请求入口和 routes.rs**；需要新接口就在 PR 里写明，交给集成者。
