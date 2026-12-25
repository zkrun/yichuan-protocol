# P2-05 哈希链 journal、CAS、hist、undo

- 阶段 / 波次：P2 / 2（钩子已由 W0-02 接好；用到 fs 的测试在 P2-04 合并后补齐）
- 依赖：W0-02
- 建议执行者：中等以上
- 预估：5 h

## 目标
所有 exec 和文件变更都记入追加式 journal（默认开哈希链）；修改前的文件存进 CAS；提供 `hist.list/get`、`undo`、`ych journal verify`、`ych log`。

## 必读
- 设计文档 §3.10；spec §7.1、§17.1–17.3；ADR-0012

## 可改
- crates/ych-server/src/journal.rs（实现全部钩子和 `handle`，不改调用方已用的签名）、crates/ych-server/src/cas.rs
- crates/ych-cli/src/main.rs（只加 `log`、`undo`、`journal verify`）
- crates/ych-cli/tests/conformance_p2.rs 的 `mod journal`

## 完成标准
- [ ] 验收 B4：undo 之后文件逐字节还原；文件被外部改过之后再 undo 返回 `conflict`
- [ ] 验收 B5：篡改 journal 中的一行，verify 能报出位置
- [ ] journal 里没有任何秘密值（复用打码测试向量）
- [ ] conformance_p2 `mod journal` 全部通过：`undo_restores_bytes`、`undo_after_external_change_conflict`、`journal_tamper_detected`、`journal_has_no_secrets`、`fs_edit_replay_returns_original`、`journal_recovers_incomplete`、`raw_output_audit`、`recursive_remove_states`、`undo_move_dir_and_masked_path`
- [ ] `./check` 通过

## 契约要点（W0-02）
- 行格式就是 `ych_proto::hist::JournalEntry` 的紧凑 JSON；哈希链、六步顺序、启动恢复、`unknown` 结局按 spec §17.1；目录按 ADR-0012。
- 调用方（exec、job.output 审计、fs、xfer、lockdown CLI）和后台任务 `background` 都已接好，本卡只填实现，不改 lib.rs。
- `audit.log` 照旧保留（P1b 的 `raw_requires_admin`、`sudo_secret_never_visible` 依赖它），journal 是额外的记录；本卡不改 jobs/store.rs。`lookup_key` 给 P2-07 的 op.get 用。
- `Txn::end(Err)` 和 `Txn` 的 Drop 都要重新读取状态再决定删键还是 `unknown`；键绑定带 `seq`，只与同 `seq` 的 end 对齐（spec §7.1、§17.1）。填 journal.rs 里已有的 ignored 单测 `end_err_rechecks_states`：状态已到 post 时 `end(Err)` 必须得到 `unknown`。
- 测试要用 P2-04 的 fs.write/edit：实现可以先做，`mod journal` 的测试在 P2-04 合并后补齐。
