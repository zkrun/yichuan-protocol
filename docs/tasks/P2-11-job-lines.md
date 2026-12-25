# P2-11 job.lines：按行号或正则取作业输出

- 阶段 / 波次：P2 / 2
- 依赖：W0-02
- 建议执行者：任意（纯函数为主，适合便宜模型）
- 预估：3 h

## 目标
`job.lines {job, from?, to?, grep?, context?, max_matches?, budget?}`：按原始行号取一段，或按正则找命中行并带上下文。CLI：`ych out HOST JOB --lines A-B` 和 `ych out HOST JOB --grep RE [-C N] [-i]`。来源是 P1b-11 试用：agent 只能把整段输出拉回本地再搜。

## 必读
- spec §12.8、§13.2–13.3、§14；spec/vectors/lines/；crates/ych-text/src/{view,lines}.rs；crates/ych-server/src/jobs/store.rs 的 `render_masked`

## 可改
- crates/ych-text/src/lines.rs、crates/ych-text/src/redact/region.rs（实现已定好的签名）；crates/ych-text/src/view.rs（只把归一化部分改成 `pub(crate)` 供复用，行为不变）
- crates/ych-text/tests/{lines_vectors,region_vectors}.rs、spec/vectors/{lines,region}/（只能新增）
- crates/ych-server/src/jobs/lines.rs（填 `handle`）
- crates/ych-server/src/jobs/store.rs（`redact_region` 和 `redact_page` 按 spec §13.2 “Region starts” 改；加 `lines` 查询）
- crates/ych-cli/src/main.rs（只给 `out` 加 `--lines`、`--grep`、`-C`、`-i`）
- crates/ych-cli/tests/conformance_p2.rs 的 `mod lines`；docs/AGENT.md（把“拉回本地再 grep”改成用 `--grep`）

## 完成标准
- [ ] `region_vectors`（24 个向量）、`region_independent_of_page_split` 通过
- [ ] `lines_vectors`、`lines_gap_reported` 通过；再新增 ≥ 5 个向量（含 CRLF、ANSI 颜色、超长行缩短、`from` 超出末尾）
- [ ] conformance_p2 `mod lines` 全部通过：`lines_grep_200k`、`lines_grep_cannot_probe_secrets`、`window_start_keeps_masking_context`、`rotated_start_keeps_masking_context`（这两条也修复现有视图和 job.output 的窗口边界）
- [ ] 正则只在**打码后**的文本上匹配（安全要点：否则可以用正则逐字符试探秘密值）
- [ ] `./check` 通过

## 契约要点（W0-02）
- 不做重复行折叠：每行保留自己的原始行号。到 `max_matches` 后停止收集但继续计数。
- `-i` 由 CLI 在模式前加 `(?i)`；服务端不改模式。
- CLI 输出每行形如 `N│text`，不相邻的两组之间打 `⟨Lx–y⟩`，整体按 untrusted 规则加围栏。
