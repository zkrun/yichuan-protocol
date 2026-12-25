# P2-11b 区域边界打码修正（缺口上下文、长行、区域结尾、行号）

- 阶段 / 波次：P2 / 2
- 依赖：P2-11（本卡在分支 `task/P2-11b` 上接着做，分支里已含 P2-11 和集成者的修正）
- 建议执行者：中等以上模型（与 P2-11 实现者 gemini-4-neon 不同更好）
- 预估：6 h

## 目标
#28 的审查用 P2 harness 复现了 5 处高严重度泄露（轮转缺口两侧、超过 64 KiB 的长行、头窗口末尾、读两次不一致），以及行号错位和 `job.lines` 内存无界。集成者已按审查结果重写 spec §13.2（缺口上下文、长行、区域结尾、一致性、行号）并修改 §12.8 预算；本卡按新 spec 实现，并补上能抓住这些问题的测试。

## 必读
- spec §12.8、§13.2（重写过，逐条读）、§14.2 最后两句
- #28 的审查评论（gpt-6.3-astra）：https://github.com/zkrun/yichuan/pull/28 。第 1–10 项都有可复现的输入，直接拿来写测试
- crates/ych-platform/src/joblog.rs、crates/ych-server/src/jobs/store.rs、crates/ych-text/src/{lines.rs, redact/region.rs, redact/patterns.rs}

## 可改
- crates/ych-platform/src/joblog.rs（缺口上下文文件、区域真实起点）
- crates/ych-server/src/jobs/store.rs（区域起点 / 结尾 / 一致性 / 换行保留）
- crates/ych-text/src/lines.rs、crates/ych-text/src/redact/region.rs、crates/ych-text/src/redact/patterns.rs（只改 PEM 两条模式：允许行首缩进）
- crates/ych-cli/src/main.rs（只改 `--lines` 的参数解析）
- 测试：conformance_p2 的 `mod lines`、crates/ych-text/tests/{region,lines}_vectors.rs、spec/vectors/{region,lines}/（只加不改）、joblog 和 store 的单测

## 不可改
- spec/**、crates/ych-proto/**、ADR（有疑问在 PR 里提）
- redact 的占位符规则（属于 P1b-02d）

## 要做的事（对应审查编号）
1. **缺口上下文**（#1、#2）：轮转丢字节时，把最旧可用字节之前的 64 KiB 存进作业目录里的一个文件（写入要原子，与段元数据一致）。缺口之后的读取把它当作 P（§13.2 规则 1，始终 cut）。原来的 `Segment.after_newline` / `gap_split_line` 不再需要，删掉。
2. **长行**（#3）：P 是 cut 且不含换行 → 省略 R 直到第一个换行（含）。对所有区域起点都适用，不只缺口。`job.output` 分页时 `data` 可以为空，但 `next` 必须前进。
3. **区域结尾**（#5）：结尾不是可用输出末尾时，带上后面最多 64 KiB 一起打码；结尾正好在轮转缺口（pinned head 末尾）时，丢掉最后的半行。
4. **一致性**（#4）：joblog 返回每个区域的真实起点，store 不再用 `total - tail_len` 反推；二次读取失败或内容对不上时重试，仍失败就返回空，**删掉“孤立页面直接打码”的回退**。
5. **行号**（#7）：作业输出里含换行的打码片段替换为占位符加同样数量的换行（§13.2 “Line breaks”）。fs.read 不变。
6. **`job.lines` 预算与内存**（#6）：每行按 `text` 字节数 + 1 计；边扫描边选，不先收集全部行。
7. **缩进的 PEM**（#1 末尾）：`pem_truncated` 和规则 3(c) 的 key line 允许行首空格或 tab。
8. **CLI**（#9）：`ych out HOST JOB --lines -50` 能用（clap 允许以 `-` 开头的值），加一条走 clap 解析层的测试。

## 完成标准
- [ ] #28 审查第 1–7 项各有一条回归测试，在当前分支的实现上失败、修完后通过（PR 里写明每条测试在旧代码上的失败输出）
- [ ] 第 8 项：分页测试断言页内没有明文字节并核对 `next`，加入换行对齐的 PEM 头和跨行 JSON
- [ ] 原有 region / lines 向量、`region_independent_of_page_split`、P1b 的 `rotation_keeps_head_and_tail`、`cursor_behind_reports_dropped` 全部仍通过
- [ ] `./check` 通过（实现者在 Windows 上跑不全的，写明；集成者会在 Linux 上补跑）
- [ ] STATUS.md：P2-11b 行填上实现者

## 不在范围内
- 登记秘密占位符与凭据模式的重叠（P1b-02d）
- 运行中作业在日志末尾的半截凭据（流式末端，另议）

## 备注
- 审查者的复现都用很小的段（64 B / 128 B），用 `RotationLimits` 就能在单测里造出来。
- 完成后用这条分支开 PR，取代 #28。

## 第 2 轮（#30 审查后，集成者 2026-12-15）
审查记录见 #30 评论（gemini-4-neon）。集成者已在本分支补上 spec 与向量（spec §13.2 规则 2 / 3(c) / Split characters、§14.2 PEM 起点；向量 `lines/budget_stops.json`、`region/cut_indented_yaml.json` 按新 spec 更新，新增 `region/cut_indented_header_line.json`、`region/cut_whitespace_line_then_base64.json`），并在 ych-text 新增 `Redactor::placeholders_with_policy`。本轮新增可改：无（`redact/mod.rs` 仍归集成者）。

要做的事（对应 #30 审查编号）：
1. **规则 2 先打码后省略**：按完整 P‖R‖A 打码（规则 1、3、4 都看完整的 R），再从输出里省略到第一个换行（含），`pieces` 和 `first_line` 同步。测试：审查的三个复现（JSON、PEM、`password=` 反向误打码），分别走 `job.output`、无轮转的 view 窗口起点、`job.lines`。
2. **被切开的字符**：P‖R‖A 作为一段文本解码和打码；R 起点或终点切开的 UTF-8 字符在该端输出一个 U+FFFD，区域不能因此变空。测试：16 MiB 头窗口末尾落在中文字符中间、`job.output` 的 `since` 落在字符中间、轮转后 `oldest_cursor` 落在字符中间。
3. **一致性重试**：最后一次尝试也必须满足 meta 前后一致，否则 `read_output_with_context` 返回 `None`、视图区域返回空；删掉 `with_meta_retry` 循环后那次不校验的调用。用能在两次读取之间改 meta 的单测覆盖。
4. **`redact: false` 对齐**：`redact_plain_window` 用 `placeholders_with_policy(scope, &window, policy)`。测试：`redact: false` 下 `password=pre_<登记秘密>_post` 页非空且秘密被替换。
5. **PEM 起点**：两条 PEM 模式去掉 `-----BEGIN` 前的 `[ \t]*`（缩进的正文 / 头部行保留）。测试：`key: -----BEGIN …` 保留 `key: `，有无缩进的同一块密钥占位符 ID 相同。`pem_truncated` 行尾锚定不要求（只是既有的多打码）。
6. **空白行**：`region.rs` 判断“R 的第一行非空行”时，只含空格 / tab（和一个结尾 CR）的行算空行；让 `cut_whitespace_line_then_base64.json` 变绿。
7. **审查第 6 项的四处测试缺口**全部补上。
8. **性能与区域独立**：去掉 `validate_region` 的二次读取（同一 meta 快照前后一致即可）；单个区域取不到上下文时只让该区域为空并报告缺口，另一个区域照常返回。`window_start_keeps_masking_context` 在 debug 下应在 10 s 内。

完成标准同上；每条新测试写明在 039b976 上的失败输出。

## 第 3 轮（#30 第二轮复审后，集成者 2026-12-16）
复审记录见 #30 评论（gemini-4-neon）。第 2 轮的第 1–7 项基本通过；问题都出在第 8 项的性能优化上。**撤销第 8 项里的“debug 下 10 s 内”要求**：集成者在 `e6101e1` 用 dev profile 的 `opt-level = 2`（依赖 + ych-text/ych-platform/ych-server）把该测试从 94 s 降到 8 s，store 里不需要任何缓存或快路径。

要做的事：
1. **删掉 `c4fc898` 的性能优化**：`masked_cache` / `masked_regions_cached` / `log_snapshot_key`、`safe_pattern_prefix_cut`、`window_needs_redaction`，以及 `JobStore.redactor` 里的 `bool`/`u64`/`Vec<String>`（恢复为 `Mutex<Arc<Redactor>>`，`refresh_secrets` 恢复原样）。每次读取都直接 `read_view_bounded` + 完整 `scrub_text`。这样复审第 1–3 项和 Linux 编译错误（`store.rs:133` 的 `values` move 后借用）一起消失。保留去掉 `validate_region` 二次读取的改动。
2. **只有 tail 被置空时如实报告**（复审第 4 项）：`job.lines` 的 `gaps` 和 `job.get` 视图的省略标记要覆盖被置空的 tail 行范围；改正 `missing_gap_context_keeps_other_region_and_reports_gap` 的断言（该例中应为第 2–5 行）。head 被置空时同理。
3. **测试**（复审第 5 项）：16 MiB UTF-8 切分改走真实的 `job.get`/`job.lines`（`Policy::Full`）；PEM view 复现补正向断言（输出里有占位符）。
4. **Linux 专属代码**：改动 `#[cfg(target_os = "linux")]` 范围内的代码时（例如 `refresh_secrets`），在 PR 里逐处列出；有 WSL 的话在 WSL 里跑 `./check`，没有就写明“Linux 未编译”。（`ring` 的 build.rs 要为目标平台编 C，Windows 上的 `cargo check --target x86_64-unknown-linux-gnu` 没有交叉编译器时跑不通。）

完成标准同上；集成者会在 Linux 上跑完整 `./check`。

## 第 4 轮（#30 第 6–10 轮复审后，集成者 2026-12-16）
第 6–10 轮反复出现的问题（跨区 ID 冲突、短日志被清空、强制片段 ID、Bearer / 赋值词边界）根源相同：`store.rs` 拿不到 ID 解析和模式匹配，只能拼合成文本再反解析。集成者已在本分支提供公开接口并定下 spec，**本轮按新接口重写遮蔽路径，旧启发式能删的全删**。

### 新接口（`ych_text::redact`，只读不改）
```rust
pub const PARTIAL_PLACEHOLDER: &str = "[REDACTED:partial]";
#[derive(Clone, Copy, Default)] pub struct Cut { pub start: bool, pub end: bool }
#[derive(Clone, Copy)] pub struct MaskSpan { pub start: usize, pub end: usize, pub partial: bool }
pub fn merge_mask_spans(spans: &mut Vec<MaskSpan>);
impl Redactor {
    pub fn mask_spans(&self, input: &[u8], policy: Policy, cut: Cut) -> Vec<MaskSpan>;
    pub fn resolve_ids(&self, scope: &str, values: &[&[u8]]) -> Vec<String>;
}
```
- `mask_spans`：任意字节（非 UTF-8、两端切开的字符都可以）；模式把无效序列读成 U+FFFD，返回的是**原始字节偏移**。`Cut::default()` 时与 `scrub_text` 的遮蔽范围完全一致。`cut.end` 且 `Policy::Full` 时自动加上“切口处未闭合的值”（引号赋值 / YAML / Bearer / URL 密码），碰到切口的匹配标 `partial`。
- `resolve_ids`：按输入顺序返回 ID（不带 `[REDACTED:` `]`），可含重复值；登记候选保持固定 ID，其余在同一次调用内互相扩展并避开固定 ID。**一个响应只调用一次**。
- `merge_mask_spans`：把自己加的 span（规则 4 的密钥块 span，`partial: true`）并进去；两个以上 span 合并后一律 `partial`。

### 定下的 spec（§13.2 Lines / Cut edges / What is masked / Partial values / Known limit，§14.3 末尾）
1. **行**：§13.2 里行只以 LF 结束；CR 是普通字节，但与 §14.2 一样会结束一个值。打码片段保留的换行只数 LF，片段内的 CR 不输出。
2. **切口**：P 是 cut → `cut.start`；后文 F 之后还有存储的文本，或读到轮转缺口为止 → `cut.end`。读到可用输出末尾 → 没有 `cut.end`，因此整份短日志与 `scrub_text` 完全一致。
3. **遮蔽范围只有三种**：P‖R‖F 上的 §14.1/§14.2 匹配、切口处的未闭合值、规则 4 的密钥块。**不再根据窗口里的括号、标点、数字猜窗口外的结构**（既不多遮也不少遮）。`redact:false` 只遮 §14.1。
4. **ID 与片段**：完整匹配且不碰切口 → `[REDACTED:<id>]`；其余（碰切口、未闭合值、规则 4、合并出来的）→ `[REDACTED:partial]`，没有 ID，不参与 ID 解析。片段照常保留换行、`next` 按源字节前进、不产生 gaps。**遮蔽没有失败路径**：只有 Consistency 会让区域为空。
5. **一次响应共同解析**：视图的 head + tail、一页 `job.output`、一次 `job.lines` 的全部读取中，与 R 相交的完整值放进同一次 `resolve_ids`。
6. **已知限制（选 c）**：字段名在 P 之前（距读取起点超过 64 KiB）的多行 JSON 值不保证遮蔽。嵌套 JSON 根和第十轮高 1 的纯数字窗口都属于这一类，**本卡不再处理**；后续卡 P2-12 会在日志快照里带非明文结构状态。

### 要做的事
1. **重写遮蔽路径**：每个区域把 P‖R‖F 原始字节交给 `mask_spans(window, policy, Cut { start: p_cut, end: f_cut || ends_at_gap })`。规则 3 判定在块内时，把规则 4 的 span（`partial: true`）用 `merge_mask_spans` 并进去。规则 2 仍然先打码、后省略。
2. **两阶段渲染**：先求出各区域的 span，收集所有与 R 相交的非 partial 值，**整个响应只调用一次** `resolve_ids`，再从原始字节输出 R：未遮蔽的字节按 UTF-8 有损解码，R 两端切开的字符各输出一个 U+FFFD，遮蔽 span 输出占位符和 LF。`job.output` 一页也走同一套。
3. **删除**（不要留兼容分支）：`json_continuation_span` 及其 JSON 帧 / 数字辅助函数，`unclosed_sensitive_quote_spans`、`scan_unclosed_sensitive_segment`、`unclosed_url_userinfo_spans`、`regex_word_boundary_before`、`is_sensitive_key_word`、`unclosed_quote_end`、`merge_forced_spans`，以及 `wrap_value_exact`、`opaque_forced_block`、`forced_wrapper`、`resolve_unified_ids`、`unified_value_segment`、`pem_markers`、`pem_profile`、`unified_segment_group`、`push_unified_separator`、`UnifiedSegment`、`expected_map_from_text`、`resolve_segment_group`、`resolve_all_segments`、`unify_placeholder_ids`、`rewrite_region_placeholders`、`PlaceholderTrace`、`extract_normal_spans`、`synthetic_block_placeholder`。还有“对齐失败返回空区域”的回退、`scrub_text` / `placeholders_with_policy` 在 store 里的调用，以及删完后不再用到的 lossy / boundary 辅助函数。
4. **测试**：
   - 第十轮高 2（5 行短日志被清空）：输出全部 5 行，并与 `scrub_text` 逐字节相等；首行换成 `v70012` 的对照组也一样。
   - 第十轮中 4（`v42429`）和第 6–9 轮的跨区冲突（`v37` / `v85`，以及并存截断 PEM、未闭合 JSON、`[abc` / `[def`、BEGIN + END 的情况）：头尾分别是不同的 8 位 ID。
   - 切口：第 6 轮的 `token="MARK` + X、`Authorization: Bearer "MARK` + X、URL 密码 + X，分页读和 16 MiB 头窗口都只看到 `[REDACTED:partial]`，后续行仍然可见；第 6 轮中 6 的 `bddc` 例子不再出现值 ID。
   - 规则 4 的输出是 `[REDACTED:partial]` 加原有的换行数。
   - 短日志一致性：对现有短日志用例做“store 输出 == `scrub_text`”的批量断言（含 `redact:false`）。
   - 已知限制：把嵌套 JSON 根和第十轮高 1 的输入写成 `#[ignore = "P2-12: field name beyond 64 KiB context (spec §13.2 Known limit)"]` 的测试，断言修好后应有的结果；原来断言这类启发式行为的测试删掉或改成这种形式。字段名在 64 KiB 以内的同类用例要保留并通过。
   - 原有 region / lines 向量、P1b 两条轮转测试照常通过。
5. **范围**：只改 `crates/ych-server/src/jobs/store.rs` 和测试，不改 ych-text（缺接口就在 PR 里提）。`store.rs` 的拆分是合并后的 P2-13，本轮不拆，但删完后行数应明显下降，在 PR 里写明前后行数。

完成标准同上。集成者会在 Linux 上跑完整 `./check`。
