# P1b-08 把视图和打码接进作业结果

- 阶段 / 波次：P1b / 2
- 依赖：P1b-01、P1b-02、P1b-04
- 建议执行者：中等以上
- 预估：2 h

## 目标
`JobResult.out.view` 和 `job.output.data` 改走 `ych_text`：auto 视图加模式打码；`redact:false` 只允许 admin 使用，并写入日志。

## 必读
- crates/ych-server/src/jobs/store.rs；crates/ych-text/**；ADR-0006

## 可改
- crates/ych-server/src/jobs/store.rs、crates/ych-cli/src/main.rs（渲染省略标记，加 `--raw`）
- crates/ych-platform/src/joblog.rs（只加有界读取，见下）
- crates/ych-text/src/view.rs（只为行号规则改动，见下）

## wave 1 审查后补充的要求（集成者，2026-12-15）
1. **内存有上界**（spec §13.2 新句）：视图最多读取可用输出的开头 16 MiB 和末尾 16 MiB，中间作为缺口，`errors=?`。不要用现在的 `joblog::read_view_regions`，它会把最多约 272 MB 整段读进内存。
2. **行号统一**（spec §13.2 新句）：行号 = 累计换行数 + 1，在每个区域里都一样。现在 `view.rs` 遇到换流时，会把未结束的半行算成新的一行，行号比 joblog 的换行计数多，滚动后尾段的 `first_line` 就对不上，缺口还可能消失。改成：换流时半行照样单独显示，但不占新行号。加一个测试：交错写入半行的日志滚动后，省略区间单调、不重叠。
3. **先打码再渲染**（spec §14.2）：模式打码要在截断和缩短之前做，避免截出秘密的片段；`job.output` 分页时，跨页的匹配也要打码（§13.1 最后一句）。
4. **`signal_lines` 只在内部用**：不要原样放进响应。注意百万行报错日志会生成百万个元素，不需要的话别收集。
5. **R-00 #11**：`ych out` 非 JSON 输出也要加不可信输出围栏；围栏结束标记带随机后缀，远端输出伪造不了。

## 完成标准
- [ ] conformance_p1b：`auto_keeps_middle_error` 通过
- [ ] 验收 A4：20 万行输出、中间夹一行 ERROR，默认视图 ≤ 8 KB，且包含这一行和末尾
- [ ] conformance_p1b：`view_redacts_patterns`、`raw_requires_admin` 通过
- [ ] 新增测试：600 MB 的作业日志生成视图时，daemon 的峰值 RSS 增量 < 64 MB（可标 ignored，PR 附运行记录）
- [ ] 补充要求 2、5 各有测试
- [ ] `./check` 通过
