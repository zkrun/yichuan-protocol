# P2-13 拆分 jobs/store.rs（不改行为）

- 阶段 / 波次：P2 / 3
- 依赖：P2-11b 合并后
- 建议执行者：任意
- 预估：2 h

## 目标
`crates/ych-server/src/jobs/store.rs` 在 P2-11b 期间涨到 6000 多行（AGENTS.md 建议约 600 行）。按职责拆开，行为不变。

## 要做的事
- 区域遮蔽和渲染（窗口拼接、`mask_spans` / `resolve_ids` 调用、占位符和换行输出）移到 `jobs/mask.rs`
- 视图 / `job.lines` / `job.output` 的组装保留在 `store.rs`，或移到 `jobs/read.rs`
- 单元测试按模块搬到各自的 `#[cfg(test)] mod tests`，测试辅助函数放 `jobs/test_util.rs`
- 只移动代码、调整可见性，不改逻辑；diff 中每个移动的函数体都应逐字相同

## 完成标准
- [ ] 测试数量和名称不变，全部通过；`./check` 通过
- [ ] 拆分后没有超过约 1500 行的文件（测试模块除外）
