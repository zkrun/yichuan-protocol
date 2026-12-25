# P1b-04 日志滚动、oldest_cursor、dropped

- 阶段 / 波次：P1b / 1
- 依赖：W0-01
- 建议执行者：任意
- 预估：3 h

## 目标
作业日志有上限：保留固定的开头段，末尾两段滚动；落后的游标返回 `dropped`，不报错。

## 必读
- spec §13.1–13.2（rev 2）；crates/ych-platform/src/joblog.rs；crates/ych-server/src/jobs/store.rs 中的 output 部分

## 可改
- crates/ych-platform/src/joblog.rs、crates/ych-server/src/jobs/store.rs（只动 output 和 stats）

## 完成标准
- [ ] conformance_p1b：`rotation_keeps_head_and_tail`、`cursor_behind_reports_dropped` 通过
- [ ] joblog 单元测试覆盖滚动边界和 UTF-8 边界
- [ ] `./check` 通过

## 不在范围内
- 视图渲染（P1b-01/08）
