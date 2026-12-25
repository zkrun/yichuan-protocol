# P1b-05 shim 默认清理后台进程，以及 keep_background

- 阶段 / 波次：P1b / 1
- 依赖：W0-01
- 建议执行者：中等以上（进程语义）
- 预估：3 h

## 目标
主进程退出后，停掉留在作业进程组里的进程并报告 `stopped`；`keep_background` 时保留它们，作业等整个组结束才算结束。

## 必读
- ADR-0009；spec §12（rev 2）；crates/ych-platform/src/shim.rs

## 可改
- crates/ych-platform/src/shim.rs、crates/ych-platform/src/proc.rs、crates/ych-platform/src/lib.rs（`ExitInfo` 加字段）、crates/ych-server/src/jobs/state.rs（读新字段）

## 完成标准
- [ ] conformance_p1b：`inherited_pipe_does_not_hang` 通过
- [ ] conformance_p1b：`background_stopped_by_default`、`keep_background_waits_for_group`、`keep_background_signal_stops_all` 通过
- [ ] 输出管道被孙进程占住时，shim 不会挂起（测试覆盖）
- [ ] `./check` 通过

## 不在范围内
- cgroup 追踪脱离进程组的进程（P5）
