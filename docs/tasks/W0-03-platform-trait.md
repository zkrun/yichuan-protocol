# W0-03 平台层抽象（为 Windows 线做准备）

- 阶段 / 波次：P4 前置 / 可与第 1、2 波并行
- 依赖：W0-01（避免同时改 ych-platform）
- 建议执行者：**集成者**
- 预估：3 h

## 目标
把 ych-platform 里 Linux 专有的部分（进程启动、信号、存活判断、shell 包装）收进一个平台接口，Windows 线可以只实现这个接口而不碰服务端。

## 必读
- crates/ych-platform/**、设计文档 §4 表格、ADR-0005、0009

## 可改
- crates/ych-platform/**（只做重构，Linux 行为不变）、docs/adr/**
- ych-server 和 ych-cli 中直接调用 Linux 进程接口的地方（`jobs/{exec,signal,state,store}.rs`、`lockdown.rs`、`session.rs` 的登录环境采集、`ych-cli` 的 `shim` 子命令），只改成调用 `ych_platform::os`（实施时补充：不改这些调用点，就做不到“Windows 线不碰服务端”）

## 完成标准
- [x] 平台接口（启动作业、发信号、存活判断、shell 方言、清理进程组）有文档注释：`ych_platform::os::Os`
- [x] Linux 实现通过现有全部测试
- [x] 写 ADR：Windows 的 shim 如何对应（Job Object，挂起启动）：ADR-0015
- [x] 写出 Windows 线的任务卡草稿（W-01…）：`docs/tasks/W-00-windows-profile.md`（草稿已改写为 W-00 契约卡）
