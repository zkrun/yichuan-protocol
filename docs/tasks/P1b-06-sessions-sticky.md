# P1b-06 会话与吸附（cd / export / venv 跨调用保留）

- 阶段 / 波次：P1b / 1
- 依赖：W0-01
- 建议执行者：中等以上
- 预估：5 h

## 目标
实现 session.* op、login 环境捕获，以及 sh 模式的 EXIT trap 吸附。

## 必读
- spec §10（rev 2）；设计文档 §3.2；crates/ych-server/src/jobs/exec.rs；crates/ych-platform/src/shim.rs

## 可改
- crates/ych-server/src/session.rs（新建）、crates/ych-server/src/jobs/exec.rs、crates/ych-server/src/lib.rs（只加路由）
- crates/ych-platform/src/shellwrap.rs（新建）、crates/ych-platform/src/shim.rs（只动吸附状态文件的写入）

## 完成标准
- [ ] conformance_p1b：`sticky_cd_and_venv` 通过
- [ ] 验收 A2：第 1 次调用 `cd '/tmp/测试 目录' && python3 -m venv .venv && source .venv/bin/activate`，第 2 次调用 `python -c 'import sys;print(sys.prefix)'` 输出 venv 路径
- [ ] conformance_p1b：`sticky_only_within_first_wait`、`argv_never_sticky`、`session_survives_restart` 通过
- [ ] `./check` 通过

## 备注（集成者，2026-12-15）
- R-01 和 P1b-03 也在改 ych-server 的 lib.rs 和 jobs/exec.rs：只做局部修改，不要重排或搬动代码，冲突由集成者合并时解决。
- shim.rs 只动吸附状态文件的写入。超时线程、`finished` 锁和进程组清理刚修过竞态（PR #9），有加锁顺序的约束，不要碰。

## 不在范围内
- PowerShell 吸附（Windows 线）
