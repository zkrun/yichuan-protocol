# P1b-03 持久去重（Idempotency-Key 写进作业元数据）

- 阶段 / 波次：P1b / 1
- 依赖：W0-01
- 建议执行者：中等以上
- 预估：3 h

## 目标
用同一个键重发 exec 永远不会执行两次，daemon 重启后依然如此。

## 必读
- ADR-0008；spec §7（rev 2）；crates/ych-server/src/jobs/{store,exec}.rs

## 可改
- crates/ych-server/src/jobs/store.rs、crates/ych-server/src/jobs/exec.rs、crates/ych-server/src/lib.rs（只动读取请求头的地方）
- crates/ych-client/src/lib.rs（只动重试逻辑：传输层错误时沿用同一个键重发）

## 完成标准
- [ ] conformance_p1b：`idem_retry_after_disconnect` 通过
- [ ] conformance_p1b：`idem_same_key_same_job`、`idem_survives_daemon_restart`、`idem_mismatch_422`、`idem_concurrent_409` 通过
- [ ] 验收 A5（请求发出后断开连接，重试只执行一次）通过
- [ ] `./check` 通过

## 备注（集成者，2026-12-15）
- R-01 和 P1b-06 也在改 ych-server 的 lib.rs 和 jobs/*：只做局部修改，不要重排或搬动代码，冲突由集成者合并时解决。
- ych-client 的 exec/job.wait 已改为每次重试前重建请求体（`call_with`，修 R-00 #3）。在这个基础上沿用同一个 Idempotency-Key，不要改回只序列化一次。

## 不在范围内
- `op.get` 和 `ych pending`（P2-07）
