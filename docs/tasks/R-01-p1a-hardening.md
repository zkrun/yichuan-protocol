# R-01 P1a 加固（R-00 审查的中低危问题）

- 阶段 / 波次：P1b / 2
- 依赖：R-00（已合并）。可以和 P1b-03、P1b-06 并行；三张卡都会动 `ych-server/src/lib.rs` 和 `jobs/*`，**只做局部修改，不要重排或搬动代码**，冲突由集成者合并时解决
- 建议执行者：中等以上模型（涉及服务端并发、文件持久化、进程信号）
- 预估：5 h

## 目标
修掉 R-00 审查（docs/reviews/R-00.md）中尚未处理的中低危问题。高危 #1–#3 和 #12 已由集成者修复（分支 integrator/wave1-fixes），本卡不要重复修。

## 必读
- AGENTS.md；docs/reviews/R-00.md（问题表里的 文件:行 以审查时的代码为准，现在可能已经移动）
- spec §5（HTTP）、§6.5、§8、§12；ADR-0005
- crates/ych-server/src/{lib.rs,config.rs,jobs/*}；crates/ych-platform/src/{lib.rs,proc.rs}

## 可改
- crates/ych-server/src/lib.rs、crates/ych-server/src/config.rs、crates/ych-server/src/jobs/*
- crates/ych-platform/src/lib.rs、crates/ych-platform/src/proc.rs
- crates/ych-auth/Cargo.toml（只删 rustls 的 `tls12` 特性）
- crates/ych-client/src/lib.rs（只改 `run_preconnect` 和 `budget()` 上限，见第 12 条；P1b-03 也会改这个文件的重试逻辑，不要动那部分）
- crates/ych-cli/src/main.rs（只改状态名的输出，见第 10 条）
- crates/ych-cli/tests/conformance_p1a.rs（只新增测试）

## 要做的事（每条一个提交，提交信息注明 R-00 #编号）
1. **#5** `POST /v1/whoami` 也要解析请求体：未知字段返回 `400 unknown_field`，非法 JSON 返回 `400 bad_request`。
2. **#6** `jobs/next` 用原子写；新作业目录用 `create_dir`（已存在就报错），绝不能覆盖旧作业。
3. **#7** `write_json_atomic`：rename 之前对临时文件 `sync_all`，rename 之后 fsync 父目录。
4. **#8** 执行 `limits.max_jobs`：运行中的作业达到上限时，`exec` 返回 `429 busy`，`retry: true`（spec §5.5）。
5. **#9** `accept()` 遇到瞬态错误（EMFILE、ECONNABORTED 等）时记录日志、稍等后继续，不能让 daemon 退出；TLS 握手和读请求头各加 10 s 超时；并发连接上限 64，超出直接断开。
6. **#10** state 目录和作业目录 0700，作业里的文件 0600（spec.json 里有环境变量）。
7. **#13** `detail.field` 的提取不要依赖反引号切分（字段名本身可能含反引号）；只有超过请求体上限才映射为 `413 too_large`，其他读取错误映射为 `400 bad_request`。
8. **#14** `joblog::stats` 等同步文件扫描放进 `spawn_blocking`，不要阻塞 tokio 工作线程。
9. **#4** `PidInfo` 记录 `child_start`；`job.signal` 只有在 `child_pid` 仍存在且启动时间一致时才发信号（**僵尸状态也算一致**：shim 会保留主进程僵尸，直到后台进程组清理完，此时进程组 id 不会被复用）。否则返回 `delivered: false`。
10. **#19** 低危合集：`timeout_ms: 0` 返回 `400 bad_request`；`job.list` 先过滤损坏的目录再取 50 条；`config.rs` 相对路径也解析 `shim_exe`；`listen = []` 启动时报错；CLI 输出状态名用 spec 的 snake_case（`timed_out`、`awaiting_input`）。
11. **#18** 删掉 rustls 的 `tls12` 特性。`authorized_clients` 缺 `role=` 时仍默认 admin（单用户工具），但条目格式错误（fingerprint 长度不对、重复条目）要在启动时报错。
12. **#17** `run_preconnect` 超时后杀掉钩子进程（`kill_on_drop`）；`budget_s` 上限 600。

## 完成标准
- [ ] 第 1、2、4、5、9 条各有一个一致性测试（conformance_p1a 新增），断言对应 spec 条文或 R-00 的复现步骤，PR 里逐条写明
- [ ] 第 6 条：测试检查作业目录和 spec.json 的权限位
- [ ] `./check` 通过（在 Linux 上跑完整套，不能只跑 fmt/clippy）
- [ ] PR 描述逐条写明对应 R-00 的哪个编号

## 不在范围内
- `ych out` 的不可信输出围栏（#11，归 P1b-08）
- tail_view 的 UTF-8 问题（#16，P1b-08 换成新视图后自然消失）
- boot_id（#15，等 P4 平台抽象时再做）
