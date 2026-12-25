# P1b-10 enroll 与 systemd 部署

- 阶段 / 波次：P1b / 1
- 依赖：W0-01
- 建议执行者：任意
- 预估：3 h

## 目标
`ych enroll HOST --via-ssh user@host`：借用一次现有 SSH 完成部署（拷贝二进制、写入 authorized_clients、生成主机身份、安装 systemd 单元并启用、读回主机指纹、写进本地 hosts 配置）。

## 必读
- 设计文档 §2.3、§5.3；ADR-0005（systemd 需要 `KillMode=process`）

## 可改
- crates/ych-cli/src/enroll.rs（新建）、crates/ych-cli/src/main.rs（只加子命令入口）、deploy/**（新建：systemd 单元模板）

## 完成标准
- [ ] conformance_p1b：`enroll_localhost_idempotent` 通过
- [ ] 能对一个本地容器或 `localhost` 的 sshd 端到端跑通（集成测试，可标 ignored，并在 PR 里附运行记录）
- [ ] 生成的 unit 带 `KillMode=process`、`User=<run_as>`，重启后作业不丢
- [ ] 重复执行不会破坏已有配置（幂等）
- [ ] `./check` 通过
