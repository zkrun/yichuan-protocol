# P1b-09 CLI：doctor 与 schema

- 阶段 / 波次：P1b / 1
- 依赖：W0-01
- 建议执行者：任意
- 预估：3 h

## 目标
- `ych doctor HOST`：依次检查代理或 SOCKS、DNS、TLS 钉扎、`whoami`、时钟偏差、hello 缓存，每项一行结论。
- `ych schema [OP]`：从 `OP_SPECS` 输出机器可读的 op 规格。

## 必读
- 设计文档 §3.11、§5.4；crates/ych-client/src/lib.rs；crates/ych-cli/src/main.rs

## 可改
- crates/ych-cli/src/doctor.rs、crates/ych-cli/src/schema.rs（新建）、crates/ych-cli/src/main.rs（只加子命令入口）
- crates/ych-client/src/lib.rs（只加 hello 缓存，存在工作目录 `.ych/cache/`）

## 完成标准
- [ ] conformance_p1b：`doctor_preconnect` 通过
- [ ] conformance_p1b：`doctor_reports_bad_pin`、`schema_lists_all_ops` 通过
- [ ] 验收 A9：杀掉 SOCKS 端口后，doctor 指出原因，preconnect 钩子被调用（用假钩子测试）
- [ ] `./check` 通过
