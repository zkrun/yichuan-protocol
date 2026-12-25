# P1b-07 秘密存储、sudo shim、askpass、写入时打码

- 阶段 / 波次：P1b / 2
- 依赖：W0-01、P1b-02、**P1b-02b**（写入时打码必须用去掉延迟的流式接口）
- 建议执行者：中等以上（安全相关）
- 预估：4 h

## 目标
AI 照常写 `sudo …` 就能执行，密码自始至终不出现在日志、视图、journal 和响应里。

## 必读
- 设计文档 §3.7；spec §12.7、§14（rev 2）；crates/ych-platform/src/shim.rs；crates/ych-text/src/redact.rs

## 可改
- crates/ych-platform/src/sudo.rs（新建）、crates/ych-platform/src/shim.rs（写日志前过 scrub_stream）
- crates/ych-server/src/secrets.rs（新建）
- crates/ych-cli/src/main.rs（只加 `secret set`、`askpass`、`noeditor` 子命令）

## 完成标准
- [ ] conformance_p1b：`noeditor_fails_fast` 通过
- [ ] conformance_p1b：`sudo_secret_never_visible` 通过
- [ ] 验收 A10：需要密码的 sudo 能执行成功；grep 日志、视图、journal 都找不到密码，命令故意回显密码时也一样
- [ ] `git commit` 不带 `-m` 时立即失败，并提示用 ych edit（noeditor）
- [ ] 秘密文件权限为 0600，`ych secret set` 只能在本机交互式执行
- [ ] `./check` 通过
