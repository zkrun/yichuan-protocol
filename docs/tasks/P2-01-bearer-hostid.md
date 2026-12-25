# P2-01 bearer 监听、token 管理、host ID

- 阶段 / 波次：P2 / 2
- 依赖：W0-02
- 建议执行者：中等以上（安全相关）
- 预估：4 h

## 目标
回环地址上的 bearer 监听（给 cloudflared 用）；一机一 token；host ID 校验。

## 必读
- 设计文档 §2.3、§2.8；ADR-0010；spec §5.2、§5.9、§5.10、§6.6、§8（rev 3）
- crates/ych-server/src/{lib,config}.rs；crates/ych-auth/src/lib.rs

## 可改
- crates/ych-auth/src/bearer.rs（填已定的签名）
- crates/ych-server/src/hostid.rs（填 `get`、`check`，已接在请求入口和 whoami/hello）
- crates/ych-server/src/config.rs（只加校验）、crates/ych-server/src/lib.rs（只改 `run`/`serve` 的监听与认证部分；P2 里只有本卡改 lib.rs）
- crates/ych-client/src/lib.rs（bearer 模式：不发 Authorization、遵循 HTTPS_PROXY 和 SSL_CERT_FILE、带 Ych-Expected-Host）
- crates/ych-cli/src/main.rs（只加 `token new|list|revoke` 和 `hosts --relearn`）
- crates/ych-cli/tests/conformance_p2.rs 的 `mod bearer`

## 完成标准
- [ ] 验收 B0：用本地注入 header 的代理模拟平台，经代理调用成功；错误 token、别的主机的 token、已吊销的 token 都返回 401
- [ ] conformance_p2 `mod bearer` 全部通过：`bearer_tokens_401`、`host_id_mismatch_409`、`host_id_persists`、`plain_http_bearer_only_on_loopback`、`token_file_has_no_plaintext`
- [ ] token 只以 SHA-256 形式落盘，比较用常量时间
- [ ] `./check` 通过

## 契约要点（W0-02 定好，不要改）
- 配置：`[[listen]] auth = "bearer"`、`tls = false`（只许回环）；`tokens = "…"`（默认在 daemon.toml 旁边）。结构已在 config.rs，校验由本卡写。
- 身份：bearer 调用者映射成 `AuthorizedClient { fingerprint: "bearer:<name>", name, role }`，这样幂等作用域和审计不用改。
- `host_id` 存 `<state_dir>/host_id`，格式见 `ych_proto::is_host_id`；`hostid::check` 只负责 §5.9，顺序已在入口按 §5.10 接好。
- 客户端：host 条目没有 `fp` 就是 bearer 模式；`http://` 只允许回环地址；条目里的 `host_id` 存在时每个请求都带 `Ych-Expected-Host`；`ych hosts --relearn HOST` 用 whoami 写回 `host_id`。
- 主机本地命令用 `--config DAEMON_TOML`（harness 的 `ych_local`）。随机数用 rustls/ring 的 SecureRandom（ADR-0013）。
- 路由、模块入口、journal 钩子、`fs::{resolve, canonical, lock}`、`ych_platform::disk_free` 都由 W0-02 建好，**不要改 lib.rs 的请求入口和 routes.rs**；需要新接口就在 PR 里写明，交给集成者。
