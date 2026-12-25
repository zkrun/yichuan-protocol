# P1b-02 打码引擎（纯函数）

- 阶段 / 波次：P1b / 1
- 依赖：W0-01
- 建议执行者：中等以上模型（安全相关，要仔细）
- 预估：5 h

## 目标
实现 `ych_text::redact`：确切值、模式、字段名三层打码；带稳定 id 的占位符；流式处理跨块边界。

## 必读
- spec §14（rev 2）；ADR-0006；设计文档 §3.7 与 §3.7.1
- crates/ych-text/src/redact.rs；spec/vectors/redact/

## 可改
- crates/ych-text/src/redact.rs、crates/ych-text/tests/redact_vectors.rs、spec/vectors/redact/（只能新增）

## 要求
- 登记秘密的确切值，以及它的 JSON 转义形式，都要打码；截断边界上残留的 ≥16 字符前缀也要打码。
- 模式清单：私钥块、`Authorization: Bearer`、`api_key/secret/token/password=`、`sk-`、`ghp_`、`AKIA`、`xox?-`、URL 里的口令。
- 占位符 `[REDACTED:<id>]`：id = HMAC-SHA256(host_key, scope ‖ 0 ‖ value) 的前 4 位十六进制，同一个 scope 内撞了就加长到 8 位，再撞加长到 12 位。scope 是文件路径或作业 ID。
- 提供反查接口：`placeholders(scope, original_text) -> Map<id, value>`，给 P2-04 的编辑还原用。
- 流式接口 `scrub_stream` 处理分块输入，任何一种分块方式下的输出都和整体处理一致（用性质测试或穷举分块来验证）。

## 完成标准
- [ ] conformance_p1b：`redact_chunk_invariance` 通过
- [ ] conformance_p1b：`redact_vectors` 通过
- [ ] 向量全过，新增 ≥ 15 个（含对抗性用例：秘密跨块、被截断、包在 JSON 里、出现多次）
- [ ] 任意分块方式下输出与整体处理一致的测试通过
- [ ] `./check` 通过

## 不在范围内
- 秘密的存储与录入（P1b-07）、编辑还原（P2-04）
