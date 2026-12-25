# P1b-02b 登记秘密的 ID 预先确定（去掉流式延迟）

- 阶段 / 波次：P1b / 2
- 依赖：P1b-02（已合并）
- 建议执行者：中等以上模型（最好是 P1b-02 的实现者，熟悉 redact.rs）
- 预估：2 h

## 目标
`Redactor` 处理登记秘密时不再“碰撞就缓存到 EOF”。作业日志可以边写边打码，内存有上界。

## 背景（P1b-02 审查发现）
`scrub_stream_registered` 遇到可能撞前缀的值时，把后续全部输出缓存到 EOF。写入时打码接上之后（P1b-07），一旦触发，作业日志在退出前一直是空的，内存也没有上限。候选值包括每个秘密的全部 ≥16 字符前缀，所以触发概率约为 候选数/65536，不能忽略。

## 必读
- AGENTS.md；spec §14.3（rev 2，本卡对应的新句子：“Resolve registered candidates … before any output”）
- crates/ych-text/src/redact.rs；crates/ych-text/tests/redact_vectors.rs；spec/vectors/redact/

## 可改
- crates/ych-text/src/redact.rs（可以拆成 `redact/` 子模块，现在 744 行，超过约 600 行的上限）
- crates/ych-text/tests/redact_vectors.rs
- spec/vectors/redact/（只能新增）

## 要求
- 构造时，或者每个 scope 第一次使用时，把该 scope 的全部登记候选值（原值、各种 JSON 转义、全部 ≥16 字符前缀）一起做 ID 去冲突，结果缓存起来。流式和整块处理都用这张表。
- 删掉 `StreamState.deferred` 这条路径。流式缓冲上限是“最长候选的长度 − 1”字节。
- **碰撞规则**：ID 只要求作为字符串互不相同（占位符按整串 `[REDACTED:<id>]` 匹配，`abcd` 和 `abcd1234` 是两个不同的 ID，不算冲突）。表里已经定下的 ID 永远不变。
- 只在 EOF 出现的“截在多字节字符中间的原始字节前缀”不在候选表里：从 4 位开始，只要与表中某个 ID 完全相同就加长 4 位，直到不同为止。
- 模式匹配到的值（Full 策略）照旧在本次调用内互相去冲突（按 spec 的“一起加长”规则），同时用上一条规则避开登记候选的 ID。
- **已有向量的期望输出一律不许改。** 如果新规则让某个已有向量的 ID 变了，停下来，在 PR 里报告，交给集成者。

## 完成标准
- [ ] 新增测试：构造一组真实发生 4 位碰撞的登记秘密，1 字节分块的流式输出中，第一个 chunk 处理完、EOF 之前就有输出；内存（缓冲长度）不超过最长候选
- [ ] 新增测试：同一 scope 下，先出现的值的 ID 不受后面出现的值影响（分两次调用 `scrub_stream`，ID 一致）
- [ ] 新增测试：表中已有 4 位 ID `X` 时，前 4 位同为 `X` 的 EOF 前缀值拿到 8 位 ID，表中的 `X` 不变
- [ ] 原有 21 个向量和全部分块不变性测试仍然通过
- [ ] `./check` 通过

## 不在范围内
- 接进 shim（P1b-07）、接进视图和 job.output（P1b-08）
- 改 aho-corasick 之类的多模式匹配（以后再做，需要 ADR）
