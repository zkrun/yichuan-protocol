# P1b-02c 流式打码只扣留可能的秘密前缀

- 阶段 / 波次：P1b / 3（要在 P3 交互之前完成）
- 依赖：P1b-02b、P1b-07（均已合并）
- 建议执行者：中等以上模型（最好是 P1b-02b 的实现者）
- 预估：2 h

## 目标
登记了秘密之后，作业输出照常实时进入日志。停在提示符上的程序（`Continue? [y/N] `），AI 能立刻看到提示，不必等作业结束。

## 背景（P1b-07 审查实测）
`scrub_stream_registered` 每次都扣住末尾“最长候选长度 − 1”个字节，等下一块数据或 EOF。实测：登记一个 36 字节的秘密后，作业 `printf "Continue? [y/N] "; sleep 4` 在运行时视图为空，作业结束后提示才出现；不登记秘密时，提示立即可见。

## 必读
- AGENTS.md；spec §14.1（“Buffer possible matches across chunks. Chunking MUST NOT affect output.”）
- crates/ych-text/src/redact/mod.rs（`scrub_stream_registered_observed`）；crates/ych-text/tests/redact_vectors.rs

## 可改
- crates/ych-text/src/redact/**、crates/ych-text/tests/redact_vectors.rs
- crates/ych-cli/tests/conformance_p1b.rs（只新增一个测试）

## 要求
- 每块数据处理完后，只扣留“是某个登记候选的真前缀”的最长后缀；其余字节立即输出。没有任何后缀能成为前缀时，缓冲为空。
- 输出字节必须和整块处理完全一致（只改变输出的时机）。现有的分块不变性测试必须全部通过，不许修改。
- 不改变 ID、碰撞规则和公开接口。

## 完成标准
- [ ] 单元测试：登记秘密后，以不含任何秘密前缀的字节结尾的块，处理后缓冲为空、内容已全部输出；以秘密前 5 个字符结尾的块，正好扣住这 5 个字节
- [ ] 一致性测试 `registered_secret_does_not_delay_prompt`：登记秘密后，作业 `printf "Continue? [y/N] "; sleep 5` 在 1.5 s 内的 `job.get` 视图里能看到这行提示
- [ ] 原有向量和分块不变性测试全部通过
- [ ] `./check` 通过

## 不在范围内
- 多模式匹配算法换成 aho-corasick（需要 ADR）
