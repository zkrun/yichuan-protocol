# P1b-02d 凭据模式把已有占位符当作值的一部分

- 阶段 / 波次：P2 / 2
- 依赖：P2-11b（两卡都改 `redact/patterns.rs`，本卡在其后）
- 建议执行者：中等以上模型
- 预估：3 h

## 目标
登记秘密由 shim 在写日志时先换成 `[REDACTED:id]`，读取时再跑凭据模式。现在各模式的值字符集排除 `]`，于是在占位符处断开：`password=inner-reg` 在 journal 里是 `password=[REDACTED:04c7]`，在同一作业的输出里却成了 `password=[REDACTED:f40c]]`；`Authorization: Bearer pre_inner-reg_post` 的输出还会露出 `]_post`（#29 审查第 1 项，gpt-6.3-astra 用仓库里的合成值复现）。做完之后，同一段文本在 journal 和作业输出里得到相同的占位符，凭据的任何部分都不会露出。

## 必读
- spec §14.1–14.3（§14.2 末尾新加了占位符规则）、§17.1 “Mask `cmd` …” 一句（已改为先登记秘密、再 Full）
- #29 审查评论高 1：https://github.com/zkrun/yichuan/pull/29
- crates/ych-text/src/redact/{mod.rs, patterns.rs}、crates/ych-server/src/journal.rs（`redact`、`exec_accepted`、`begin`、`raw_read` 中的打码调用）、crates/ych-platform/src/shim.rs（写入时的 RegisteredOnly）

## 可改
- crates/ych-text/src/redact/**（不改占位符 ID 的算法）
- crates/ych-server/src/journal.rs（只改打码调用：先 RegisteredOnly，再 Full）
- 测试：spec/vectors/redact/（只加）、crates/ych-text 的打码测试、conformance_p2 `mod journal`

## 不可改
- spec/**、crates/ych-proto/**、ID 算法和向量里已有的期望值

## 要做的事
1. 模式匹配前，把文本中已有的 `[REDACTED:<hex>]` 视为值字符（例如先换成同样长度、各模式都接受的替身再匹配，偏移不变）。匹配结果正好是一个占位符时原样保留；比它长、且包含占位符时整段打码。
2. journal 的打码与作业输出一致：先 RegisteredOnly，再 Full，scope 不变。
3. 测试：
   - 向量：`password=[REDACTED:x]`、`Bearer pre_[REDACTED:x]_post`、引号内、JSON 值内、URL 密码内各一个；
   - 同一作业内 journal 的 `cmd` 与 `job.output` 对同一段含登记秘密的凭据给出同一个占位符，且输出里没有 `]_post` 这类残片（Linux 上用真实登记秘密跑，conformance 里按平台条件编译）。

## 完成标准
- [ ] 上述向量和 conformance 测试在旧实现上失败、修完后通过
- [ ] 已有 redact 向量全部不变地通过
- [ ] `./check` 通过
- [ ] STATUS.md：P1b-02d 行填上实现者
