# P2-02 编码识别与回写校验（纯函数）

- 阶段 / 波次：P2 / 2
- 依赖：W0-02
- 建议执行者：任意（适合便宜模型）
- 预估：4 h

## 目标
实现 `ych_text::encoding`：识别 UTF-8（含 BOM）、UTF-16LE/BE、GBK/GB18030 等；解码后重新编码，必须和原字节逐字节一致，否则报 `encoding_mismatch`；编辑后写回时，新内容里有原编码表示不了的字符就失败。

## 必读
- 设计文档 v0.5 变更表“编码回写校验”；spec §15.2；ADR-0013；crates/ych-text/src/encoding.rs；spec/vectors/encoding/

## 可改
- crates/ych-text/src/encoding.rs、crates/ych-text/tests/encoding_vectors.rs、spec/vectors/encoding/（只能新增）
- crates/ych-text/Cargo.toml 和 Cargo.lock（只加 `encoding_rs`，ADR-0013 已批准；P2 只有本卡改依赖）

## 完成标准
- [ ] `encoding_vectors` 通过：现有 12 个向量全过，再新增 ≥ 10 个（含 GBK 中文、UTF-16 记事本文件、截断的多字节序列、纯 ASCII、0x80 欧元符号）
- [ ] `encoding_round_trip_property` 通过：凡是 `decode_verified` 成功的输入，`encode_verified(decode(x)) == x`
- [ ] `./check` 通过

## 契约要点（W0-02）
- 识别顺序、NUL 规则、`unknown` 与 `round_trip` 的区别都按 spec §15.2，不要自己加启发式。
- 同一文件里还要实现 `detect_eol`、`to_lf`、`from_lf` 和 `Encoding::{wire, from_wire}`（后两个已写好）。
- 向量格式写在 crates/ych-text/tests/encoding_vectors.rs 的文件注释里（`detect` / `encode` / `from_lf` 三种）。
