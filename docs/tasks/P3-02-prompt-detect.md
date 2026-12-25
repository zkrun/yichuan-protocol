# P3-02 提示行识别（纯函数）

- 阶段 / 波次：P3 / 3
- 依赖：W0-04
- 执行者：`yichuan-implementer`（难度：低（纯函数 + 向量））
- 预估：0.5 h

## 目标
实现 `ych_text::prompt::detect(line) -> Option<PromptKind>`，让 `spec/vectors/prompt/` 的 41 个用例全部通过。

## 必读
- spec §12.10 最后一段（`prompt::detect` 的三条规则）
- `crates/ych-text/src/prompt.rs`（桩）、`crates/ych-text/tests/prompt_vectors.rs`、`spec/vectors/prompt/*.json`

## 可改
- crates/ych-text/src/prompt.rs
- crates/ych-text/tests/prompt_vectors.rs（只去掉 `#[ignore]`）
- spec/vectors/prompt/（只能**新增**用例文件，不能改已有的）

## 不可改
- 其他所有文件；不新增依赖（`regex` 已在 ych-text 里）

## 要跑的命令（在 Linux 上；共享 target 目录，见 AGENTS.md “Building and testing”）
```sh
cargo test -p ych-text --test prompt_vectors
cargo test -p ych-text --lib prompt
./check
```
这些都只能在 Linux 上得到完整结果（conformance 测试要起真正的 daemon 和 shim）。PR 的“Linux 上的完整 `./check`”一节贴每个测试二进制的 passed / failed / ignored 汇总。

## 完成标准
- [ ] `prompt_vectors` 去掉 `#[ignore]` 后通过
- [ ] 新增至少 5 个用例，覆盖你认为容易写错的边界（例如全角冒号、大小写、`pin` 前后是数字）
- [ ] Linux 上 `./check` 通过（结果贴进 PR）；STATUS.md：只改本卡那一行

## 要点
- 先去掉行尾的空格和制表符，再判断空行和长度（> 300 **字节**即不是提示）。
- 三条规则按顺序，第一条成立的决定类型；`detect` 从不返回 `Unknown`。
- “ASCII 字母”“ASCII 字母或数字”就是字面意思，不要用 Unicode 的字母判断。
- 正则在每次调用时编译也可以接受；想缓存就用 `std::sync::LazyLock`，不要引入新依赖。
