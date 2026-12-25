# P1b-01 报错感知视图算法（纯函数）

- 阶段 / 波次：P1b / 1
- 依赖：W0-01
- 建议执行者：任意（适合便宜模型）
- 预估：4 h

## 目标
实现 `ych_text::view::render`：在字节预算内渲染作业输出，保证报错行和 stderr 末尾不丢。

## 必读
- spec §13.3–13.5（rev 2）；设计文档 §3.5
- crates/ych-text/src/view.rs（签名已定）；spec/vectors/view/

## 可改
- crates/ych-text/src/view.rs、crates/ych-text/tests/view_vectors.rs、spec/vectors/view/（只能**新增**向量）

## 接口
输入是带流标记的日志片段和 budget/mode，输出是 `{text, truncated, omitted_ranges, signal_lines}`。

## 规则（规范性内容以 spec 为准）
- 归一化：去 ANSI/OSC；`\r` 覆盖只留最终状态；应用退格；连续重复行折叠成 `⟨×N⟩`；超长行做中段截断。
- 总量在预算内时全量输出；超出时按末尾 50%、开头 15%、信号行 35% 分配；每处省略都写明行号范围和其中疑似错误的条数。
- 硬保证：stderr 的最后 K 行和 stdout 的最后一行一定出现。

## 完成标准
- [ ] conformance_p1b：`view_vectors` 通过
- [ ] spec/vectors/view/ 全部通过，你新增的向量 ≥ 10 个，覆盖：20 万行、只有 stderr、pip 进度条、超长单行、中文、非法 UTF-8，以及 spec §13.4 信号清单里每一类至少一例（`TypeError:`、`Permission denied`、`command not found`、`npm ERR!`、`Segmentation fault`、`Killed`），外加一例只有 warning、不应算信号的
- [ ] 一个 1 GB 日志的渲染时间 < 1 s（基准测试，不进 CI）
- [ ] `./check` 通过

## 不在范围内
- 接到服务端（P1b-08）、打码（P1b-02）
