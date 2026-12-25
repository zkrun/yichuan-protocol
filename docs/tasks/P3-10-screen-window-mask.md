# P3-10 屏幕窗口打码：上下文与边缘规则（纯函数）

- 阶段 / 波次：P3 / 3
- 依赖：W0-04
- 执行者：`yichuan-implementer`（难度：中等（纯函数，Windows 上也能跑测试））
- 预估：2 h

## 目标
实现 `ych_text::screen::mask_window`：屏幕窗口**连同它上面的上下文行**一起打码，再丢掉上下文；上下文被截断时按 §13.2 的长行与私钥块规则处理窗口顶部。这样滚出可见区的半个秘密不会让留在窗口里的另一半露出来（PR #48 第 3 轮审查高 2）。P3-04（保存的副本）和 P3-05（`job.screen`、终端提示行）都只调用它。

## 必读
- spec §12.11（整节，尤其 “Context”）、§13.2 的 “Region starts” 第 1–4 条、§14
- 源码：`crates/ych-text/src/screen.rs`（`mask_rows`、`may_continue`、`join`，W0-04）、`crates/ych-text/src/redact/region.rs`（`inside_key_block`）、`redact/mod.rs`（`Redactor`、`PARTIAL_PLACEHOLDER`）、`ych_proto::interact::screen_context_rows`

## 可改
- crates/ych-text/src/screen.rs（可以拆出 `screen/window.rs`）

## 不可改
- 其他所有文件；`mask_rows` 现有测试必须原样通过，只允许多遮、不许少遮（PR #48 裁决 4-2 后改了 `mask_rows`）；不新增依赖

## 已定的做法
签名：
```rust
pub fn mask_window(
    redactor: &Redactor, scope: &str, rows: &[String], context: usize,
    cols: u32, top_cut: bool, policy: Policy,
) -> Vec<String>
```
`rows` = 上下文行（前 `context` 行）+ 窗口行，都保留行尾空格；返回打码后、去掉行尾空格的**窗口行**（`rows.len() − context` 行；`context > rows.len()` 时按 `rows.len()` 处理）。
1. `masked = mask_rows(redactor, scope, rows, cols, policy)`，然后丢掉前 `context` 行。
2. **上下文是否截断**：`cut = top_cut`。
3. **长行**（§13.2 第 2 条）：`cut` 为真，且上下文的每一行都 `may_continue`（`context == 0` 时直接成立）→ 从窗口第一行起、到第一个**不** `may_continue` 的行（含）为止，这些窗口行整行换成 `[REDACTED:partial]`（`PARTIAL_PLACEHOLDER`）；窗口里所有行都可能续行时全部换掉。
4. **私钥块**（§13.2 第 3、4 条，只在 `policy` 为 `Full` 时）：把上下文行和窗口行各自按“行尾去空格、可能续行的行后面直接接、其余行后面加 `\n`”拼成 P 和 R；`inside_key_block(P, cut, R)` 为真 → 从窗口第一行起到第一个含私钥 END 标记的行（含；按 §14.2 的 END 模式找），这些窗口行整行换成 `[REDACTED:partial]`；没有 END 就全部换掉。
5. 第 3、4 条换掉的行不再参与别的处理；其余窗口行就是第 1 步的结果。

## 要跑的命令（Windows 和 Linux 都能跑）
```sh
cargo test -p ych-text --lib screen
./check
```

## 完成标准（单元测试，放在 screen.rs 的测试模块）
- [ ] `context_masks_value_split_by_scrolling`：20 列，30 个字符的登记秘密跨两行；`context = 1`（第一行是上下文）、`top_cut = false`：返回的唯一窗口行里没有秘密任何 6 个字符的片段；**同时**断言只把窗口行交给 `mask_rows` 时会露出片段（证明上下文是必要的）
- [ ] `context_rows_are_dropped`：返回行数 = `rows.len() − context`，内容与 `mask_rows` 的对应行一致（没有截断、没有私钥时）
- [ ] `cut_long_line_hides_window_head`：`top_cut = true`，上下文 3 行都满宽可能续行，窗口前 2 行也满宽、第 3 行是短行、第 4 行是普通行：前 3 行是 `[REDACTED:partial]`，第 4 行原样
- [ ] `uncut_context_keeps_window`：同样的行但 `top_cut = false` 且上下文从第一行开始：窗口不被整行替换
- [ ] `key_block_begun_in_context`：上下文里有 `-----BEGIN OPENSSH PRIVATE KEY-----` 和两行 base64，窗口是两行 base64、一行 END、一行普通文本：前三行被替换，普通文本原样；`Policy::RegisteredOnly` 时不做这一条
- [ ] `key_block_cut_fallback`：`top_cut = true`，上下文只有 base64 行（没有标记），窗口是 base64 行再接 END：按 §13.2 第 3(c) 条判为块内，窗口到 END 行被替换
- [ ] `wide_and_padding_rows`：沿用 `mask_rows` 的宽字符填充格例子，放进上下文 + 窗口的组合，窗口里不露片段
- [ ] `mask_rows` 的现有测试全部通过；Linux CI 绿；STATUS.md：只改本卡那一行

## 不在范围内
- 采集与上下文行数的计算（P3-04 的 `capture` 用 `screen_context_rows`）、`job.screen` 的请求处理（P3-05）
