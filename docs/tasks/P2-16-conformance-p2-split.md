# P2-16 拆分 conformance_p2.rs（只搬不改）

- 阶段 / 波次：P2 / 3
- 依赖：P2-12 ✅ #37、P2-15 ✅ #38
- 建议执行者：任意
- 预估：1 h

## 目标
`crates/ych-cli/tests/conformance_p2.rs` 已有 7,008 行，11 个模块全挤在一个文件里，每张卡的 PR 都在改它。改成一个模块一个文件，测试目标名、测试名、测试数量和测试内容都不变。

## 必读
- AGENTS.md
- docs/tasks/README.md（规则 3、4）
- crates/ych-cli/tests/conformance_p2.rs
- crates/ych-cli/tests/p2_harness/mod.rs

## 可改
- `crates/ych-cli/tests/conformance_p2.rs`（删除）
- `crates/ych-cli/tests/conformance_p2/**`（新建）
- `crates/ych-cli/tests/p2_harness/mod.rs`（只做 `git mv`，内容不变）
- STATUS.md：本卡认领行

## 不可改
- 其余所有文件，包括 `conformance_p1a.rs`、`conformance_p1b.rs`、产品代码、`crates/ych-cli/Cargo.toml`（不加 `[[test]]`，靠 Cargo 自动发现）
- crates/ych-proto/**、spec/**、docs/adr/**
- 不新增依赖

## 要做的事（布局已定，照做）
目标布局：

```
crates/ych-cli/tests/conformance_p2/
  main.rs         原文件第 1–6 行（模块文档 + mod p2_harness;）+ 11 条 mod <name>;
  p2_harness.rs   git mv 自 tests/p2_harness/mod.rs，内容不变
  bearer.rs  fs_read.rs  fs_write.rs  journal.rs  transfer.rs  pending.rs
  lockdown.rs  machine.rs  lines.rs  contract.rs  json_state.rs
```

1. **为什么用 `conformance_p2/main.rs`**：crate 根如果留在 `tests/conformance_p2.rs`，`mod bearer;` 会去 `tests/` 下找 `bearer.rs`，而 Cargo 又会把 `tests/` 下每个 `.rs` 当成独立的测试二进制。`tests/<目录>/main.rs` 会被自动发现为名叫 `conformance_p2` 的目标，目录里的其他文件只是它的模块。所以 `cargo test -p ych-cli --test conformance_p2 <模块>::<名字>` 照旧可用，其他卡片和 STATUS 里的命令都不用改。
2. **`main.rs`**：
   - 原文件第 1–4 行的 `//!` 文档原样保留，只把第 3–4 行 “Put each card's tests and private helpers in that card's `mod`” 改成 “… in that card's module file (`conformance_p2/<mod>.rs`)”。这是唯一允许的文字改动。
   - `mod p2_harness;` 保留。
   - 11 个模块按原顺序写成 `mod <name>;`，每条上方保留原来 `mod <name> {` 上方的 `///` 注释，逐字不变。
3. **模块文件**：每个文件的内容就是原来 `mod <name> {` 和对应 `}` 之间的全部行，每行去掉开头 4 个空格，然后 `cargo fmt --all`。
   - rustfmt 会把去缩进后能放进 120 列的多行表达式合成一行（11 个模块里 9 个会出现）。这是预期的。
   - `journal.rs` 里两处 `include_str!("../../../spec/…")` 改成 `include_str!("../../../../spec/…")`：`include_str!` 的路径相对于所在源文件，文件深了一层（见文末“集成者决定（PR #41）”）。
   - 除了这两类以外，不允许有其他差异。
   - `use super::p2_harness::*;` 不用改：模块的 `super` 仍是 crate 根。
   - 已核对：原文件没有缩进有意义的跨行字符串字面量（只有 10 处 `\` 续行，Rust 会忽略续行开头的空白），模块体内也没有顶格的行，所以整体去缩进不改变任何字符串内容。
4. **不要**顺手去重或整理。例如 `bearer_auth` 在 `journal`、`pending`、`lockdown` 里各有一份，`wait_for`、`register_secret`、`pstr`、`client_for` 各有两份。这些都留给后续卡片。
5. 提交：第一个提交认领 STATUS；第二个提交做拆分（`git mv` 和新文件放在同一个提交里）。

## 校验（实现者在 PR 里贴输出，审查者复跑）
在仓库根目录、拆分后的分支上运行：

```bash
base=$(git merge-base origin/main HEAD)
rm -rf /tmp/p216 && mkdir -p /tmp/p216
git show "$base:crates/ych-cli/tests/conformance_p2.rs" > /tmp/p216/orig.rs
awk -v out=/tmp/p216 '
  /^mod [a-z_0-9]+ \{/ { m = $2; next }
  m != "" && /^\}$/   { m = ""; next }
  m != ""             { sub(/^    /, ""); print > (out "/" m ".rs") }' /tmp/p216/orig.rs
# 唯一的内容改动：include_str! 相对路径多一层 ../（只在 journal 里，共 2 处）
sed -i 's#include_str!("\.\./\.\./\.\./spec/#include_str!("../../../../spec/#' /tmp/p216/journal.rs
grep -rn 'include_\(str\|bytes\)!' crates/ych-cli/tests/conformance_p2/
for f in /tmp/p216/*.rs; do
  [ "$f" = /tmp/p216/orig.rs ] && continue
  rustfmt --edition 2024 --config-path rustfmt.toml "$f"
  cmp -s "$f" "crates/ych-cli/tests/conformance_p2/$(basename "$f")" && echo "same $(basename "$f")" || echo "DIFF $(basename "$f")"
done
git diff -M --stat "$base" -- crates/ych-cli/tests/p2_harness crates/ych-cli/tests/conformance_p2/p2_harness.rs
```

- 11 行都必须是 `same`；`p2_harness` 必须显示为 100% 重命名（`=>`，0 行改动）。
- 测试清单逐行相同：拆分前后各运行一次 `cargo test -q -p ych-cli --test conformance_p2 -- --list 2>/dev/null | sort`，结果 `diff` 为空。另外各运行一次 `cargo test -q -p ych-cli --test conformance_p2 -- --ignored --list 2>/dev/null | sort`，确认被忽略的测试也不变。

## 完成标准
- [ ] 上面的校验全部通过，输出贴在 PR 里
- [ ] `./check` 通过（Windows 上跑不了完整 `./check` 就如实写明，集成者在 Linux 上补跑）
- [ ] 拆分后 `conformance_p2/` 下每个文件都不超过 1,500 行（当前最大的 `transfer` 拆分后约 1,210 行）
- [ ] STATUS.md：本卡标 ✅

## 不在范围内
- 去重共享的测试辅助函数，或把它们移进 `p2_harness`
- 拆分 `conformance_p1b.rs`（2,396 行）
- 修改任何测试的断言、名称或 `#[ignore]`

## 备注
- 集成者的 PR #29 也改了 `conformance_p2.rs`。本卡先合并；#29 由集成者 rebase，把它的改动迁到对应的模块文件。实现者不用管 #29。
- 以后的卡片在“可改”里写 `crates/ych-cli/tests/conformance_p2/<模块>.rs`，文件互斥按模块文件算。

## 集成者决定（PR #41）
- **问题**：拆分后 `conformance_p2` 编译失败。原因是 `journal` 里两处 `include_str!("../../../spec/vectors/redact/…")`：路径相对于源文件，文件从 `tests/` 移到 `tests/conformance_p2/` 后，指到了不存在的 `crates/ych-cli/spec/`。这是卡片的遗漏：写卡时只核对了跨行字符串，没核对与文件位置有关的宏。原文件里与文件位置有关的写法只有这两处（`include_str!`/`include_bytes!`/`file!()`/`#[path]` 都查过），`p2_harness` 里没有。运行时用到的相对路径相对于 crate 目录，与源文件位置无关，不受影响。
- **决定**：允许，并且要求把这两处改成 `../../../../spec/…`，改动只限路径里多一层 `../`。不改用 `env!("CARGO_MANIFEST_DIR")` 之类的写法：这样能保持“只搬不改”，校验时用一条 `sed` 就能精确比对。
- **校验**：上面的校验脚本已加上这条 `sed` 和一条 `grep`。`grep` 的输出只能有 `journal.rs` 的这两行；11 个模块必须全部输出 `same`。
- **实现者第 2 轮**：基于现有分支追加一个提交，只改这两行，重跑校验脚本，把完整输出贴进 PR 描述，替换原来的“阻塞”段。Windows 上能用 GNU 工具链加 `rust-lld` 编译的话，再贴出 `cargo test -p ych-cli --test conformance_p2 -- --list` 与拆分前比对的结果；做不到就如实写明，集成者在 Linux 上补跑。
- **集成者在 Linux 上已验证**（PR #41 分支 `d70cf22` 加上这两行改动）：校验 11 个模块全部 `same`，`p2_harness` 是 100% 重命名；`--list` 和 `--list --ignored` 与 main `f2d12f2` 逐行相同（85 项，被忽略的 0 项）；`cargo clippy -p ych-cli --tests -D warnings` 通过；`conformance_p2` 85 项全部通过。
