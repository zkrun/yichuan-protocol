# P2-15 补完 7 个已解除阻塞的 ignored conformance 测试

- 阶段 / 波次：P2 / 3
- 依赖：P2-14 已合并（`get_resumes_part_file` 要用 P2-14 给 `ThrottleProxy` 加的下载方向字节闸门 `ThrottleProxy::gated`，而且两张卡都改 `mod transfer`）
- 建议执行者：任意
- 预估：3–4 h

## 目标
`conformance_p2` 里有 7 个测试仍是 `#[ignore]`，但它们等的卡（P2-01、P2-03、P2-04、P2-05）都已合并。本卡把它们写完、去掉 `#[ignore]`，让 P2 的验收用例 B1、B4 和 spec §5.10、§7.1、§17.3 有端到端的覆盖。

## 必读
- AGENTS.md；docs/tasks/README.md 规则 2（测试写法：每条断言都要对应 spec 条款）
- spec/spec.md §5.9–§5.10、§7.1、§16.2–§16.3、§17.1、§17.3、§17.4
- `crates/ych-cli/tests/conformance_p2.rs` 里同一模块已有的测试，以及 `crates/ych-cli/tests/p2_harness/`

## 可改
- `crates/ych-cli/tests/conformance_p2.rs`：只改下面 7 个测试的函数体和属性，以及它们所在模块里的测试辅助函数
- `STATUS.md`（认领行；完成后从 “P2-04 merge” 一节里删掉已解除 ignore 的测试；按“测试发现产品 bug 时”保留 ignore 的测试留在那一节，标“待集成者决策”）

## 不可改
- 任何非测试代码（`crates/*/src/**`）、`crates/ych-cli/tests/p2_harness/**`、`spec/**`、`crates/ych-proto/**`、ADR
- 测试注释里写明的被测性质（可以补充，不能删减）

## 要做的事
按每个测试上方的文档注释写测试体，断言引用 spec 条款。

| 测试 | 模块 | 原卡 | 要验证的（见文档注释） | spec |
|---|---|---|---|---|
| `undo_restores_bytes` | `journal` | P2-05 | 验收 B4：write → edit → undo(edit) 后字节等于 write 之后的内容；undo(新建文件的 write) 删除该文件 | §17.3 |
| `undo_after_external_change_conflict` | `journal` | P2-05 | 外部改动之后 undo 返回 `409 conflict`，文件不变 | §17.3 |
| `fs_edit_replay_returns_original` | `journal` | P2-05 | 同一 key、同一 body 重放 `fs.edit` 返回原结果，不再编辑；body 不同返回 422；`op.get` 能找到 | §7.1 |
| `undo_move_dir_and_masked_path` | `journal` | P2-05 | 覆盖目标的 `fs.move` 再 undo，两条路径逐字节复原（`to_pre` 来自 CAS）；目录的 mkdir / remove 能 undo；路径里含凭据模式时，journal 里是遮蔽后的路径，但 undo 仍能找到（`journal/ops`）；递归删除返回 `not_undoable` | §17.1、§17.3 |
| `get_resumes_part_file` | `transfer` | P2-06 | 验收 B1：`ych get` 因预算中断后只留下 `LOCAL.ych-part`（和它的 `.json`），目标路径不存在；重新运行完成下载并校验 chunk 哈希，sha256 一致。测试体已有完整的两轮和断言（断点文件、最终 hash、清理、第二轮少于 40 MiB）。只替换第一轮的中断方式：去掉限速加 2 s 预算，改用 P2-14 的 `ThrottleProxy::gated`，在下载方向（服务器→客户端）放行 K = 12 MiB 后卡住，预算 15 s，CLI 以 75 退出，并断言闸门确实卡住过（`stalled()`）。K 的取值理由与 P2-14 卡相同：chunk 1 MiB、最多 8 个并发、正文是二进制，所以至少 3 个、最多 12 个完整 chunk 通过闸门。不要把 K 调小。新增一条断言：第一轮后 `.ych-part.json` 的 `done` 区间合计的 chunk 数在 1 到 12 之间（`get` 每完成一个 chunk 就保存一次进度）。按 P2-14 的“每轮一个代理”：首轮 CLI 退出后 drop 闸门代理，第二轮另起一个不卡的新代理，写一份指向它的配置，“第二轮少于 40 MiB”读新代理的 `bytes_s2c`。现有断言全部保留 | §16.2、§16.3 |
| `op_get_key_scope_per_op` | `pending` | P2-07 | 同一个 key 分别用于 exec 和 `fs.edit`，两个都执行；`op.get` 不带 `op` 返回 `400`、`detail.reason: "ambiguous_key"`；带 `op` 各自找到 | §7.1 |
| `check_order_priority` | `lockdown` | P2-08 | 主机已锁定时：凭据错误加 expected host 错误 → 401；凭据正确、host 错误 → `409 host_mismatch`；凭据和 host 都对 → 423 | §5.9、§5.10、§17.4 |

- 测试函数改成返回 `R`（与同模块其他测试一致），删掉 `unimplemented!`。
- 会写文件的测试只在 harness 的临时目录里写。
- 用到墙钟时间的地方只能“等条件、带上限”（同模块 `wait_for` 的写法），不能靠 `sleep` 决定事件的先后。

## 测试发现产品 bug 时
写好的测试在 main 上失败，而且你确认测试符合 spec：**不要改产品代码，也不要放宽断言**。
- 把这个测试改回 `#[ignore = "P2-15: <一句话说明> (spec §x.y)"]`；
- 用 `cargo test -p ych-cli --test conformance_p2 -- --ignored --exact <模块>::<名字>` 运行它（不加 `--ignored` 不会执行），把失败输出和对应的 spec 原文贴进 PR，标“待集成者决策”；
- 在 STATUS “P2-04 merge” 一节保留这一项，写明“待集成者决策”和 PR 链接。

其余测试照常完成。

## 完成标准
- [ ] 7 个测试中每一个要么去掉 `#[ignore]` 并通过，要么按上一节改为 `P2-15:` ignore 并在 PR 里附上报告
- [ ] 每个去掉 ignore 的测试单独跑 5 轮，都通过：`cargo test -p ych-cli --test conformance_p2 -- --exact <模块>::<名字>`（例如 `journal::undo_restores_bytes`）。每轮输出必须是 `1 passed`，显示 `0 passed` 或 `1 ignored` 说明测试没有真正执行，不算
- [ ] 保留 ignore 的测试不要求 5 轮，按上一节用 `--ignored --exact` 留下失败输出
- [ ] Linux 上 `./check` 通过（写明是否在 Linux 跑过，没跑过就写没跑）
- [ ] 每个提交以 `Model: <id>` 结尾

## 不在范围内
- P2-12 的 18 个 `P2-12:` ignored 测试
- 产品代码修复（见“测试发现产品 bug 时”）
