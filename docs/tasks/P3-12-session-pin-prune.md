# P3-12 会话钉住表：清掉失效锚点，`Unidentified` 文档补充

- 阶段 / 波次：P3 / 3（PR #59 第 2 轮终审“转后续”）
- 依赖：P3-09（#59）
- 执行者：`yichuan-implementer`（难度：低）
- 预估：1 h

## 目标
`pin_members` 现在只在扫描结果里再次出现同一个 pid 时，才会清理该 pid 上的失效锚点。已回收、pid 也还没被复用的成员不会再出现在扫描结果里，它的锚点就一直占着槽位。长时间运行、子进程很多的终端作业可能把 `MAX_ANCHORS`（256）占满，之后新成员钉不进去：闸门一死，会话就失去身份，`signal` 什么也发不出去。本卡让每次扫描前先清掉失效锚点，并把 `Unidentified` 的文档写准。

## 必读
- spec §12.12
- `crates/ych-platform/src/proc/session.rs`：`pin_members`、`is_pinned`、`anchor_holds`、`pinned`、`Unidentified`、`signal`
- #59 的集成者裁决（评论 7890241418）M1、M3、M4，以及终审（评论 7902554880）的“转后续”

## 可改
- crates/ych-platform/src/proc/session.rs
- STATUS.md 本卡一行

## 不可改
- crates/ych-proto/**、spec/**、docs/adr/**、proc.rs 的公开接口
- `MAX_ANCHORS`、扫描间隔与扫描截止时间（`now + 1 s`）
- 不新增依赖

## 已定的做法
1. **扫描前清理**：`pin_members` 在调用 `scan` **之前**过一遍锚点表，每个非闸门锚点读一次它的 stat（沿用 M3 的“一份观测”规则：`present` 和会话 id 都取自这一次读取）。不满足 `pinned(anchor.start, observed_start) && anchor_holds(obs, anchor.start, sid)` 的锚点移出表，和 `is_pinned` 用同一条判定。闸门锚点不在这里清理，它的去留仍按 §12.12，等 `pty.release`。扫描返回 `None` 时，清理照样已经做过。
2. **文档**：`Unidentified` 的类型文档和 `signal` 的文档补一句：`Err(Unidentified)` 可能出现在部分成员已经收到信号之后，调用方不能把它理解成“什么都没发”。

## 要跑的命令（在 Linux 上；共享 target 目录，见 AGENTS.md “Building and testing”）
```sh
cargo test -p ych-platform --lib proc::session
./check
```
Linux 结果看 CI 评论 `<!-- ych-check -->`。

## 完成标准
- [ ] 新单测 `stale_pins_are_pruned_before_scan`（可注入的观测）：先钉满 256 个槽位（1 个闸门 + 255 个非闸门成员；上限含闸门），再把非闸门成员全部标成“pid 已不存在”，然后让扫描给出一个新的有效成员。断言：新成员被钉住；失效的锚点都已移出；锚点总数不超过 256。
- [ ] 新单测 `gate_anchor_not_pruned`：闸门锚点的观测暂时读不到时，清理不会把它移出。
- [ ] 已有的 `proc::session` 测试全部通过，没有被削弱
- [ ] 文档补充按做法 2
- [ ] Linux 和 Windows CI 都绿；STATUS.md 只改本卡一行

## 不在范围内
- P3-04 怎样使用 `Unidentified`（那张卡的事）。
