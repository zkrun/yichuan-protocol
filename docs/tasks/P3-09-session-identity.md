# P3-09 终端会话身份与信号（Linux）

- 阶段 / 波次：P3 / 3
- 依赖：W0-04
- 执行者：`yichuan-implementer`（难度：中等以上（进程、pidfd、竞态））
- 预估：2 h

## 目标
给终端作业提供“哪些进程属于本作业的会话”的唯一判定和发信号原语 `proc::Session`，保证**旧会话的清理绝不会碰到复用了同一个会话 id 的新会话**（PR #48 第 3 轮审查高 1）。P3-04 只通过它发信号。

## 背景（为什么不能只靠 pidfd）
pidfd 固定的是进程对象，不是数字 id：进程被回收、而且再没有进程把这个数字用作进程组或会话 id 之后，内核可以把它分给新进程，新进程 `setsid()` 后就有了同样的会话 id。所以“会话 id 等于 sid”本身不能证明属于本作业。spec §12.12 “Session identity”的规则：一个进程算本会话成员，当且仅当**先**为它打开 pidfd、**再**读到它的 `/proc` stat 的会话 id 等于 sid **之后**，仍有一个**锚点**在：之前已用 pidfd 钉住、`/proc/<pid>/stat` 仍在（僵尸也算）、启动时间与记录相同、会话 id 仍是 sid 的进程。进程只能离开会话、不能加入已有会话，所以锚点在就证明读那一刻 sid 还是本作业的。

## 必读
- spec §12.12（整节，尤其 “Session identity”）、§12.2
- docs/adr/0016-interactive-jobs.md
- 源码：`crates/ych-platform/src/proc.rs`（`stat`、`session_members(sid, deadline)`、`PidFd::{open, signal, pid}`、`pidfd_supported`、`read_start`、`start_time`）

## 可改
- crates/ych-platform/src/proc.rs（可以拆出 `proc/session.rs`，在 proc.rs 里 `mod session; pub use session::*;`）

## 不可改
- 其他所有文件（P3-04 才接入 shim 和 `os.rs`）；不新增依赖；`unsafe` 只在 ych-platform 里、每处带 `// SAFETY:`

## 已定的做法
1. **`PidFd::exited(&self) -> bool`**：对 pidfd 做 `poll(POLLIN, 0)`（`nix::libc::poll`），可读 = 已退出（僵尸或已回收）。**不要**按数字 pid 查 `/proc`。
2. **`fn present(pid: u32, start: u64) -> bool`**：`read_start(pid, true) == Some(start)`，即数字 id 仍被这个进程占着（僵尸也算）。
3. **`pub struct Session { sid: u32, anchors: Vec<Anchor> }`**，`Anchor { fd: PidFd, start: u64 }`，第 0 个是闸门。`pub const MAX_ANCHORS: usize = 256`。实现 `Debug`。
   - `Session::pin_gate(gate: u32, start: u64) -> io::Result<Session>`：`PidFd::open(gate, Some(start))`，再确认 `stat(gate).session == gate`（闸门领导会话），`sid = gate`。
   - `fn identified(&self) -> bool`：有一个锚点 `present(pid, start)` 且 `stat(pid).session == sid`。
   - `fn gate_present(&self) -> bool`：锚点 0 满足上一条。
   - `fn verify(&self, pid: u32) -> Option<(PidFd, u64)>`（私有）：**严格按这个顺序**：`PidFd::open(pid, None)` → `stat(pid)` 会话为 sid 且状态不是 `Z`/`X` → 读它的启动时间 → `identified()`。任何一步失败返回 `None`。
   - `fn pin_members(&mut self) -> usize`：扫一遍 `session_members(sid, deadline)`（每次扫描用 `deadline = Instant::now() + 1 s`；`Some(members)` 是完整结果，`None` = 这一步无结果，本次不再加锚点），对未钉住的逐个 `verify`，通过就加入锚点（满 `MAX_ANCHORS` 就不再加）；返回锚点数。
   - `fn signal(&mut self, sig: Sig, spare_gate: bool) -> Result<usize, Unidentified>`：开始前 `identified()` 为假 → `Err(Unidentified)`。先经 pidfd 给每个仍 `present` 的已钉成员发信号（`spare_gate` 时跳过锚点 0），再扫 `session_members(sid, deadline)`（每次扫描 `now + 1 s`；`Some(members)` 是完整结果，`None` = 这一步无结果，本次不再发未钉住的成员）里没钉住的，逐个 `verify` 通过才发，并把它钉成锚点（未满时）。中途 `identified()` 变假就停下，返回 `Err(Unidentified)`。成功返回发出的个数。`pub struct Unidentified;`（`Debug`）。
   - `fn members_left(&mut self, spare_gate: bool) -> Option<usize>`：`identified()` 为假 → `None`；否则用一次 `session_members(sid, now + 1 s)` 按 `verify` 数出的成员数（`spare_gate` 时不算闸门）；扫描返回 `None` = 这一步无结果 → 也返回 `None`（调用方按步骤不成立处理，不当作 0 个成员）。
4. 所有信号都经成员自己的 `PidFd::signal`；不调用 `kill`/`killpg`。

## 要跑的命令（在 Linux 上；共享 target 目录，见 AGENTS.md “Building and testing”）
```sh
cargo test -p ych-platform --lib proc
./check
```
单元测试只能在 Linux 上跑（`#[cfg(all(test, target_os = "linux"))]`）。Linux 结果看 CI 评论 `<!-- ych-check -->`。

## 完成标准（每个都是 proc 的单元测试；测试里的会话用 `pre_exec` + `setsid` 建，参照 git 历史里 W0-04 删掉的 `signal_session_reaches_members_but_not_exceptions`）
- [ ] `exited_uses_the_pidfd`：子进程被杀、还没 `wait` 时 `exited()` 为真且 `present()` 为真；`wait` 之后 `exited()` 仍为真、`present()` 为假
- [ ] `members_signalled_gate_spared`：领导 + 一个成员；`signal(KILL, true)` 返回 1，成员死，领导活
- [ ] `pinned_member_survives_gate_death`：领导 + 成员 A；`pin_members()` 后杀掉并回收领导；`identified()` 仍为真；`signal(KILL, false)` 杀掉 A
- [ ] `no_anchor_means_no_signal`：领导 + A（钉住）+ B（在 `pin_members()` **之后**才启动，未钉住）；回收领导、杀掉 A 并等它从 `/proc` 消失；此时 B 的会话 id 仍是 sid，但 `signal(KILL, false)` 返回 `Err(Unidentified)`、`members_left` 为 `None`，**B 仍活着**（测试最后自己清理 B）
- [ ] `verify_order`：把 `verify` 的判定写成对观测值的纯函数（例如 `accept(candidate_stat, anchor_seen_after) -> bool`），单测覆盖：锚点在 → 接受；锚点不在 → 拒绝；锚点的会话已变（`setsid`）→ 拒绝；候选是僵尸 → 拒绝
- [ ] 不再有按数字 pid 或会话 id 直接发信号的代码路径（PR 里写明 grep `kill(`/`killpg` 的结果）
- [ ] 每次 `session_members` 都传截止时间（`now + 1 s`）；扫描返回 `None`（无结果）时 `pin_members`/`signal` 不再操作未钉住的成员，`members_left` 返回 `None`，不当作 0 个成员（`Some(vec![])` 才是确认没有成员）
- [ ] `eacces_probe_only_esrch_skips`（PR #48 第 8 轮低项）：在 `live_matching_with` 里，stat 读取遇到 `EACCES` 后改用 `getpgid`/`getsid` 探测。这一步的错误**只有 `ESRCH`** 才跳过这个 pid，其他错误一律使整次扫描返回 `None`，包括注入的 `ENOENT` 或 `NotFound`。现在这个分支复用了 `process_gone`，要改成单独判断 `ESRCH`。stat 读取本身遇到 `NotFound`/`ESRCH` 仍然跳过，不变
- [ ] Linux CI 绿；STATUS.md：只改本卡那一行

## 不在范围内
- 接入 shim、`os::signal_job` 和收尾顺序（P3-04）
