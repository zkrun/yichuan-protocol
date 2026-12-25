# 任务拆解与协作流程

本目录把剩余的工程拆成独立的任务卡，可以分给不同的 AI 并行完成。**认领和状态只记在根目录的 STATUS.md 里**；本文件只讲规则和依赖关系。

## 角色（2026-12-18 起；2026-12-20 改回半自动）

| 角色 | 职责 | 谁来当 | 在哪里跑 |
|---|---|---|---|
| 负责人 | 定方向、批准 ADR、决定暂停或恢复；**在 OpenChamber 里手动派卡、派审查、派修复轮**；需要集成者时开一次会话找它 | zk | 笔记本上的 OpenChamber |
| 集成者 | 写卡、拆卡、定设计；改 `ych-proto`、`spec/`、`docs/adr/` 和波次 0 的脚手架；审查之后发 **`集成者裁决：`必改清单**；**合并所有 PR**（实现卡和契约卡）。**只在负责人找它时运行**。**不实现卡、不审查** | `claude-opus-5-5` | 甲骨文主机（oci）。**那台机器上不跑完整编译和测试**（磁盘紧，还跑着服务）：确认代码只读源码和 PR 里的 CI 结果 |
| 实现者 | 领一张卡，在卡片的“可改”范围内完成，提交 PR；修复轮只改必改清单里的项 | `yichuan-implementer`：`deepseek-v4.1-flash`（high） | 负责人笔记本上的 OpenChamber |
| 审查者 | 第 1 轮按卡片完成标准全面审；第 2 轮只查必改清单和本轮新引入的回归。只报问题 | `yichuan-reviewer`：`gpt-6.2-sol`（xhigh），**只读**：不改文件、不提交 | 同上 |
| 真机验收 | **只做带 `needs-hark` 的 PR**：在 oci / mini / win（负责人的 Windows 笔记本）上按 PR 里的步骤验收，结果贴成 PR 评论。不裁决、不派卡、不合并 | Hark | oci、mini、win |

实现者和审查者必须是不同的模型（上面两个已满足）；换人时同样遵守。

## 半自动流程（2026-12-20 起）

取代 2026-12-19 的“全自动流程”：**Lead 定时巡检已废除**，Hark 不再当集成者。没有任何角色定时运行；下面每一步都由负责人在 OpenChamber 里手动触发，或开会话找集成者。集成者只在负责人开的交互会话里工作：**不无头运行**（不用 `claude -p`、不进 cron 或 CI）、**不定时**、不自己轮询 PR。

**每个 PR 最多 2 轮审查。**

1. **派卡**（负责人）：卡文件在 main 上、STATUS 里是 ⬜、“依赖”列的卡全是 ✅、“可改”范围不和在途的卡重叠，就用下面“怎样派卡”的提示派给 `yichuan-implementer`。
2. **第 1 轮审查**（负责人派）：PR 开出、CI 跑完后派 `yichuan-reviewer` 第 1 轮，按卡片完成标准全面审。
3. **集成者裁决**（负责人找集成者）：
   - 第 1 轮 `VERDICT: APPROVE`、CI 绿、`needs-hark` 已通过 → 集成者直接合并（第 6 步）。
   - 否则集成者在 PR 发一条评论，第一行 **`集成者裁决：`**，正文是**必改清单**：逐条编号，写明改哪里、怎么改、用哪个测试证明。审查里还没解决的每条意见都要有去处：进必改清单；或**转后续卡**（写卡号，集成者在同一次会话里把卡推到 main）；或**不改**（一句理由）。清单没列的意见，这个 PR 不再处理。
   - 清单里没有必改项（只有转后续卡和不改）→ CI 绿就直接合并。
4. **修复轮**（负责人派）：实现者只改必改清单里的项，不扩大范围；不删除、不跳过、不放宽任何测试。
5. **第 2 轮审查**（负责人派）：审查者**只查两件事**：① 必改清单逐条是否闭合；② 这轮修复的 diff 有没有新引入回归。别的新发现写在审查记录末尾的“转后续”一节，不影响结论。
6. **合并**（集成者）：第 2 轮是最后一轮，**不派第 3 轮**。必改项都闭合、没有新回归、CI 绿、`needs-hark` 已通过 → 合并。还有没闭合的项或新回归：契约、卡片、spec 文字上的，集成者自己在分支上补完再合并；要改实现代码的，集成者写成后续卡、在 PR 里写明后合并，问题严重到不能先合并时就关掉 PR，按新卡重做。

**CI 这一关**（集成者的令牌读不了 Actions API）：
- PR 没改 `.github/workflows/**`、`.github/scripts/**` 和 `check`：看 `github-actions[bot]` 发的 `<!-- ych-check -->` 评论，`Commit` 行等于 PR 当前头提交，并且是 ✅。这时 PR 跑的是 main 上的工作流，评论可以当凭据。
- PR 改了其中任何一个：评论不能自证。要由审查者在审查记录里写出用 Actions API 核对的运行号、`head_sha`、`conclusion`，或者由负责人贴出来；集成者还要读工作流的 diff。

**真机这一关**：PR 带 `needs-hark` 时，Hark 最新一条验收评论是“真机验收：通过”，测的是当前头提交；不带标签这一关算通过。

**合并做法**（集成者）：`git merge --no-ff origin/task/<ID>`（只有 STATUS.md 冲突时保留两边的行），提交信息 `Merge <ID>: <标题> (#<编号>)`，末尾写 `Implemented-by:`、`Reviewed-by:`（真实模型名 + 平台）和 `Model: claude-opus-5-5`；同一个合并提交里把 STATUS 那一行改成 `✅ #<编号>`，推 main。然后去掉 `needs-hark` 标签、删掉那张卡的 worktree。

**集成者提交的作者**（负责人 2026-12-24 同意）：集成者自己写的提交（合并、裁决、卡片、spec/ADR、STATUS）主作者写 `Claude <noreply@anthropic.com>`，提交者仍是负责人的账号，末尾加 `Co-Authored-By: zkrun <63099094+zkrun@users.noreply.github.com>`。做法是在 `git merge` / `git commit` 前设 `GIT_AUTHOR_NAME=Claude GIT_AUTHOR_EMAIL=noreply@anthropic.com`，不改 git 配置。实现者的提交照旧，已有历史不改写。

**main 变红就停**：main 上最近一次 CI 失败时不再合并、不再派新卡，等负责人找集成者处理。

标签：`needs-hark`（要真机验收）。`needs-integrator` 和 `ready-for-review` 已不再使用。

## 规则

1. **契约先行**：`ych-proto`、`spec/`、`docs/adr/` 只有集成者能改。实现中发现接口不够用，就停下来，在 PR 里写明，交给集成者处理。
2. **测试先行**：测试向量（`spec/vectors/`）由集成者事先写好，实现者不许改，只能新增。一致性测试目前只有名字和 `unimplemented!()` 占位，函数体由实现者按规范填写，规则如下：
   - 断言必须直接对应规范条文或卡片的完成标准；PR 描述里逐个测试写明“对应 spec §x.y 的哪一句”。
   - **审查者必须先审测试，再审实现**：测试没有覆盖规范要求、或者断言写得过松（例如只检查“没报错”），一律判“需修改”。
   - 空测试、只断言 `true` 的测试，都不算变绿。
3. **一卡一 PR**，分支名 `task/<卡片 ID>`。PR 描述按 `.github/pull_request_template.md` 填写；开工前先拉最新 main。**合并条件之一是 Linux CI 绿**：W0-05 合并后由 CI 在 PR 上跑 `./check`，以那次 Actions 运行的结论为准（评论 `<!-- ych-check -->` 只是诊断）；在那之前要一份 Linux 机器或 WSL2 上的完整 `./check` 结果（AGENTS.md “Building and testing”）。Windows 上跑不了 Linux 专属的测试（shim、信号、tmux、`/proc`），在 PR 里如实写明哪些没跑；集成者不补跑。
4. **文件互斥**：开工前在 STATUS.md 认领；两张卡的“可改”范围有重叠时，集成者在卡的“依赖”里排先后，负责人不同时派它们。
5. **不新增依赖**，除非卡片写明已批准。
6. **结果不明时先查，不重做**：这同样适用于开发过程。不确定一件事做没做完，先看 STATUS 和 git log。
7. **编译规则**（AGENTS.md “Building and testing”）：一台机器一个克隆，所有 worktree 共用同一个 target 目录；不要为了编译在临时目录另克隆；PR 合并或放弃后删掉它的 worktree。

## 留名规则（实现者、审查者、集成者都必须遵守）

每个参与者都要留下**真实的模型名称**：现在是实现者 `deepseek-v4.1-flash`、审查者 `gpt-6.2-sol`、集成者 `claude-opus-5-5`（`Model:` 行照这个原样写）。提交信息的 `Model:` 行只写模型名（例如 `Model: deepseek-v4.1-flash`）；STATUS 和 PR 里在后面加平台，例如 `deepseek-v4.1-flash via OpenChamber`。OpenChamber 里的代理名（`yichuan-implementer`）不是模型名，不能代替它。

| 何处 | 实现者 | 审查者 | 合并者（集成者） |
|---|---|---|---|
| STATUS.md 任务表 | 认领时填“实现者”列 | （只读；“审查者”列由合并者照审查记录填） | 合并时填“审查者”列，状态改为 ✅ |
| 每个提交的提交信息末尾 | `Model: deepseek-v4.1-flash` | （审查者只读，不提交） | `Model: <自己的模型名>` |
| PR 描述 | 填“实现者模型” | 在审查记录开头写“审查者模型” | — |
| 合并提交 | — | — | 写 `Implemented-by: <实现者模型>` 和 `Reviewed-by: <审查者模型>` |

- 审查记录写在 PR 里；没有托管平台时，审查者把记录提交到 `docs/reviews/<卡片 ID>.md`，格式见 `docs/reviews/TEMPLATE.md`。
- **缺少模型名称的 PR 或审查，不合并**。
- 实现者和审查者的模型 ID 不能相同（同一家厂商的不同模型可以）。
- 集成者自己做的波次 0 也要由另一个模型审查，同样留名。
- 仓库自带提交钩子：克隆后执行一次 `git config core.hooksPath .githooks`，之后缺少 `Model:` 的提交会被拒绝。

## 波次与依赖

```mermaid
flowchart LR
  W001[W0-01 P1b 契约] --> P1b01[P1b-01 视图算法]
  W001 --> P1b02[P1b-02 打码引擎]
  W001 --> P1b03[P1b-03 持久去重]
  W001 --> P1b04[P1b-04 日志滚动]
  W001 --> P1b05[P1b-05 清理后台]
  W001 --> P1b06[P1b-06 会话吸附]
  W001 --> P1b09[P1b-09 doctor/schema]
  W001 --> P1b10[P1b-10 enroll/systemd]
  P1b02 --> P1b02b[P1b-02b 登记 ID 预定]
  P1b02b --> P1b07[P1b-07 sudo/秘密]
  P1b07 --> P1b02c[P1b-02c 流式只扣前缀]
  R00[R-00 审查 P1a] --> R01[R-01 P1a 加固]
  P1b01 --> P1b08[P1b-08 接入视图与打码]
  P1b02 --> P1b08
  P1b04 --> P1b08
  P1b08 --> P1b11[P1b-11 AGENT.md]
  P1b07 --> P1b11

  W001 --> W002[W0-02 P2 契约]
  W001 --> W003[W0-03 平台抽象]
  W002 --> P201[P2-01 bearer/hostID]
  W002 --> P202[P2-02 编码]
  W002 --> P205[P2-05 journal/undo]
  W002 --> P206[P2-06 续传]
  W002 --> P208[P2-08 lockdown]
  W002 --> P209[P2-09 机器状态]
  P1b02 --> P203[P2-03 文件读取]
  P202 --> P203
  P203 --> P204[P2-04 写入/编辑/占位符]
  P1b03 --> P207[P2-07 op.get/pending]
  P201 --> P210[P2-10 Cloudflare 实测]
  P203 -.->|get 的测试| P206
  P204 -.->|undo 的测试| P205
  P201 -.->|check_order_priority| P208
  P205 -.->|非 exec 键的测试| P207
  W002 --> P211[P2-11 按行/grep 取输出]
  W003 --> WIN[Windows 线 W-01…（W0-03 产出）]

  W004[W0-04 P3 契约] --> P301[P3-01 stdin/job.input]
  W004 --> P302[P3-02 提示行识别]
  W004 --> P306[P3-06 机器侧 wait]
  W004 --> P309[P3-09 会话身份]
  W004 --> P310[P3-10 屏幕窗口打码]
  W004 --> P222[P2-22 keep_background 有界收尾]
  P222 -.->|shim.rs| P301
  P301 --> P303[P3-03 awaiting_input]
  P301 --> P311[P3-11 job.input 收尾]
  P309 --> P312[P3-12 钉住表清理]
  P311 --> P308
  P312 --> P308
  P302 --> P303
  P301 --> P304[P3-04 tmux 终端作业]
  P304 --> P313[P3-13 终端作业收尾]
  P313 --> P308
  P306 --> P314[P3-14 wait 收尾]
  P314 --> P308
  P309 --> P304
  P310 --> P304
  P303 --> P305[P3-05 job.screen/终端提示]
  P304 --> P305
  P303 --> P307[P3-07 CLI in/wait/pending]
  P304 --> P307
  P306 --> P307
  P305 --> P308[P3-08 AGENT.md 与真机验收]
  P307 --> P308
  P305 --> P224[P2-24 CLI 管道断开]
  P307 --> P224
```

**P3 并行度**（按上图的纯依赖算）：W0-04 合并后可同时开 P2-22、P3-02、P3-06、P3-09、P3-10；P2-22 合并后开 P3-01（两张卡都改 `shim.rs`）；P3-01 和 P3-02 都合并后开 P3-03；P3-01、P3-09、P3-10 都合并后开 P3-04；P3-03 和 P3-04 都合并后开 P3-05，再加上 P3-06 就开 P3-07；P3-01 合并后开 P3-11，P3-09 合并后开 P3-12，P3-04 合并后开 P3-13，P3-06 合并后开 P3-14（都是终审转来的小卡，P3-08 之前合并）；P3-15（#79 第一次真机验收的后续）在 P3-08 第二次验收之前合并；P3-08 最后。
**共享文件**：每个可改的文件同一时间只属于一张卡，后一张卡等前一张合并：`crates/ych-platform/src/shim.rs` P2-22 → P3-01 → P3-04（`pty/shim.rs`、`pty/bounded.rs` P3-04 → P3-13；`pty/shim.rs` 再 → P3-15）；`wait/**`、`conformance_p3/wait.rs` P3-06 → P3-14（P3-14 另可改 `lib.rs` 里 `State::sessions` 那一个字段和构造行，集成者给的例外）；`jobs/awaiting.rs`、`probe.rs` P3-03 → P3-05；`pty.rs` 只归 P3-04（P3-05 只调用 `capture`）；`proc.rs` 只归 P3-09（会话身份；其他 P3 卡只调用），`proc/session.rs` P3-09 → P3-12 → P3-13（只把 `identified` 改成公开）；`jobs/input.rs`、`conformance_p3/input.rs` P3-01 → P3-11；`ych-text/src/screen.rs` 只归 P3-10（`mask_window`；`mask_rows`、`fit` 不变）。只归集成者（W0-04 已写好 P3 需要的部分）：`joblog.rs` 与 `joblog/**`、`journal.rs` 与 `journal/**`、`jobs/store.rs`、`jobs/state.rs`、`jobs/lastline.rs`、`jobs/exec.rs`、`ych-server/src/lib.rs`、`p2_harness.rs`；**唯一的例外**：`ych-client/src/lib.rs` 归集成者，但 P3-07 可以在里面改“记录 pending 时对 `job.input` 取出 `job`”那几行（卡上写明的范围），不能动别处。
**STATUS.md**：实现者只改自己那张卡的那一行；“当前阶段”和 P3 验收表（C1–C3）只由集成者在合并时改。P3-08 不改 STATUS：它交验收证据（`docs/reviews/P3-08-trial.md` 里的试用记录和真机命令输出），集成者核对后打勾。
**W0-05 Linux CI** 与其他卡没有依赖，先做：它合并之后，每个 PR 都由 CI 在 Linux 上跑 `./check` 并把结果写成 PR 评论（`<!-- ych-check -->`），规则 3 要的 Linux 结果就从这里来。

**可以同时开工的最大并行度**：W0-01 合并后有 8 张卡（P1b-01…06、09、10）；W0-02 合并后又多 6 张。

### Windows 线（P4；契约 W-00，规范 spec §12.3，ADR-0017）

上图里的 `WIN` 节点展开如下（W-00 由集成者合并；其余卡都派给 `yichuan-implementer`）：

```mermaid
flowchart LR
  W003[W0-03 平台抽象] --> W00[W-00 Windows 契约]
  W00 --> W006[W0-06 Windows CI]
  W006 --> W01[W-01 骨架/进程身份]
  W01 --> W02[W-02 Windows shim]
  W004[W0-04 输入契约 rev 4] --> W02
  P301[P3-01 输入修订] --> W02
  P221[P2-21 刷新计入请求时限] --> W05c[W-05c host.info]
  W01 --> W05c
  W02 --> W03[W-03 PowerShell/sticky]
  W02 --> W04[W-04 信号/panic]
  W02 --> W05[W-05 私有目录/秘密]
  W05 --> W05b[W-05b 文件 DACL]
  W03 --> W06[W-06 服务]
  W04 --> W06
  W05b --> W06
  W05c --> W06
  W06 --> W07[W-07 免密码安装/真机]
```

**Windows 验证**：W0-06 合并后，`check.yml` 的同一次运行里多一个 `windows` job（windows-latest），集成者核对的 `conclusion` 同时覆盖 Linux 和 Windows，三关规则不变；Windows 的诊断在 `<!-- ych-check-windows -->` 评论里。每张 W 卡写明怎么验证：Actions，或笔记本真机（`needs-hark`，主机 win，Hark 执行，只有 W-07 需要）。W0-06 改 `.github/**`，按第 5 步由集成者合并。
**Windows 线并行度**：W-01 与 P2-21 合并后开 W-05c；W-02 要等 W-01、**#48（W0-04 rev 4）** 与 **P3-01**（真实 `exec` 的 `{text}` 写入 `<job>/stdin`）都合并后才开（#48 或 P3-01 合并前不派 W-02；`stdin` 的 `ShimStdin` 由 #48 定；P3-01 合并前也不写真实 `exec` 端到端 `{text}` 测试）；W-02 合并后开 W-03、W-04、W-05（同时最多 3 张实现卡，P3 和 W 线一起算）；W-05 合并后开 W-05b；W-03、W-04、W-05b、W-05c 都合并后开 W-06。和 P3 卡的文件重叠照上一节的规则由负责人排先后；W-02 的依赖在 STATUS 表里写成 `W-01, W0-04 (#48), P3-01`。
**共享文件（Windows 线）**：`crates/ych-platform/src/windows/` 每个文件只归一张卡：`mod.rs`、`proc.rs`、`spawn.rs`、`security.rs` 归 W-01（之后的卡只在 `mod.rs` 里加 `mod` 行，W-04 改 `signal_job` 那一行委托；W-02 可以在 `proc.rs` 新增函数）；`job.rs`、`cmdline.rs` 归 W-02（W-04 只新增一个测试用函数）；`shim.rs` W-02 → W-05（只加载入秘密那一段）；`shell.rs` 和 `src/hostenv.rs` 归 W-03；`signal.rs`、`account.rs` 归 W-04；`secrets.rs`、`acl.rs`、`console.rs` 和 `src/secret_store.rs` 归 W-05；`fsx.rs` 归 W-05b；`disk.rs`、`sysinfo.rs` 归 W-05c；`service.rs` 归 W-06；`task.rs` 归 W-07，`account.rs` W-04 → W-07。`crates/ych-platform/Cargo.toml` 的 `windows-sys` feature 由 W-01 一次开齐，后面的卡只在缺的时候加一项，**不算文件重叠**（合并冲突保留两边）。`conformance_win/` 的模块文件由 W0-06 建好，每张卡只改自己的那个。服务端和 CLI 里 W 卡能碰的行逐张写在卡上，其中 `jobs/exec.rs`（W-03）、`jobs/store.rs`、`journal.rs`、`lib.rs`（W-05，W-06 的 `run_with_ready` + Windows `terminate`）是 P3 期间归集成者的文件，这几处是集成者给的例外，只能改卡上写明的行。和 P3 卡的文件重叠（`os.rs` 的 Unix `signal_job`：W-04 与 P3-04；`os.rs` 的 `bash_or_sh` 加 `#[cfg(not(windows))]` 及其调用处：W-01 ✅ #68；`docs/AGENT.md`：W-03 与 P3-08；`ych-cli/src/main.rs`：W-04、W-05、W-06 与 P3-07）照第 2 步的规则由负责人排先后。

## 写卡要求（集成者）

- 卡写在 `docs/tasks/<ID>.md`，**派卡前推到 main**（契约波的卡随契约 PR 一起合并）；STATUS 任务表里加一行。
- **一次写完一批**：集成者每次会话写完下一批能连续做完的卡，连同它们的前置（契约、共享接口、拆分卡）；“依赖”列只写卡片 ID，负责人只看这一列决定什么时候派。
- 卡必须让实现者不用来问：目标、必读、可改 / 不可改、已定的做法、**完成标准**，以及**要跑的命令**（具体到 `cargo test -p <crate> --test <name> <filter>` 和 `./check`），哪些测试只能在 Linux 上跑。
- 需要真机的卡写一节“真机验收”：在哪台主机、前置条件、逐条命令和预期输出。实现者照抄进 PR。
- 遇到只能靠猜的地方，宁可在卡里写死一个决定，也不要留给实现者判断。

## 怎样派卡（OpenChamber；负责人用这些提示）

给 `yichuan-implementer`（新卡；替换卡片 ID）：

> 在仓库 zkrun/yichuan-protocol 完成任务卡 docs/tasks/<卡片 ID>.md，按 AGENTS.md 和 docs/tasks/README.md 的流程做：先拉 main，在 STATUS.md 认领，分支 `task/<卡片 ID>`，只改卡上“可改”的文件，跑卡上列出的命令和 `./check`，按模板开 PR（实现者模型写 `deepseek-v4.1-flash via OpenChamber`）。卡上有“真机验收”就给 PR 打 `needs-hark` 标签并把步骤写进 PR。

给 `yichuan-implementer`（修复轮，按集成者裁决）：

> 按 PR #<编号> 里集成者最新一条“集成者裁决：”评论修复 task/<卡片 ID>：只改必改清单里的项，包括它点名要改的卡片、spec 段落和代码；清单里写“转后续卡”或“不改”的不动，清单没提到的文件不动；不删除、不跳过、不放宽任何测试；跑卡上列出的命令和 `./check`；在 PR 回复里按清单编号逐条写明怎么改的、哪个测试覆盖它。

给 `yichuan-reviewer`（第 1 轮；只读）：

> 审查 zkrun/yichuan-protocol 的 PR #<编号>（task/<卡片 ID>，第 1 轮），按 docs/tasks/README.md 的“审查规则”做，对照卡片完成标准全面审。不要修改任何文件。审查记录发成 PR 评论，开头写“审查者模型：gpt-6.2-sol via OpenChamber”和审的提交号，最后一行写 `VERDICT: APPROVE`、`VERDICT: CONDITIONAL` 或 `VERDICT: CHANGES`。

给 `yichuan-reviewer`（第 2 轮；只读）：

> 复审 zkrun/yichuan-protocol 的 PR #<编号>（task/<卡片 ID>，第 2 轮，最后一轮）。只查两件事：① 集成者最新一条“集成者裁决：”的必改清单逐条是否闭合（按编号写“闭合”或“未闭合 + 原因”）；② 上次审查之后的提交 diff 有没有新引入回归。其他新发现写在末尾“转后续”一节，不影响结论。不要修改任何文件。开头写“审查者模型：gpt-6.2-sol via OpenChamber”和审的提交号，最后一行写 `VERDICT: APPROVE`（全部闭合、无新回归）或 `VERDICT: CHANGES`。

## 真机验收（`needs-hark`）

- 卡上有“真机验收”一节的 PR，实现者打上标签 **`needs-hark`**，并在 PR 描述的“真机验收步骤”里写清主机（oci / mini / win）、前置条件、命令和预期结果。
- Hark 按步骤执行，把结果（命令、输出、版本、时间）贴成 PR 评论，第一行写 **“真机验收：通过”** 或 **“真机验收：不通过”**，第二行写测的提交号。不通过时写清哪一步、实际输出。
- 集成者在审查通过、CI 绿**且** Hark 对当前头提交的评论为通过之后才合并，合并后去掉标签。Hark 只做验收，不裁决、不合并。验收中改了主机配置的，步骤里要写怎么恢复。

## 审查规则

- 审查记录开头写上你的模型 ID（必须和实现者不同）。审查者只读：不改文件、不提交、不推分支。
- 先审测试再审实现（规则 2）。
- 对照卡片的完成标准逐条核对，检查改动是否超出“可改”范围。
- 能跑就运行 `./check` 和卡片点名的测试（用共享 target 目录，见 AGENTS.md），跑不了要写明；Linux 专属的测试跑没跑、在哪跑的，单独写一行。
- 指出安全问题：秘密泄露、注入、进程泄漏、竞态。
- 只报问题，不改代码。审查记录发成 PR 评论；发不了就交给负责人转贴。

**威胁模型**：遮蔽只防意外暴露（spec §4 第 4 条），不防有人刻意构造输出来绕过。spec 写明的已知限制（例如 §13.2 “Known limit”）不算缺陷。

**严重度**（每条都要标，并引用对应的 spec 条款）：
- **高**：spec 明确保证、而且正常程序会产生的输入，导致秘密泄露、数据损坏、进程泄漏或死锁。
- **中**：spec 范围内的错误行为（结果错、ID 错、误遮影响可用性、性能差一个数量级以上），**或**只有刻意构造的输入才能触发的泄露（例如为绕过窗口填充数万字节空白）。后一种要写明“构造输入”。
- **低**：风格、命名、非阻塞的测试补强。
- **spec 问题**：spec 没覆盖，或实现只能靠猜测才能满足，或你认为 spec 本身应该改。**这一类不退回给实现者**，由集成者裁决。

**结论**三选一，审查记录最后一行写对应的机读结论（集成者看这一行）：
- **通过**（`VERDICT: APPROVE`）：没有问题，或只剩低。
- **有条件通过**（`VERDICT: CONDITIONAL`）：只剩低、spec 问题，或集成者已经列为后续卡的项。由集成者在裁决里处理。
- **需修改**（`VERDICT: CHANGES`）：有高，或有卡片完成标准范围内的中。

## 轮数上限与后续卡

- **每个 PR 最多 2 轮审查**（“半自动流程”第 2–6 步）。第 2 轮只查必改清单和本轮新引入的回归；审查者不再写“熔断：”行，也不重开已经由裁决定了去处的意见。
- 不进必改清单的意见转后续卡，由集成者写成卡推到 main；低和非阻塞的补强一律这样处理，不拖住当前 PR。
- 一轮修复让某个文件从 1500 行以内变成超过 1500 行，审查者记为“中”（开工前就超过的文件不算，由集成者另开拆分卡）。

实现者遇到只能绕路（例如拼合成文本再反解析）或靠猜测（例如根据窗口内标点推断窗口外的结构）才能满足的要求时，**停下来在 PR 里写“待集成者决策”**，不要自己发明启发式。卡片的“不可改”范围挡住了正确做法时也一样。负责人看到后找集成者裁决。

## 模型分工

- 所有实现卡都由负责人派给 `yichuan-implementer`（`deepseek-v4.1-flash`），所有审查都派给 `yichuan-reviewer`（`gpt-6.2-sol`）。卡片上的“建议执行者”只说明难度，不再用来选模型。
- 集成者只做波次 0、契约和跨 crate 的接口决定；跨 crate 的**实现**也写成卡。
- 一张卡同一时间只有一个实现会话；能并行的卡（见上面的依赖图）可以开多个会话，各用自己的 worktree。
