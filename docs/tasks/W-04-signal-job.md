# W-04 给作业发信号：三态结果、Windows 投递、`ych panic` 报告失败

- 阶段 / 波次：P4 / 3
- 依赖：W-02
- 执行者：`yichuan-implementer`（难度：中等偏高（信号与清理范围））
- 预估：4 h

## 目标
`Os::signal_job` 从 `bool` 改成三态（送到了 / 作业已经没了 / 被拒绝），再加一个“这个平台不投递这种信号”。Windows 版在 W-02 核验过的那个 Job 句柄上调用 `TerminateJobObject`。`job.signal` 按 spec §12.3 回答。`ych panic` 清理不了的作业要报告出来，以 1 退出，不能当作成功。

## 必读
- spec §12（`job.signal`）、§12.3（“Identity”“Signals and timeouts”“Exit records”“Lockdown”）、§17.4
- docs/tasks/W-00-windows-profile.md 决定 1、3、4
- `crates/ych-platform/src/os.rs`（`signal_job` 文档和 Unix 实现、测试 `signal_job_refuses_unverified_leaders`）、`windows/job.rs`（W-02：`open_verified`、`active_processes`、`TERM_CODE`、`KILL_CODE`）、`windows/security.rs`（W-01：`current_user_sid`）、`windows/signal.rs`（桩）、`crates/ych-server/src/config.rs`（相对路径规则，第 72–82 行）
- `crates/ych-server/src/jobs/signal.rs`、`lockdown.rs`；`crates/ych-cli/src/main.rs` 的 `Cmd::Panic` 分支

## 可改
- crates/ych-platform/src/os.rs：`Delivery` 类型、`signal_job` 的签名和文档、`Stop` 与 `kill_and_confirm`、Unix 实现的返回值映射、它的测试
- crates/ych-platform/src/windows/signal.rs、windows/account.rs（新，见第 5 条：`ServiceConfig` / `service_config`、`DAEMON_CONFIG_FLAG` / `daemon_config_arg`、仅 debug 的固定值测试实现）、windows/mod.rs（只改 `signal_job` 那一行委托并加 `mod account;` / 需要的 `pub use`）、windows/job.rs（只新增一个测试用的函数，见完成标准）
- crates/ych-server/src/jobs/signal.rs、crates/ych-server/src/lockdown.rs
- crates/ych-cli/src/main.rs：只改 `Cmd::Lockdown`、`Cmd::Panic`、`Cmd::Unlock` 分支和 `local_state_dir` 辅助（把 state 解析为绝对路径后交身份检查，见第 5 条）
- crates/ych-cli/tests/conformance_win/signal.rs；现有测试上 `ignore = "W-04: …"` 的那一行
- STATUS.md 本卡一行

## 不可改
- `windows/job.rs` 已有的核验逻辑（有问题就停下交给集成者）、`shim.rs`、`lib.rs`、ych-proto、spec、ADR、`p2_harness.rs`
- 不新增依赖

## 已定的做法
1. **类型**（os.rs）：
   ```rust
   #[derive(Debug, Clone, Copy, PartialEq, Eq)]
   pub enum Delivery { Delivered, Gone, Refused, Unsupported }
   fn signal_job(pid: &PidInfo, sig: Sig) -> Delivery;
   ```
   文档写清：`Delivered` = 核验通过且送到了（Windows 上只有 `TerminateJobObject` 成功才是）；`Gone` = 作业的进程已经不在（没有可发的对象）；`Refused` = 记录不完整或改过、核验不符、查询失败、没有权限，作业可能还在跑；`Unsupported` = 本平台不投递这种信号（Windows 的 INT/HUP）。
2. **Unix 映射**（Unix 不产生 `Refused`）：`Delivered` 仅当 `child_pid == pgid`、`child_start: Some(s)`、`leader_start(child_pid) == Some(s)` 且 `signal_group(pgid, sig)` 成功；其余情况——`child_pid != pgid`、`child_start: None`、`leader_start` 为 `None` 或不等于 `child_start`、`signal_group` 的任何错误（含 `ESRCH`）——一律 `Gone`。既有测试 `signal_job_refuses_unverified_leaders` 改成断言三态：上述未核验情形都是 `Gone`，正确记录是 `Delivered`，绝不返回 `Refused`；Linux 的 `ych panic` 因此不列出任何 `Refused` 作业，退出码与退出记录同现在。
3. **Windows**（signal.rs）：`Int` / `Hup` → `Unsupported`，什么也不做。`Term` / `Kill` → `job::open_verified(pid)`（W-02，三分类）：`Verify::Gone` → `Gone`；`Verify::Refused(_)` → `Refused`；`Ok(job)` → 在**同一个句柄**上 `TerminateJobObject(job, TERM_CODE 或 KILL_CODE)`，成功 → `Delivered`，失败 → `Refused`；句柄在返回前关闭。
4. **`job.signal`**（jobs/signal.rs）：`delivered = os::signal_job(&pid, sig) == Delivery::Delivered`，其他不变。
5. **`ych panic`**（lockdown.rs + main.rs + `windows/account.rs`）：
   - **身份绑定**（spec §12.3 “Accounts”“Lockdown”）：`ych lockdown`、`ych unlock`、`ych panic` 在做任何写操作（锁文件、journal、作业信号）之前，先把 state 路径解析为绝对路径（相对路径按当前工作目录解析后规范化），再校验身份：读 `<state>\service.json`（由安装命令 W-06 写在服务自己的 state 根下、受私有 DACL 保护），取其中的服务账号 SID 和 state 绝对路径；通过平台查询接口 `service_config("ych") -> ServiceConfig { start_name, binary_path }` 取服务 `ych` 的 `lpServiceStartName` 与 `lpBinaryPathName`：`start_name` 解析为 SID 与 `service.json` 的 SID 交叉核对；从 `binary_path`（ImagePath）取 `--daemon-config` 后的配置文件路径并读该配置，按现有“相对路径相对于配置文件所在目录”的规则（`crates/ych-server/src/config.rs` 第 72–82 行）解出服务实际 state 绝对路径，必须等于 `service.json` 记录的绝对路径；调用者 token 的用户 SID 必须等于该 SID。三者——SID、`service.json` 的 `state_dir`、服务实际 state——**任一不符**即 `Refused`，在写入前判定。调用者 `--config` 里的 `run_as` **不被信任**（不参与校验），调用者传入配置解析出的 state 绝对路径也必须等于 `service.json` 记录的绝对路径（复制带相对路径的配置到别处不能把命中 state 改到别处）。`service.json` 缺失、损坏、SID 或路径不一致、服务的 `binary_path` 里缺 `--daemon-config`、配置文件读不出或解析失败、`service_config` 查询失败或 `start_name` 解析失败、调用者 token SID 不符，都在任何写之前报 `Refused`（stderr 打印 `ych <cmd>: refused: this command must be run as the service account`），退出码 1，锁文件与 journal 不动。Windows 上新增 `windows/account.rs`：`pub struct ServiceConfig { pub start_name: String, pub binary_path: String }`；`pub fn service_config(service_name: &str) -> io::Result<ServiceConfig>`（**真实实现**调 `QueryServiceConfigW` 返回 `lpServiceStartName` 与 `lpBinaryPathName`，查询失败原样返回错误；**测试实现**在 `cfg(debug_assertions)` 下按固定值返回，例如经测试钩子 `YCH_TEST_SERVICE_CONFIG=<start_name>|<binary_path>` 或单元测试注入的查询函数，不查 SCM、不依赖 W-06 安装的服务）；`pub const DAEMON_CONFIG_FLAG: &str = "--daemon-config"` 与 `pub fn daemon_config_arg(config: &Path) -> String`（生成服务命令行参数与引号，和 Rust 解析端用同一常量/构造函数；W-06 的 `install.ps1` 是 PowerShell，不共用这份代码，它的输出由 W-06 的 `install_binpath_round_trips` 用这里的解析函数验证）；`pub fn account_sid(name: &str) -> io::Result<String>`（`name` 以 `S-1-` 开头时经 `ConvertStringSidToSidW` 规范化；`LocalSystem` / `SYSTEM` / `NT AUTHORITY\SYSTEM` → `S-1-5-18`；否则 `LookupAccountNameW` + `ConvertSidToStringSidW`）；上层身份校验函数（`pub fn check_service_account(state_dir: &Path) -> io::Result<()>` 及供测试传查询实现的变体如 `check_service_account_with(state_dir, &query)`）：调用 `service_config("ych")`，在**上层**按现有配置规则解析 `binary_path` 里的 `--daemon-config`（用上面的常量/解析构造函数），解析失败即错误；再核对 `service.json`（字段 `sid`、`state_dir`）、SCM 的 SID 与实际 state 三项并比较 `current_user_sid()`。`local_state_dir` 把解析后的 state 绝对路径交给这几个分支，不读取配置里的 `run_as` 做授权。W-04 的单元/集成测试用**测试实现**提供独立正向夹具（SID 一致、路径一致 → 通过；各类不符 → `Refused`），不依赖 W-06；真机与 W-06 服务测试用真实 SCM 复验。Linux 上不做这个检查（行为不变）。
   - **投递与确认**（spec §12.3 “Lockdown”）：Windows 上 `ych panic` 对每个没有 `exit.json` 的作业，经 `job::open_verified(pid)` 核验后在同一个 Job 句柄上 `TerminateJobObject(job, KILL_CODE)`；**投递成功后必须轮询该句柄的 `ActiveProcesses` 归零**（有界 10 s，例如每 20 ms 查询一次）才把作业算作 stopped / 可返回 0。超时 → 记为 **delivered but not stopped**（独立的失败，**不写入 refused 列表**，退出非零）；查询 `ActiveProcesses` 失败、枚举 `jobs` 目录失败等枚举/查询错误一律使命令失败（返回错误、退出非零），绝不当成 0。只有 `Verify::Refused`（含缺失/不可读 `pid.json`）才记入 refused 列表。`pid.json` 缺失或读不出 → refused（**不跳过**；Linux 照旧跳过，行为不变）；`os::signal_job` 返回 `Delivery::Refused` → refused。Windows 上次的未停作业在重跑 `ych panic` 时对同一 Job 的 `ActiveProcesses > 0` 再次投递并轮询归零，归零返回 0；未解除的 refused 项仍返回非零。Linux/Unix 行为不变，不产生 `Refused`。
   - **接口**：`os.rs` 增加 `pub enum Stop { Stopped, Gone, Refused, NotStopped }` 和 `pub fn kill_and_confirm(pid: &PidInfo, timeout: std::time::Duration) -> io::Result<Stop>`（Windows：`open_verified` → `Gone`/`Refused`/句柄；`TerminateJobObject` 失败 → `Refused`；成功后在同一个句柄上轮询 `ActiveProcesses == 0` 到 `timeout` → `Stopped`，超时 → `NotStopped`，查询失败 → `Err`；Unix：`signal_job(Kill)` 的 `Delivered` → `Stopped`，`Gone` → `Gone`，不返回 `Refused`/`NotStopped`，不增加等待）。`lockdown.rs` 的 `kill_running_jobs` 返回 `io::Result<Vec<Stop>>` 或收集 refused/not_stopped 两个列表；`pub struct PanicReport { pub refused: Vec<String>, pub not_stopped: Vec<String> }`，`pub fn panic(state_dir) -> io::Result<PanicReport>`：**先** `write_lock(state_dir, true)?`（授权的 panic 先写锁成功），第一轮，睡 1 s，第二轮；返回第二轮仍为 `Refused` 且仍没有 `exit.json` 的作业（入 `refused`）和仍为 `NotStopped` 且仍没有 `exit.json` 的作业（入 `not_stopped`），各自排好序、去重；`refused` 只含 `Refused`，`not_stopped` 只含 delivered-but-not-stopped。锁保留（投递失败也保留）。
   - **main.rs**：`Cmd::Lockdown` / `Cmd::Unlock` / `Cmd::Panic` 先过身份检查；`Cmd::Panic` 授权后 `let report = ych_server::lockdown::panic(&dir)?;` 照常写 journal 的 `panic` 事件；`report.refused` 非空 → stderr 打印 `ych panic: could not stop j3, j7 (not verified or access denied); the host stays locked`；`report.not_stopped` 非空 → stderr 打印 `ych panic: delivered but not stopped: j5, j9; rerun ych panic to confirm`（不列进 refused 行）；任一非空或出错 → 退出码 1；两个都为空且无错误 → 0。Windows 上只有 `ActiveProcesses == 0`（确认）或 `Gone` 才可能返回 0；未停时**重跑** `ych panic` 对同一 Job 的 `ActiveProcesses > 0` 再次投递并轮询归零，归零返回 0；未解除的 refused 项仍返回非零（`not_stopped` 不是 refused，重跑不被 refused 挡住）。Linux 保持现有退出码，Unix 不产生 `Refused`。

## 要跑的命令
```sh
# 笔记本（Windows）
cargo test -p ych-platform os::
cargo test -p ych-cli --test conformance_win signal::
./check
# Linux：看本 PR 的 CI（os::tests、conformance_p1a kill_and_timeout、conformance_p2 lockdown 必须照旧通过）
```

## Windows 怎么验证
**Actions**：`check.yml` 的 `windows` job（下面的测试都在这里跑）。跨会话的情况（服务在 session 0，CLI 在交互会话，提权与否）不在本卡，在 W-06 的笔记本真机验收里测。

## 完成标准
- [ ] Linux：`os::tests::signal_job_refuses_unverified_leaders` 改成断言三态（未核验的组长 → `Gone`，正确 → `Delivered`，绝不 `Refused`）并通过；`conformance_p1a kill_and_timeout`、`conformance_p2 lockdown::*` 照旧通过（CI，Linux 退出码不变）
- [ ] 单元测试（`cfg(all(test, windows))`）：`account_sid` 把当前账号（名字和 SID 字符串两种写法）解析成 `current_user_sid()` 的同一个 SID，`LocalSystem` → `S-1-5-18`；**身份绑定用测试实现 `service_config` 的独立正向夹具（不依赖 W-06/SCM 安装服务）**：固定 `start_name` = 当前账号名、固定 `binary_path` 含 `--daemon-config <测试 daemon.toml>` 且配置的 `state_dir` 解析为与 `service.json` 相同的绝对路径、`service.json` 的 `sid` = 当前令牌 SID → 成功；换 `service.json` 的 SID 为非当前 SID、删除或改坏 `service.json` → 错误；固定 `start_name` 解析为另一 SID → 错误；**同 SID 不同 state 路径被拒**：`service.json` 的 `state_dir` 改成另一绝对路径（SID 不变）→ 错误；固定 `binary_path` 的 `--daemon-config` 指向的配置把 `state_dir` 解析成另一路径（绝对或相对、SID 相同）→ 错误；相对路径配置先按“相对配置文件所在目录”解析为绝对路径，复制到另一目录不会命中原 state；固定 `binary_path` 缺 `--daemon-config`、配置文件读不出或解析失败、`service_config` 返回查询错误 → 错误（均判 `Refused`）；真实 `service_config` 实现（`QueryServiceConfigW`）与真机/服务绑定由 W-06 用真实 SCM 复验
- [ ] `os::kill_and_confirm`（Windows 单元测试）：真实作业 → `Stopped`（同一句柄上 `ActiveProcesses == 0`）；不存在的作业 → `Gone`；身份不符/拒绝访问 → `Refused`；测试用 `YCH_TEST_SIGNAL_NOT_STOPPED`（`cfg(debug_assertions)`）让第一次 `kill_and_confirm` 的投递按成功处理但不真正终止（作业是真实未终止的，`ActiveProcesses > 0`，不是假报活动）→ 确认轮询超时返回 `NotStopped`；查询失败返回 `Err`
- [ ] `conformance_win/signal.rs`（预算 8 s；每个测试注明对应 spec §12.3 哪一句；local 命令用的测试 state 下写测试专用 `service.json`（`sid` = 当前令牌 SID，`state_dir` = 解析后的 state 绝对路径），不改共享 daemon 配置与 harness；测试配置与 `service_config` 用测试实现固定夹具（如 `YCH_TEST_SERVICE_CONFIG=<当前账号名>|<含 --daemon-config 的测试 BinaryPath>`，仅 debug）提供，SID 与路径一致 → 通过、不依赖 W-06 或已安装的 `ych` 服务；`run_as` 不参与授权）：
  - `kill_and_term_end_job`：`ych x t -- ping -n 60 127.0.0.1` → 75；`job.signal KILL` → `delivered: true`，`ych wait` → 137，`exit.signal == "KILL"`；再起一个，`TERM` → `delivered: true`，最终 `state: killed`，`exit.signal == "TERM"`
  - `int_and_hup_not_delivered`：`INT`、`HUP` 都是 `delivered: false`，之后 `job.get` 仍是 `running`；最后 `KILL` 收尾
  - `kill_reaches_background_after_main_exit`：`keep_background: true` 跑 `cmd /c "start /b ping -n 60 127.0.0.1"`，主进程退出后作业仍 `running`；`KILL` → `delivered: true`，5 s 内变成最终状态
  - `tampered_records_refused`：作业运行中把 `pid.json` 的 `shim_start` 改成另一个值（shim 仍存活）→ `KILL` 为 `delivered: false`，作业仍在跑；改回去并把 `child_start` 去掉 → 仍为 `false`；恢复原文件后 `KILL` 成功（全程不是 `Gone`）
  - `panic_kills_and_reports`：两个运行中的作业，`ych panic --daemon-config <harness 的 daemon.toml>` → 退出码 0，两个作业 5 s 内都是 `killed`（确认 `ActiveProcesses == 0` 与 `exit.json`）；`ych unlock` 后，在 state 的 `jobs/` 下伪造 `j99`（`pid.json` 指向测试用 `job::create_denied_for_test(name)` 建的 Job Object，它的 DACL 只有 `D:P(A;;GA;;;SY)`，测试进程持有句柄；`child_start: Some(1)`；没有 `exit.json`）→ `ych panic` 退出码 1，stderr 含 `j99`，锁文件仍在；另建两个没有 `exit.json` 的伪造作业：一个**没有 `pid.json`**、一个 `pid.json` 不可读 → 同样退出码 1 并列出两者，锁保留
  - `panic_identity_mismatch_refused`（身份不符）：伪造作业的 `pid.json` 的 `shim_start` 与运行中的 shim 不符（或 `child_pid` 指向不在该 Job 的进程），`ych panic` → 退出码 1，stderr 把作业列为 refused，锁保留；作业未被终止
  - `panic_jobs_enumeration_failure_nonzero`（枚举失败）：用测试钩子（如 `YCH_TEST_PANIC_FAIL=jobs_read`，仅 debug）让枚举 `jobs/` 失败 → `ych panic` 退出非零，**不返回 0**，不把它当作没有作业
  - `panic_delivered_not_stopped_nonzero`（投递后未停）：真实运行中的长作业 + 测试钩子 `YCH_TEST_SIGNAL_NOT_STOPPED`（仅 debug）让第一次 `ych panic` 的投递按成功处理但不真正终止 Job（同一 Job 真实仍在跑、`ActiveProcesses > 0`，不是假报活动），确认轮询 10 s 超时 → `ych panic` 退出码 1，stderr 含 `delivered but not stopped`，该作业**不在** refused 列表里，锁文件仍在；作业确实仍在运行
  - `panic_rerun_after_not_stopped_succeeds`（重跑成功）：接上面真实未终止的同一 Job，去掉测试钩子后重跑 `ych panic` → 对同一 Job 再次投递 `TerminateJobObject(KILL_CODE)` 并轮询确认 `ActiveProcesses` 真实归零，退出码 0，作业为 `killed`
  - `panic_reports_while_job_still_running`：一个真实运行中的作业 + 伪造的拒绝访问作业 → `ych panic` 退出 1（不是 0），stderr 同时列出；真实作业被杀掉并确认 `ActiveProcesses == 0` 后，未解除的 refused 项仍使重跑返回非零；去掉/修复 refused 项后，其余作业归零时重跑 `ych panic` 返回 0（未停时重跑会再次投递并重新确认，成功后才返回 0）；任一时刻作业仍在跑时 `ych panic` 不得返回 0
- [ ] `job::create_denied_for_test` 带 `#[doc(hidden)]`，注释写明只给测试用
- [ ] 所有 `ignore = "W-04: …"` 的测试在 Windows 上通过并去掉标记；STATUS.md 只改本卡一行

## 不在范围内
- 服务模式与跨会话验收（W-06）；P3 终端作业的会话信号（P3-04/P3-09，Unix）

## 备注
- `os.rs` 的 Unix `signal_job` 也是 P3-04 的可改范围（`pid.pty` 分支）。两张卡由负责人排先后；后做的那张合并前一张的改动时，保持本卡的三态映射。
- CLI 对 `killed` 一律给 137（main.rs `JobState::Killed => 137`），TERM 和 KILL 的区别只在 `exit.signal`。

## PR #83 待集成者决策（集成者 2026-12-24；不算审查轮）
`conformance_p2` 的 `lockdown::check_order_priority` 和 `lockdown::lockdown_uses_daemon_config_and_rejects_config` 在 Windows 上被新的身份校验拒绝。选方案 3：给它们补 Windows 身份夹具，**不加 ignore**。这两个测试验证的检查顺序（401 → 409 → 423）和 `--daemon-config` 规则在 Windows 上同样要成立。
- **可改范围追加** `crates/ych-cli/tests/conformance_p2/lockdown.rs`，只做下面三处；`p2_harness.rs` 仍不可改：
  1. 新增 `fn service_env(h: &Harness) -> Res<Vec<(String, String)>>`。`#[cfg(windows)]` 版与 `conformance_win/signal.rs` 的同名函数一致：写 `<state>\service.json`，返回 `YCH_TEST_SERVICE_CONFIG`。`#[cfg(not(windows))]` 版返回空 `Vec`，不写任何文件。
  2. `local_ok` 不再调 `h.ych_local`，改为在本文件里直接建同样的命令（`YCH`、`cmd`、`--daemon-config <h.daemon_toml()>`、stdin 为 null、收集 stdout/stderr），再加 `.envs(service_env(h)?)`。
  3. `lockdown_uses_daemon_config_and_rejects_config` 里 `lockdown` 和 `unlock` 两条命令都加 `.envs(...)`，`YCH_CONFIG` 保留。
- 所有断言、测试名和三条 `unix-only` 标记都不动。Linux 上的命令行和结果不变。
- 改完 Windows CI 仍有别的既有测试失败，就停下来列出。

## PR #83 第 1 轮裁决（集成者 2026-12-24）
审查只有一条 M1，成立，必改。第 2 轮只核对它和修复差异带来的回归，之后没有第 3 轮。

**M1 服务配置必须按 daemon 的规则整份解析**（`windows/account.rs`）
不要给手写解析器打补丁，**整个删掉**。ych-platform 没有 TOML 依赖，也不新增；解析由调用者传进来：
1. 删除 `parse_state_dir`、`parse_toml_string`、`bracket_delta`、`read_daemon_state_dir`。
2. 签名改成（取代第 5 条里的旧签名）：
   ```rust
   /// `load_state_dir`: daemon.toml 的绝对路径 → 按 daemon 规则解析出的 state_dir
   pub fn check_service_account(state_dir: &Path, load_state_dir: &dyn Fn(&Path) -> io::Result<PathBuf>) -> io::Result<()>
   pub fn check_service_account_with<F>(state_dir: &Path, query: &F, load_state_dir: &dyn Fn(&Path) -> io::Result<PathBuf>) -> io::Result<()>
   ```
   核对的顺序和其他条件不变；`load_state_dir` 的结果先 `normalize_path` 再比较，它返回错误就拒绝。
3. `ych-cli/src/main.rs` 的 `local_state_dir` 传入 `ych_server::DaemonConfig::load(p)`，取 `state_dir`，错误转成 `io::Error`。这样语法、未知字段、监听规则和相对路径都与 daemon 启动时完全一致。
4. `account.rs` 的单元测试改用注入的 `load_state_dir`，不再写 TOML：
   - 返回相同 state（含非规范写法）→ 通过；返回另一路径 → 拒绝；返回错误 → 拒绝；
   - 传给它的路径必须等于 ImagePath 里 `--daemon-config` 的值；
   - ImagePath 缺 `--daemon-config`、`--daemon-config` 是相对路径、查询失败 → 拒绝，且没有调用 `load_state_dir`；
   - `service.json`、SID、调用者路径的现有用例保留。
5. 真实解析在 `conformance_win/signal.rs` 新增 `lockdown_refuses_bad_service_config`。调用者的 `--daemon-config` 始终是 harness 的正确配置，只换 `YCH_TEST_SERVICE_CONFIG` 指向的服务配置：
   - 拒绝：`state_dir` 正确，但后面是畸形表头（`[listen` 换行 `addr = "127.0.0.1:1"`）；`state_dir` 正确，但有未知字段；文件不存在；harness 配置的副本放在另一目录（相对 `state_dir` 指向别处）；
   - 每种拒绝都断言：退出码 1、stderr 是固定的 refused 那一行、锁文件不存在、journal 内容不变；
   - 通过：完整有效、`state_dir` 写成绝对路径的另一份配置 → 退出码 0，锁文件存在。

**不修**：查询错误只测到轮询 helper。`kill_and_confirm` 用 `?` 直接传播同一个错误，不为此再加测试钩子。合并提交的 `Reviewed-by` 由集成者在合并时写。

先合入最新 main（#81、#82 已合并）。预计 `STATUS.md` 和 `windows/mod.rs` 有冲突：两边的行都保留。
