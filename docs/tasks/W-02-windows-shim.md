# W-02 Windows shim：Job Object、挂起创建、管道、超时与清理

- 阶段 / 波次：P4 / 2
- 依赖：W-01, W0-04（#48，rev 4 的 `ShimStdin`）, P3-01（`{text}` 写入 `<job>/stdin`）；P3-01 与 #48 合并前不派本卡
- 执行者：`yichuan-implementer`（难度：高（Win32 进程、句柄、竞态））
- 预估：6 h

## 目标
`Os::run_shim` 在 Windows 上真正跑作业：子进程在执行任何代码之前就进入自己的 Job Object，`pid.json` 先于恢复线程发布，输出经打码写进日志，超时和主进程退出后的清理按 spec §12.3 终止整个 Job，`exit.json` 区分正常退出和被终止。`argv` 作业从这里开始能在 Windows 上运行（`sh` 在 W-03）。同时写好 Job 的命名、创建和核验（W-04 直接用）。

## 必读
- spec §12、§12.2、§12.3（“Job Object”“Identity”“Signals and timeouts”“Exit records”“Programs and shell”“Environment and paths”）、§13（日志）、§14 第 1 条
- docs/adr/0005、0009、0015、0017；docs/tasks/W-00-windows-profile.md 决定 1、2、4、10、D、H
- `crates/ych-platform/src/shim.rs`（Linux 版：读 spec 和密钥、`joblog::Writer`、打码流、超时线程与 `finished` 锁、DRAIN、`finish`；**只读**）、`os.rs` 的 `run_shim` 文档、`lib.rs`（`ShimSpec`、`ShimStdin`、`PidInfo`、`ExitInfo`、`write_json_atomic`）、`windows/{mod,proc,security}.rs`（W-01）
- P3-01 卡（`jobs/input.rs` 在 Windows 上对不支持的模式给 501；`{text}` 的字节写入 `<job>/stdin`）

## 可改
- crates/ych-platform/src/windows/shim.rs、windows/job.rs（新）、windows/cmdline.rs（新）、windows/mod.rs（只加 `mod job; mod cmdline;` 和 `pub use`）、windows/proc.rs（只新增函数）
- crates/ych-platform/Cargo.toml：只在 W-01 开好的列表里缺 feature 时加一项（README “Windows 线”：不算文件重叠）
- crates/ych-cli/tests/conformance_win/argv.rs
- 现有测试上 `ignore = "W-02: …"` 的那一行（跑通后删掉）
- STATUS.md 本卡一行

## 不可改
- `crates/ych-platform/src/shim.rs`（Unix shim，P3-01 → P3-04 的文件；需要的逻辑照抄到 windows/shim.rs）、`lib.rs`（`PidInfo` 不加字段）、`os.rs`
- ych-server、ych-cli/src、crates/ych-proto/**、spec/**、docs/adr/**、`conformance_p2/p2_harness.rs`
- 不新增依赖

## 已定的做法
1. **准备**（与 Linux 相同）：读 `spec.json`，从 stdin 读 32 字节密钥，作用域 = 作业目录名，`joblog::Writer::create(dir)`，`finish` = `write_json_atomic(exit.json)`。注册的秘密在 W-05 加，本卡 `values = Vec::new()`（和现在的非 Linux 分支一样）。
2. **程序查找**（`cmdline::resolve`）：`program` 含 `\`、`/` 或以 `X:` 开头 → 当作路径（相对路径按作业 cwd）；否则在 `spec.env` 的 `PATH`（名字按 ASCII 不区分大小写取；没有就算找不到）里按顺序找：名字带扩展名就找原名，否则依次找 `<name>.exe`、`<name>.com`，第一个存在的普通文件胜出。找不到 → 退出码 127，`error` = `ych: cannot execute "<name>": not found`。找到的文件扩展名（ASCII 不区分大小写）不是 `.exe` / `.com` → 126，`error` = `ych: "<name>" is not an .exe or .com program; run scripts and batch files with sh`。启动错误照 Linux：同一句也写进日志的 stderr。
3. **命令行**（`cmdline::join`，返回以 NUL 结尾的 UTF-16）：argv[0] 用解析出的完整路径，含空格或制表符就加引号（含 `"` → 126）；其余参数按 Microsoft C 运行库规则：非空且不含空格、`\t`、`\n`、`\x0b`、`"` 的原样；否则加引号，`"` 写成 `\"`，紧挨 `"` 和结尾引号前的反斜杠加倍（与 Rust std 非批处理的 `make_command_line` 相同）。超过 32 767 个 UTF-16 码元（含 NUL）→ 126 `command line too long`。`lpApplicationName` = 解析出的路径。
4. **环境块**：`spec.env` 按名字的 ASCII 大写排序，`NAME=VALUE\0`… 再加一个 `\0`，`CREATE_UNICODE_ENVIRONMENT`。名字为空、名字里有 `=`、名字或值里有 NUL → 126 `invalid environment entry`。
5. **工作目录**：`spec.cwd` 去掉扩展长度前缀再交给 `CreateProcessW`：`\\?\UNC\x…` → `\\x…`，`\\?\X:\…` → `X:\…`，其他原样（spec §12.3 “Environment and paths”）。
5b. **继承来的 Job（集成者 2026-12-21，#68 审查的 spec 问题）**：shim 启动后、创建作业自己的 Job Object 之前，先查 `IsProcessInJob(GetCurrentProcess(), NULL)`。为真（breakaway 离开了 daemon 的直接 Job，但仍被一个禁止 breakaway 的外层 Job 留住），且不在测试开关下（`cfg!(debug_assertions)` 且 `YCH_TEST_SHIM_IN_JOB=1`），就什么也不启动，按启动失败发布 `exit.json`（`error: "shim inside an inherited job"`），然后退出（spec §12.3）。调用失败也按“在 Job 里”处理。测试 `shim_in_inherited_job_refuses`：测试开关关掉时，在 cargo 的 Job 里直接调 shim 的这一步检查，应返回拒绝；测试开关打开时放行。
6. **Job Object**（`job.rs`）：
   - `pub fn name(shim_pid: u32, shim_start: u64) -> String` = `Global\ych-{shim_pid}-{shim_start}`（十进制）。
   - `pub const LIMIT_FLAGS = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`（不含任何 BREAKAWAY 标志）；`pub const TERM_CODE: u32 = 0x5943_000F; pub const KILL_CODE: u32 = 0x5943_0009;`
   - `pub fn create(name) -> io::Result<OwnedHandle>`：SDDL `D:P(A;;GA;;;SY)(A;;0x0012000c;;;<当前用户 SID>)S:(ML;;NW;;;ME)`（W-01 的 `SecurityDescriptor`，不可继承）；`CreateJobObjectW` 后 `GetLastError() == ERROR_ALREADY_EXISTS` → 关句柄，返回 `AlreadyExists`；`SetInformationJobObject(JobObjectExtendedLimitInformation)` 只设 `LIMIT_FLAGS`，失败即错误。
   - `pub enum Verify { Gone, Refused(io::Error) }`；`pub fn open_verified(pid: &PidInfo) -> Result<OwnedHandle, Verify>`（spec §12.3 “Identity” 的三类）：
     - 记录不完整（`child_start` 为 `None`）→ `Refused`；在 `proc.rs` 新增一个能区分“没有这个进程”和“查询失败 / 拒绝访问”的辅助函数（如 `try_process_start(pid) -> io::Result<Option<u64>>`），查询失败或拒绝访问一律 `Refused`，绝不当成进程不存在。
     - shim 存活且创建时间等于 `shim_start`：按名 `OpenJobObjectW(JOB_OBJECT_QUERY | JOB_OBJECT_TERMINATE, FALSE, name)`；`ERROR_FILE_NOT_FOUND` 或拒绝访问 / 其他失败都 → `Refused`（shim 还在而作业不在是记录异常，不是 `Gone`）。`QueryInformationJobObject(JobObjectExtendedLimitInformation)` 失败或 `LimitFlags != LIMIT_FLAGS` → `Refused`。
     - shim 的 pid 有进程在跑但创建时间不等于 `shim_start`（记录被改或 PID 被复用）→ `Refused`，绝不是 `Gone`（这样改过 `shim_start` 的记录不会被 `panic` 当成已清理）。
     - **作业归属**（spec §12.3 “Identity”）：按名打开作业 + shim 进程存活且创建时间等于 `shim_start`（shim 一直持有 Job 句柄到清理结束）共同证明归属；记录的子进程**仍存活**时，还要在同一个子进程句柄上 `IsProcessInJob(child, job)` 为真。子进程已退出而只剩后代时（`ActiveProcesses > 0`），只靠前两项证明归属，仍可核验并被 `panic`。子进程句柄按 `child_pid` 以 `PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE` 打开：打不开且错误是 `ERROR_INVALID_PARAMETER` → 记录的 child 已退出（只靠前两项）；打不开是拒绝访问或其他错误 → `Refused`。打开后 `GetProcessTimes` 失败 → `Refused`；创建时间不等于 `child_start` → 该 PID 已被别的进程复用，记录的 child 已退出（只靠前两项）；创建时间等于 `child_start` 时，`WaitForSingleObject(h, 0)` 返回 `WAIT_FAILED` → `Refused`，返回 `WAIT_OBJECT_0`（已退出）→ 只靠前两项，返回 `WAIT_TIMEOUT`（仍存活）→ `IsProcessInJob(h, job)` 须为真，调用失败或为假 → `Refused`。**活动数非零不单独证明归属**：`ActiveProcesses > 0` 只在归属证明成立后才可信。
     - shim 存活且创建时间等于 `shim_start`、归属已证明：子进程仍在跑且创建时间等于 `child_start`（`IsProcessInJob` 为真）→ 作业在运行，可信，返回句柄；主进程已退出但 `JobObjectBasicAccountingInformation.ActiveProcesses > 0`（只剩后代，靠前两项证明归属）→ 仍是运行中，不是 `Gone`，返回句柄；`ActiveProcesses == 0` → 也按本规则返回句柄（`Gone` 只按下面不存活条件成立；空作业上 `TerminateJobObject` 成功，`panic` 计为已停）。
     - shim 确实不存活（查询成功且该 pid 已无进程 / 已退出）：按名打开作业得到 `ERROR_FILE_NOT_FOUND` → `Gone`（这是 `Gone` 唯一的成立条件：`pid.json` 可读已由调用方保证 + shim 不存在 + 按名打开 `FILE_NOT_FOUND`）；其他错误（含拒绝访问）→ `Refused`；若作业仍存在（被别的句柄持有）→ `Refused`（shim 已不在，无法证明归属，绝不是 `Gone`）。
     - 任何查询失败、枚举失败或拒绝访问（限制标志、`GetProcessTimes`、`IsProcessInJob`、`ActiveProcesses` 查询失败）一律 `Refused`，绝不当成 `Gone` 或 0。
     - 返回这个 Job 句柄；W-04 在同一个句柄上终止。`job.rs` 另导出 `pub fn active_processes(job: &OwnedHandle) -> io::Result<u32>`（查询 `JobObjectBasicAccountingInformation`，供 `open_verified`、W-04 和重启验收测试使用）和已有的 `pub fn name(shim_pid, shim_start)`。`proc.rs` 的 `open_alive(pid) -> Option<(OwnedHandle, u64)>`（若需要）也按同样的错误区分实现。
7. **启动顺序**（任何一步出错都按括号里的方式结束）：
   1. `shim_start = process_start(自身)`（`None` → 126 `cannot read own start time`）；
   2. `job::create(name(自身 pid, shim_start))`（失败 → 126，`error` 带原因，没有进程要清理）；
   3. 管道：stdout、stderr 各一对，读端不可继承；stdin 按第 12 条（`Null` 打开 `NUL`，`File` 只读打开 `<job>/stdin`）。**Job 句柄与监管句柄都不可继承**；只有标准输入、输出、错误这三个句柄可继承，并且只通过 `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` 把这三个句柄传给子进程（不在列表里的可继承句柄不会传下去）；
   4. `STARTUPINFOEXW` 带 `PROC_THREAD_ATTRIBUTE_JOB_LIST = [job]` 和上面的句柄列表，`STARTF_USESTDHANDLES`；标志 `EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT`，`bInheritHandles = TRUE`。`CreateProcessW` 返回 `ERROR_ACCESS_DENIED` 时**只重试一次**，这次标志加 `CREATE_BREAKAWAY_FROM_JOB`；仍失败或再次 `ERROR_ACCESS_DENIED` → 启动失败（fail closed，绝不把子进程留在 daemon 的 Job 或 Job 外运行）。失败码：`ERROR_FILE_NOT_FOUND` / `ERROR_PATH_NOT_FOUND` 为 127，其他 126（没有进程）；
   5. 关掉自己手里的三个子进程端句柄；
   6. 写 `pid.json`：`{shim_pid, shim_start, child_pid, child_start: 子进程句柄上 GetProcessTimes 的创建时间, pgid: child_pid}`（#48 新加的 `input`/`pty` 用 serde 默认：省略 / false）；
   7. `ResumeThread`（返回 `u32::MAX` 即失败），关掉线程句柄。
   第 6、7 步失败：`TerminateJobObject(job, KILL_CODE)`，在子进程句柄上最多等 5 s。**只有 `TerminateJobObject` 成功且等待确认子进程已经结束**，才写 `exit.json`（`code: 126`、`error` 含 `child <pid> terminated`）；`TerminateJobObject` 失败或等待超时：向 shim 的 stderr 写 `child <pid> unterminated`，以非零码退出 shim，**不发布 `exit.json`**（不写任何宣称已终止的结果；shim 退出时最后一个 Job 句柄关闭，`KILL_ON_JOB_CLOSE` 结束子进程）。**调试故障点**：只在 `cfg(debug_assertions)` 下，`YCH_TEST_SHIM_FAIL` 是可叠加的逗号分隔键集合：`start` 让第 6 步在写 `pid.json` 之前报错并进入启动失败分支（stderr/日志留下一条启动失败记录），`resume` 让第 7 步报错（已有 `pid.json`），`terminate` 让清理与超时里的 `TerminateJobObject` 走失败分支（不真的调用，用来测“child unterminated、非零退出、不发布结果”），`term_never_zero` 只用于超时路径：让超时线程的 `TerminateJobObject(job, TERM_CODE)` 按成功处理而**不真正终止** Job（进程保持真实存活、`ActiveProcesses > 0`，不是假报活动），用来测“TERM 投递成功但永不归零”：确认等待到 5 s 上限后按 unterminated 处理（stderr/日志留痕、非零退出、不发布 `exit.json`）。可同时设置多个键，例如 `YCH_TEST_SHIM_FAIL=start,terminate` 先走启动失败分支再走终止失败分支。
8. **输出**：两个读线程，`File::from(OwnedHandle)` 读管道，`scrub_stream(Policy::RegisteredOnly)` 写进 `Writer`，与 Linux 相同。
9. **超时**：与 Linux 相同的 `finished` 锁结构；到时如果主进程还在（`keep_background` 时：Job 里还有活动进程），置 `timed_out` 并 `TerminateJobObject(job, TERM_CODE)`，没有宽限期（不转 KILL）。**TERM 投递成功后的确认等待有固定上限 5 s**（从投递成功起，每 20 ms 查 `ActiveProcesses` 到 0）；超时按“unterminated”处理：stderr/日志写 `child <pid> unterminated`、非零退出 shim、不写 `exit.json`。
10. **主进程退出后与监管**：监管循环**同时等待**主进程退出（`WaitForSingleObject(子进程句柄, …)`）、`ActiveProcesses` 到零（每 20 ms 查 `JobObjectBasicAccountingInformation.ActiveProcesses`）、终止失败事件；任一事件唤醒（不无限等其中一个）。`keep_background`：等到 0（超时线程照常有效）。否则：`ActiveProcesses > 0` → `stopped = Some(n)`，`TerminateJobObject(job, KILL_CODE)`，最多等 2 s 到 `ActiveProcesses == 0`。TERM/KILL 的 `TerminateJobObject` 失败或等待超时（KILL 固定上限 2 s、TERM 投递成功后确认固定上限 5 s；超时线程发 `TERM_CODE` 失败同样作为终止失败唤醒监管）：不写 `exit.json`、不宣称清理完成；向 shim 的 stderr 写 `child <pid> unterminated` 并以非零码退出 shim（退出时最后一个 Job 句柄关闭，`KILL_ON_JOB_CLOSE` 结束残余进程）。确认 0 之后才在锁里置 `finished`，通知超时线程。
11. **`exit.json`**：只有子进程/作业清理已确认（或 `keep_background` 等到 0）才发布 `exit.json`。`GetExitCodeProcess`：`TERM_CODE` → `signal: "TERM"`，`KILL_CODE` → `signal: "KILL"`，两者都不记 `code`；其他 → `code: Some(c as i32)`。照 Linux 的 DRAIN（500 ms）等读线程，然后发布 `exit.json`，**最后**才关 Job 句柄。
12. **stdin（#48 rev 4，`ShimStdin`）**：`Null`（默认）→ 标准输入打开 `NUL` 设备；`File` → 只读打开 `<job>/stdin`，把该句柄经 `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` 作为子进程标准输入（`{text}` 的字节已由 P3-01 写进 `<job>/stdin`，W-02 不再跳过它）。其他 `stdin` 模式（`Pipe`）和 `pty` 由服务端（P3-01 的 `jobs/input.rs` 按平台）在创建作业之前返回 `501 unsupported_feature`（不是 126；W-00 决定 H：Windows 上不提供 pipe/pty）。若 shim 仍读到 `Pipe` 或 `pty: Some`：在创建任何进程之前失败（stderr 记原因，不写 `exit.json`），绝不把它变成 126 的作业结果。

## 要跑的命令
```sh
# 笔记本（Windows）
cargo test -p ych-platform windows::
cargo test -p ych-cli --test conformance_win argv::
./check
# Linux：看本 PR 的 CI
```

## Windows 怎么验证
**Actions**：`check.yml` 的 `windows` job 跑 `./check`，包括下面的单元测试和 `conformance_win argv::`。

## 完成标准
- [ ] 去掉 W-01 加的 `#[cfg_attr(windows, ignore = "windows: needs the W-02 shim")]`（如果有）：这些测试在 Windows CI 上都要跑并通过
- [ ] 单元测试（`cfg(all(test, windows))`）：
  - `join_round_trips`：conformance_p1a `argv_is_not_reinterpreted` 的 13 个参数，加上 `a\"b`、`dir\`（结尾反斜杠）、`\\\"`，`join` 后用 `CommandLineToArgvW` 解析，除 argv[0] 外逐个相等
  - `resolve_rules`：`cmd` 找到 `…\cmd.exe`；`PATH` 名字写成 `Path` 也能找到；临时目录里的 `x.bat` 和 `x.ps1` 返回 126 的错误；不存在的名字返回 127
  - `job_names_are_exclusive`：同一个名字 `create` 两次，第二次 `AlreadyExists`；创建出的 Job 的限制标志等于 `LIMIT_FLAGS`
    - `open_verified_cases`（spec §12.3 “Identity” 的三类）：真实作业 → 成功且 `active_processes > 0`、归属成立（按名打开 + shim 起始时间匹配；child 仍存活时 `IsProcessInJob` 为真）；运行中把 `pid.json` 的 `shim_start` 改成别的值（shim 进程仍在跑、起始时间不符）→ `Refused`，不是 `Gone`；作业结束且 shim 退出后（按名找不到、`pid.json` 仍可读）→ `Gone`；`child_start: None` → `Refused`；`child_pid` 换成另一个正在运行的进程（带它真实的起始时间，`IsProcessInJob` 为假）→ `Refused`；活动数非零但归属证明不成立（改 `shim_start`）→ `Refused`，不因 `ActiveProcesses > 0` 放行；主进程已退出但作业里仍有后代（如 `cmd /c "start /b ping -n 30 127.0.0.1"` 后主进程退出）→ 只靠按名打开 + shim 匹配证明归属，`ActiveProcesses > 0`，核验成功而不是 `Gone`；按名打开被拒绝（测试自己用 SYSTEM-only SDDL 建一个同名 Job 并持有句柄）→ `Refused`，不是 `Gone`；`pid.json` 缺失/不可读由调用方（W-04 的 panic）计为 `Refused`
- [ ] `conformance_win/argv.rs` 新测试全部通过（每个注明对应 spec §12.3 哪一句）：
  - `exit_code_passes_through`：`ych x t -- cmd /c exit 3` → CLI 退出码 3，`exit.code == 3`
  - `noninteractive_env_reaches_job`：`cmd /c echo %PAGER%` 的输出含 `cat`
  - `start_errors`：不存在的程序 → 127；工作目录里的 `.bat` → 126 且输出提到 `sh`
  - `timeout_terminates_job`：`--timeout 1 -- ping -n 30 127.0.0.1` → CLI 124，`state: timed_out`，`exit.signal == "TERM"`，3 s 内结束
  - `cleanup_after_main_exit`：`cmd /c "start /b ping -n 30 127.0.0.1"` → `exit.code == 0`，`stopped == 1`，作业 5 s 内是最终状态
  - `keep_background_waits_for_job`：同上加 `keep_background: true`，用 `ping -n 5`：3 s 时仍是 `running`，之后 `exited`，没有 `stopped`
  - `default_stdin_is_empty`（stdin `Null`）：`ych x t -- powershell -NoProfile -Command "[Console]::In.ReadToEnd()"`（或等价的立即 EOF 程序）得到空输出并退出 0，不等待
   - `text_stdin_reads_to_eof`（stdin `File`）：测试直接写 `spec.json`（`stdin: "file"`）和 `<job>/stdin` 的内容再运行 `ych shim <job>`，子进程（如 `powershell -NoProfile -Command "[Console]::In.ReadToEnd()"`）把内容读到 EOF，`exit.json` `code == 0`，输出等于写入的字节
   - `text_stdin_exec_reads_to_eof`（**P3-01 合并后**，真实 `exec` 端到端）：经 harness 发一个合法的 `exec` 带 `stdin: {text: …}`（或 P3-01 定的等价请求；不是直接写 `spec.json`），子进程读到 EOF，`exit.json` 输出等于原文本
   - `unsupported_stdin_mode_is_501_pipe`：经 harness 发一个合法 `exec`，只带 `stdin: "pipe"`（合法请求，不带 `pty`）→ `501 unsupported_feature`（`detail.feature` 按 P3-01 为 `"stdin_pipe"`），不是作业退出码 126，也没有创建作业
   - `unsupported_stdin_mode_is_501_pty`：经 harness 发一个合法 `exec`，只带 `pty: {cols: 80, rows: 24}`（合法请求，stdin 省略/默认 `"null"`）→ `501 unsupported_feature`（`detail.feature` 为 `"pty"`），不是 400，不是作业退出码 126；pipe 和 PTY 不组合在同一个请求里
   - `job_survives_daemon_restart`（A3/A3b）：作业循环等到一个停止文件出现（200 ms 轮询，至少运行 30 s，不依赖固定 ping 次数）再 `exit 7`；`ych x` 的预算（wait_ms）用 8 s 左右，返回 75 时作业仍在跑。重启前后都读 `pid.json` 断言同一作业：同一 shim pid、同一 `shim_start` / `child_pid`、按 `job::name(shim_pid, shim_start)` 算出的 Job 同名且 `job::open_verified(&pid)` 成功、`job::active_processes(&handle) > 0`。停掉再启动 daemon 后再做同样断言，然后创建停止文件，`ych wait` 最终得到 7
   - `failed_start_leaves_no_process`：直接运行 `ych shim <dir>`（测试自己写 `spec.json`，stdin 给 32 字节），`YCH_TEST_SHIM_FAIL=start` 和 `=resume` 各一次：`exit.json` 的 `code == 126`、`error` 含 `child <pid> terminated`，随后 `ych_platform::os::process_start(pid)` 为 `None`，没有 `pid.json`（`resume` 那次有 `pid.json`）；`YCH_TEST_SHIM_FAIL=terminate` 时：shim 在有界时间内退出、退出码非零、stderr 含 `child <pid> unterminated`、**没有 `exit.json`**（不发布结果），且子进程最终不在；`YCH_TEST_SHIM_FAIL=start,terminate` 时：启动失败分支也走到并留痕（stderr/日志有 `start` 的失败记录），最终仍非零退出且没有 `exit.json`
   - `cleanup_failure_publishes_no_result`（TerminateJobObject 失败/等待超时）：直接运行 `ych shim` 跑一个留下后台进程（`cmd /c "start /b ping -n 30 127.0.0.1"`）并设 `YCH_TEST_SHIM_FAIL=terminate`：shim 在有界时间内非零退出、stderr 含 `child <pid> unterminated`、没有 `exit.json`；shim 退出后残余进程随 Job 关闭结束；超时路径同样：`--timeout 1` 的作业在 `YCH_TEST_SHIM_FAIL=terminate` 下，TERM 的 `TerminateJobObject` 失败唤醒监管循环，按总预算有界退出、非零、stderr 含 `child <pid> unterminated`、没有 `exit.json`（不宣称清理完成）
   - `term_confirm_timeout_is_unterminated`（TERM 成功但永不归零）：直接运行 `ych shim` 跑一个长作业（如 `ping -n 60 127.0.0.1`）并设 `YCH_TEST_SHIM_FAIL=term_never_zero`，`timeout_ms` 取 1 s：超时线程的 TERM 投递按成功处理但 Job 真实未终止（`ActiveProcesses > 0`，不是假报活动）；shim 在 5 s 确认上限之后、有界时间内（约 6–7 s）非零退出、stderr/日志留痕 `child <pid> unterminated`、**没有 `exit.json`**；shim 退出后子进程随最后一个 Job 句柄关闭而结束
- [ ] 所有 `ignore = "W-02: …"` 的测试在 Windows 上通过并去掉标记（PR 里列出名单）
- [ ] Windows 上 `./check` 通过；Linux 结果不变（CI）；STATUS.md 只改本卡一行

## 不在范围内
- PowerShell 和 sticky（W-03）、`signal_job`（W-04）、shim 载入注册的秘密（W-05）、ConPTY 和 P3 的 pipe/pty

## 备注
- `CREATE_NO_WINDOW` 给每个作业一个看不见的控制台，W-03 设控制台编码要靠它。
- 句柄列表要求列出的句柄可继承且 `bInheritHandles = TRUE`；不在列表里的可继承句柄不会传下去，但 Job 句柄和进程句柄仍不可继承（spec §12.3：任何 Job 与监管句柄不可继承；标准输入输出错误三个句柄只通过 `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` 传给子进程）。
- shim 死掉时最后一个 Job 句柄关闭，`KILL_ON_JOB_CLOSE` 结束全部进程；daemon 看到 shim 不在、没有 `exit.json`，作业记为 `lost`（与 Linux 相同的判定）。

## PR #75 待集成者决策（集成者 2026-12-21，覆盖上文冲突处；不算审查轮）
- **D1 `stopped` 与控制台宿主**：`CREATE_NO_WINDOW` 保留。Windows 为作业里的控制台进程起的 `conhost.exe` 也在 Job 里，它算作业的进程。实测本机 `stopped == 2`，CI（windows-latest）`stopped == 3`，所以数目随系统而变，**不按进程名剔除**（spec §12.3 “Exit records” 已改）。第 10 条改为：主进程退出后，先每 20 ms 查一次 `ActiveProcesses`，**最多等 500 ms**；这段时间里到 0 → 不清理、不写 `stopped`；500 ms 到了仍 `> 0` → `stopped = Some(那一刻读到的 n)`，再 `TerminateJobObject(job, KILL_CODE)`，其余（2 s 确认、失败处理）不变。这 500 ms 是给控制台宿主在最后一个用它的进程退出后自行结束的时间。`keep_background` 不受影响。
  - `cleanup_after_main_exit` 改断言：`stopped` 是整数且 `>= 1`（不写死 1、2、3），另外证明后台进程真的被结束了：后台的 `ping -n 30 127.0.0.1` 把输出重定向到测试临时目录里的一个文件（例如 `cmd /c "start /b cmd /c ping -n 30 127.0.0.1 ^> <tmp>\bg.txt"`，引号怎么写由你定，能跑通即可），拿到退出记录后读一次文件大小，2.5 s 后再读一次，两次相等（ping 每秒写一行，还活着就会变大）；开始时先等到文件非空，证明后台确实跑起来了。
  - 新增 `plain_exit_has_no_stopped`：`cmd /c exit 3` 和 `ping -n 1 127.0.0.1` 各跑 10 次，每次退出记录都没有 `stopped`，退出码分别为 3 和 0。
- **D2 以 `=` 开头的隐藏环境项**：认可现在的做法。shim 构造环境块时跳过名字以 `=` 开头的项（`=C:`、`=ExitCode`，不传给子进程）；空名字、其他含 `=` 的名字、名字或值含 NUL 仍然 126 `invalid environment entry`。spec §12.3 “Environment and paths” 已写明：daemon 收集基础环境时也去掉这些项（W-03 第 4 条新增 `hostenv::hidden`），两处都保留。补单测 `env_block_skips_hidden_entries`：`{"=C:": "C:\\x", "=ExitCode": "0", "A": "1"}` → 块里只有 `A=1`；`{"": "x"}`、`{"A=B": "1"}`、`{"A": "x\0"}` 各自 → 126。
- **D3 `windows-sys` feature `Win32_System_SystemServices`**：认可（卡上允许缺什么补什么）。
- 下一步：按 D1、D2 改完，Linux、Windows CI 在同一 head 上都绿，再开第 1 轮审查。

## PR #75 第 1 轮集成者裁决（集成者 2026-12-21；第 2 轮只查本节和修复 diff 带来的回归）
审查（gpt-6.2-sol，4e09b8c，review 6444829440）只有一个中级问题，列为必改 **M1**；其余无问题。
- **M1 argv 里的 NUL**：`cmdline::join` 把含 `\0` 的参数原样拼进命令行，`CreateProcessW` 读到第一个 NUL 就当作命令行结束，参数被悄悄截断，作业照常启动。Linux 上 `Command::spawn` 遇到 NUL 返回 `InvalidInput`，shim 记 126。Windows 照此处理（spec §12.3 “Programs and shell” 已补一句）：
  - `cmdline::resolve`：第一步检查，`program` 含 `\0` → `CmdError { code: 126, … }`，要在 PATH 查找和 `is_file` 之前（否则会变成 127）。
  - `cmdline::join`：任一参数含 `\0` → `CmdError { code: 126, … }`，先检查再拼接。
  - 两处的 message 都以 `ych: cannot execute ` 开头并包含 `NUL`；程序名用 `{:?}` 输出（NUL 显示为 `\0`，不把原始 NUL 写进日志或 `exit.json`）。
  - 单测（`cmdline.rs` 的 `#[cfg(all(test, windows))]`）：`join_rejects_nul`：`["before\0after"]` 与 `["ok", "\0"]` 各自 → `Err`，code 126，message 含 `NUL`；`resolve_rejects_nul`：`resolve("cmd\0x", PATH, cwd)` → code 126（不是 127）。
  - conformance（`conformance_win/argv.rs`）：`argv_with_nul_is_start_error`：经 harness 发真实 `exec`，argv `["cmd", "/c", "echo", "before\0after"]` → 作业退出记录 `code == 126`、`error` 含 `NUL`，作业输出里没有 `before`。
- 不用合 main（本次只改 spec 和本卡，不碰分支上的文件）；如有冲突再合。改完后同一 head 的 Linux 与 Windows CI 都绿，再开第 2 轮（最后一轮）。
