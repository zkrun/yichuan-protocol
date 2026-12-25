# W-01 Windows 模块骨架、进程身份与脱离启动

- 阶段 / 波次：P4 / 1
- 依赖：W0-06
- 执行者：`yichuan-implementer`（难度：中等）
- 预估：3 h

## 目标
`ych_platform::os::Host` 在 Windows 上换成新的 `Windows` 类型。本卡实现进程身份（`process_start`）、脱离启动（`spawn_detached`）和后面几张卡共用的安全描述符工具，并建好 `src/windows/` 的文件布局：每个 `Os` 方法委托给自己的文件，后面的卡各改各的文件，互不重叠。

## 必读
- spec §12.3（“Identity”）、docs/adr/0015、0017、docs/tasks/W-00-windows-profile.md（决定 5、7 和“共同约定”）
- `crates/ych-platform/src/os.rs`（接口文档，尤其 `spawn_detached`、`process_start`、`login_environment`）、`src/lib.rs`

## 可改
- crates/ych-platform/Cargo.toml、Cargo.lock：新增 `windows-sys = "0.61.2"`，只在 `[target.'cfg(windows)'.dependencies]`（ADR-0015 已批准；锁文件里已有这个版本）
- crates/ych-platform/src/lib.rs：只加 `#[cfg(windows)] pub mod windows;`、`pub mod hostenv;`、`#[cfg(any(target_os = "linux", windows))] pub mod secret_store;` 和 `disk_free` 的 Windows 委托（见第 1 条）
- crates/ych-platform/src/hostenv.rs、src/secret_store.rs（新，桩，见第 1 条）
- crates/ych-platform/src/os.rs：只改 `Host` 的选择和 `Unsupported` 的 `cfg`（第 1 条），以及把 `bash_or_sh` 改为 `#[cfg(not(windows))]` 和它调用处的 `cfg` / 导入（第 7 条）；其余不动，不加 `allow(dead_code)`
- crates/ych-platform/src/windows/**（新）
- STATUS.md 本卡一行

## 不可改
- crates/ych-proto/**、spec/**、docs/adr/**、ych-server、ych-cli、`os.rs` 的 `Unix` 实现逻辑和接口文档
- 除 `windows-sys` 外不新增依赖

## 已定的做法
1. **布局**：
   - `os.rs`：`#[cfg(windows)] pub type Host = crate::windows::Windows;`；`Unsupported` 和它的 `Host` 改成 `#[cfg(not(any(unix, windows)))]`。
   - `lib.rs`：`#[cfg(windows)] pub fn disk_free(path) -> io::Result<u64> { crate::windows::disk::disk_free(path) }`；原来的 `#[cfg(not(unix))]` 版改成 `#[cfg(not(any(unix, windows)))]`。
   - `windows/mod.rs`：`#[derive(Debug)] pub enum Windows {}` 和 `impl Os for Windows`，每个方法只有一行委托：`default_shell` → `shell::default_shell()`；`shell_argv` → `shell::shell_argv(..)`；`spawn_detached` → `spawn::spawn_detached`；`login_environment` → `false`；`own_group` → 空；`kill_group` → `Err(io::ErrorKind::Unsupported)`（`login_environment` 为 false 时不会被调用）；`process_start` → `proc::process_start`；`signal_job` → `signal::signal_job`；`run_shim` → `shim::run`。
   - Windows 桩文件（开头一行文档注释写明归哪张卡）：`shell.rs`（W-03；`default_shell` 返回 `"powershell.exe"`，`shell_argv` 返回 `Unsupported` 错误）、`signal.rs`（W-04；返回 `false`）、`shim.rs`（W-02；返回错误 `"Windows shim: W-02"`）、`disk.rs`（W-05c；返回 `Unsupported`）。
   - 两个跨平台的桩模块（后面的卡各改各的，避免同时改 `lib.rs`）：
     - `hostenv.rs`（W-03）：`pub fn name(n: &str) -> Cow<'_, str>` 原样返回；`pub fn capture_cwd(raw: &str) -> String` 原样返回。这一卡里没有调用者，Linux 行为不变。
     - `secret_store.rs`（W-05）：Linux 上 `pub use crate::shim::sudo::{private_dir, read_secret, registered};`；Windows 上 `pub use crate::windows::secrets::{private_dir, read_secret, registered};`，桩文件 `windows/secrets.rs` 三个函数签名与 Linux 相同（`private_dir(&Path) -> io::Result<File>`、`read_secret(&Path) -> io::Result<String>`、`registered(&Path) -> io::Result<Vec<String>>`），都返回 `Unsupported` 错误。服务端还没有调用它。
   - 本卡实现：`proc.rs`、`spawn.rs`、`security.rs`。
2. **`process_start(pid)`**（spec §12.3）：`OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid)`，失败 → `None`；`WaitForSingleObject(h, 0)` 不等于 `WAIT_TIMEOUT` → `None`（`WAIT_OBJECT_0` 是已结束，`WAIT_FAILED` 也算不存活）；`GetProcessTimes` 失败 → `None`；否则 `Some((creation.dwHighDateTime as u64) << 32 | creation.dwLowDateTime as u64)`。句柄用 `std::os::windows::io::OwnedHandle` 包住，函数返回前关闭。不看退出码（259 = `STILL_ACTIVE` 不可靠）。另导出 `pub(crate) fn open_process(pid, access) -> Option<OwnedHandle>` 给 W-02/W-04 用。
3. **`spawn_detached(cmd)`**：`creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB)` 后 `spawn()`；只有错误的 `raw_os_error() == Some(ERROR_ACCESS_DENIED as i32)`（`CreateProcessW` 没创建出进程）时重试一次、仍保留 `CREATE_BREAKAWAY_FROM_JOB`；仍失败则返回错误（fail closed：绝不把 shim 留在 daemon 的 Job 里降级运行，去掉降级重试分支和 `eprintln!` 警告）。其他错误原样返回。判断写成 `fn access_denied(e: &io::Error) -> bool`，单独测试。
   - **测试开关（集成者 2026-12-21，#68）**：Cargo 在 Windows 上把测试进程放进一个不允许 breakaway 的 Job Object（`LimitFlags = 0x2000`，没有 `BREAKAWAY_OK`），在 `cargo test` 下带 `CREATE_BREAKAWAY_FROM_JOB` 的 `CreateProcessW` 一定会返回 `ERROR_ACCESS_DENIED`。所以拆成 `pub(crate) fn spawn_detached_with(cmd, allow_in_job: bool)`，`spawn_detached` 只做一件事：调用它，`allow_in_job` 取 `cfg!(debug_assertions) && env::var_os("YCH_TEST_SHIM_IN_JOB").is_some_and(|v| v == "1")`。release 构建里这个条件恒为假，所以不会降级。
   - `allow_in_job` 为真，并且两次都是 `ERROR_ACCESS_DENIED` 时，去掉 `CREATE_BREAKAWAY_FROM_JOB` 再试一次（其余标志不变），并往 stderr 写一行 `ychd: shim kept in the daemon's job (YCH_TEST_SHIM_IN_JOB, debug build)`。其他错误不走这条路。
   - `./check` 已经导出 `YCH_TEST_SHIM_IN_JOB=1`（main），整个测试进程树都会继承，测试里不用逐个设置。单独跑 `cargo test` 时要自己设这个变量。
4. **`security.rs`**（W-02、W-05 用）：
   - `pub fn current_user_sid() -> io::Result<String>`：`OpenProcessToken` + `GetTokenInformation(TokenUser)` + `ConvertSidToStringSidW`，返回 `S-1-…`；
   - `pub struct SecurityDescriptor`：`from_sddl(&str) -> io::Result<Self>`（`ConvertStringSecurityDescriptorToSecurityDescriptorW`，`Drop` 里 `LocalFree`），`attributes(&self) -> SECURITY_ATTRIBUTES`（`bInheritHandle = FALSE`，返回值的生命周期不超过 `self`：用借用的包装类型表达）；
5. **`unsafe`**：workspace 是 `unsafe_code = "deny"`。每个调用 Win32 的函数上加 `#[allow(unsafe_code)]`，`unsafe` 块尽量小，每处 `// SAFETY:` 写清指针和长度为什么有效。
6. **windows-sys feature**：一次开齐整条 Windows 线要用的，后面的卡就不用改 `Cargo.toml`：`Win32_Foundation`、`Win32_Security`、`Win32_Security_Authorization`、`Win32_System_Threading`、`Win32_System_JobObjects`、`Win32_System_Pipes`、`Win32_System_Console`、`Win32_System_Services`、`Win32_System_SystemInformation`、`Win32_System_Registry`、`Win32_Storage_FileSystem`、`Win32_UI_Shell`（测试里的 `CommandLineToArgvW`）、`Wdk_System_SystemServices`（`RtlGetVersion`）。0.61.2 里名字不同的，按 0.61.2 的实际名字开，并在 PR 里列出对照。
7. **`bash_or_sh`**：给 `os.rs` 的 `bash_or_sh` 加 `#[cfg(not(windows))]`（PR #68 审查：`Unsupported` 回退也调用它，`#[cfg(unix)]` 会让 `cfg(not(any(unix, windows)))` 编译不过）；它有两个调用者：Unix 实现和 `Unsupported` 回退的 `default_shell`，调用处的 `cfg` / 导入按需补齐，其余 Unix/Linux 代码不动，不用 `allow(dead_code)` 掩盖。

## 要跑的命令
```sh
# 笔记本（Windows；共享 target 目录见 AGENTS.md）
cargo clippy -p ych-platform --all-targets -- -D warnings
cargo test -p ych-platform windows::
./check
# Linux：看本 PR 的 CI
```

## Windows 怎么验证
**Actions**：`check.yml` 的 `windows` job（windows-latest）跑 `./check`，下面的测试都在里面；Linux 由同一次运行的 `check` job 证明不变。

## 完成标准
- [ ] `#[cfg(all(test, windows))]` 测试全部通过：
  - `own_process_identity`：自身 `process_start` 为 `Some`；`same_process_alive(me, start)` 为真，`start + 1` 为假
  - `running_child_is_alive`：`ping -n 30 127.0.0.1` 运行中，两次 `process_start` 相等且为 `Some`；结束后（`kill` + `wait`，`Child` 还没 drop，进程对象仍在）为 `None`
  - `exit_code_259_is_not_alive`：`cmd /c exit 259` 结束后 `process_start` 为 `None`
  - `only_access_denied_retries_breakaway`：`access_denied` 对错误码 5 为真，对 2、87 为假（不再有降级重试或无 breakaway 的重试）
  - `detached_child_runs`：先判断当前进程是否处在不允许 breakaway 的 Job 里，写一个测试辅助函数 `in_job_without_breakaway()`：`IsProcessInJob(GetCurrentProcess(), NULL)` 为真，并且 `QueryInformationJobObject(NULL, JobObjectExtendedLimitInformation)` 的 `LimitFlags` 既没有 `BREAKAWAY_OK` 也没有 `SILENT_BREAKAWAY_OK`。
    - 不在这种 Job 里：`spawn_detached_with(cmd, false)` 启动的 `ping -n 30 127.0.0.1` 有 `process_start`；
    - 在这种 Job 里（`cargo test` 下就是这种情况）：`spawn_detached_with(cmd, false)` 返回 `ERROR_ACCESS_DENIED`，即 fail closed；`spawn_detached_with(cmd, true)` 启动的 `ping` 有 `process_start`。
    - 两种情况都在测试结束前 kill 掉子进程，并用 `eprintln!` 写出走的是哪一支。测试不读环境变量，直接传 `allow_in_job`。
  - `sid_and_sddl`：`current_user_sid()` 以 `S-1-` 开头；`from_sddl("D:P(A;;GA;;;SY)")` 成功，`from_sddl("D:(bogus")` 失败
- [ ] Windows 上 `cargo clippy --workspace --all-targets -- -D warnings` 通过；Linux 结果不变（CI）
- [ ] 每个 `unsafe` 块都有 `// SAFETY:`
- [ ] STATUS.md 只改本卡一行

- [ ] Windows CI 绿。`./check` 里有 3 个会启动作业的一致性测试（`conformance_p1a::counter_damage_cannot_replace_a_job`、`conformance_p1a::zero_timeout_and_corrupt_list_entries`、`conformance_p2::journal::journal_has_no_secrets`）。先在测试开关下跑一遍：如果仍然失败，而且原因是 Windows shim 还是桩（W-02），**破例允许**只给这 3 个测试加 `#[cfg_attr(windows, ignore = "windows: needs the W-02 shim")]`，并在 PR 里写明各自的失败原因。原因不是 shim 桩的，停下来写“待集成者决策”。
  - **集成者 2026-12-21（#68 第二次停下）**：`counter_damage_cannot_replace_a_job` 在开关下的失败原因是第二次 `exec` 用了 `sh`，Windows 的 `os::shell_argv` 还是 W-03 的桩（`internal: Windows shell: W-03`），不是 shim。这一个测试改加 `#[cfg_attr(windows, ignore = "W-03: exec sh needs the Windows shell_argv")]`（只改这一行属性，测试体不动；Linux 照常跑）。W-03 卡的完成标准已经要求所有 `ignore = "W-03: …"` 的测试在 Windows 上通过并去掉标记。另外两个测试在开关下已通过，不加 ignore。

## 不在范围内
- shim（W-02）、shell（W-03）、`signal_job`（W-04）、`disk_free`（W-05c）的实现；ych-server 的任何改动

## 备注
- `GetProcessTimes` 的创建时间对同一个进程恒定，pid 被复用后不同，所以 `(pid, start)` 是身份（与 Linux 的 `/proc` 起始时间同一个用途）。
