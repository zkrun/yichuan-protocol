# W-06 Windows 服务、安装脚本与笔记本真机验收

- 阶段 / 波次：P4 / 5（Windows 线最后一张）
- 依赖：W-03, W-04, W-05b, W-05c
- 执行者：`yichuan-implementer`（难度：高（SCM 协议、真机））
- 预估：6 h

## 目标
`ych daemon --service` 按 SCM 协议运行：能启动、能停止，停止或重启服务时正在跑的作业不受影响。主机本地的 PowerShell 脚本把 ych 装成以笔记本所有者账号运行的服务。最后在负责人的 Windows 笔记本上完成整条 Windows 线的真机验收，包括 P2-10 留给 win 主机的那部分：bearer 经自己的 cloudflared 隧道访问。

## 必读
- spec §12.3（“Accounts”“Lockdown”）、§6.6（bearer）、§17.4；docs/adr/0015（`ServiceCtl` 纯 std 桥接）、0017 第 1、6 条；docs/tasks/W-00-windows-profile.md 决定 3、7、F
- deploy/cloudflare.md（bearer-only 的 `daemon.toml` 和目录布局）、docs/tasks/P2-10-cloudflare-deploy.md（win 那部分）
- `crates/ych-server/src/lib.rs` 的 `run` 与 `terminate`、`crates/ych-cli/src/main.rs` 的 `Cmd::Daemon`、`windows/spawn.rs`（W-01 的 breakaway 重试；失败即启动失败）
- `crates/ych-server/src/lockdown.rs` 与 `crates/ych-platform/src/windows/account.rs`（W-04：`ServiceConfig` / `service_config`、`DAEMON_CONFIG_FLAG` / `daemon_config_arg`、`check_service_account`、`kill_and_confirm`、`PanicReport`）、`windows/acl.rs`（W-05：固定受保护 DACL）

## 可改
- crates/ych-platform/src/windows/service.rs（新）、windows/mod.rs（只加 `mod` 行）、Cargo.toml（只在缺 feature 时加一项）
- crates/ych-server/src/lib.rs：**只改** 三处：Windows 的停止桥（`tokio::sync::watch` 的 `Sender`/`Receiver` 与 `terminate`，见第 2 条）、新的 `pub async fn run_with_ready(config_path, on_ready, register_on_stop)`、把现在的 `run` 改成 `run_with_ready(config_path, || {}, |_| {}).await`；`#[cfg(not(unix))] async fn terminate()` 改为 `#[cfg(windows)]` 版加 `#[cfg(not(any(unix, windows)))]` 原 pending 版。P3 期间这个文件归集成者，本卡只有这几处例外
- crates/ych-cli/src/main.rs：只改 `Cmd::Daemon` 的参数（`#[cfg(windows)] --service`，配 `--daemon-config`）和它的处理分支
- deploy/windows/install.ps1、deploy/windows/uninstall.ps1、deploy/windows.md（新）
- crates/ych-cli/tests/conformance_win/service.rs
- STATUS.md 本卡一行
- crates/ych-platform/src/windows/account.rs：只限文末“停下裁决”里的补丁

## 不可改
- ych-proto、spec、ADR、`p2_harness.rs`、其他 W 卡的文件（发现问题就停下交给集成者）
- **ych-platform 不依赖 Tokio**；不新增依赖（不用 `windows-service` crate，也不用 NSSM/WinSW）

## 已定的做法
1. **SCM 协议（`windows/service.rs`，纯 std，不依赖 Tokio）**：
   - `pub struct ServiceCtl`（可 `Clone` 的共享句柄，方法都取 `&self`）：
     - **状态只前进**：`ServiceCtl` 记录当前状态，状态只能按下面三种序列之一前进，绝不倒退：正常启停 `START_PENDING → RUNNING → STOP_PENDING → STOPPED`；就绪前收到 STOP/SHUTDOWN `START_PENDING → STOP_PENDING → STOPPED`；就绪前 `body` 失败或退出 `START_PENDING → STOPPED`；报过 `STOP_PENDING` 之后再调 `set_ready` 什么也不做（不报 `RUNNING`）；
     - `pub fn on_stop(&self, cb: Box<dyn Fn() + Send>)`：注册停止回调（SCM 控制线程收到 `STOP` / `SHUTDOWN` 时调用；回调只做非阻塞发送）；
     - `pub fn set_ready(&self)`：报 `SERVICE_RUNNING`（仅在当前状态为 `START_PENDING` 时；报过 `STOP_PENDING` 后调用什么也不做）（`dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN`）；
     - `pub fn set_stopped(&self, code: u32)`：报 `SERVICE_STOPPED`（`dwWin32ExitCode = ERROR_SERVICE_SPECIFIC_ERROR`、`dwServiceSpecificExitCode = code`）。
   - `pub fn run_service(name: &str, body: Box<dyn FnOnce(ServiceCtl) -> anyhow::Result<()> + Send>) -> anyhow::Result<()>`：把 `body` 放进静态槽，调用 `StartServiceCtrlDispatcherW`（`SERVICE_WIN32_OWN_PROCESS`）。`service_main` 里先 `RegisterServiceCtrlHandlerExW` 注册控制处理（拿到状态句柄），随即报 `SERVICE_START_PENDING`（`dwWaitHint = 30_000`）；控制处理运行在 SCM 的控制线程（普通线程），收到 `STOP` / `SHUTDOWN` 时报 `SERVICE_STOP_PENDING`（`dwWaitHint = 30_000`），并调用 `on_stop` 注册的闭包（闭包只调用 Tokio watch 的 `send`，立即返回，不阻塞控制线程，不碰事件循环）。
   - **就绪**：只有配置加载成功、全部监听绑定成功之后 `body` 才调用 `ctl.set_ready()`；`body` 返回错误、`set_stopped(code)`、或没报过 ready 就退出 → 报 `SERVICE_STOPPED`，`dwWin32ExitCode = ERROR_SERVICE_SPECIFIC_ERROR`、`dwServiceSpecificExitCode = code`（未调用 `set_stopped` 时默认 1，非零），**绝不进 RUNNING**；报过 ready 之后因停止信号正常返回 → 报无错的 `SERVICE_STOPPED`。
   - **平台层没有 `stop_signal()`、没有 Tokio、没有 `spawn_blocking`/阻塞等待**；停止桥由 ych-server 注册闭包完成。
2. **服务端停止桥（lib.rs，Tokio watch 在这一侧）**：
   - `pub async fn run_with_ready<F, R>(config_path: &Path, on_ready: F, register_on_stop: R) -> Result<()>`（`F: FnOnce()`, `R: FnOnce(Box<dyn Fn() + Send>)`）：函数体即现在的 `run`（启动第一步 `prepare_private_root` 见第 3 条/W-05）；**先建带状态的 watch 并订阅** `let (tx, rx) = tokio::sync::watch::channel(false);`（`rx` 在 `on_ready()` 之前已存在/已订阅，**先订阅、再标 ready**；`send_replace(true)` 保存当前值），存 `Sender` 到进程静态 `SERVICE_STOP: OnceLock<tokio::sync::watch::Sender<bool>>`，并调用 `register_on_stop(Box::new(move || { let _ = tx.send_replace(true); }))`（回调在 SCM 控制线程执行，非阻塞）；在全部 `TcpListener::bind` 成功、服务任务已 spawn 之后、`tokio::select!` 之前才调用 `on_ready()`（`on_ready()` 之前到达的 STOP 已存在 watch 的当前值里，不丢）。`pub async fn run(config_path)` 变成 `run_with_ready(config_path, || {}, |_| {}).await`。
   - `terminate()`：`#[cfg(unix)]` 不变；`#[cfg(windows)] async fn terminate()` 从 `SERVICE_STOP` 取 `Sender::subscribe()` 的 `Receiver`，**循环先读当前值、再等变化、等后重读**：`loop { if *rx.borrow_and_update() { return } rx.changed().await? }`（`terminate` 返回 `anyhow::Result<()>` 或把 `changed()` 错误视为返回；不能只单等 `changed()`；已为 `true` 立即返回；未服务模式下永远为 false，由 `ctrl_c()` 分支退出，**没有阻塞线程**）；`#[cfg(not(any(unix, windows)))]` 保留现在的 `pending`。`select!` 里 `ctrl_c()` 与 `terminate()` 都可取消，关闭流程不变（“running jobs keep running”）。
3. **CLI**：`ych daemon --service`（只在 Windows 加 `--service` 标志，`--daemon-config PATH` 默认同 `ych daemon` 的 `$HOME\.config\ych\daemon.toml`）：
   - 主线程调用 `windows::service::run_service("ych", move |ctl| { ... })`；`body` 在 `ServiceMain` 线程里运行（此时 SCM 已收到 `SERVICE_START_PENDING`）：
     1. `DaemonConfig::load(&config_path)?` 取 `state_dir`（解析为绝对路径）；加载失败直接返回错误，`run_service` 报 `SERVICE_STOPPED` 非零，不创建任何东西、不做重定向、不出现 `RUNNING`；
     2. **先准备私有根**：`ych_platform::windows::acl::prepare_private_root(&state_dir)?`（W-05 第 3 条：启动第一步、在 `hostid::init` 之前；新建根 → 创建并应用固定受保护 DACL；既有根 → 只逐 ACE 校验，发现额外允许项拒绝启动且不改 ACL；失败直接返回错误，**尚未调用 `hostid::init`、未创建任何子目录、未开日志、未写 `service.json`**、不出现 `RUNNING`）；
     3. 把进程的 stderr 换成 `<state_dir>\ychd.log`（追加；启动时超过 10 MiB 就先改名成 `ychd.log.1`，覆盖旧的），用 `SetStdHandle(STD_ERROR_HANDLE, …)`；日志文件在已准备好的私有 state 目录里，继承私有 DACL（不另设 ACL）；
     4. `let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?; rt.block_on(ych_server::run_with_ready(&config_path, move || ready_ctl.set_ready(), move |f| stop_ctl.on_stop(f)))`（同一个 `ServiceCtl` 的克隆）；`run_with_ready` 读配置后**启动第一步**先 `prepare_private_root(&state_dir)?`（先于 `hostid::init` 与 `JobStore::new`；W-05 第 3 条），随后才允许 `hostid::init`、`JobStore::new` 创建子目录、日志、`service.json`；不得先 `create_dir_all` 子目录；
     5. 启动失败时 `ctl.set_stopped(1)`（或让 `body` 返回错误，得到非零退出码）。
     主线程只在 `StartServiceCtrlDispatcherW` 里等，没有额外的阻塞线程；
   - 不带 `--service` 时行为不变：前台运行，`ych_server::run` 的 `select!` 直接等 `tokio::signal::ctrl_c()` 退出（5 s 内退出，不留阻塞线程）；启动顺序同上：`run_with_ready` 第一步先 `prepare_private_root`，再 `hostid::init`、`JobStore::new` 创建子目录、日志、`service.json`。
4. **安装脚本 `deploy/windows/install.ps1`**（在管理员 PowerShell 里运行，5.1 和 7 都要能跑；脚本和所有命令里的服务管理命令一律写 `sc.exe`，不写 `sc`——PowerShell 5.1 中 `sc` 是 `Set-Content` 的别名）：
   1. 参数：`-Binary`（默认当前目录的 `ych.exe`）、`-Account`（默认 `"$env:USERDOMAIN\$env:USERNAME"`，也接受 Microsoft 账户在本机的本地账号名）、`-DaemonConfig`（默认 `$HOME\.config\ych\daemon.toml`）、`-PrintBinaryPath`（开关）。`-PrintBinaryPath` 只打印它准备注册的 `BinaryPathName` 这一行，然后退出，不做别的（不做管理员检查、不写文件、不碰服务、不读凭据）；这一行就是**全新安装**时传给 `New-Service` 的 `BinaryPathName`，两处用同一个构造逻辑：`"<安装路径>" daemon --service --daemon-config "<daemon.toml>"`。`<安装路径>` 固定为复制目标 `$env:LOCALAPPDATA\ych\bin\ych.exe`，不是复制源 `-Binary`；服务已存在时 `-PrintBinaryPath` 打印的也是这个构造结果。重复运行（服务已存在）**不改 ImagePath**：`ChangeServiceConfigW` 的 `lpBinaryPathName` 传 NULL，见第 5 步。不是管理员 → 打印原因并 `exit 2`（`-PrintBinaryPath` 在管理员检查之前处理）。**服务 `ych` 不存在（全新安装）时**才把二进制复制到 `$env:LOCALAPPDATA\ych\bin\ych.exe`；服务已存在（凭据恢复）时**不复制二进制**；
   2. **既有配置 / 既有服务**：服务 `ych` 已存在时，允许同一条命令**重复运行做凭据恢复**：**只用 `ChangeServiceConfigW` 更新该服务的账号凭据**（`lpServiceStartName`、`lpPassword`），**不删除、不重建服务，不复制二进制**（`daemon.toml`、`host.key.pem`、state 里的作业与秘密**一律不动**），并校验 `service.json` 的 SID 与 state 绝对路径仍一致（不一致就报错并以非零退出，不改它们），随后启动服务；这与“既有配置不覆盖”不冲突（那条只针对首次安装另一服务）。服务不存在而 `-DaemonConfig`（默认 `$HOME\.config\ych\daemon.toml`）已存在时：**不覆盖该配置**，报错要求先卸载（打印卸载说明）并以非零退出。全新安装才写配置：`daemon.toml` 按 deploy/cloudflare.md 的 bearer-only 那份（`name` = 小写的 `$env:COMPUTERNAME`，`run_as` = 账号名），建空的 `authorized_clients` 和 `tokens`；缺 `host.key.pem` 就运行 `ych keygen --name host --out <目录>`；
   3. **state 根与 `service.json`**：把配置里的 `state_dir` 解析为绝对路径；**先**按 `prepare_private_root` 的顺序处理根：不存在就创建并应用固定受保护 DACL（服务账号、SYSTEM、Administrators；`SE_DACL_PROTECTED` 只在根上）；既有根**不改 ACL**，只按 W-05 逐 ACE 校验（额外允许项 → 报错退出，此时尚未写 `service.json`）。**然后**才创建所需子目录，并在 `<state_dir>\service.json` 写入 `{"sid":"<服务账号 SID>","state_dir":"<绝对 state 路径>"}`（用显式受保护私有 DACL：服务账号、SYSTEM、Administrators；SID 由账号名经 `NTAccount.Translate([SecurityIdentifier])` 得到；路径是解析后的绝对路径）。`service.json` 是 W-04 `lockdown/unlock/panic` 的授权依据；日志（`ychd.log`）由服务启动时开在已准备好的根里；
   4. `Get-Credential -UserName $Account`：提示输入的是该账号的**账户密码，不是 PIN**（Microsoft 账户登录的主机通常日常用 PIN；这里的本地账号名就是该账户名）；密码只交给 SCM/`ChangeServiceConfigW`，脚本不写盘、不打印、不放进任何命令行。账号没有“作为服务登录”权限（`SeServiceLogonRight`）就授予：脚本里用 `Add-Type` 嵌一段 C#，调用 `LsaOpenPolicy` + `LsaAddAccountRights`，不调 `secedit`；
   5. 服务 `ych` 已存在（重复运行，包括首次运行后的凭据恢复）：`Stop-Service ych`（等它停止，最多 30 s；正在跑的作业不受影响，shim 已脱离），用 `Add-Type` 嵌的 C# 调 `ChangeServiceConfigW`（`SERVICE_CHANGE_CONFIG`）只更新 `lpServiceStartName` 与 `lpPassword`，其余参数一律传 `SERVICE_NO_CHANGE` 或 NULL（`lpBinaryPathName` = NULL，ImagePath 不变）（密码只经内存/安全字符串传给 API，不写盘、不打印、不进命令行）；**不调用 `sc.exe delete`、不重建服务、不复制二进制**；服务 `ych` 不存在（全新安装）：`New-Service -Name ych -DisplayName 'Yichuan daemon (ych)' -StartupType Automatic -Credential $cred -BinaryPathName '"<安装路径>" daemon --service --daemon-config "<daemon.toml>"'`（`--daemon-config` 参数名与引号规则与 W-04 `windows/account.rs` 的 `DAEMON_CONFIG_FLAG` / `daemon_config_arg` 语义一致；这行 `BinaryPathName` 与 `-PrintBinaryPath` 打印的是同一个构造结果；脚本侧不要求与 Rust 共用常量，由 `install_binpath_round_trips` 验证）；`sc.exe failure ych reset= 86400 actions= restart/5000/restart/5000/restart/5000`；
   6. `Start-Service ych`，30 s 内进入 `Running` 才算成功（否则打印 `ychd.log` 的最后 20 行并 `exit 1`）。最后打印下一步：`ych token new <NAME> --daemon-config <daemon.toml>` 和 cloudflared 的配置（见 deploy/windows.md）。
   - `uninstall.ps1`：停止并删除服务，配置、`service.json`、密钥和 state 原样保留，打印它们的路径。
5. **deploy/windows.md**：目录布局；安装和卸载；`cloudflared` 以服务方式运行、ingress 指向 `http://127.0.0.1:7023`（照 deploy/cloudflare.md，Windows 的命令写全）；token 的创建；AI 侧 client 配置（bearer URL）；**已知限制**（spec §12.3：没有桌面、INT/HUP 不投递、路径显示为 `\\?\`、P3 功能不提供；**Microsoft 账户登录的主机（日常用 PIN）用该账户的本地账号名安装，提示输入的是账户密码不是 PIN**）；怎样恢复：卸载 + 删除 `$HOME\.config\ych`；**账户改密码后的恢复一行**：管理员 PowerShell 重跑 `.\deploy\windows\install.ps1 -Binary .\target\release\ych.exe`（只用 `ChangeServiceConfigW` 更新凭据，不删不重建服务、不复制二进制，`daemon.toml` 与密钥不动）然后 `Start-Service ych`（以 PowerShell 提示为准）。

## 要跑的命令
```sh
# 笔记本（Windows，管理员 PowerShell 里跑 service 测试）
cargo test -p ych-cli --test conformance_win service::
./check
# Linux：看本 PR 的 CI
```

## Windows 怎么验证
- **Actions**（`check.yml` 的 `windows` job，运行账号是管理员）：`conformance_win/service.rs` 以**当前 runner 账号**装临时服务，**绝不在 CI 上冒充 LocalSystem**；服务名用 `ych`（CI runner 干净；本地设 `YCH_TEST_SERVICE=1` 时若已有 `ych` 服务就打印一行跳过），二进制是 `CARGO_BIN_EXE_ych`，配置指向测试临时 state，用 `Drop` 保证删除服务。只在 `GITHUB_ACTIONS=true` 或 `YCH_TEST_SERVICE=1` 时运行，否则打印一行跳过。
  - 测试专用身份数据：在临时 state 根下写 `service.json`（`sid` = 当前令牌 SID、`state_dir` = 解析后的绝对 state 路径；私有 DACL），用 `QueryServiceConfigW` 读到临时服务的 `lpServiceStartName` 交叉核对（解析为 SID）——验证 SID 比对逻辑；另写非当前 SID 的 `service.json` 和用另一账号调用验证拒绝；**不放宽任何 DACL**。
- **笔记本真机**（`needs-hark`）：见下一节；以负责人的账号运行，CLI 在交互会话里，这是 spec §12.3 “Accounts”唯一支持的组合。

## 真机验收（PR 打 `needs-hark`；在负责人的 Windows 笔记本上，Hark 执行）
前置：Windows 10/11；本 PR 的 `ych.exe`（`cargo build --release`）；cloudflared 已有隧道 token；另一台机器上有能访问隧道域名的 ych 客户端。每一步贴命令、输出、`ych --version`、时间。
1. 管理员 PowerShell：`.\deploy\windows\install.ps1 -Binary .\target\release\ych.exe` → 输入自己的**账户密码（不是 PIN）** → 显示 `Running`；`sc.exe qc ych` 复验 `SERVICE_START_NAME` 是自己的账号、`BINARY_PATH_NAME` 里的 `--daemon-config` 指向实际配置文件路径；`$HOME\.config\ych\state\service.json` 里 `sid` 与该账号 SID 一致、`state_dir` 是绝对路径且受私有 DACL 保护。
2. `ych token new <NAME> --daemon-config $HOME\.config\ych\daemon.toml`；按 deploy/windows.md 配好 cloudflared；在客户端机器上 `ych whoami win` → 200，`proto: ych/1`（P2-10 的 win 部分）。
3. 客户端：`ych sh win` 跑 `Write-Output (Get-Location).Path; Set-Location $env:TEMP` 再跑 `(Get-Location).Path` → 第二次是 TEMP（sticky）；`Write-Output '中文'` 显示正常。
4. 客户端：`ych sh win --no-wait` 提交一个轮询 `%TEMP%\ych-stop-w06` 的作业（每 200 ms 一次，出现后 `exit 7`，最多 10 min；命令返回 75 并给出作业号）。记录 `state\jobs\j<N>\pid.json` 的 `shim_pid`、`shim_start`、`child_pid`；在笔记本的管理员 PowerShell 里 `Restart-Service ych`；重启后再读同一 `pid.json` 和 `job.get`，断言仍是同一作业：同一 Job 名 `Global\ych-<shim_pid>-<shim_start>`（`job::open_verified` 成功）、同一 shim pid、`ActiveProcesses > 0`。然后创建 `%TEMP%\ych-stop-w06`（本机 `New-Item` 或再一次 `ych x`），客户端 `ych wait win j<N>` → `exit 7`（作业不受服务重启影响，W-00 决定 7）。
5. 再起一个长作业；验证身份绑定与跨账号检查：
   - `sc.exe qc ych` 读 `SERVICE_START_NAME`（应为负责人账号）；把 `$HOME\.config\ych\daemon.toml` 复制到两个其他账号都能读的路径（如 `C:\ProgramData\ych-w06.toml`，用 `icacls` 给 `Users` 读权限，测完删除；再复制一份到另一目录并把其中的 `state_dir` 改成相对路径，验证不会命中原 state）；在一个临时的**标准用户**账号（`ych-w06`，管理员 PowerShell 里 `net user ych-w06 * /add` 创建，测完 `net user ych-w06 /delete`）的 PowerShell 里各跑一次 `ych lockdown --daemon-config C:\ProgramData\ych-w06.toml`、`ych unlock --daemon-config C:\ProgramData\ych-w06.toml` 和 `ych panic --daemon-config C:\ProgramData\ych-w06.toml`（以及相对路径那份）→ 退出码都是 1，stderr 说 refused 并带服务账号，锁文件不存在（或前后哈希一致）。
   - 用 `schtasks /ru SYSTEM` 建一个一次性计划任务运行 `ych panic --daemon-config $HOME\.config\ych\daemon.toml` 作为核验命令（输出重定向到可读日志，例如 `cmd /c "\"<ych.exe>\" panic --daemon-config \"<daemon.toml>\" > C:\ProgramData\ych-w06-system.log 2>&1"`），等待完成后读日志与结果 → SYSTEM（非服务账号 SID）被 refused，退出码非零，锁文件不被它创建；删除该任务。
   - 然后用服务账号（负责人的普通或提权 PowerShell，同一账号）`ych panic --daemon-config $HOME\.config\ych\daemon.toml`（作业仍在跑，必须确认 `ActiveProcesses == 0` 才返回 0；否则退出 1）→ 退出码 0；先验证锁生效（`ych hello win` 的 JSON 里 `locked` 为 true，或普通请求得到 423），再在笔记本用服务账号 `ych unlock --daemon-config $HOME\.config\ych\daemon.toml` → 锁文件消失、`hello` 里 `locked` 为 false，然后用 `job.get` / `job.wait`（`ych wait win j<N>`）确认作业是 `state: killed`。
6. 笔记本服务账号 PowerShell：先运行 `ych secret set tok`，输入几个字符后按 Ctrl-C → 立即报 `invalid or cancelled input`，退出码非零，之后在同一窗口打字仍有回显；再运行 `ych secret set tok`（输入时不回显，中途用一次退格）；客户端 `ych sh win` 打印这个值 → 输出里是 `[REDACTED:…]`。
7. 客户端：`ych call win job.signal` 的 JSON 经 stdin 传入：`'{"job":"j<M>","signal":"INT"}' | ych call win job.signal` → `delivered: false`；`'…"signal":"KILL"}' | ych call win job.signal` → `delivered: true`（不用第三个位置参数）。
8. **重复运行恢复凭据（先更新凭据）**：重新 `install.ps1 -Binary .\target\release\ych.exe` → 输入账户密码 → 进入 `Running`；服务是同一个（`sc.exe qc ych` 显示未删未重建，只经 `ChangeServiceConfigW` 更新了账号凭据，ImagePath 的 `--daemon-config` 仍解析到原配置且与实际 state/`service.json` 一致），二进制未被复制/改动；对比运行前后 `$HOME\.config\ych\daemon.toml` 与 `host.key.pem` 的 SHA-256 不变（`daemon.toml`、密钥不动），`service.json` 仍在且一致。
9. `.\deploy\windows\uninstall.ps1` → 服务消失，`$HOME\.config\ych`（含 `daemon.toml`、密钥、`service.json`、state）仍在。恢复：如不保留，删除 `$HOME\.config\ych` 和 cloudflared 的 ingress 规则。

## 完成标准
- [ ] `conformance_win/service.rs`（Actions；或 `YCH_TEST_SERVICE=1` 本地）：
  - `service_starts_and_stops`：用当前 runner 账号安装临时服务 `ych`（非 LocalSystem；测试专用 state 与 `service.json`：`sid` = 当前令牌 SID、`state_dir` = 绝对路径），启动 → 30 s 内 `Running`，`whoami` 成功；停止 → 30 s 内 `Stopped`，`ychd.log` 里有 `shutting down`；另用 `QueryServiceConfigW` 读回 `lpBinaryPathName`，用 W-04 `windows/account.rs` 的 `DAEMON_CONFIG_FLAG` / `daemon_config_arg` 解析函数解出测试配置路径（与真实 SCM 里安装命令的 `--daemon-config` 一致），并用真实 SCM 的 `lpServiceStartName` 与 `service.json` 核对一致
  - `jobs_survive_service_restart`：服务里起一个至少运行 30 s、用停止文件结束的作业（200 ms 轮询，文件出现后 `exit 7`），`sc.exe stop` + `sc.exe start` 前后断言同一作业：同一 `pid.json`（同 `shim_pid`、`shim_start`、`child_pid`），`job::name(shim_pid, shim_start)` 的 Job 同名且 `job::open_verified` 成功、`job::active_processes > 0`；放停止文件后 `ych wait` 得到 7
  - `stop_at_ready_boundary_not_lost`：STOP 在就绪/订阅交界先到时不得丢失：单元测试 `tokio::sync::watch` 的循环读取语义 `loop { if *rx.borrow_and_update() { return } rx.changed().await? }`（先 `send_replace(true)` 再 `subscribe()` / `terminate()` 仍立即读到 true，不能只单等 `changed()`；断言先订阅、再标 ready 的顺序）；平台测试通过**真实控制处理函数**（假 SCM 派发器把 `STOP` 控制码送入控制处理函数，由它调用 `on_stop` 注册的回调，**不是测试直接调用闭包**），断言 STOP 在 `register_on_stop` 与 `on_ready` 之间到达也不丢；服务测试用测试钩子（`YCH_TEST_STOP_AT_READY=1`，仅 debug）在 `run_with_ready` 的 `on_ready()` 之前/同时触发，断言服务在有界时间内（≤5 s）进入 `Stopped`、没有挂起或停在 `Running`；随后再正常 `sc.exe start` 仍能到 `Running`
  - `scm_state_only_moves_forward`（平台单元测试，假 SCM 派发器记录每次 `SetServiceStatus` 的完整状态序列）：STOP 在 ready 之前到达时，序列必须是 `[START_PENDING, STOP_PENDING, STOPPED]`，中间没有 `RUNNING`（`STOP_PENDING` 之后再调 `set_ready` 什么也不做、不报 `RUNNING`）；正常启停的序列是 `[START_PENDING, RUNNING, STOP_PENDING, STOPPED]`
  - `other_account_commands_refused`（身份比对 / 非服务账号）：服务以当前 runner 账号运行，`service.json` 的 `sid` = 当前令牌 SID；分别以另一个提权管理员（若有不同 SID）和一个临时本地标准用户（`net user ych-test-<pid>` 创建，`CreateProcessWithLogonW` 启动；建不了就打印跳过该账号）各执行 `ych lockdown`、`ych unlock`、`ych panic --daemon-config <该配置>` → 退出码都是 1，stderr 含 `refused` 与服务账号，锁文件与 journal 不变（不存在仍不存在，已存在则哈希一致；spec §12.3 “Accounts”“Lockdown”）；之后测试用 `job.signal KILL` 经服务收尾
  - `service_json_sid_and_path_mismatch_refused`：把测试临时 state 的 `service.json` 的 `sid` 改成非当前令牌 SID（或删除/写坏 `service.json`）→ 当前账号跑 `ych lockdown` / `ych unlock` / `ych panic` 都退出 1、stderr 说 refused、锁与 journal 不变；**同 SID 不同 state 路径被拒**：`sid` 保持当前令牌 SID 不变、把 `service.json` 的 `state_dir` 改成另一绝对路径 → 同样 refused；或把服务的 ImagePath `--daemon-config` 指向的配置里 `state_dir` 解析成另一路径（服务实际 state 改变，SID 相同）→ `service.json` 的 `state_dir` 与服务实际 state 不一致 → refused；把 `daemon.toml` 复制到另一目录并写相对路径 `state_dir` → 解析为另一绝对路径后与 `service.json` 不一致，refused；`daemon.toml` 里的 `run_as` 改成别的账号不影响（不被信任）；恢复测试专用 `service.json` 后当前账号 `ych lockdown` 写锁、`ych unlock` 清锁成功
  - 授权 `ych panic` 先写锁成功、之后投递失败仍报失败并保留锁：由 W-04 的 `panic_kills_and_reports` / `panic_delivered_not_stopped_nonzero` 覆盖；真机第 5 步验证授权 `ych panic` 与锁先生效
  - `corrupt_config_never_runs`：用损坏的 `daemon.toml` 装临时服务并启动 → 30 s 内服务停在 `Stopped`，**从未** `Running`，服务退出码（`sc.exe queryex` 的 `WIN32_EXIT_CODE` / `SERVICE_EXIT_CODE`）非零；删除服务
  - `foreground_ctrl_c_exits_within_5s`： `ych daemon --daemon-config <harness daemon.toml>` 前台运行，等能连接后发 `Ctrl-C`（`GenerateConsoleCtrlEvent`）→ 5 s 内退出码 0，进程消失（无残留阻塞线程）
  - `known_limitations_and_recovery_documented`：`deploy/windows.md` 的“已知限制”含 Microsoft 账户/PIN 与账户密码提示、无桌面、INT/HUP 不投递、`\\?\` 路径、P3 功能不提供；含账户改密码后重跑 `install.ps1` **只用 `ChangeServiceConfigW` 更新凭据、不删不重建服务、不复制二进制**的一行恢复步骤
- [ ] install.ps1 / uninstall.ps1 在 PowerShell 5.1 和 7 下都能解析（`[System.Management.Automation.Language.Parser]::ParseFile` 没有错误，作为 `conformance_win` 的一个测试）；并断言脚本对已存在服务的路径调用 `ChangeServiceConfigW`、不调用 `sc.exe delete`/`New-Service`/二进制复制，且脚本与所有命令只用 `sc.exe`（**没有任何裸 `sc` 命令**；PowerShell 5.1 中 `sc` 是 `Set-Content` 的别名，不是服务控制命令）
- [ ] `conformance_win` 新增测试 `install_binpath_round_trips`：配置路径含空格和非 ASCII 字符时（临时目录，如带空格和中文），运行 `install.ps1 -PrintBinaryPath -Binary <含空格的二进制路径> -DaemonConfig <该配置路径>`（不要求管理员），只输出 `BinaryPathName` 一行，不写文件、不碰服务、不改 state；用 W-04 `windows/account.rs` 的 `--daemon-config` 解析函数（`DAEMON_CONFIG_FLAG` / `daemon_config_arg` 语义）解析脚本打印出的那一行，解出的配置路径必须等于传给脚本的 `-DaemonConfig` 路径，解出的二进制路径必须等于安装路径 `$env:LOCALAPPDATA\ych\bin\ych.exe`。测试把脚本子进程的 `LOCALAPPDATA` 设成含空格和非 ASCII 的临时目录，`-Binary` 用另一个不同的路径，并断言打印出的二进制路径不是 `-Binary`；PowerShell 5.1 和 7 下都跑此测试
- [ ] 真机验收步骤 1–9 写进 PR 的“真机验收步骤”（含第 1/5/8 步用真实 SCM `sc.exe qc ych` 复验 `SERVICE_START_NAME`、ImagePath 的 `--daemon-config` 解析与服务实际 state/`service.json` 一致，`schtasks /ru SYSTEM` 一次性核验、第 8 步重复运行只用 `ChangeServiceConfigW` 更新凭据且先于第 9 步卸载）；PR 打 `needs-hark`，Hark 的“真机验收：通过”针对当前头提交
- [ ] STATUS.md 只改本卡一行

## 不在范围内
- 经 SSH 的 `ych enroll` 到 Windows、ConPTY、MSI 安装包、自动更新

## 备注
- SCM 停服务不会结束服务的子进程；shim 是用 `CREATE_BREAKAWAY_FROM_JOB` 脱离 daemon 启动的（W-01，无法脱离则启动失败，不降级留在 daemon 的 Job 里）。真机第 4 步验证的就是这一点。
- `sc.exe` 的参数写法要求 `=` 后有一个空格（`reset= 86400`）。
- 已知限制（写进 deploy/windows.md）：主机用 Microsoft 账户登录、平时用 PIN 时，`install.ps1` 接受该账户的本地账号名，提示输入的是账户密码而不是 PIN；账户改密码后服务登录失败时重跑 `install.ps1`（只更新凭据，`daemon.toml` 与密钥不动）。
- ych-platform 保持不依赖 Tokio：停止通道在 ych-platform 只是 `ServiceCtl` 存的 `Box<dyn Fn() + Send>` 回调，ych-server 注册的闭包向 Tokio watch `Sender` 发送。
- CI 不在 CI 上冒充 LocalSystem；测试专用 `service.json` 的 SID = 当前令牌 SID，真机用 `sc.exe qc` 与 `schtasks /ru SYSTEM` 核验。不放宽任何 DACL。

## 派卡前核对（集成者 2026-12-24；与上文冲突时以本节为准）
W-01 … W-05c 已全部合并，下面是对照 main 代码后的补充。

1. **`ych daemon` 的参数**：现在只有一个必填的位置参数（`ych daemon DAEMON_TOML`），没有 `--daemon-config`，也没有默认值；`ychd.service` 和现有测试都用位置参数，要继续可用。改成：
   - 位置参数 `DAEMON_TOML` 和 `--daemon-config PATH` 二选一，必须给一个，同时给就报错；所有平台都一样，不加默认值；
   - `--service` 只在 Windows 有，必须和 `--daemon-config` 一起用（W-04 从 ImagePath 里只认这个参数）。
   可改范围相应包括 `main.rs` 里 `Cmd::Daemon` 的定义和处理。`--service` 要像 `Cmd::Shim` 一样在 `main` 里、建 Tokio runtime 之前处理。
2. **已有的函数直接用，不要重写**：`windows/account.rs` 的 `SERVICE_NAME`、`SERVICE_FILE`、`daemon_config_from_image_path`、`query_service_config`、`account_sid`、`normalize_path`；`windows/acl.rs` 的 `prepare_private_root`、`is_private_root`。`service.json` 里的 `state_dir` 必须能通过 `check_service_account`，脚本写出的路径以这个检查为准。
3. **拒绝时的文字**：W-04 固定为 `ych <op>: refused: this command must be run as the service account`，不含账号名。上文“stderr 含 `refused` 与服务账号”按这一行断言。
4. **CI 上装服务需要密码**：`CreateServiceW` 用普通账号要账户密码，而 runner 账号的密码未知。
   - `GITHUB_ACTIONS=true`：测试先用 `NetUserSetInfo`（level 1003）把**当前 runner 账号**的密码改成随机值，再授予 `SeServiceLogonRight`，然后用它装服务。runner 是一次性的虚拟机，只在这里允许。密码不打印、不进命令行。
   - 本地 `YCH_TEST_SERVICE=1`：**绝不改密码**，从 `YCH_TEST_SERVICE_PASSWORD` 读；没设就打印一行跳过。
   - `windows-sys` 缺 `Win32_NetworkManagement_NetManagement` 就加这一个 feature。
   - 这个办法还没在 runner 上试过。请**最先**做这一步并推一次 CI；行不通就停下来贴出错误，不要改用 LocalSystem，也不要跳过服务测试。
5. **服务进程不设 `YCH_TEST_SHIM_IN_JOB`**：`./check` 导出这个变量是因为 Cargo 的 Job 不许脱离。服务由 SCM 启动，不在那个 Job 里，`jobs_survive_service_restart` 要验证的正是真正的脱离。
6. **启动作业的测试不要用 `ych x` 等满预算**：那样守护进程只剩 2.5 s 回答，runner 慢时会超时（#84 的 M6）。照 `conformance_win/signal.rs` 的 `start_job`：`exec` 加 `wait_ms: 1000`，再等 `pid.json`。
7. **`foreground_ctrl_c_exits_within_5s`**：`CTRL_C_EVENT` 不能只发给某个进程组，带 `CREATE_NEW_PROCESS_GROUP` 的进程还会忽略它。照 `windows/console.rs` 的 `hidden_line_helper`：用 `CREATE_NO_WINDOW` 起一个有自己控制台的辅助进程，由它启动 daemon、自己忽略 Ctrl-C，再 `GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0)`。
8. **真机验收的分工**：在负责人的笔记本上做。凡是要输入账户密码的（第 1、8 步，以及第 5 步的临时账号）和第 6 步的键盘输入，由负责人本人操作；密码不贴进 PR，也不交给模型。其余命令和取证由 Hark 做。第 5 步不再要求第二个管理员账号：标准用户和 SYSTEM 已经覆盖“SID 不同就拒绝”，不必在笔记本上建管理员。`other_account_commands_refused` 同样只要求临时标准用户。

## 停下裁决（集成者 2026-12-24，PR #85，头提交 `bfa1cea`）

允许改 `account.rs`，只限下面这份补丁。这不算审查轮。

**原因**：SCM 把本机账号写成 `.\name`，`LookupAccountNameW` 不认。这是 W-04 的缺陷，W-04 的测试用的是注入的 `COMPUTER\name`，所以没有发现。不修的话，真机上授权的 `ych lockdown` / `unlock` / `panic` 都会被拒绝。

**做法**：用 `GetComputerNameW` 把 `.\name` 换成 `COMPUTER\name` 再查。**不要只去掉前缀**：不带域的名字会按系统的查找顺序匹配，可能命中内置账号或域里的同名账号，这里是身份校验，必须限定在本机。

1. 直接应用下面的补丁（对 `bfa1cea` 已用 `git diff` 生成并过 rustfmt；集成者没有编译，以 Windows CI 为准）。
   - `account.rs`：`account_sid` 处理 `.\` 前缀，加一个单测。需要的 feature `Win32_System_WindowsProgramming` 已经有了。
   - `install.ps1`：负责人可能从 services.msc 抄来 `.\name`，先换成 `COMPUTER\name` 再用。
2. `service_starts_and_stops`、`service_json_sid_and_path_mismatch_refused` 的断言不放宽、不跳过。后者以前走不到第 5–7 步，而且第 1–4 步的“拒绝”可能只是因为名字解析失败；修好后这两部分才第一次真正得到验证。
3. 推送后等 CI。如果这两个测试又在本卡自己的文件里暴露问题，直接修；问题在别的 W 卡文件里，就停下来列出。
4. 同一个头提交的 Linux、Windows CI 都绿 → 第 1 轮审查；审查通过后再做 `needs-hark` 真机验收。

spec §12.3 已在 main 上补了一句，任务分支不用改 spec，也不用为此合并 main。

```diff
diff --git a/crates/ych-platform/src/windows/account.rs b/crates/ych-platform/src/windows/account.rs
index 47b5332..d424ceb 100644
--- a/crates/ych-platform/src/windows/account.rs
+++ b/crates/ych-platform/src/windows/account.rs
@@ -30,6 +30,7 @@ use windows_sys::Win32::System::Services::{
     CloseServiceHandle, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfigW, SC_MANAGER_CONNECT,
     SERVICE_QUERY_CONFIG,
 };
+use windows_sys::Win32::System::WindowsProgramming::{GetComputerNameW, MAX_COMPUTERNAME_LENGTH};
 use windows_sys::Win32::UI::Shell::CommandLineToArgvW;
 
 use crate::windows::security::current_user_sid;
@@ -270,7 +271,10 @@ fn sid_to_string(sid: PSID) -> io::Result<String> {
 /// Resolve an account name or SID string to the canonical `S-1-…` SID:
 /// `S-1-…` strings are parsed and normalized with `ConvertStringSidToSidW`;
 /// `LocalSystem`, `SYSTEM` and `NT AUTHORITY\SYSTEM` are `S-1-5-18`; any
-/// other name is resolved with `LookupAccountNameW`.
+/// other name is resolved with `LookupAccountNameW`. The SCM reports a local
+/// account as `.\name`, which `LookupAccountNameW` does not accept, so a
+/// leading `.\` is replaced with this computer's name first (never dropped:
+/// an unqualified name could match an account elsewhere).
 #[allow(unsafe_code)]
 pub fn account_sid(name: &str) -> io::Result<String> {
     if name.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("S-1-")) {
@@ -293,9 +297,30 @@ pub fn account_sid(name: &str) -> io::Result<String> {
     {
         return Ok("S-1-5-18".to_owned());
     }
+    if let Some(user) = name.strip_prefix(".\\") {
+        if user.is_empty() || user.contains('\\') {
+            return Err(invalid("malformed local account name"));
+        }
+        return lookup_account_name(&format!("{}\\{user}", computer_name()?));
+    }
     lookup_account_name(name)
 }
 
+/// This computer's NetBIOS name, the domain part of its local accounts.
+#[allow(unsafe_code)]
+fn computer_name() -> io::Result<String> {
+    let mut buf = [0u16; MAX_COMPUTERNAME_LENGTH as usize + 1];
+    let mut len = buf.len() as u32;
+    // SAFETY: `buf` has `len` writable UTF-16 units and `len` is a valid
+    // in/out length.
+    let ok = unsafe { GetComputerNameW(buf.as_mut_ptr(), &mut len) };
+    if ok == 0 {
+        return Err(io::Error::last_os_error());
+    }
+    // On success `len` excludes the terminating NUL.
+    Ok(String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())]))
+}
+
 #[allow(unsafe_code)]
 fn lookup_account_name(name: &str) -> io::Result<String> {
     let text = wide(name);
@@ -627,6 +652,24 @@ mod tests {
         Ok(())
     }
 
+    /// spec §12.3 "Accounts": the SCM reports a local service account as
+    /// `.\name`; it resolves to the same SID as `COMPUTER\name`.
+    #[test]
+    fn account_sid_resolves_dot_prefixed_local_account() -> io::Result<()> {
+        assert!(account_sid(".\\").is_err());
+        assert!(account_sid(".\\no-such-account-ych-test").is_err());
+        assert!(account_sid(".\\a\\b").is_err());
+        let sid = current_user_sid()?;
+        let name = account_name_for_sid(&sid)?;
+        match name.split_once('\\') {
+            Some((domain, user)) if domain.eq_ignore_ascii_case(&computer_name()?) => {
+                assert_eq!(account_sid(&format!(".\\{user}"))?, sid);
+            }
+            _ => eprintln!("skipped: the current account is not a local account"),
+        }
+        Ok(())
+    }
+
     /// `daemon_config_arg` and `daemon_config_from_image_path` round-trip
     /// with spaces and non-ASCII paths; a missing or duplicate flag is an
     /// error.
diff --git a/deploy/windows/install.ps1 b/deploy/windows/install.ps1
index 710e876..ba47d7e 100644
--- a/deploy/windows/install.ps1
+++ b/deploy/windows/install.ps1
@@ -438,6 +438,8 @@ function Wait-ServiceRunning {
     }
 }
 
+# services.msc shows a local account as .\name; account lookup needs COMPUTER\name.
+if ($Account.StartsWith('.\')) { $Account = $env:COMPUTERNAME + $Account.Substring(1) }
 $daemonConfigPath = Resolve-ConfigPath -Path $DaemonConfig
 $serviceExists = $false
 $null = & sc.exe query $script:ServiceName 2>&1
```

## PR #85 第 1 轮裁决（集成者 2026-12-24，审查评论 8043011473，head `ae4caf1`）

必改只有 M1，没有后续卡。

**M1（成立，范围扩大一处）**：改状态和向 SCM 上报要在同一把锁里完成。现在是先解锁再上报，另一个线程可以插进来，SCM 会先收到 `STOP_PENDING` 再收到 `RUNNING`，或者在 `STOPPED` 之后又收到 `STOP_PENDING`。审查没有点到的 `INTERROGATE` 有同样的问题：先读出 `RUNNING`、解锁，再上报，可能排到 `STOP_PENDING` 后面。

做法（见下面的 diff，只改 `crates/ych-platform/src/windows/service.rs`）：
- `report_start_pending`、`set_ready`、`set_stopped`、`finish`、STOP/SHUTDOWN、`INTERROGATE` 都持锁上报。
- `on_stop` 回调仍在解锁之后调用。
- 已经 `STOPPED` 时，`INTERROGATE` 不再上报。以前会补报一次，还会把 `set_stopped(code)` 的退出码改成 0 或 1。
- 持锁调用 `SetServiceStatus` 不会死锁：控制处理函数本来就在 SCM 等它返回时调用这个 API，所以它不依赖处理函数先返回。
- 新增单测 `scm_reports_keep_order_across_threads`：让第一次上报停在 reporter 里，再从另一个线程触发第二次，覆盖 STOP 对 `set_ready`、`finish` 对 STOP、STOP 对 `INTERROGATE`、`INTERROGATE` 对 `finish` 四种交错。

验证情况：集成者把状态机和新测试抽成单文件（Windows 常量用桩）在 Linux 上跑过，旧代码失败（`[2, 3, 4]`，即 `STOP_PENDING` 先于 `RUNNING`），改后通过。没有在 Windows 上编译，以 Windows CI 为准。

**顺序**：
1. 在 `task/W-06`（`ae4caf1`）上原样应用 diff，不改别的文件，不用合并 main。既有断言不放宽。编译或 clippy 报错可以做最小修正，在 PR 里写明改了什么。
2. 推送，等同一个 head 的 Linux、Windows CI 都绿。
3. 第 2 轮审查，也是最后一轮：只查 M1 和这次修复 diff 带来的回归。
4. 通过后用这个 head 编译 `ych.exe`，在负责人的笔记本上做 `needs-hark` 真机验收，然后由集成者合并。

```diff
diff --git a/crates/ych-platform/src/windows/service.rs b/crates/ych-platform/src/windows/service.rs
index f48afd2..646107e 100644
--- a/crates/ych-platform/src/windows/service.rs
+++ b/crates/ych-platform/src/windows/service.rs
@@ -45,6 +45,10 @@ enum Phase {
     Stopped,
 }
 
+/// A phase change and its report are one step: the lock on `Inner::state` is
+/// held across `SetServiceStatus`, so the SCM never sees an outdated state after
+/// a newer one. `SetServiceStatus` does not wait for the control handler. The
+/// stop callback runs after the lock is released.
 struct State {
     phase: Phase,
     ever_ready: bool,
@@ -99,6 +103,10 @@ impl ServiceCtl {
     }
 
     fn report_start_pending(&self) {
+        let state = self.lock();
+        if state.phase != Phase::StartPending {
+            return;
+        }
         self.report(status(SERVICE_START_PENDING, ACCEPT_STOP, NO_ERROR, 0, WAIT_HINT_MS));
     }
 
@@ -129,7 +137,6 @@ impl ServiceCtl {
         }
         state.phase = Phase::Running;
         state.ever_ready = true;
-        drop(state);
         self.report(status(SERVICE_RUNNING, ACCEPT_STOP, NO_ERROR, 0, 0));
     }
 
@@ -141,7 +148,6 @@ impl ServiceCtl {
             return;
         }
         state.phase = Phase::Stopped;
-        drop(state);
         self.report(status(SERVICE_STOPPED, 0, ERROR_SERVICE_SPECIFIC_ERROR, code, 0));
     }
 
@@ -155,7 +161,6 @@ impl ServiceCtl {
         }
         let ok_stop = body_ok && state.ever_ready;
         state.phase = Phase::Stopped;
-        drop(state);
         if ok_stop {
             self.report(status(SERVICE_STOPPED, 0, NO_ERROR, 0, 0));
         } else {
@@ -167,38 +172,32 @@ impl ServiceCtl {
     fn handle_control(&self, control: u32) -> u32 {
         match control {
             SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
-                let (pending, cb) = {
+                let cb = {
                     let mut state = self.lock();
                     if state.phase == Phase::Stopped {
-                        (false, None)
+                        None
                     } else {
-                        let active = matches!(state.phase, Phase::StartPending | Phase::Running);
-                        if active {
+                        if state.phase != Phase::StopPending {
                             state.phase = Phase::StopPending;
                             state.stop_requested = true;
+                            self.report(status(SERVICE_STOP_PENDING, ACCEPT_STOP, NO_ERROR, 0, WAIT_HINT_MS));
                         }
-                        (active, state.on_stop.take())
+                        state.on_stop.take()
                     }
                 };
-                if pending {
-                    self.report(status(SERVICE_STOP_PENDING, ACCEPT_STOP, NO_ERROR, 0, WAIT_HINT_MS));
-                }
                 if let Some(cb) = cb {
                     cb();
                 }
                 NO_ERROR
             }
             SERVICE_CONTROL_INTERROGATE => {
-                let (phase, ever_ready) = {
-                    let state = self.lock();
-                    (state.phase, state.ever_ready)
-                };
-                let value = match phase {
+                let state = self.lock();
+                let value = match state.phase {
                     Phase::StartPending => status(SERVICE_START_PENDING, ACCEPT_STOP, NO_ERROR, 0, WAIT_HINT_MS),
                     Phase::Running => status(SERVICE_RUNNING, ACCEPT_STOP, NO_ERROR, 0, 0),
                     Phase::StopPending => status(SERVICE_STOP_PENDING, ACCEPT_STOP, NO_ERROR, 0, WAIT_HINT_MS),
-                    Phase::Stopped if ever_ready => status(SERVICE_STOPPED, 0, NO_ERROR, 0, 0),
-                    Phase::Stopped => status(SERVICE_STOPPED, 0, ERROR_SERVICE_SPECIFIC_ERROR, 1, 0),
+                    // STOPPED is the last report; it already carried the exit code.
+                    Phase::Stopped => return NO_ERROR,
                 };
                 self.report(value);
                 NO_ERROR
@@ -1000,7 +999,91 @@ pub mod test_support {
 
 #[cfg(all(test, windows, debug_assertions))]
 mod tests {
-    use super::test_support;
+    use std::io;
+    use std::sync::{Arc, Mutex, mpsc};
+    use std::time::Duration;
+
+    use super::{
+        SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
+        SERVICE_STOP_PENDING, SERVICE_STOPPED, ServiceCtl, test_support,
+    };
+
+    /// The reported states when `second` runs on another thread while the
+    /// first report made by `first` is still inside `SetServiceStatus`.
+    fn overlapped(setup: fn(&ServiceCtl), first: fn(&ServiceCtl), second: fn(&ServiceCtl)) -> io::Result<Vec<u32>> {
+        type Gate = Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>;
+        let events = Arc::new(Mutex::new(Vec::new()));
+        let gate: Arc<Mutex<Gate>> = Arc::new(Mutex::new(None));
+        let ctl = ServiceCtl::with_reporter({
+            let (events, gate) = (Arc::clone(&events), Arc::clone(&gate));
+            Arc::new(move |value: &SERVICE_STATUS| {
+                let held = gate.lock().unwrap_or_else(|e| e.into_inner()).take();
+                if let Some((entered, release)) = held {
+                    let _ = entered.send(());
+                    let _ = release.recv_timeout(Duration::from_secs(10));
+                }
+                events.lock().unwrap_or_else(|e| e.into_inner()).push(value.dwCurrentState);
+            })
+        });
+        setup(&ctl);
+        let (entered_tx, entered_rx) = mpsc::channel();
+        let (release_tx, release_rx) = mpsc::channel();
+        *gate.lock().unwrap_or_else(|e| e.into_inner()) = Some((entered_tx, release_rx));
+        std::thread::scope(|scope| -> io::Result<()> {
+            scope.spawn(|| first(&ctl));
+            entered_rx.recv_timeout(Duration::from_secs(10)).map_err(io::Error::other)?;
+            let (done_tx, done_rx) = mpsc::channel();
+            let ctl = &ctl;
+            scope.spawn(move || {
+                second(ctl);
+                let _ = done_tx.send(());
+            });
+            // Without ordering `second` reports now and overtakes `first`;
+            // with ordering it waits for `first`, so this times out.
+            let _ = done_rx.recv_timeout(Duration::from_millis(300));
+            let _ = release_tx.send(());
+            Ok(())
+        })?;
+        let states = events.lock().unwrap_or_else(|e| e.into_inner()).clone();
+        Ok(states)
+    }
+
+    /// spec §12.3 "Accounts": reports made from the control thread and the
+    /// service thread reach the SCM in the order of the state changes.
+    #[test]
+    fn scm_reports_keep_order_across_threads() -> io::Result<()> {
+        fn ready(ctl: &ServiceCtl) {
+            ctl.report_start_pending();
+            ctl.set_ready();
+        }
+        fn stop(ctl: &ServiceCtl) {
+            ctl.handle_control(SERVICE_CONTROL_STOP);
+        }
+        fn interrogate(ctl: &ServiceCtl) {
+            ctl.handle_control(SERVICE_CONTROL_INTERROGATE);
+        }
+        assert_eq!(
+            overlapped(ServiceCtl::report_start_pending, ServiceCtl::set_ready, stop)?,
+            [SERVICE_START_PENDING, SERVICE_RUNNING, SERVICE_STOP_PENDING],
+            "STOP while RUNNING is being reported"
+        );
+        assert_eq!(
+            overlapped(ready, stop, |ctl| ctl.finish(true))?,
+            [SERVICE_START_PENDING, SERVICE_RUNNING, SERVICE_STOP_PENDING, SERVICE_STOPPED],
+            "body returns while STOP_PENDING is being reported"
+        );
+        assert_eq!(
+            overlapped(ready, interrogate, stop)?,
+            [SERVICE_START_PENDING, SERVICE_RUNNING, SERVICE_RUNNING, SERVICE_STOP_PENDING],
+            "STOP while INTERROGATE is being answered"
+        );
+        assert_eq!(
+            overlapped(ready, |ctl| ctl.finish(true), interrogate)?,
+            [SERVICE_START_PENDING, SERVICE_RUNNING, SERVICE_STOPPED],
+            "nothing is reported after STOPPED"
+        );
+        Ok(())
+    }
 
     /// spec §12.3 "Accounts" (service lifecycle): the SCM state machine only
     /// moves forward; a fake SCM dispatcher records the full state sequence of
```
