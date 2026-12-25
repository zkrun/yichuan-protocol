# W-07 免密码安装（计划任务）与笔记本真机验收

- 阶段 / 波次：P4 / 6（Windows 线最后一张）
- 依赖：W-06
- 执行者：`yichuan-implementer`（难度：高（计划任务、身份检查、真机））

## 目标
在管理员 PowerShell 里跑一条 `install.ps1`，不输入任何密码，ychd 就以主机所有者账号随开机运行；改密码、改 PIN 都不用重装。W-06 的 SCM 服务保留为 `-Mode Service`。最后在负责人的笔记本上完成整条 Windows 线的真机验收（含 P2-10 的 win 部分）。

## 必读
- docs/adr/0018-windows-task-install.md；spec §12.3 “Accounts”“Task mode”“Lockdown”
- 文末“附：任务 XML”
- `windows/account.rs`、`windows/service.rs`、`windows/job.rs` 开头的 SDDL（中完整性标签的写法）、`ych-cli/src/main.rs` 的 `run_service_mode`、`deploy/windows/*`、`conformance_win/service.rs`

## 可改
- crates/ych-platform/src/windows/task.rs（新）；`windows/mod.rs`（只加 `mod` 行）；`windows/account.rs`（第 3 条）；Cargo.toml（只在缺 feature 时加一项）
- crates/ych-cli/src/main.rs：只改 `DaemonArgs`、`--task` 的处理和新子命令 `daemonctl`
- crates/ych-cli/tests/conformance_win/task.rs（新，加一行 `mod`）；conformance_win/service.rs（只改第 6 条点名的测试，以及把要共用的辅助函数改成 `pub(super)`）
- deploy/windows/install.ps1、uninstall.ps1、deploy/windows.md
- STATUS.md 本卡一行

## 不可改
- ych-proto、spec、ADR、`ych-server`（现有的 `run_with_ready` 已经够用）、`p2_harness.rs`
- `windows/spawn.rs`、`windows/shim.rs`、`windows/job.rs`：shim 照旧用 `CREATE_BREAKAWAY_FROM_JOB` 脱离，脱离不了就启动失败，**不为任务方式放宽**
- 不新增依赖；ych-platform 不依赖 Tokio；不用 WMI，不用 LocalSystem 运行 ychd

## 已定的做法

1. **`ych daemon --task --daemon-config PATH`**（只在 Windows 有，与 `--service` 互斥，和它一样在建 Tokio runtime 之前处理）
   - 顺序：加载配置 → `prepare_private_root` → `redirect_stderr_to_log` → 检查所在的 Job（下一条）→ 建停止事件 → 写 `daemon.json`（`ready` 为 false）→ 建 runtime，调用 `run_with_ready`；`on_ready` 里把 `ready` 改成 true。正常停止退出 0，其他退出 1。
   - **检查 Job**：不在任何 Job 里 → 继续；在 Job 里，且 `QueryInformationJobObject(NULL, …)` 的标志含 `JOB_OBJECT_LIMIT_BREAKAWAY_OK`（0x800）或 `JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK`（0x1000）→ 继续；否则写一行 `ychd: the scheduled task's job forbids breakaway (limit flags 0x…)` 并退出 1，不开端口。查询失败也按不允许处理。
   - **停止事件**：`Global\ych-daemon-<pid>-<进程启动时间>`，手动复位；名字已存在就启动失败。SDDL：`D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100002;;;<账号 SID>)S:(ML;;NW;;;ME)`，同一账号不提权也能触发。一个 std 线程等这个事件，等到就调用 `register_on_stop` 给的回调；事件在回调登记之前被触发也不能丢。
   - **`<state>\daemon.json`**：`{"pid","start","ready"}`，原子替换。

2. **`ych daemonctl status|stop|restart [--daemon-config PATH]`**（只在 Windows 有；默认路径和 `ych lockdown` 相同）
   - 由配置得到 state，读 `daemon.json` 得到事件名。**事件打得开 = 进程还活着**（进程一结束，事件就消失），不需要打开守护进程本身。
   - `status`：活着且 `ready` → 退出 0，否则 1；打印一行 JSON：`{"running","ready","pid"}`。配置加载失败时把原因写到 stderr。
   - `stop`：触发事件，等到事件消失，最多 30 s，超时退出 1；本来就没在运行则退出 0。成功后提示：任务会在约一分钟内再次启动它；要一直停着，先用管理员 PowerShell 运行 `Disable-ScheduledTask ych`。
   - `restart`：`stop` → 用 `GetSystemDirectoryW` 得到的绝对路径运行 `schtasks.exe /Run /TN \ych`（只看它启动没启动，失败就等每分钟的触发器）→ 等到新的 `pid`/`start` 就绪，最多 90 s，否则退出 1 并打印日志路径。
   - `service.json` 的 `mode` 是 `service` 时，`stop`、`restart` 退出 2，提示用 `Stop-Service ych` / `Restart-Service ych`。

3. **身份检查**（`windows/account.rs`）
   - `ServiceIdentity` 加 `mode: Option<String>`；缺省按 `service`，不认识的值拒绝。只查 `mode` 指的那一种，查不到就拒绝，**不去试另一种**。
   - `check_service_account_with` 的查询函数改为返回 `{账号, 命令行}`，后面的 SID、state 路径比较由两种方式共用。`service` 仍来自 SCM；`task` 的账号是 principal 的 `UserId`（SID 或账号名，都交给 `account_sid`），命令行由动作的 `Command`（用 `quote_arg` 加引号）加 `Arguments` 拼成，交给现有的 `daemon_config_from_image_path`。
   - 读任务：用 `GetSystemDirectoryW` 得到的绝对路径运行 `WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive`，脚本是固定常量，经 `Schedule.Service` COM 取 `\ych` 的 `Xml`，在 PowerShell 里解析，把 `{user_id, command, arguments, actions}` 以 UTF-8 JSON 的 base64 输出。`actions` 不等于 1 就拒绝；上限 15 s，超时拒绝。**不解析 `schtasks.exe` 的输出**（受代码页影响），不直接读 `System32\Tasks`。
   - 调试钩子 `YCH_TEST_TASK_CONFIG=<user_id>|<command>|<arguments>`，只在 debug 有效，与 `YCH_TEST_SERVICE_CONFIG` 并列。
   - 拒绝时的那一行文字和退出码不变。

4. **`install.ps1 -Mode Task|Service`，默认 `Task`**
   - **Task 方式全程没有密码提示。** 只能给运行脚本的账号自己安装（给别的账号建 S4U 任务要那个账号的密码）；`-Account` 指向别人就报错退出，提示换账号登录或用 `-Mode Service`。
   - 二进制：内容相同就跳过；不同就先把旧的改名为 `ych.exe.old-<时间戳>` 再放新的（运行中的 shim 占着旧文件，不能覆盖），旧文件能删就删。
   - **`daemon.toml` 已存在就保留**，不覆盖，也不报错退出；密钥、`tokens`、state 同样保留。state 根照 W-06 校验，不改 ACL。
   - 写 `service.json`（`mode` 为 `task`）；用现有的 LSA 代码确保账号有 `SeBatchLogonRight`。
   - 用 `Schedule.Service` 的 `RegisterTask` 注册 `\ych`：标志 6、登录类型 2、用户和密码都传 `$null`，SDDL `D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;<账号 SID>)`。XML 照文末附录：`UserId` 用 SID、`S4U`、`HighestAvailable`；触发器两个：`BootTrigger`，和 `StartBoundary` 在过去、每分钟重复、不设期限的 `TimeTrigger`；`IgnoreNew`；`ExecutionTimeLimit` `PT0S`；`Priority` 5；`DisallowStartIfOnBatteries`、`StopIfGoingOnBatteries`、`StopOnIdleEnd` 都是 `false`；`StartWhenAvailable` `true`。不写 `RestartOnFailure`。每一项的原因见 ADR-0018。
   - 启动任务，用新的 `ych.exe` 反复调 `daemonctl status`，30 s 内就绪才算成功；否则打印 `ychd.log` 末尾 20 行，退出 1。不要用 `LastTaskResult` 判断成败：每分钟的触发器会改写它。
   - **重复运行 = 修复或升级**：重新注册，再 `daemonctl restart`。运行中的作业不受影响。
   - **换方式**：已有另一种安装时，先停掉并删除它（只删服务或任务本身），再装这一种，配置、密钥、state 都不动。`-Mode Service` 要先拿到密码再删任务。
   - `-Mode Service` 的其他行为不变：仍提示账户密码，仍只用 `ChangeServiceConfigW` 恢复凭据；`service.json` 写 `mode` 为 `service`。
   - `-PrintBinaryPath` 按 `-Mode` 打印命令行；`Task` 是 `"<安装路径>" daemon --task --daemon-config "<daemon.toml>"`。

5. **`uninstall.ps1`**：装的是哪种就删哪种。任务方式依次：禁用任务 → `daemonctl stop`（失败就停任务）→ 删除任务。配置、密钥、state 保留，正在跑的作业不结束，和 W-06 一样。

6. **要改的既有测试**（其他既有断言不放宽）：
   - `install_binpath_round_trips`：两种 `-Mode` 都测。
   - `scripts_parse_and_use_only_sc_exe`：“install 从不调用 `sc.exe delete`”改成“只出现在换方式的那个函数里”；`Update-ExistingService` 里仍然没有。
   - `known_limitations_and_recovery_documented`：保留原断言，加任务方式的条目。

7. **`deploy/windows.md`** 先讲任务方式。要写清：装好后不用再管密码；`daemonctl` 三个子命令；新装软件改了 `PATH` 后要 `daemonctl restart` 才生效；ADR-0018 “Consequences” 里作业的凭据限制、DPAPI 风险和恢复办法；什么时候该改用 `-Mode Service`。

## 完成标准
- [ ] `conformance_win/task.rs`。只在 `GITHUB_ACTIONS=true` 或 `YCH_TEST_TASK=1` 时动真实任务，否则打印一行跳过；和服务测试共用 `service_lock`；结束时删除任务。都用**真实的 `install.ps1`** 安装，预先放好带空闲端口的 `daemon.toml`，`LOCALAPPDATA` 指到含空格和中文的临时目录：
  - `task_install_needs_no_password`：stdin 为空、`-NonInteractive` 下安装成功；principal 是当前 SID、`S4U`、最高权限；预置的 `daemon.toml` 一字节未变；`whoami` 成功；作业里的用户名是本账号
  - `jobs_survive_task_restart_and_stop`：作业运行中 `daemonctl restart`，`daemon.json` 的 `pid` 变了，作业的 `pid.json` 不变且 `job::open_verified` 成功；再从任务计划程序停止任务（COM `Stop`），作业仍在；恢复后放停止文件，`ych wait` 得到 7
  - `killed_daemon_comes_back`：结束守护进程，90 s 内重新就绪
  - `reinstall_upgrades_in_place`：作业运行中再次运行 `install.ps1`，换成内容不同的 `ych.exe`（末尾追加几个字节），新守护进程就绪，作业不受影响
  - `service_install_is_converted`：先有 `ych` 服务，再装任务方式：服务消失、任务就绪、`daemon.toml` 和密钥哈希不变
  - `task_identity_mismatch_refused`：`service.json` 的 SID 或 `state_dir` 被改、`mode` 是未知值、任务动作里的 `--daemon-config` 指向别的 state，这几种情况下 `lockdown` / `unlock` / `panic` 都退出 1，锁文件和 journal 不变；恢复后能上锁、解锁；`mode` 为 `task` 而任务不存在时，即使有服务也拒绝
  - `uninstall_removes_only_the_task`
- [ ] `windows/task.rs` 单元测试：事件的 DACL 和标签读回正确；同名事件已存在时失败；回调登记之前触发的停止不丢；Job 标志 `0x800`、`0x1000`、`0x2000`、`0x0` 的判断（纯函数）
- [ ] 两个脚本在 PowerShell 5.1 和 7 下都能解析；`Get-Credential` 只在 `Service` 方式的代码路径里
- [ ] `./check` 在 Linux、Windows CI 都绿；STATUS.md 只改本卡一行；PR 打 `needs-hark`，把下面的真机验收抄进 PR

要跑的命令：`cargo test -p ych-platform --lib windows::`、`cargo test -p ych-cli --test conformance_win -- task:: service::`、`./check`。动真实任务的测试以 Windows CI 为准。

## 真机验收（主机 win，Hark 执行；取代 W-06 的步骤 1–9）
前置：审查通过、CI 绿；用 PR 当前头提交 `cargo build --release`；笔记本的 cloudflared 已有 `ych-win` 的 ingress（→ `127.0.0.1:7023`）；另一台机器上有 ych 客户端。每步贴命令、输出、`ych --version`、时间。要负责人本人做的：打开管理员 PowerShell、第 5 步给临时账号设密码、第 6 步键盘输入、第 8 步关机和重启。**全程不输入自己的 Windows 或微软账户密码**，出现这种提示就算不通过。

1. 安装前，在平时登录的桌面会话里（不是 SSH）留一个 DPAPI 样本：`ConvertTo-SecureString 'ych-dpapi-check' -AsPlainText -Force | ConvertFrom-SecureString | Set-Content $HOME\ych-dpapi-check.txt`。然后在桌面上打开管理员 PowerShell：`.\deploy\windows\install.ps1 -Binary .\target\release\ych.exe`。预期：先删掉 W-06 留下的那个登录失败的服务，保留 `daemon.toml` 和密钥，30 s 内就绪。`sc.exe query ych` 报 1060；`(Get-ScheduledTask ych).Principal` 是自己、`S4U`、`Highest`；`service.json` 的 `mode` 是 `task`，SID 与 `whoami /user` 一致。
2. `ych token new <NAME> --daemon-config $HOME\.config\ych\daemon.toml --out .\win.token`；客户端 `ych whoami win` → 200，`proto: ych/1`（P2-10 的 win 部分）。
3. 客户端：`ych sh win` 里 `Set-Location $env:TEMP`，再一次 `ych sh win` 显示 TEMP；`Write-Output '中文'` 正常；`$env:USERPROFILE`、`$HOME` 正确。
4. 客户端 `ych sh win --no-wait` 起一个轮询 `%TEMP%\ych-stop-w07` 的作业（200 ms 一次，出现后 `exit 7`，最多 10 min）。笔记本上依次做：普通 PowerShell 里 `ych daemonctl restart`；管理员 PowerShell 里 `Stop-Process -Force` 掉 `daemon.json` 的 `pid`。每次之后 90 s 内 `ych daemonctl status` 恢复就绪，同一作业还在跑，`pid.json` 不变。最后建停止文件，`ych wait win j<N>` → 7。
5. 起一个长作业，按 W-06 卡第 5 步做身份检查：临时标准用户、`schtasks /ru SYSTEM`、相对路径的配置副本都应被拒绝，锁文件不变；`sc.exe qc` 换成看任务的 principal 和动作。然后用自己的账号跑 `ych panic`，**先在普通 PowerShell，再在管理员 PowerShell**，两次都贴输出和退出码。管理员那次必须退出 0，作业为 `killed`。普通那次如果报 refused，不算本卡不通过，由集成者裁决：ychd 是提权运行的，普通窗口可能打不开它启动的进程，这一点还没有验证过。之后 `ych unlock`，`hello` 的 `locked` 为 false。
6. （负责人键盘输入）W-06 卡第 6 步：`ych secret set tok` 的 Ctrl-C、不回显、退格，以及客户端输出被遮蔽。
7. W-06 卡第 7 步：`job.signal` 的 `INT` → `delivered: false`，`KILL` → `delivered: true`。
8. **开机自启**：先“关机”再开机（默认带快速启动），再做一次“重启”。两次都**停在登录界面不登录**，客户端 3 min 内 `ych whoami win` → 200。再拔掉电源用电池，5 min 后仍然可用。
9. **凭据没有被弄坏**：先让客户端在作业里用一次 DPAPI（`ych sh win` 跑 `try { ConvertTo-SecureString x -AsPlainText -Force | ConvertFrom-SecureString } catch { "$_" }`，成功或报错都可以，把结果贴出来）。再重启，用 PIN 登录，在桌面会话里运行 `[Net.NetworkCredential]::new('', (Get-Content $HOME\ych-dpapi-check.txt | ConvertTo-SecureString)).Password` → 必须是 `ych-dpapi-check`；浏览器里已保存的密码、Git 登录照常可用。然后删掉样本文件。解不开就停下，不再继续，由集成者裁决默认方式。做这一步之前，负责人应已知道或重置过微软账户密码（ADR-0018 “Consequences”）。
10. 再运行一次 `install.ps1` → 就绪，`daemon.toml` 和 `host.key.pem` 的 SHA-256 不变。
11. `.\deploy\windows\uninstall.ps1` → 任务消失，配置、密钥、state 还在。要继续用就再装一次。

## 不在范围内
- `ych enroll` 到 Windows、MSI、自动更新、非管理员安装、只在登录后运行的方式

## 派卡前检查（已完成，2026-12-25）
一次性探测脚本在 Windows CI（Server 2025，本地账号）和负责人的笔记本（Windows 11 10.0.26300，微软账户只用 PIN）上都通过：S4U 任务不用密码就能注册，提权运行，能联网，子进程能脱离任务的 Job，停止任务后仍然活着。结果见 PR #86 评论 8055511996，脚本在提交 `48031f6`，用完已删，**不要再运行**（它的清理逻辑有缺陷，见 #86 第 1 轮审查）。

两点没有测到：笔记本上是经提权的 SSH 会话运行，不是交互式控制台；探测没有使用 DPAPI，不能说明凭据不受影响。真机验收第 1 步和第 9 步补上。

## 附：任务 XML
`@…@` 是要替换的值，写进 XML 前先转义（`[Security.SecurityElement]::Escape`）。principal、`IgnoreNew`、电池、时限、优先级和两种触发器都分别实测过；两个触发器放在一起和 `StartWhenAvailable` 没有测过，由 `conformance_win/task.rs` 验证。

```xml
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <BootTrigger />
    <TimeTrigger><Repetition><Interval>PT1M</Interval></Repetition><StartBoundary>2020-01-01T00:00:00</StartBoundary></TimeTrigger>
  </Triggers>
  <Principals><Principal id="Author"><UserId>@SID@</UserId><LogonType>S4U</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="Author"><Exec><Command>@EXE@</Command><Arguments>@ARGUMENTS@</Arguments></Exec></Actions>
</Task>
```
