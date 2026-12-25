# W-05c Windows 上的 `host.info` 与剩余空间

- 阶段 / 波次：P4 / 2
- 依赖：W-01, P2-21
- 执行者：`yichuan-implementer`（难度：中等）
- 预估：3 h

## 目标
`host.info` 在 Windows 上返回 spec §12.3 “Machine state”列出的部分：主机名、OS 名称与版本、开机时长、CPU 数、内存、固定盘。读不到的部分照 §18.3 的规则各在 `notes` 里写一行。`disk_free` 在 Windows 上可用，上传的空间检查（§16.1 `disk_space`）随之生效。

## 必读
- spec §12.3（“Machine state”）、§16.1（`disk_space`）、§18.3（整节：预算、截断、`notes`）
- `crates/ych-server/src/machine.rs`（`collect`、`bound_result`、各 `read_*`）、`crates/ych-proto/src/machine.rs`（`HostInfoResult`、`OsInfo`、`MemInfo`、`DiskInfo`）
- `crates/ych-server/src/routes.rs` 的 `Call`（P2-21 加的 `started` 字段）、`docs/tasks/P2-21-refresh-in-request-budget.md`（路由前刷新限时 1 s 与 `host.info` 从请求进入起算）
- `crates/ych-platform/src/windows/disk.rs`（W-01 的桩）、`lib.rs` 的 `disk_free`

## 可改
- crates/ych-platform/src/windows/disk.rs、windows/sysinfo.rs（新）、windows/mod.rs（只加 `mod` 行）、Cargo.toml（只在缺 feature 时加一项）
- crates/ych-server/src/machine.rs：只加 `#[cfg(windows)] mod windows;` 和 `handle` 入口的 Windows 分派（入口最顶部 `#[cfg(windows)] return windows::handle(call).await;`；Linux 现有 `handle`/`collect`/`bound_result` 函数体不动）
- crates/ych-server/src/machine/windows.rs（新）
- crates/ych-cli/tests/conformance_win/machine.rs；现有测试上 `ignore = "W-05c: …"` 的那一行
- STATUS.md 本卡一行

## 不可改
- machine.rs 现有的 Linux 读取逻辑、`bound_result` 与 `current_redactor` 函数体不动（`current_redactor` 的 `cfg` 由 W-05 改）、ych-proto、spec、ADR、`p2_harness.rs`
- 不新增依赖

## 已定的做法
1. **平台函数**（`windows/sysinfo.rs`，`unsafe` 只在这里）：
   - `hostname() -> io::Result<String>`：`GetComputerNameExW(ComputerNameDnsHostname)`；
   - `os_version() -> io::Result<(String, String)>`：`RtlGetVersion`（ntdll）返回 `(name, kernel)`：name = `"Windows " + 产品名`，产品名读注册表 `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` 的 `ProductName`，读不到就只写 `"Windows"`；kernel = `"<major>.<minor>.<build>"`；
   - `uptime_ms() -> u64`：`GetTickCount64`；
   - `memory() -> io::Result<MemInfo>`：`GlobalMemoryStatusEx`：`total = ullTotalPhys`，`available = ullAvailPhys`，`swap_total = ullTotalPageFile.saturating_sub(ullTotalPhys)`，`swap_free = ullAvailPageFile.saturating_sub(ullAvailPhys)`；
   - `fixed_drives() -> io::Result<Vec<DiskInfo>>`：`GetLogicalDriveStringsW`，只取 `GetDriveTypeW == DRIVE_FIXED`；`mount` = `C:\`，`fs` = `GetVolumeInformationW` 的文件系统名，`size` / `avail` = `GetDiskFreeSpaceExW` 的总量和“调用者可用”量；单个盘读失败就跳过并返回到错误列表里由调用方写 `notes`。
2. **`disk_free(path)`**（`windows/disk.rs`）：`GetDiskFreeSpaceExW(path)` 的 `lpFreeBytesAvailableToCaller`（spec §12.3：daemon 账号可用的空间）。路径可以是扩展长度形式。
3. **`machine/windows.rs` 的真实入口 `handle` 与 `collect`**：
   - **真实入口**：`pub(crate) async fn handle(call: &Call<'_>) -> Resp`（`machine.rs::handle` 在 Windows 上分派到这里），解析 `budget`、`max_items` 后，**整请求 5 s 截止时间从请求进入时起算**：`let deadline = call.started + CALL_TIMEOUT;`（`call.started` 由 P2-21 在 `handle_authorized` 第一行记下；路由前的秘密刷新计入这 5 s，P2-21 把刷新限在 1 s、超时返回 `503 unavailable`、不带旧的打码器去路由）。**不再**在 `windows::handle` 顶部用 `Instant::now() + 5 s` 重新起算。该 `deadline` 向下传递并约束整个请求——包括 `jobs.blocking` 的阻塞调度等待、取 redactor、`collect_with`、`notes` 与 `bound_result` 收尾。各段只按剩余时间 `deadline.saturating_duration_since(Instant::now())` 取预算（不用固定全额）：剩余为 0 立即走超时分支；入口用 `timeout_at(deadline, …)`（或等价方式）保证即使阻塞调度或取 redactor 超过剩余时间，`handle` 也在 5 s 内返回（从 `call.started` 起算；入口超时返回 `503 unavailable`，消息 `host.info timed out`，与 Linux 的 P2-21 相同，spec §18.3；不拖过截止时间，阻塞闭包后台结束后结果丢弃）。各段自己超时（例如卷查询）仍然只在 `notes` 里加一行，不算错误。
   - **取 redactor**：在阻塞闭包里按剩余时间取 `Arc<Redactor>`（`current_redactor` 在 Windows 上的秘密刷新/载入属这一段）；耗时计入总预算，若超过剩余时间走入口超时分支，不把总时长推过 deadline。
   - **字段读取**：`host` = `hostname()`，失败 → `notes` 一行，用 `fallback_host`；
   - `os` = `{name, kernel, arch: std::env::consts::ARCH}`，失败 → `notes` 一行；
   - `uptime_s` = `uptime_ms() / 1000`；`cpus` = `std::thread::available_parallelism()`；`mem` = `memory()`（失败 → 全 0 + `notes`）；各段同样从同一个入口 `deadline` 扣减剩余时间。
   - **卷查询用有限工作者 + 剩余预算**：`collect_with(deadline, redactor_fn, fixed_drives_fn)` 接受入口 `deadline` 与可注入的提供者（供入口测试传慢查询/慢 redactor）；卷查询工作者的预算取 4 s（`query_deadline = start + 4 s`，在 5 s 总上限里留 1 s 给其余字段、`notes` 与 `bound_result` 收尾，且若取 redactor/其他字段已用过时间则只用剩余更小者）。卷查询交给一个**有限工作者池**（至多 2 个线程，懒创建并复用；任务经通道派给空闲者，**绝不每次请求 `thread::spawn` 新线程**）。主线程用 `recv_timeout(min(query_deadline, deadline).saturating_duration_since(Instant::now()))` 等结果（不再另加固定 5 s）：成功 → `disks.items` 为结果；错误或超时（`RecvTimeoutError`）→ `disks` 为空并加一行 `notes`：`disks: unknown (<原因>)`（超时写 `disks: unknown (timed out)`），**继续**在剩余时间内完成其余字段与 `bound_result`；超时的任务留在工作者上跑完，其结果丢弃，这期间没有空闲工作者也不新建线程（下一次请求的卷查询若在剩余预算内等不到工作者，同样按超时 `disks: unknown (timed out)` 处理）；
   - `load = [0.0, 0.0, 0.0]`，`listeners`、`failed_units`、`errors` 为空，`notes` 各加一行，文字固定：`load: not available on Windows`、`listeners: not collected on Windows (P4)`、`failed_units: no systemd on Windows`、`errors: Windows event logs are not read (P4)`；
   - 然后交给现有的 `bound_result`（预算与截断规则不变，收尾在 `deadline` 剩余时间内完成）。**整个请求（路由前的秘密刷新、阻塞调度等待、取 redactor、字段读取、卷查询、`notes`、`bound_result` 收尾）总上限为从请求进入起算的 5 s（`call.started + 5 s`）**，以该 `deadline` 为准；连续超时也不得超过 5 s。
   - **入口测试钩子（仅 debug）**：在真实入口 `windows::handle` 路径上可注入慢查询提供者与慢 redactor（如 `#[cfg(debug_assertions)]` 环境变量 `YCH_TEST_MACHINE_SLOW_QUERY_MS` / `YCH_TEST_MACHINE_SLOW_REDACTOR_MS`，或测试调用入口时传入的注入提供者；必须经 `handle` 的分派生效，不能绕过入口直接调 `collect_with`）。
4. `untrusted` 与 Linux 相同（`INFO_UNTRUSTED`）。

## 要跑的命令
```sh
# 笔记本（Windows）
cargo test -p ych-platform windows::sysinfo
cargo test -p ych-platform windows::disk
cargo test -p ych-server machine::windows
cargo test -p ych-cli --test conformance_win machine::
./check
# Linux：看本 PR 的 CI（conformance_p2 machine::* 必须照旧通过）
```

## Windows 怎么验证
**Actions**：`check.yml` 的 `windows` job。

## 完成标准
- [ ] 单元测试：`disk_free(临时目录) > 0`；`memory().total > 0` 且 `available <= total`；`fixed_drives()` 含 `C:\`，`fs` 非空，`avail <= size`；`os_version().1` 形如 `10.0.<build>`；
- [ ] **整请求 5 s（走真实入口 `machine::handle` 的 Windows 分派）**：测试在入口处注入慢查询提供者与慢 redactor（经 `handle` 真实路径生效，含阻塞调度、取 redactor、`collect_with`、`notes` 与 `bound_result` 收尾；不绕过入口直调 `collect_with`），断言整个 `handle` 调用在 5 s 总上限内返回（只留很小的计时余量）：例如慢 redactor（3 s）+ 慢查询（10 s）→ 总时长 ≤5 s，`disks.items` 为空、`notes` 含 `disks: unknown (timed out)`、其余字段照常填好、`bound_result` 已收尾（紧凑 JSON 满足预算）；慢 redactor 本身超过 5 s（如 10 s）→ 入口仍 ≤5 s 返回 HTTP `503 unavailable`（`host.info timed out`），不越过 5 s；**连续超时测试**：连续 3 次调真实入口 `handle`（每次慢查询仍未结束，或每次新的超时）断言工作者计数/线程数稳定（工作者至多 2 个且复用，不超过基线 +2），每次整个请求仍在 5 s 总上限内返回、`disks` 为空并带同一条 `notes`
- [ ] `conformance_win/machine.rs`（每个测试注明对应 spec 哪一句）：
  - `host_info_on_windows`：`os.name` 以 `Windows` 开头，`cpus >= 1`，`mem.total > 0`，`disks.items` 有 `C:\`，`load == [0, 0, 0]`，`notes.items` 恰好含第 3 条的 4 行
  - `host_info_respects_budget`：`budget: 1024` 时紧凑 JSON 不超过 1024 字节（与 Linux 同一条规则）
  - `upload_checks_disk_space`：`put.begin` 的 `size` 大于 `disk_free` → 按 §16.1 拒绝（`detail` 与 Linux 测试相同）；小文件上传成功
- [ ] 所有 `ignore = "W-05c: …"` 的测试在 Windows 上通过并去掉标记；Linux 照旧（CI）；STATUS.md 只改本卡一行

## 不在范围内
- 监听端口（`GetExtendedTcpTable`）、事件日志、负载估计：以后要做另开卡

## PR #77 待集成者决策（集成者 2026-12-21，覆盖上文冲突处；不算审查轮）
- `conformance_p2::machine::host_info_partial_ok` 测的是 **Linux 上**没有 systemd/journalctl 时的说明行（`failed_units`、`journal`）。Windows 的说明行是本卡第 43 行定的四条固定文字，由 `conformance_win::machine::host_info_on_windows` 逐条断言，两者不该是同一条测试。**可改范围追加** `crates/ych-cli/tests/conformance_p2/machine.rs`，只在这个测试上加一行
  `#[cfg_attr(windows, ignore = "linux-only: systemd/journalctl notes; Windows notes in conformance_win::machine::host_info_on_windows")]`，
  测试本体一行不动，Linux 上照常运行。
- 只有这一个测试可以这样处理。若 Windows CI 上还有别的既有测试因为本卡失败，停下来在 PR 里列出，不要自己加 ignore。

## 合并后修正（集成者 2026-12-24，main）
- 上文 `swap_free` 的公式漏了上限。`ullTotalPageFile` / `ullAvailPageFile` 是提交上限和剩余提交量，不是页面文件大小；物理内存占用超过提交量时，相减会得到 `swap_free > swap_total`（windows-latest 上 2061701120 > 2013265920，main 和 #75 的 Windows CI 因此失败）。
- 改为 `swap_free = min(ullAvailPageFile − ullAvailPhys, swap_total)`（下限 0），spec §12.3 “Machine state”同步写明。原断言 `swap_free <= swap_total` 不变，新增单测 `swap_free_is_capped_at_swap_total`。
