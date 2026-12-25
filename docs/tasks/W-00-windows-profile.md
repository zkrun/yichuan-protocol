# W-00 Windows profile 契约

- 阶段 / 波次：P4 / 波次 0
- 依赖：W0-03（平台接口 `ych_platform::os::Os`）
- 建议执行者：**集成者**
- 预估：4 h

## 目标
把 ADR-0015 留下的 Windows 细节定死（PR #43 两轮审查留下的 7 个问题，加上 W-05/W-06 草稿里“由集成者先定”的几项），写成 spec §12.3 和 ADR-0017，再把 Windows 线拆成可以直接派发的卡。此前草稿里的 Windows 细节只是方向，现在一律以 spec §12.3 为准。

## 必读
- docs/adr/0015-windows-job-objects.md、ADR-0005、0009
- `crates/ych-platform/src/os.rs`（接口文档）、`shim.rs`、`proc.rs`、`fsx.rs`、`shim/sudo.rs`（秘密存储）
- spec §10、§12、§12.2、§14、§15.4、§17.3、§17.4、§18.3

## 可改
- spec/spec.md：只新增 §12.3（避开 W0-04/#48 改动的 §7、§11、§12 exec/JobResult/job.wait/job.signal、§12.9–§12.12、§17.1、§18.3 末尾和 §99）
- docs/adr/0015-windows-job-objects.md（状态行、“未决定”一段和 Consequences 段）、docs/adr/0017-windows-profile.md（新）
- docs/tasks/W0-03-platform-trait.md（只更新指向 W-00 / W-00-windows-profile.md 的链接）
- docs/tasks/W-00-windows-profile.md（由 `W-00-windows-line-draft.md` 改名改写）、W0-06、W-01…W-06 新卡、docs/tasks/README.md、STATUS.md、.github/pull_request_template.md（加“Windows 验证”一节）

## 决定（2026-12-19，集成者；负责人可推翻，第 1 条请负责人确认）
草稿的 7 个问题逐条落地（规范原文在 spec §12.3）：
1. **Job 的身份**：每个作业一个 Job Object，名字 `\Global\ych-<shim_pid>-<shim_start>`（十进制，取自 shim 自己写进 `pid.json` 的两个字段；shim 的 pid 加起始时间全机唯一，不需要作业 ID，`signal_job(pid, sig)` 的参数也就够用），shim 创建，名字已存在就失败（不复用、不退回 `Local\`）。这样名字就是 `pid.json` 里“等价的身份信息”：每个 shim 实例唯一，读的人从 `pid.json` 就能算出来，`PidInfo` 不用加字段（避免和 #48 的 `PidInfo` 改动、P3 对 `shim.rs` 的归属冲突）。不用随机数：同一账号的进程本来就能读 `pid.json`，随机名字挡不住有意的抢注，而 shim 的 `(pid, 起始时间)` 足以排除意外重名。核验与投递在**同一个句柄**上完成；作业归属由按名打开作业 + shim 进程存活且创建时间匹配 `shim_start` 共同证明（shim 一直持有 Job 句柄到清理结束），记录的子进程仍存活时还要 `IsProcessInJob(child, job)` 为真；子进程已退出而只剩后代时，只靠前两项证明归属，仍可核验与 `panic`。**`ActiveProcesses > 0` 不单独证明归属**。三类情况：(a) shim 存活且创建时间匹配 `shim_start`、归属成立时，记录的 child 若仍在跑（创建时间等于 `child_start`）→ 运行中可信；(b) 主进程已退出但作业仍有后代（`JobObjectBasicAccountingInformation.ActiveProcesses > 0`）→ 仍是运行中，不是 `Gone`；(c) 查询失败或拒绝访问 → `Refused`，绝不当成 `Gone`；shim 已不在而作业仍存在（被别的句柄持有）→ `Refused`。`Gone` 只在按名打开作业得到 `ERROR_FILE_NOT_FOUND`、`pid.json` 可读且 shim 不存活时成立；`pid.json` 缺失或读不出一律 `Refused`（`panic` 不得跳过）。
2. **创建到纳管的窗口**：不留窗口。子进程用 `CREATE_SUSPENDED` + `PROC_THREAD_ATTRIBUTE_JOB_LIST` 在创建时就进 Job（最低 Windows 10 / Server 2016；不做“先建进程再 `AssignProcessToJobObject`”的退路）。`pid.json` 写好后才 `ResumeThread`（Job 在 `pid.json` 之前创建，名字只用 shim 自己的 pid 和起始时间，所以先算得出）。创建之后的任何失败（写 `pid.json`、恢复线程等）：先 `TerminateJobObject`，等子进程句柄结束，再写带 `error` 的 `exit.json`。DACL：SYSTEM 全权，作业账号只有 query + terminate + synchronize（`0x0012000C`，含 READ_CONTROL），强制标签 medium；限制 `KILL_ON_JOB_CLOSE`，不允许 breakaway。**任何 Job 与监管句柄都不可继承；标准输入、输出、错误三个句柄只通过 `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` 传给子进程。** 带 `JOB_LIST` 的 `CreateProcessW` 返回 `ERROR_ACCESS_DENIED` 时只重试一次并加上 `CREATE_BREAKAWAY_FROM_JOB`；仍失败则启动失败，绝不让子进程跑在 Job 外。shim 自己用 `CREATE_BREAKAWAY_FROM_JOB` 从 daemon 的 Job 脱离启动；无法脱离就启动失败（fail closed，不再让 shim 留在 daemon 的 Job 里降级运行，否则 `Restart-Service` 会带走作业）。shim 一直持有句柄；其他打开者（daemon 的 `job.signal`、CLI 的 `panic`）当场关闭。shim 死了 → 最后一个句柄关闭 → 作业里的进程全部结束（作业记为 `lost`）。
3. **跨会话的 `ych panic` / `job.signal`**：daemon 以 Windows 服务运行，账号 = 主机所有者的账号（安装时把密码交给 SCM，不经过 ych；负责人已确认这一条）。支持的调用身份只有这一个账号（任意会话，提权与否都行：Job 的 DACL 和私有 state 目录都按账号 SID 授权）；其他账号（包括别的管理员）一律拒绝。安装命令把服务账号 SID 和 state 绝对路径写进服务自己 state 根下的 `service.json`（私有 DACL 保护，见 W-06）。`ych lockdown`、`ych unlock`、`ych panic` 在做任何写操作之前先把 state 路径解析为绝对路径，读 `service.json` 的 SID 与 state 绝对路径，用 `QueryServiceConfigW` 的 `lpServiceStartName`（解析成 SID）与 `lpBinaryPathName`（ImagePath 里 `--daemon-config` 指向的配置按“相对配置文件所在目录”解析出的服务实际 state 绝对路径）交叉核对，调用者 token 的用户 SID 必须等于该 SID、调用者传入配置解析出的 state 绝对路径必须等于 `service.json` 的路径、服务实际 state 必须等于 `service.json` 的路径，任一不符即 `Refused`（写入前判定），锁文件不变；`--config` 里的 `run_as` **不被信任**，复制带相对路径的配置不能改命中 state；`service.json` 缺失/损坏/不一致或不符直接 `Refused`。权限不足不算清理成功：`signal_job` 改为返回 `Delivery`（`Delivered / Gone / Refused / Unsupported`），`ych panic` 投递后必须轮询同一句柄的 `ActiveProcesses` 归零（有界 10 s）才把作业算作已停；超时记为“delivered but not stopped”（独立失败，不写入 refused 列表），退出非零；枚举/查询错误一律失败，绝不当成 0；只有 `Refused` 才进入 refused 列表（W-04）。重跑 `ych panic` 对未停作业再次投递并确认，成功后返回 0。授权的 `ych panic` 先把锁写成，之后投递失败则报失败并保留锁。真实的“服务 + 另一会话的 CLI”在 W-06 的笔记本真机验收里测。
4. **终止记录**：不另写终止文件，在 profile 里写明限制。`TerminateJobObject` 的退出码用哨兵：`TERM`（含超时）= `0x5943000F`，`KILL`（含主进程退出后的清理和 `panic`）= `0x59430009`；主进程以哨兵结束 → `exit.signal` 记 `TERM`/`KILL`，不记 `code`。程序自己以哨兵退出会被当成被杀；别的工具结束它则记成那个退出码（已知限制）。`signal_job` 只有在核验通过且 `TerminateJobObject` 成功时才算 `Delivered`。没有 TERM → 5 s → KILL；INT/HUP 不投递（`delivered: false`）。
5. **存活判断**：`OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE)` 成功、`WaitForSingleObject(h, 0) == WAIT_TIMEOUT`、`GetProcessTimes` 成功，三者都满足才算存活，起始标记 = 创建时间（FILETIME 合成 u64）；`WAIT_FAILED` 等其他情况都算不存活；不用退出码 259 判断。
6. **超长脚本**：取消阈值。`sh` 一律写成文件：用户脚本原样写进 `<job>/script.ps1`（UTF-8 带 BOM，powershell.exe 5.1 才能正确读非 ASCII），包装层 `<job>/wrap.ps1` 调用它，argv = `[shell, -NoProfile, -NonInteractive, -ExecutionPolicy, Bypass, -File, <wrap.ps1>]`。用户文本从不进命令行，也就没有 UTF-16 长度问题。退出码规则：脚本的 `exit N`；否则最后一个原生程序的退出码（`$LASTEXITCODE`）；否则 0；逃出脚本的终止错误写到 stderr 并给 1（与 GitHub Actions 的 pwsh 约定一致）。
7. **breakaway**：`spawn_detached` 总是带 `CREATE_BREAKAWAY_FROM_JOB`；`CreateProcessW` 返回 `ERROR_ACCESS_DENIED` 时只重试一次并保留 breakaway，仍失败则启动失败（fail closed：不再去掉 breakaway 重试、不打印降级警告、不允许 shim 留在 daemon 的 Job 里）。shim 创建子进程带 `PROC_THREAD_ATTRIBUTE_JOB_LIST` 失败于 `ERROR_ACCESS_DENIED` 时只重试一次并加 `CREATE_BREAKAWAY_FROM_JOB`，仍失败则启动失败。这样服务停止/重启不会结束运行中的作业。验收：在笔记本上真正 `Restart-Service`，作业不受影响（W-06）。

草稿里“需要集成者先写契约”的部分：
- **A. 秘密**：没有 sudo 包装。“私有”= DACL 只授予 daemon 账号、SYSTEM、Administrators；受保护位（`SE_DACL_PROTECTED`）只加在 `<state_dir>` 根上，子项正常创建并继承（不要求子项带保护位）。启动时区分“新建根”（创建后应用固定受保护 DACL）与“既有根”（只逐 ACE 校验有效 DACL，发现多余允许项就拒绝启动并列出，不修改任何 ACL），既有根上多出的 Allow ACE 不会被静默清除。校验逐 ACE 看有效 DACL：除这三者外不得有任何显式或继承的允许项；有则拒绝并报错（提示用户按文档修复），不静默清除。读秘密时先打开句柄（`FILE_FLAG_OPEN_REPARSE_POINT`），在该句柄上验证对象类型、属主与 ACL，再从同一句柄读取。目录锁改用 `secrets\.lock` 文件（`private_dir` 在 Windows 上返回它的句柄，调用方的 `lock_shared` / `try_lock` 不变）。`ych secret set` 在 Windows 上用控制台 API 关回显（W-05）。
- **B. 文件属主和权限位**：Windows 没有 POSIX 属主和 mode。`fs.write` / `fs.mkdir` / `put.begin` 带 `mode` → `501 unsupported_feature`（`detail.feature: "mode"`）；`fs.stat` 不给 `mode`。内容写进目标目录里的私有暂存目录中的临时文件：创建时就带显式 `SECURITY_ATTRIBUTES` 受保护 DACL（只含服务账号、SYSTEM；不继承目录 ACL），写完内容并 flush/`sync_all` 之后才改名发布。上传的 spool 由 `put.begin` 创建、续传重开时同样用显式 `SECURITY_ATTRIBUTES` 受保护 DACL（重开既有 spool 时读回实际 DACL，不私有则拒绝续传且不改 ACL），放在状态根下的私有暂存目录（不在目标目录）；`put.commit` 的私有暂存目录必须与目标同卷，目标与状态根不同卷时 spool 建在目标所在卷的同级私有暂存目录（同样受保护 DACL），建不了则 `put.begin` 失败不降级、失败后可续传；继承只在最终名称就位之后恢复，绝不在改名前：新文件（`New`）先 `MoveFileExW` 就位，再把目标 DACL 重置为“从目录继承”（`UNPROTECTED_DACL_SECURITY_INFORMATION` 加空的显式 ACE，绝不用 NULL DACL）；替换已有文件保留被替换文件的 DACL 和属性，但禁止 `REPLACEFILE_IGNORE_MERGE_ERRORS`，`ReplaceFileW` 的备份名必须在同一私有暂存目录里，调用 `ReplaceFileW` 前先在目标句柄上读出原 DACL（`old_dacl`）。新内容发布（`ReplaceFileW` 成功，或 `New` 的 `MoveFileExW` 成功）**之前**失败：目标保持不变、xfer 保留可续传——`commit_fail`（注入在 `ReplaceFileW` 之前）、`1175`、`1176` 只清理，`1177` 用 `MoveFileExW` 把备份移回原名、移回成功就清理。发布**之后** xfer 结束、不能再续传：读回 DACL 等于 `old_dacl` 就删除备份、返回成功；不等就用 `SetSecurityInfo` 把 `old_dacl` 写回目标再读回一次，一致就删除备份、返回成功；写回失败或写回后仍不一致就把目标设成私有受保护 DACL（只有服务账号和 SYSTEM），**保留备份**，返回错误并在 `detail` 和日志写出备份路径，不自动换回旧字节（已知限制）。`New` 在 `MoveFileExW` 就位之后恢复继承失败：目标留在原位，保持暂存时的受保护私有 DACL，返回错误并在 `detail` 和日志写出目标路径，不删除目标，xfer 结束。只有 `1177` 移回失败时目标才会缺失：保留备份，返回错误并在 `detail` 和日志写出备份路径，xfer 结束。不再建独立保留硬链接，也不做把旧字节换回去的自动恢复（W-05b）。`undo` 重建的文件是私有的（对应 Linux 没有记录属主时的 0600）。目录 fsync 跳过（已知限制）（W-05b）。
- **C. 环境变量**：会话的基础环境 = daemon 的环境（`login_environment()` 为 false）。变量名在 daemon 存储、合并、报告的每一处都折成 ASCII 大写（W-03）。
- **D. 路径**：规范路径是 `std::fs::canonicalize` 给的扩展长度形式（`\\?\C:\…`）。shim 去掉前缀再作为作业的工作目录；sticky 捕获的 cwd 由 daemon 再规范化后比较（W-02、W-03）。显示成短路径是后续改进，不在 P4。
- **E. host.info**：OS 名称与版本、开机时长、CPU 数、内存（swap 取分页文件）、固定盘；`load` 为 `[0, 0, 0]`，`listeners` / `failed_units` / `errors` 为空，各在 `notes` 写一行（W-05c）。
- **F. 服务与安装**：服务账号见第 3 条。`ych daemon --service` 实现 SCM 协议（ych-platform，纯 std，不依赖 Tokio：`ServiceCtl` 的 `on_stop` 登记回调，ych-server 注册闭包向 Tokio watch `Sender` 发送）；安装用主机本地的 PowerShell 脚本 `deploy/windows/install.ps1`（管理员 PowerShell 里运行，`Get-Credential` 收的是账户密码不是 PIN，密码只交给 SCM 不写盘不留痕；缺“作为服务登录”权限时授予），不走 `ych enroll` 的 SSH 路径（笔记本没有 sshd，也只走 bearer + 自己的 cloudflared）。安装把服务账号 SID 与 state 绝对路径写进服务自己 state 根下的 `service.json`（私有 DACL 保护）；daemon 启动顺序先 `prepare_private_root`（新建根应用固定受保护 DACL / 既有根逐 ACE 校验、不改 ACL），成功后才建子目录、开日志、写安装身份记录；既有配置不覆盖（该规则只针对首次安装另一服务），已注册的同一服务重复运行只用 `ChangeServiceConfigW` 更新账号凭据，不删不重建服务、不复制二进制、不动 `daemon.toml` 与密钥（W-06）；脚本在 PowerShell 5.1 也用 `sc.exe`（不是 `sc`）。
- **G. Windows CI**：在 `check.yml` 里加 `windows` job（`windows-latest`，Git Bash 里跑同一个 `./check`），这样 集成者核对的那一次 Actions 运行同时覆盖 Linux 和 Windows，合并规则不用改。Windows 结果另发一条置顶评论 `<!-- ych-check-windows -->`（W0-06）。
- **H. P3 功能**：rev 4（#48）加的 `pty`、`job.input`、`awaiting_input`、`job.screen` 在 Windows 上一律不提供（`hello.features` 不列出，按 §12.9 回答 `501`）；stdin 实现 `ShimStdin::Null`（默认，`NUL` 设备）和 `ShimStdin::File`（只读打开 `<job>/stdin`，经句柄列表作为标准输入传给子进程）；`{text}` 的字节已由 P3-01 写进 `<job>/stdin`，Windows shim 不再跳过它；真实 `exec` 端到端 `{text}` 读到 EOF 的测试放在 P3-01 合并之后。其他模式返回 `501`，不是 `126`：`stdin: "pipe"` 单独一个合法请求 → 501（`detail.feature: "stdin_pipe"`），`pty` 单独一个合法请求 → 501（`detail.feature: "pty"`），两者不组合成同一个 400 请求。`wait` 的条件在 Windows 上按 W0-04 的卡实现到哪算哪，不另开卡。

共同约定（每张 W 卡都适用）
- Windows 代码放在 `crates/ych-platform/src/windows/`（`#[cfg(windows)]`），布局由 W-01 建好：每个 `Os` 方法委托给它自己的文件，后面的卡只改自己的文件。所有 `unsafe` 只在 ych-platform 里，每处写 `// SAFETY:`（workspace 是 `unsafe_code = "deny"`，用 `#[allow(unsafe_code)]` 只包住最小的函数）。
- 依赖只有 `windows-sys = "0.61.2"`（ADR-0015 已批准，Cargo.lock 里已经有这个版本），只在 `[target.'cfg(windows)'.dependencies]`；feature 由 W-01 一次开齐（列表在 W-01 卡），后面的卡缺了才加一项。
- Linux 行为不变：每张卡的 PR 由 CI 跑 Linux `./check`；W0-06 合并后同一次运行还跑 Windows。
- 每张卡写明 Windows 怎么验证：**Actions**（`check.yml` 的 `windows` job，windows-latest，有 pwsh 7 和 Windows PowerShell 5.1，账号是管理员）或 **笔记本真机**（`needs-hark`，Hark 在负责人的 Windows 笔记本上按 PR 步骤做，评论“真机验收：通过”）。实现者在笔记本上，能本地跑 Windows 测试；Linux 结果看 CI。
- Windows 版的一致性测试写在 `crates/ych-cli/tests/conformance_win/`（W0-06 建好，`#![cfg(windows)]`，共用 `conformance_p2/p2_harness.rs`，不改它）。现有的 Linux 一致性测试里依赖 POSIX 的，W0-06 统一标 `#[cfg_attr(windows, ignore = "unix-only: …")]`；标了 `ignore = "W-0N: …"` 的，由那张卡负责在 Windows 上跑通并去掉标记。

## 拆出的卡（依赖只写卡片 ID；负责人按依赖派）
| 卡 | 内容 | 依赖 | Windows 怎么验证 |
|---|---|---|---|
| W0-06 | Windows CI（check.yml `windows` job、`.gitattributes`、Windows 上测试分类、`conformance_win` 骨架） | W-00 | Actions（本卡自己的运行要绿）；改了 `.github/**`，集成者合并 |
| W-01 | Windows 模块骨架、`windows-sys`、进程身份、脱离启动、安全描述符工具 | W0-06 | Actions |
| W-02 | Windows shim：Job Object、挂起创建、命令行与程序查找、管道、超时、清理、`exit.json` | W-01, W0-04（#48）, P3-01 | Actions |
| W-03 | PowerShell 方言、sticky、环境变量名折大写、AGENT.md 的 Windows 段 | W-02 | Actions（pwsh 7 和 powershell.exe 5.1 都测） |
| W-04 | `signal_job` 三态、`job.signal`、`ych panic` 报告失败 | W-02 | Actions；跨会话部分在 W-06 真机 |
| W-05 | 私有 state 目录、Windows 秘密存储、`ych secret set`、shim 载入秘密 | W-02 | Actions |
| W-05b | 文件写入：`ReplaceFileW` 保留 DACL、`mode` → 501、undo 重建私有、跨卷移动 | W-05 | Actions |
| W-05c | `host.info` 与 `disk_free` | W-01, P2-21 | Actions |
| W-06 | Windows 服务（SCM 协议）、安装/卸载脚本、真机验收（含 P2-10 的 win 主机） | W-03, W-04, W-05b, W-05c | Actions（当前 runner 账号装卸服务、重启后作业存活；不冒充 LocalSystem）、真机（`sc.exe qc` 的 `SERVICE_START_NAME`、`schtasks /ru SYSTEM` 核验；`needs-hark`） |

## 结果
- spec §12.3 Windows profile（新节，P4）；ADR-0017（proposed）；ADR-0015 状态改为“细节见 ADR-0017”
- 卡：W0-06、W-01、W-02、W-03、W-04、W-05、W-05b、W-05c、W-06；README 的 Windows 线依赖图和共享文件；STATUS 每张卡一行
- PR 模板加“Windows 验证”一节

## 合并时（集成者）
- 与 #48（W0-04）谁后合并谁处理：§99 里的 “Windows profile” 字样删掉（#48 改了 §99，本 PR 不碰）；把第 H 条写进 §12.3 的 rev 4 一行（“`stdin_pipe`、`pty` 不提供；`{text}` 支持”）；STATUS “Current phase” 合并两条线的说明（本 PR 不改那一段，避免冲突，W 线的批次写在 STATUS 的 “P4 Windows line” 一节）。
- `PidInfo` 在 #48 里不再是 `Copy` 并多了 `input`/`pty`；本契约不改 `PidInfo`，所以没有交叉。

## 备注
- 草稿原文见本文件的 git 历史（`docs/tasks/W-00-windows-line-draft.md`）。
- 实测记录（草稿时）：没有 `SeCreateGlobalPrivilege` 也能创建 `Global\` 的 Job Object（SeCreateGlobalPrivilege 只管文件映射和符号链接）。

## 第 6 轮（最终轮）审查后的集成者收尾（2026-12-20，不再派修复轮）
1. **M1 同步**：spec §12.3 开头不再泛泛地说“失败的 `put.commit` 可续传”，改为只有发布前失败可续传；发布后（含 `1177` 移回失败）xfer 结束。`1177` 移回失败时，`detail` 和日志都写出备份路径（spec、W-05b、决定 B 三处一致）。
2. **M1 回归（`New` 恢复继承失败）**：目标留在原位，保持暂存时的受保护私有 DACL（只会更严），返回错误并在 `detail` 和日志写出目标路径，不删除目标，xfer 结束。W-05b 新增注入键 `inherit_fail` 和对应测试。
3. **M2**：W-06 的状态规则列全三种序列，补上就绪前收到 STOP 的 `START_PENDING → STOP_PENDING → STOPPED`。
4. **M3 回归**：`BinaryPathName` 用安装路径 `$env:LOCALAPPDATA\ych\bin\ych.exe`，不用 `-Binary`；`-PrintBinaryPath` 打印全新安装会注册的那一行。重复运行时 `ChangeServiceConfigW` 的 `lpBinaryPathName` 传 NULL，ImagePath 不变。`install_binpath_round_trips` 断言解出的二进制路径等于安装路径（`LOCALAPPDATA` 设成含空格和非 ASCII 的临时目录）。
5. **转后续的低项**：W-04 里“W-06 也用这一份”的写法直接改为 PowerShell 不共用代码、由往返测试验证，不另开卡。
6. **M4**：闭合。
