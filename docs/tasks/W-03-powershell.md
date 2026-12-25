# W-03 PowerShell 方言、sticky 与环境变量名

- 阶段 / 波次：P4 / 3
- 依赖：W-02
- 执行者：`yichuan-implementer`（难度：中等）
- 预估：4 h

## 目标
Windows 上 `sh` 作业用 PowerShell 运行：脚本原样落盘、包装层统一编码和退出码、退出时写 sticky 捕获，`cd` 和环境变量在会话里保持（A2）。环境变量名在 daemon 里统一折成 ASCII 大写。AGENT.md 加 Windows 一段，让用 ych 的 AI 知道 Windows 主机上该怎么写。

## 必读
- spec §10（sticky）、§12.3（“Programs and shell”“Environment and paths”）
- docs/tasks/W-00-windows-profile.md 决定 6、C、D
- `crates/ych-platform/src/os.rs` 的 `shell_argv` 文档、`shellwrap.rs`（Linux 包装和 `parse_capture`，只读）、`hostenv.rs`（W-01 的桩）、`windows/shell.rs`（桩）、`windows/shim.rs` 的 `plain_cwd`（W-02，去掉 `\\?\` 前缀的函数）
- `crates/ych-server/src/session.rs`（`open` 里的 `base_env`、`set`、`commit_sticky`、`sticky_cwd`、`env_delta`、`ignored_env_var`）、`jobs/exec.rs` 第 100–130 行（环境合并）

## 可改
- crates/ych-platform/src/windows/shell.rs、src/hostenv.rs、windows/shim.rs（**只**把 `fn plain_cwd` 改成 `pub(crate) fn plain_cwd`，别处一行不动；W-05 同时在改这个文件的载入秘密那一段）
- crates/ych-server/src/session.rs：只改第 4 条列出的几处
- crates/ych-server/src/jobs/exec.rs：**只改** `args.env` 那个循环里 `env.insert` / `env.remove` 的键（套上 `hostenv::name`）。这个文件在 P3 期间归集成者，本卡是集成者给的例外，别处一行不动
- docs/AGENT.md：新增一节“Windows 主机”
- crates/ych-cli/tests/conformance_win/shell.rs；现有测试上 `ignore = "W-03: …"` 的那一行
- STATUS.md 本卡一行

## 不可改
- `shellwrap.rs`（Linux 包装）、`src/shim.rs`、`os.rs`、`lib.rs`、ych-proto、spec、ADR、`p2_harness.rs`
- 不新增依赖

## 已定的做法
1. **`default_shell()`**：daemon 启动时调用一次。daemon 的 `PATH` 里**绝对路径**的目录中找到 `pwsh.exe` → 返回它的完整路径（相对目录跳过，见文末 M1）；否则返回 `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`（`SystemRoot` 取不到就返回 `powershell.exe`）。用完整路径是为了作业改了 `PATH` 也找得到 shell。
2. **`shell_argv(shell, script, job_dir)`**：
   - 写 `job_dir\script.ps1` = UTF-8 BOM（`EF BB BF`）+ `script` 的字节，**原样**，不加不改；
   - 写 `job_dir\wrap.ps1` = UTF-8 BOM + 下面的包装层；
   - 返回 `[shell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", <wrap.ps1>]`；
   - 交给 PowerShell 的路径（`-File` 参数和包装层里的路径）都先去掉 `\\?\` 前缀（`super::shim::plain_cwd`）；
   - 写文件出错 → 返回 `io::Error`（exec 在发布索引之前失败，见 `Os::shell_argv` 文档）。
3. **包装层**（逐行照写；`<SCRIPT>`、`<STICKY>` 是 PowerShell 单引号字面量：内容里的 `'`、`‘`、`’`、`‚`、`‛` 各写两遍，PowerShell 把这五个都当单引号）：
   ```powershell
   $ProgressPreference = 'SilentlyContinue'
   try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false) } catch {}
   $OutputEncoding = [System.Text.UTF8Encoding]::new($false)
   $__ych_code = 0
   try {
       $global:LASTEXITCODE = $null
       & <SCRIPT>
       if ($null -ne $global:LASTEXITCODE) { $__ych_code = $global:LASTEXITCODE }
   } catch {
       [Console]::Error.WriteLine(($_ | Out-String).TrimEnd())
       $__ych_code = 1
   } finally {
       try {
           $__ych_sb = [System.Text.StringBuilder]::new()
           [void]$__ych_sb.Append((Get-Location -PSProvider FileSystem).ProviderPath).Append([char]0)
           foreach ($__ych_e in [System.Environment]::GetEnvironmentVariables().GetEnumerator()) {
               $__ych_k = [string]$__ych_e.Key
               if ($__ych_k.Length -gt 0 -and -not $__ych_k.StartsWith('=')) {
                   [void]$__ych_sb.Append($__ych_k).Append('=').Append([string]$__ych_e.Value).Append([char]0)
               }
           }
           [System.IO.File]::WriteAllText(<STICKY>.tmp, $__ych_sb.ToString(), [System.Text.UTF8Encoding]::new($false))
           Move-Item -LiteralPath <STICKY>.tmp -Destination <STICKY> -Force
       } catch {}
   }
   exit $__ych_code
   ```
   其中 `<STICKY>` 是 `shellwrap::sticky_path(job_dir)`，`<STICKY>.tmp` 表示同一个字面量后面接 `.tmp`（写成一个字面量）。退出码规则就是 spec §12.3：`exit N` → N（`&` 调用的脚本里 `exit` 会设置 `$LASTEXITCODE`），否则最后一个原生程序的退出码，否则 0；逃出脚本的终止错误 → 1。跑出来与这份模板不同（例如 5.1 上某行报错），停下写“待集成者决策”，不要自己改语义。
4. **服务端（session.rs）**，全部通过 `ych_platform::hostenv`，Linux 上是原样返回，所以行为不变：
   - `hostenv::name(n)`：Windows 上有 ASCII 小写字母就返回大写的 `Owned`，否则 `Borrowed`；
   - `hostenv::capture_cwd(raw)`：Windows 上 `std::fs::canonicalize(raw)` 成功就用它的字符串（扩展长度形式），失败返回 `raw`；
   - `hostenv::hidden(name) -> bool`（新增，集成者 2026-12-21，PR #75 裁决）：Windows 上名字以 `=` 开头（`=C:`、`=ExitCode` 这类隐藏项）返回真，其他平台一律假；`open` 收集 `base_env` 时跳过这些项（spec §12.3 “Environment and paths”）。W-02 的 shim 在环境块里同样跳过它们，两处都保留。单测：`=C:`、`=ExitCode` 为真，`PATH`、`A=B` 为假（后者本就不会出现在键里）。
   - `hostenv::ignored(name) -> bool`（新增）：Windows 上对 `PSMODULEPATH`、`PSEXECUTIONPOLICYPREFERENCE`、`POWERSHELL_DISTRIBUTION_CHANNEL` 返回真（PowerShell 自己改的变量，不能变成会话的覆盖），其他平台一律假；
   - `session.rs` 里：`open` 的 `base_env` 收集时键套 `hostenv::name`；`set` 写入 / 删除覆盖时键套 `hostenv::name`；`commit_sticky` 解析出的捕获，环境键先套 `hostenv::name` 再比较；`sticky_cwd` 先 `hostenv::capture_cwd(&capture.cwd)` 再和 `launch_cwd` 比较（相等就不算变化，不等就记规范化后的值）；`ignored_env_var` 里加 `|| hostenv::ignored(name)`。
   - `jobs/exec.rs`：`args.env` 循环的 `insert` / `remove` 键套 `hostenv::name`（会话覆盖和基础环境已经在 session.rs 折好了）。
5. **AGENT.md “Windows 主机”一节**（5–8 行）：`hello.host.os` 为 `windows` 时：`sh` 是 PowerShell（`pwsh` 优先，否则 5.1；写 PowerShell 语法，`&&` 只有 pwsh 支持）；退出码规则（同上）；`ych x` 只能直接跑 `.exe`/`.com`，批处理和脚本用 `sh`；INT/HUP 不投递，TERM 和 KILL 都立即结束整个作业；不支持 `--pipe` 和 `--pty`（501），所以不能用 `ych in` 回答提示，输入事先用 `--stdin 文件` 给出；没有 sudo，`mode` 参数返回 501；路径显示成 `\\?\C:\…`，可以原样传回。

## 要跑的命令
```sh
# 笔记本（Windows）
cargo test -p ych-platform windows::shell
cargo test -p ych-cli --test conformance_win shell::
./check
# Linux：看本 PR 的 CI（session、sticky 的 Linux 测试必须照旧全过）
```

## Windows 怎么验证
**Actions**：`check.yml` 的 `windows` job。windows-latest 上 pwsh 7 和 Windows PowerShell 5.1 都有：直接运行包装层的单元测试对两个 shell 各跑一遍；`GITHUB_ACTIONS=true` 时找不到 pwsh 就判失败，本地笔记本上没装 pwsh 时那一半跳过并打印一行。

## 完成标准
- [ ] `windows::shell` 单元测试（直接用 `std::process::Command` 跑 `shell_argv` 的结果，两个 shell 都测）：
  - 文件：`script.ps1` = BOM + 原样字节；`wrap.ps1` 以 BOM 开头；argv 恰好是第 2 条的 7 个元素；作业目录名含 `'` 和 `’` 时也能跑
  - 退出码：`exit 7` → 7；最后一行 `cmd /c exit 5` → 5；`cmd /c exit 5; Write-Output ok` → 5；`throw 'boom'` → 1 且 stderr 含 `boom`；只有 `Write-Output x` → 0
  - 输出：`Write-Output '中文 🚀'` 的 stdout 是这几个字符的 UTF-8；`Write-Error oops` 的输出含 `oops` 且整个输出里没有 `#< CLIXML`
  - 原样嵌入：含单双引号、反引号、`$`、here-string 和多行的脚本按 PowerShell 语义输出预期文本
  - sticky：`Set-Location $env:TEMP; $env:YCH_T = 'v'` → 捕获文件的 cwd 是 TEMP 目录、环境里有 `YCH_T=v`；`exit 3` 时也写了捕获
  - 长脚本：200 KiB 的脚本（几千行赋值）后接 `Write-Output done` → 输出 `done`，退出码 0
- [ ] `conformance_win/shell.rs`（daemon 默认 shell；每个测试注明对应 spec 哪一句）：
  - `sh_exit_code_and_output`：`Write-Output hi; exit 3` → CLI 退出码 3，输出含 `hi`
  - `sticky_cwd_and_env`（A2）：先 `Set-Location <work 下的子目录>; $env:YCH_STICKY = 'v'`，下一次 `ych sh` 打印 `(Get-Location).Path` 和 `$env:YCH_STICKY` → 子目录和 `v`；`session.get` 的 `env` 里是 `YCH_STICKY`
  - `env_names_fold_to_upper`：`session.set {env: {"ych_lower": "a"}}` → 快照里是 `YCH_LOWER`；exec `env: {"Ych_Lower": "b"}` 跑 `cmd /c echo %YCH_LOWER%` → 输出 `b`
  - `powershell_vars_not_sticky`：跑一次 `sh` 后，会话快照里没有 `PSMODULEPATH`、`PSEXECUTIONPOLICYPREFERENCE`
  - `utf8_view`：`Write-Output '中文'` → `out.view` 含 `中文`
- [ ] Linux 上 session、sticky 相关测试照旧通过（CI；本卡在 Linux 上不应改变任何输出）
- [ ] AGENT.md 新增“Windows 主机”一节
- [ ] 所有 `ignore = "W-03: …"` 的测试在 Windows 上通过并去掉标记；STATUS.md 只改本卡一行

## 不在范围内
- `signal_job`（W-04）；显示短路径（以后的改进）；登录环境捕获（Windows 上不做）

## 备注
- 包装层用 `-File` 运行，需要 `-ExecutionPolicy Bypass`：只影响这个进程，组策略强制的策略不在这里处理（真机验收如遇到，记录下来交给集成者）。
- `Get-Location -PSProvider FileSystem` 在脚本切到别的 provider（如 `HKLM:`）时仍给出文件系统的当前位置。
- `docs/AGENT.md` 也在 #79（P3-08）里改，两边都在文件末尾加内容。#79 要等 P3-15 和第二次真机验收，**本卡不用等它，可以先合并**；冲突由集成者在 #79 里处理。

## PR #80 待集成者决策（集成者 2026-12-24；不算审查轮）
- `session_tests.rs` 的 `sticky_merge_is_generation_checked_and_idempotent` 在 Windows 上失败，是测试夹具不符合生产情况，卡片第 4 条的语义不变：`jobs/exec.rs` 传给 `StickyContext` 的 `launch_cwd` 总是 `std::fs::canonicalize` 过的，夹具传的却是没有规范化的临时目录。
- **可改范围追加** `crates/ych-server/src/session_tests.rs`，只改这个测试的第一行：
  `let root = std::fs::canonicalize(temp_root()).expect("canonical temp root");`
  断言一行不动，不标 `unix-only`。`temp_root()` 本身和其他测试也不动。
- 改完 Windows CI 仍有别的既有测试失败，就停下来列出。

## PR #80 第 1 轮裁决（集成者 2026-12-24）
审查只有一条 M1，成立，必改。第 2 轮只核对它和修复差异带来的回归，之后没有第 3 轮。

**M1 `find_pwsh` 会返回相对路径**（`windows/shell.rs`）
- `PATH` 里不是绝对路径的目录（`tools`、`.`、`\bin`、空项）**直接跳过**，不要拼成绝对路径：否则选中哪个 shell 取决于 daemon 从哪个目录启动。spec §12.3 已写明。
- 拆出 `fn find_pwsh_in(path: &OsStr, is_file: impl Fn(&Path) -> bool) -> Option<String>`，`find_pwsh()` 用真实的 `PATH` 和 `Path::is_file` 调它。
- 测试 `find_pwsh_skips_relative_path_entries`（不改进程的环境变量和当前目录）：`is_file` 恒为真时，`tools;.;\bin;C:\abs` → `C:\abs\pwsh.exe`；只有相对项 → `None`；两个绝对目录中只有第二个有 `pwsh.exe` → 返回第二个。
- 其他不改。先合入最新 main（#81、#82 已合并）；`STATUS.md` 如有冲突，两边的行都保留。
- `docs/AGENT.md` 会冲突：#79 已先合并，两边都在文件末尾加了行。**两边都保留**，main 的行在前，本卡的 7 行 Windows 规则放最后，文字都不改；合起来 35 行，不超过上限 40 行。（取代上文“冲突由集成者在 #79 里处理”。）
