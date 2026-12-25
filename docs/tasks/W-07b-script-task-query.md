# W-07b 安装/卸载脚本：查询任务失败时报错退出，不当作没装

- 阶段 / 波次：P4 收尾（写 W-07a 时发现，不阻塞 #89）
- 依赖：W-07, W-07a（diff 基于两者都合并后的代码；W-07a 的测试先在真实 Windows 上确认“找不到”的错误码）
- 执行者：集成者（claude-opus-5-6，负责人 2026-12-25 指派，和 W-07a、W-07c 同一个 PR）；审查者必须是别的模型

## 目标
`install.ps1` 的 `Test-TaskExists` 和 `uninstall.ps1` 的 `Get-TaskInfo` 把任何错误都当成“任务 `\ych` 不存在”。查询出错而任务其实还在时：

- `uninstall.ps1` 打印“not installed; nothing to delete”并以 0 退出，每分钟触发的任务还在；
- `install.ps1 -Mode Service` 跳过删除旧任务，任务和服务并存；`-Mode Task` 把升级当成全新安装，不重启旧的守护进程。

做完之后，只有“找不到”才算不存在；其他查询错误让脚本报错并以 1 退出，**不做任何改动**。

## 必读
- `deploy/windows/install.ps1`、`deploy/windows/uninstall.ps1` 里下面 diff 涉及的函数和调用处
- `crates/ych-cli/tests/conformance_win/service.rs`：`shells`、`function_body`

## 可改
- deploy/windows/install.ps1、deploy/windows/uninstall.ps1、deploy/windows.md
- crates/ych-cli/tests/conformance_win/task.rs、service.rs（`service.rs` 只把两个函数改成 `pub(super)`）
- STATUS.md 本卡一行

以上都只改下面 diff 里的几处。

## 不可改
- Rust 产品代码、spec、ADR；已有的断言不删除、不放宽

## 已定的做法
原样应用下面的 diff。

**1500 行规则豁免**：应用后 `conformance_win/task.rs` 从 1465 行变成 1519 行，超过 docs/tasks/README.md 的 1500 行线。集成者同意这一次例外，审查者不因此记“中”；之后再往这个文件加测试，先拆分。

- 连接任务计划服务、取根文件夹放在 `try` 外面；只有 `GetTask` 报 `0x80070002` 才算不存在，和 W-07a 的规则相同。
- 两个脚本都在动任何东西之前查询，所以失败就直接退出，不去猜着禁用或删除。这和测试清理（W-07a）不同：那里已经知道任务是自己装的，这里不知道。
- 新测试 `scripts_do_not_take_a_failed_query_for_a_missing_task` 从脚本里取出这两个函数，配一个假的任务计划服务运行，不碰真实任务，不需要管理员。

集成者已验证（Linux，PowerShell 7.4.6，假的任务计划服务）：两个脚本解析无误；新测试对新脚本通过、对旧脚本失败；拒绝访问时两个脚本的主流程都以 1 退出，没有走到后面的改动。**没有验证**：Windows PowerShell 5.1 和真实的任务计划服务。

```diff
diff --git a/crates/ych-cli/tests/conformance_win/service.rs b/crates/ych-cli/tests/conformance_win/service.rs
index 43cd8b8..502e59e 100644
--- a/crates/ych-cli/tests/conformance_win/service.rs
+++ b/crates/ych-cli/tests/conformance_win/service.rs
@@ -1136,7 +1136,7 @@ fn shell_available(program: &str) -> bool {
 }
 
 /// PowerShell 5.1 and 7 where available; on CI both must exist.
-fn shells() -> Vec<&'static str> {
+pub(super) fn shells() -> Vec<&'static str> {
     let mut out = Vec::new();
     if shell_available("powershell.exe") {
         out.push("powershell.exe");
@@ -1155,7 +1155,7 @@ fn shells() -> Vec<&'static str> {
     out
 }
 
-fn function_body<'a>(text: &'a str, start: &str) -> Res<&'a str> {
+pub(super) fn function_body<'a>(text: &'a str, start: &str) -> Res<&'a str> {
     let index = text.find(start).ok_or_else(|| format!("missing {start}"))?;
     let rest = &text[index..];
     let end = rest[1..].find("\n}\n").map(|i| i + 1 + 2).ok_or_else(|| format!("unterminated {start}"))?;
diff --git a/crates/ych-cli/tests/conformance_win/task.rs b/crates/ych-cli/tests/conformance_win/task.rs
index 22c0492..db4404d 100644
--- a/crates/ych-cli/tests/conformance_win/task.rs
+++ b/crates/ych-cli/tests/conformance_win/task.rs
@@ -27,7 +27,7 @@ use ych_platform::windows::task as platform_task;
 use ych_platform::{EXIT_FILE, ExitInfo, OUT_FILE, PID_FILE, PidInfo};
 
 use super::harness::{R, Res, YCH, err_code};
-use super::service::{free_port, keygen, powershell_exe, service_lock, service_password};
+use super::service::{free_port, function_body, keygen, powershell_exe, service_lock, service_password, shells};
 
 const SERVICE_NAME: &str = "ych";
 const STATE_STOPPED: u32 = 1;
@@ -812,6 +812,60 @@ fn task_query_tells_missing_from_failed() -> R {
     Ok(())
 }
 
+/// Fake `Schedule.Service` for `scripts_do_not_take_a_failed_query_for_a_missing_task`.
+const FAKE_TASK_SERVICE: &str = r#"
+$script:TaskName = 'ych'
+function New-TaskService {
+    if ($script:case -eq 'connect') { throw (New-Object System.IO.FileNotFoundException) }
+    $folder = New-Object PSObject
+    $folder | Add-Member ScriptMethod GetTask {
+        if ($script:case -eq 'missing') { throw (New-Object System.IO.FileNotFoundException) }
+        if ($script:case -eq 'denied') { throw (New-Object System.UnauthorizedAccessException) }
+        return (New-Object PSObject -Property @{ Xml = '<Task />' })
+    }
+    $svc = New-Object PSObject -Property @{ Folder = $folder }
+    $svc | Add-Member ScriptMethod GetFolder { return $this.Folder }
+    return $svc
+}
+foreach ($case in 'missing', 'denied', 'connect', 'found') {
+    try { $answer = [bool](Get-Answer) } catch { $answer = 'error' }
+    "$($script:case)=$answer"
+}
+"#;
+
+/// W-07b: in both deploy scripts only "not found" from `GetTask` means that
+/// the task is missing; every other failure is thrown. Runs the functions
+/// from the scripts against a fake service, so no real task is touched.
+#[test]
+fn scripts_do_not_take_a_failed_query_for_a_missing_task() -> R {
+    let fx = TaskFixture::new("script-query")?;
+    for (file, function, answer) in [
+        ("install.ps1", "function Test-TaskExists", "Test-TaskExists"),
+        ("uninstall.ps1", "function Get-TaskInfo", "$null -ne (Get-TaskInfo)"),
+    ] {
+        let text = fs::read_to_string(repo_file("deploy/windows").join(file))?;
+        let body = function_body(&text, function)?;
+        let path = fx.root.join(file);
+        fs::write(&path, format!("{body}\nfunction Get-Answer {{ {answer} }}\n{FAKE_TASK_SERVICE}"))?;
+        for shell in shells() {
+            let out = Command::new(shell)
+                .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"])
+                .arg(&path)
+                .stdin(Stdio::null())
+                .output()?;
+            let stdout = String::from_utf8_lossy(&out.stdout);
+            let lines: Vec<&str> = stdout.lines().map(str::trim).filter(|line| !line.is_empty()).collect();
+            assert_eq!(
+                lines,
+                ["missing=False", "denied=error", "connect=error", "found=True"],
+                "{shell} {file}: {}",
+                String::from_utf8_lossy(&out.stderr)
+            );
+        }
+    }
+    Ok(())
+}
+
 fn stop_file_script(stop_file: &Path) -> String {
     format!(
         "$stop = {0}; $end = (Get-Date).AddMinutes(10); while ((Get-Date) -lt $end) {{ if (Test-Path -LiteralPath $stop) {{ exit 7 }}; Start-Sleep -Milliseconds 200 }}; exit 9",
diff --git a/deploy/windows.md b/deploy/windows.md
index bd6e65a..7d9705f 100644
--- a/deploy/windows.md
+++ b/deploy/windows.md
@@ -59,6 +59,7 @@ $HOME\.config\ych\
 - **重复运行 = 修复或升级**：重新注册任务，再 `ych daemonctl restart`；运行中的作业不受影响。
 - **换方式**：已有另一种安装时，先停掉并删除它（只删服务或任务本身），再装这一种；
   配置、密钥、state 都不动。`-Mode Service` 先拿到密码再删任务。
+- 查不出任务 `\ych` 是否存在时（“找不到”以外的查询错误）报错并以 1 退出，不做任何改动。
 - `-PrintBinaryPath` 按 `-Mode` 打印一行后退出，不做管理员检查、不写文件、不碰服务或任务、
   不读凭据。`Task` 是
   `"<安装路径>" daemon --task --daemon-config "<daemon.toml>"`；`Service` 是
@@ -135,6 +136,7 @@ ych daemonctl restart --daemon-config "$HOME\.config\ych\daemon.toml"
 - 任务方式依次：禁用任务（`schtasks /Change /DISABLE`）→ `ych daemonctl stop`
   （失败就停任务）→ 删除计划任务 `\ych`。
 - 服务方式：停止并用 `sc.exe delete` 删除服务 `ych`。
+- 查不出任务是否存在时报错并以 1 退出，什么都不删；任务可能还在，排除错误后再运行一次。
 
 配置目录、`daemon.toml`、密钥、`service.json` 和 state 原样保留，正在跑的作业不结束
 （shim 已脱离任务/服务的 Job），并打印保留项的路径。需要彻底清除时手工删除
diff --git a/deploy/windows/install.ps1 b/deploy/windows/install.ps1
index 3d5e57f..536953f 100644
--- a/deploy/windows/install.ps1
+++ b/deploy/windows/install.ps1
@@ -333,14 +333,20 @@ function New-TaskService {
     return $svc
 }
 
+# Whether the task \ych is registered. Only "not found" counts as missing; any
+# other failure is thrown, because the task may still exist.
 function Test-TaskExists {
+    $svc = New-TaskService
+    $folder = $svc.GetFolder('\')
     try {
-        $svc = New-TaskService
-        $folder = $svc.GetFolder('\')
         $null = $folder.GetTask($script:TaskName)
         return $true
     } catch {
-        return $false
+        # -2147024894 = 0x80070002 (file not found): the task is not registered.
+        for ($e = $_.Exception; $null -ne $e; $e = $e.InnerException) {
+            if ($e.HResult -eq -2147024894) { return $false }
+        }
+        throw
     }
 }
 
@@ -744,7 +750,13 @@ $daemonConfigPath = Resolve-ConfigPath -Path $DaemonConfig
 $serviceExists = $false
 $null = & sc.exe query $script:ServiceName 2>&1
 if ($LASTEXITCODE -eq 0) { $serviceExists = $true }
-$taskExists = Test-TaskExists
+try {
+    $taskExists = Test-TaskExists
+} catch {
+    [Console]::Error.WriteLine("Cannot check whether scheduled task '$($script:TaskName)' exists: $($_.Exception.Message)")
+    [Console]::Error.WriteLine('Nothing was changed. Fix the error and run this script again.')
+    exit 1
+}
 
 try {
     $accountSid = Get-AccountSid -Name $Account
diff --git a/deploy/windows/uninstall.ps1 b/deploy/windows/uninstall.ps1
index 0063717..d2a0260 100644
--- a/deploy/windows/uninstall.ps1
+++ b/deploy/windows/uninstall.ps1
@@ -88,23 +88,29 @@ function New-TaskService {
     return $svc
 }
 
-# The registered \ych task (folder, task and its Exec arguments) or $null.
+# The registered \ych task (folder, task and its Exec arguments), or $null when
+# it is not registered. Only "not found" counts as missing; any other failure
+# is thrown, because the task may still exist.
 function Get-TaskInfo {
+    $svc = New-TaskService
+    $folder = $svc.GetFolder('\')
     try {
-        $svc = New-TaskService
-        $folder = $svc.GetFolder('\')
         $task = $folder.GetTask($script:TaskName)
-        $doc = New-Object System.Xml.XmlDocument
-        $doc.LoadXml($task.Xml)
-        $ns = New-Object System.Xml.XmlNamespaceManager($doc.NameTable)
-        $ns.AddNamespace('t', 'http://schemas.microsoft.com/windows/2004/02/mit/task')
-        $argNode = $doc.SelectSingleNode('/t:Task/t:Actions/t:Exec/t:Arguments', $ns)
-        $arguments = ''
-        if ($null -ne $argNode) { $arguments = $argNode.InnerText }
-        return @{ Folder = $folder; Task = $task; Arguments = $arguments }
     } catch {
-        return $null
+        # -2147024894 = 0x80070002 (file not found): the task is not registered.
+        for ($e = $_.Exception; $null -ne $e; $e = $e.InnerException) {
+            if ($e.HResult -eq -2147024894) { return $null }
+        }
+        throw
     }
+    $doc = New-Object System.Xml.XmlDocument
+    $doc.LoadXml($task.Xml)
+    $ns = New-Object System.Xml.XmlNamespaceManager($doc.NameTable)
+    $ns.AddNamespace('t', 'http://schemas.microsoft.com/windows/2004/02/mit/task')
+    $argNode = $doc.SelectSingleNode('/t:Task/t:Actions/t:Exec/t:Arguments', $ns)
+    $arguments = ''
+    if ($null -ne $argNode) { $arguments = $argNode.InnerText }
+    return @{ Folder = $folder; Task = $task; Arguments = $arguments }
 }
 
 function Get-ConfigPathFromArguments {
@@ -116,7 +122,13 @@ function Get-ConfigPathFromArguments {
     return $null
 }
 
-$taskInfo = Get-TaskInfo
+try {
+    $taskInfo = Get-TaskInfo
+} catch {
+    [Console]::Error.WriteLine("Cannot check whether scheduled task '$($script:TaskName)' exists: $($_.Exception.Message)")
+    [Console]::Error.WriteLine('Nothing was removed. The task may still exist and restart ychd every minute; fix the error and run this script again.')
+    exit 1
+}
 $effectiveConfig = $configPath
 $removedAnything = $false
 
```

## 要跑的命令
都在 Windows 上跑：
```sh
cargo test -p ych-cli --test conformance_win task::scripts_do_not_take_a_failed_query_for_a_missing_task   # 普通窗口即可
cargo test -p ych-cli --test conformance_win service::scripts_parse_and_use_only_sc_exe
cargo test -p ych-cli --test conformance_win service::install_binpath_round_trips
cargo test -p ych-cli --test conformance_win task::    # 管理员 PowerShell，先设 $env:YCH_TEST_TASK = '1'
./check
```

**最后一条 `task::` 会覆盖并删除这台机器上已有的 `\ych` 任务。** 笔记本上已经装了正式的 ychd，就不要在那里跑，以 Windows CI 为准；一定要在笔记本上跑，先征得负责人同意并卸载，跑完再装回去。

## 完成标准
- [ ] diff 原样应用；新测试在 Windows PowerShell 5.1 下通过（装了 PowerShell 7 的也通过）
- [ ] 真实任务测试在 Windows CI 或笔记本上通过，其中全新安装、重复安装、服务转任务、卸载都走新的查询；PR 里写明在哪里跑的、哪些没跑
- [ ] `./check` 通过
- [ ] STATUS.md 只改本卡一行

不需要 `needs-hark`。

## 不在范围内
- 两个脚本用 `sc.exe query` 判断服务是否存在时，同样把所有非零退出码当作不存在。没有见过它出错，本卡不改
- 查询失败时自动重试
