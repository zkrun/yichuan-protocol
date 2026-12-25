# W-07a 测试：任务查询失败不能当作任务不存在

- 阶段 / 波次：P4 收尾（#89 第 2 轮审查的未闭合项，低，评论 8061907514；集成者裁决：不阻塞 #89 合并）
- 依赖：W-07（#89 合并后才能开始；下面的 diff 基于它的提交 `c58010f`）
- 执行者：集成者（claude-opus-5-6，负责人 2026-12-25 指派，和 W-07b、W-07c 同一个 PR）；审查者必须是别的模型

## 目标
`conformance_win/task.rs` 的 `TaskFixture::task_exists()` 把 `schtasks /Query` 的所有失败都当成“任务不存在”。查询出错而 `\ych` 其实还在时：

- `Drop` 跳过禁用和删除，最后的复核也不报告，每分钟触发的任务可能留在机器上；
- 两处 `assert!(!fx.task_exists(), …)` 会误通过。

做完之后，“不存在”和“查询失败”是两个不同的结果；查询失败时清理照样尝试禁用和删除，复核仍查不到结果就打印“任务可能仍存在”。

## 必读
- `crates/ych-cli/tests/conformance_win/task.rs`：`run_ps`、`task_exists`、`impl Drop for TaskFixture`

## 可改
- crates/ych-cli/tests/conformance_win/task.rs：只改下面 diff 里的几处
- STATUS.md 本卡一行

## 不可改
- 产品代码、`deploy/windows/*.ps1`、其他测试文件；已有的断言不删除、不放宽

## 已定的做法
原样应用下面的 diff。集成者用 rustfmt 检查过，并在 Linux 上用独立小文件做过类型检查；**PowerShell 脚本没有运行过**，由新测试验证。

- `schtasks /Query` 的退出码分不清两种情况，错误文字又随系统语言变化，所以改用本文件已在用的 `Schedule.Service` COM 接口。只有 `GetTask` 报 `0x80070002`（找不到文件）才算不存在，其他错误都算查询失败。
- `task_exists()` 返回 `Res<bool>`：`Ok(true)` 存在，`Ok(false)` 不存在，`Err` 查询失败。
- `Drop` 只在 `Ok(false)` 时跳过禁用和删除。任务其实不存在、只是查询失败时，会多打印一行“cannot disable / delete”，这是预期的。
- 新测试 `task_query_tells_missing_from_failed` 只读，不碰 `\ych`，不需要管理员，也不需要 `YCH_TEST_TASK`。

```diff
diff --git a/crates/ych-cli/tests/conformance_win/task.rs b/crates/ych-cli/tests/conformance_win/task.rs
index c12113c..22c0492 100644
--- a/crates/ych-cli/tests/conformance_win/task.rs
+++ b/crates/ych-cli/tests/conformance_win/task.rs
@@ -141,6 +141,25 @@ $xml = [System.IO.File]::ReadAllText($XmlFile, [System.Text.Encoding]::UTF8)
 $null = $folder.RegisterTask('ych', $xml, 6, $null, $null, 2, $Sddl)
 "#;
 
+/// Prints `exists` or `absent`. Any other failure ends the script with an
+/// error, so it cannot be taken for a missing task.
+const TASK_EXISTS_SCRIPT: &str = r#"param([string]$Folder, [string]$Name)
+$ErrorActionPreference = 'Stop'
+$svc = New-Object -ComObject Schedule.Service
+$svc.Connect()
+$dir = $svc.GetFolder($Folder)
+try {
+    $null = $dir.GetTask($Name)
+} catch {
+    # -2147024894 = 0x80070002 (file not found): the task is not registered.
+    for ($e = $_.Exception; $null -ne $e; $e = $e.InnerException) {
+        if ($e.HResult -eq -2147024894) { 'absent'; exit 0 }
+    }
+    throw
+}
+'exists'
+"#;
+
 fn task_xml(sid: &str, exe: &Path, arguments: &str) -> String {
     fn escape(s: &str) -> String {
         s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&apos;")
@@ -478,8 +497,25 @@ impl TaskFixture {
         Ok(serde_json::from_str(&text)?)
     }
 
-    fn task_exists(&self) -> bool {
-        schtasks(&["/Query", "/TN", r"\ych"]).is_ok_and(|out| out.status.success())
+    /// Whether the task `\ych` is registered. `Err` means the query itself
+    /// failed: the task may or may not exist.
+    fn task_exists(&self) -> Res<bool> {
+        self.query_task_exists(r"\", "ych")
+    }
+
+    fn query_task_exists(&self, folder: &str, name: &str) -> Res<bool> {
+        let out = self.run_ps("task-exists", TASK_EXISTS_SCRIPT, &[folder, name])?;
+        let stdout = String::from_utf8_lossy(&out.stdout);
+        match stdout.trim() {
+            "exists" if out.status.success() => Ok(true),
+            "absent" if out.status.success() => Ok(false),
+            other => Err(format!(
+                "task query failed (status {:?}): {other} {}",
+                out.status.code(),
+                String::from_utf8_lossy(&out.stderr).trim()
+            )
+            .into()),
+        }
     }
 
     fn register_task(&self, arguments: &str, sid: &str) -> Res<()> {
@@ -588,7 +624,9 @@ impl Drop for TaskFixture {
         // failure is printed with what was left behind: task, directory,
         // process.
         // Disable the task first so the minute trigger cannot restart ychd.
-        if self.task_touched && self.task_exists() {
+        // Only a confirmed missing task is skipped: when the query fails, the
+        // task may exist, so disable and delete are still tried.
+        if self.task_touched && !matches!(self.task_exists(), Ok(false)) {
             match schtasks(&["/Change", "/TN", r"\ych", "/DISABLE"]) {
                 Ok(out) if out.status.success() => {}
                 Ok(out) => eprintln!(
@@ -694,7 +732,7 @@ impl Drop for TaskFixture {
             None => {}
         }
         if self.task_touched {
-            if self.task_exists() {
+            if !matches!(self.task_exists(), Ok(false)) {
                 match schtasks(&["/Delete", "/TN", r"\ych", "/F"]) {
                     Ok(out) if out.status.success() => {}
                     Ok(out) => eprintln!(
@@ -705,10 +743,14 @@ impl Drop for TaskFixture {
                     Err(e) => eprintln!("ych task fixture cleanup: cannot delete task \\ych: {e}"),
                 }
             }
-            if self.task_exists() {
-                eprintln!(
+            match self.task_exists() {
+                Ok(false) => {}
+                Ok(true) => eprintln!(
                     "ych task fixture cleanup: scheduled task \\ych still exists (its minute trigger can restart ychd)"
-                );
+                ),
+                Err(e) => eprintln!(
+                    "ych task fixture cleanup: scheduled task \\ych may still exist (its minute trigger can restart ychd): {e}"
+                ),
             }
         }
         if self.service_installed && svc::service_exists(SERVICE_NAME) {
@@ -757,6 +799,19 @@ impl Drop for TaskFixture {
     }
 }
 
+/// W-07a: a missing task is `Ok(false)`, a failed query is `Err`. Read-only,
+/// never touches `\ych`, so it runs without `YCH_TEST_TASK`.
+#[test]
+fn task_query_tells_missing_from_failed() -> R {
+    let fx = TaskFixture::new("query")?;
+    let missing = format!("ych-w07a-missing-{}", std::process::id());
+    assert!(!fx.query_task_exists(r"\", &missing)?, "a task that was never registered is absent");
+    // The folder does not exist, so the query fails before it looks for the task.
+    let failed = fx.query_task_exists(&format!(r"\{missing}"), "ych");
+    assert!(failed.is_err(), "a failed query must not look like an answer: {failed:?}");
+    Ok(())
+}
+
 fn stop_file_script(stop_file: &Path) -> String {
     format!(
         "$stop = {0}; $end = (Get-Date).AddMinutes(10); while ((Get-Date) -lt $end) {{ if (Test-Path -LiteralPath $stop) {{ exit 7 }}; Start-Sleep -Milliseconds 200 }}; exit 9",
@@ -1217,7 +1272,7 @@ fn task_identity_mismatch_refused() -> R {
         let stopped = fx.daemonctl("stop")?;
         assert_eq!(stopped.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&stopped.stderr));
         fx.delete_task()?;
-        assert!(!fx.task_exists(), "the task must be gone for the missing-task check");
+        assert!(!fx.task_exists()?, "the task must be gone for the missing-task check");
         let start_name = account_name_for_sid(&sid)?;
         let binary_path = format!("\"{YCH}\" daemon --service {}", daemon_config_arg(&fx.config));
         svc::create_service(SERVICE_NAME, "Yichuan daemon (ych test)", &binary_path, &start_name, &password)?;
@@ -1268,6 +1323,7 @@ fn uninstall_removes_only_the_task() -> R {
     let cert_before = fs::read(fx.host.join("host.cert.pem"))?;
     let record_before = fs::read(fx.state.join(SERVICE_FILE))?;
 
+    assert!(fx.task_exists()?, "the installed task must be found before uninstall");
     let uninstall = repo_file("deploy/windows/uninstall.ps1");
     let out = Command::new(powershell_exe()?)
         .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"])
@@ -1284,7 +1340,7 @@ fn uninstall_removes_only_the_task() -> R {
         String::from_utf8_lossy(&out.stdout),
         String::from_utf8_lossy(&out.stderr)
     );
-    assert!(!fx.task_exists(), "the scheduled task must be deleted");
+    assert!(!fx.task_exists()?, "the scheduled task must be deleted");
 
     assert_eq!(fs::read(&fx.config)?, config_before, "daemon.toml must remain unchanged");
     assert_eq!(fs::read(fx.host.join("host.key.pem"))?, key_before, "host.key.pem must remain unchanged");
```

如果新测试的第一条断言失败（不存在的任务被报成查询失败），不要自己加别的错误码：把失败信息整段贴到 PR，写“待集成者决策”。

## 要跑的命令
都在 Windows 上跑（Linux 上这个测试文件是空的）：
```sh
cargo test -p ych-cli --test conformance_win task::task_query_tells_missing_from_failed   # 普通窗口即可
cargo test -p ych-cli --test conformance_win task::    # 管理员 PowerShell，先设 $env:YCH_TEST_TASK = '1'
./check
```

**第二条会覆盖并删除这台机器上已有的 `\ych` 任务。** 笔记本上已经装了正式的 ychd，就不要在那里跑第二条，以 Windows CI 为准；一定要在笔记本上跑，先征得负责人同意，用 `deploy\windows\uninstall.ps1` 卸载，跑完再装回去。

## 完成标准
- [ ] diff 原样应用，`task_exists` 不再有把 `Err` 当成 `false` 的调用
- [ ] `task_query_tells_missing_from_failed` 在 Windows 上通过
- [ ] 真实任务测试在 Windows CI 或笔记本上通过；PR 里写明在哪里跑的、哪些没跑
- [ ] `./check` 通过
- [ ] STATUS.md 只改本卡一行

## 不在范围内
- `install.ps1` 的 `Test-TaskExists` 和 `uninstall.ps1` 的 `Get-TaskInfo` 也把查询失败当作不存在。这是产品脚本，由集成者另行决定
- 给真实任务测试加“已有 `\ych` 就拒绝运行”的保护
