# P3-16 测试：恢复后的投递要等到 `input.ack`

- 阶段 / 波次：P3 收尾（PR #86 的 Linux CI run 51723526768 失败；该 PR 只改文档）
- 依赖：无
- 执行者：`yichuan-implementer`（难度：低）

## 目标
`conformance_p3::input::stalled_recovery_blocks_new_keys` 偶发失败：`input_ack n` 得到 0，期望 1（input.rs:1110）。这是测试的竞态，产品行为正确：shim 按 spec §12.9 先把字节交给作业，再写 `input.ack`，所以输出可能先出现；测试看到输出就立刻断言 `input.ack`。

## 可改
- crates/ych-cli/tests/conformance_p3/input.rs：只改下面 diff 里的两处
- STATUS.md 本卡一行

## 不可改
- 产品代码；其他测试；已有断言（两处 `assert_eq!(input_ack(&h, &job)["n"], 1)` 都保留）

## 已定的做法
原样应用下面的 diff（集成者用 rustfmt 检查过，没有编译）：等待条件从“输出出现”改成“输出出现，并且 `input.ack` 的 `n` 是 1”，上限仍是 `wait_for` 的 15 s。`input.ack` 一直不写，测试照样失败，所以没有放宽。

第二处（“delivery after recovery”，779 行的断言）有同样的写法，还没有失败过，一起改。文件里其他 `input_ack` 断言已核对，不用动：它们或者排在 `delivered`、`queued`、`open` 的断言之后（这些值就是从 `input.ack` 算出来的），或者断言的是没有投递。

```diff
diff --git a/crates/ych-cli/tests/conformance_p3/input.rs b/crates/ych-cli/tests/conformance_p3/input.rs
index 907e9f1..bd5c612 100644
--- a/crates/ych-cli/tests/conformance_p3/input.rs
+++ b/crates/ych-cli/tests/conformance_p3/input.rs
@@ -767,9 +767,10 @@ fn crash_after_staging_recovers_once() -> R {
     wait_old_daemon_gone(&h)?;
     h.set_daemon_env(vec![]);
     h.restart_daemon()?;
-    wait_for("delivery after recovery", || {
+    // The shim writes input.ack after the bytes, so the output can show first.
+    wait_for("delivery after recovery and its ack", || {
         let r = get_job(&h, &job, 0)?;
-        Ok((r["out"]["view"] == "hello\n").then_some(()))
+        Ok((r["out"]["view"] == "hello\n" && input_ack(&h, &job)["n"] == 1).then_some(()))
     })?;
     let events = journal_input_events(&h, &job)?;
     assert_eq!(events.len(), 1, "{events:?}");
@@ -1102,9 +1103,10 @@ fn stalled_recovery_blocks_new_keys() -> R {
     assert!(fs::read(job_dir(&h, &job).join("out.log")).unwrap_or_default().is_empty(), "new key was delivered");
     fs::remove_dir(&tmp)?;
     h.restart_daemon()?;
-    wait_for("recovered delivery", || {
+    // The shim writes input.ack after the bytes, so the output can show first.
+    wait_for("recovered delivery and its ack", || {
         let r = get_job(&h, &job, 0)?;
-        Ok((r["out"]["view"] == "a\n").then_some(()))
+        Ok((r["out"]["view"] == "a\n" && input_ack(&h, &job)["n"] == 1).then_some(()))
     })?;
     assert_eq!(input_commit_n(&h, &job), 1);
     assert_eq!(input_ack(&h, &job)["n"], 1);
```

## 要跑的命令
```sh
cargo test -p ych-cli --test conformance_p3 input::
./check
```

## 完成标准
- [ ] 在 Linux 上把 `input::stalled_recovery_blocks_new_keys` 和含“delivery after recovery”的那个测试各连跑 20 次，全部通过；跑不了 Linux 就写明，以 CI 为准
- [ ] Linux、Windows CI 都绿；STATUS.md 只改本卡一行
