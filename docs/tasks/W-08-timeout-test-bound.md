# W-08 测试：超时终止改用作业自己的时长判断

- 阶段 / 波次：P4 收尾（main `894c2bd` 的 Windows CI run 51730694132 失败）
- 依赖：无；和 W-07 没有共同的文件，可以同时做
- 执行者：`yichuan-implementer`（难度：低）

## 目标
`conformance_win::argv::timeout_terminates_job` 偶发失败：整条 `ych x` 命令用了 3.59 s，断言要求 3 s 内。3 s 的上限来自 W-02 卡，不是 spec 的数字，而且计时包含了 CLI 启动和建连接，慢 runner 上余量不够。

spec §12.3 要求的是超时后立即终止，**没有** Linux 上 TERM → 5 s → KILL 的宽限期。所以改为断言回执里的 `t.dur_ms`（从守护进程启动 shim 之前算到作业结束）小于 6000：超时是 1 s，若实现里多出 5 s 宽限期，这个值至少是 6000，测试照样失败。

## 可改
- crates/ych-cli/tests/conformance_win/argv.rs：只改下面 diff 里的一处
- STATUS.md 本卡一行

## 不可改
- 产品代码；其他测试；这个测试里已有的断言（退出码 124、`timed_out`、`TERM`、没有 `code`）

## 已定的做法
原样应用下面的 diff（集成者用 rustfmt 检查过，没有编译）。W-02 卡里这个测试的“3 s 内结束”以本卡为准。

```diff
diff --git a/crates/ych-cli/tests/conformance_win/argv.rs b/crates/ych-cli/tests/conformance_win/argv.rs
index 9abe171..640957a 100644
--- a/crates/ych-cli/tests/conformance_win/argv.rs
+++ b/crates/ych-cli/tests/conformance_win/argv.rs
@@ -239,15 +239,16 @@ fn argv_with_nul_is_start_error() -> R {
 #[test]
 fn timeout_terminates_job() -> R {
     let h = Harness::start()?;
-    let started = Instant::now();
     let out = h.ych(&["--json", "x", "t", "--timeout", "1", "--", "ping", "-n", "30", "127.0.0.1"], None)?;
-    let elapsed = started.elapsed();
     assert_eq!(out.status.code(), Some(124), "{}", String::from_utf8_lossy(&out.stderr));
-    assert!(elapsed < Duration::from_secs(3), "timeout did not terminate at once: {elapsed:?}");
     let v: Value = serde_json::from_slice(&out.stdout)?;
     assert_eq!(v["state"], "timed_out", "{v}");
     assert_eq!(v["exit"]["signal"], "TERM", "{v}");
     assert!(v["exit"]["code"].is_null(), "TERM must not record a code: {v}");
+    // The job's own time, without CLI start-up and connecting. A 5 s grace
+    // period before the kill would make it at least 1 s + 5 s.
+    let dur_ms = v["t"]["dur_ms"].as_u64().ok_or_else(|| format!("dur_ms missing: {v}"))?;
+    assert!(dur_ms < 6000, "timeout did not terminate at once: {v}");
     Ok(())
 }
 
```

以后这个断言再失败，不要再加大上限：失败信息会打印整份回执，把它交给集成者。

## 要跑的命令
```sh
cargo test -p ych-cli --test conformance_win argv::timeout_terminates_job   # 只在 Windows 上有内容
./check
```

## 完成标准
- [ ] diff 原样应用；Linux、Windows CI 都绿（没有 Windows 机器就以 CI 为准，在 PR 里写明）
- [ ] STATUS.md 只改本卡一行
