<!-- ych-check -->
❌ ./check exited 0 but the log does not confirm it (no final OK)

Commit: `unknown` · Run: local

| test binary | passed | failed | ignored |
|---|---:|---:|---:|
| ych_text (unittests src/lib.rs) | 1 | 1 | 0 |
| **total** | 1 | 1 | 0 |

### Failed tests
- ych_text (unittests src/lib.rs): broken

### Log tail
~~~~text
== fmt
== clippy
== test
   Compiling ych-text v0.1.0 (/home/runner/work/yichuan/yichuan/crates/ych-text)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 10.02s
     Running unittests src/lib.rs (target/debug/deps/ych_text-3c4d5e6f7a8b9c0d)

running 2 tests
F.

failures:

---- broken stdout ----
thread 'broken' panicked at crates/ych-text/tests/broken.rs:3:5:
boom
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace

failures:
    broken

test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
~~~~
