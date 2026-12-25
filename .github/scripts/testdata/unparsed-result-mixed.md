<!-- ych-check -->
❌ ./check exited 0 but the log does not confirm it (no test results)

Commit: `unknown` · Run: local

| test binary | passed | failed | ignored |
|---|---:|---:|---:|
| ych_text (unittests src/lib.rs) | 2 | 0 | 1 |
| **total** | 2 | 0 | 1 |

### Log tail
~~~~text
== fmt
== clippy
== test
   Compiling ych-text v0.1.0 (/home/runner/work/yichuan/yichuan/crates/ych-text)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 10.02s
     Running unittests src/lib.rs (target/debug/deps/ych_text-3c4d5e6f7a8b9c0d)

running 2 tests
..

test result: ok. 2 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running tests/ci_canary.rs (target/debug/deps/ci_canary-4d5e6f7a8b9c0d1e)

running 2 tests
FF

test result: FAILED. 0 passed; 2 failed; 0 ignored
OK
~~~~
