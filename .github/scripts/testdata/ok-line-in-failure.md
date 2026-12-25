<!-- ych-check -->
❌ ./check failed at test

Commit: `unknown` · Run: local

| test binary | passed | failed | ignored |
|---|---:|---:|---:|
| ych_text (unittests src/lib.rs) | 2 | 0 | 1 |
| ci_canary (tests/ci_canary.rs) | 0 | 2 | 0 |
| **total** | 2 | 2 | 1 |

### Failed tests
- ci_canary (tests/ci_canary.rs): must_fail
- ci_canary (tests/ci_canary.rs): must_fail_too

### Log tail
~~~~~text
== fmt
== clippy
== test
   Compiling ych-text v0.1.0 (/home/runner/work/yichuan/yichuan/crates/ych-text)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 10.02s
     Running unittests src/lib.rs (target/debug/build/ych-text/3c4d5e6f7a8b9c0d/out/ych_text-3c4d5e6f7a8b9c0d)

running 3 tests
..i

test result: ok. 2 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running tests/ci_canary.rs (target/debug/build/ych-text/4d5e6f7a8b9c0d1e/out/ci_canary-4d5e6f7a8b9c0d1e)

running 2 tests
FF

failures:

---- must_fail stdout ----
thread 'must_fail' panicked at crates/ych-text/tests/ci_canary.rs:3:5:
ci canary
OK
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
Running child process

---- must_fail_too stdout ----
thread 'must_fail_too' panicked at crates/ych-text/tests/ci_canary.rs:7:5:
ci canary too
Running child process
~~~~
example markdown from a test
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace


failures:
    must_fail
    must_fail_too

test result: FAILED. 0 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

error: test failed, to rerun pass `--test ci_canary`
~~~~~
