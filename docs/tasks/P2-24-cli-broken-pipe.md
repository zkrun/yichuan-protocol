# P2-24 CLI：stdout 管道断开时静默退出

- 阶段 / 波次：P2 收尾（PR #70 真机验收时 Hark 记下的问题，评论 7911028127）
- 依赖：P3-05、P3-07（它们会新增或修改 CLI 的输出代码；两张都合并后再开，免得共享文件冲突）
- 执行者：`yichuan-implementer`（难度：低）
- 预估：1.5 h

## 目标
`ych jobs oci | head -3` 在 `head` 关掉管道后 panic：`failed printing to stdout: Broken pipe`。Rust 程序默认忽略 SIGPIPE，`println!` 碰到 `EPIPE` 就 panic。本卡让 CLI 的客户端命令在 stdout 管道断开时静默退出，退出码 141（128 + SIGPIPE，和 coreutils 被 SIGPIPE 杀掉时 shell 看到的一致），所有平台都这样。

## 必读
- `crates/ych-cli/src/main.rs`（`main`、`run`）以及所有向 stdout 写的地方：`grep -rn "print!\|println!\|stdout()" crates/ych-cli/src`

## 可改
- crates/ych-cli/src/**（只改 stdout 输出方式；新增 `out.rs`；另加第 4 条那一行）
- crates/ych-cli/tests/（新增测试文件 `broken_pipe.rs`）
- STATUS.md 本卡一行

## 不可改
- crates/ych-proto/**、spec/**、docs/adr/**、ych-platform、ych-server、ych-client
- **不要**改 SIGPIPE 的处置方式（`signal(SIGPIPE, SIG_DFL)`）：同一个二进制也是 daemon、shim、`pty-gate`、`pty-pipe`，客户端命令也可能经管道和子进程通信，改成默认处置会让这些地方在对端关闭时被直接杀掉
- 不新增依赖

## 已定的做法
1. 新增 `out.rs`：宏 `outln!` / `out!` 和函数 `out::write_all(&[u8])`，写进加锁的 stdout。出错时：`ErrorKind::BrokenPipe`（Windows 上 `ERROR_NO_DATA` 同样映射成 `BrokenPipe`）→ 不往 stderr 写任何东西，`std::process::exit(141)`；其他错误 → `eprintln!("ych: stdout: {e}")`，`exit(74)`。
2. CLI 里所有写 stdout 的地方（`println!`、`print!`、`io::stdout().write_all` 之类）都换成第 1 条的宏或函数。stderr 不变。shim / `pty-gate` / `pty-pipe` / daemon 不经过这些宏（它们不写 stdout，或写的是管道协议）。
3. 加一条 clippy 规则或测试来防止退化：`crates/ych-cli/src` 里除 `out.rs` 以外不再出现 `println!` / `print!`（例如在 `out.rs` 的单测里扫描源码目录）。
4. **续接命令里的 host 加引号（PR #74 审查的低项，集成者 2026-12-21）**：`interact/wait.rs` 的 `resume_command` 把 `host` 原样拼进命令，改成 `quote_arg(host)`，和 job、`--config` 一样。单测：host 为 `my host` 时输出里是加了引号的一个参数；`oci` 照旧不加引号。

## 要跑的命令
```sh
cargo test -p ych-cli --test broken_pipe
./check
```

## 完成标准
- [ ] `broken_pipe::help_into_closed_pipe_is_quiet`：启动 `ych --help`（输出足够长，不够就用 `ych schema` 之类输出长的离线命令），在读到第一个字节后关掉读端：退出码 141，stderr 为空（没有 `panicked`）
- [ ] `broken_pipe::no_println_outside_out_rs`：源码扫描，`out.rs` 以外没有 `println!` / `print!`
- [ ] Linux 与 Windows CI 绿；STATUS.md 只改本卡一行

## 不在范围内
- stderr 的处理；daemon 和 shim 的输出；退出码表的其他条目
