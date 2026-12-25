# P3-15 真机试用收尾：终端尺寸、`--no-wait`、`ych wait --timeout`

- 阶段 / 波次：P3 / 3（#79 真机验收的后续，评论 8025658429）
- 依赖：P3-07, P3-13
- 执行者：`yichuan-implementer`（难度：低到中）
- 预估：2 h
- **P3-08（#79）等本卡合并后再做第二次真机验收，请优先派**

## 目标
1. `--pty COLSxROWS` 在 tmux 3.2a（最低支持版本附近，oci 用的就是它）上生效；拿不到要求的尺寸就报错，不能悄悄变成 80x24。
2. CLI 能启动一个长驻服务后马上返回，不用等满约 85 秒的预算。
3. `ych wait` 能用 `--timeout 秒` 缩短等待。

## 根因（集成者已在 oci 的 tmux 3.2a 上复现）
没有客户端连着时，tmux 3.2a 的 `window-size` 默认值 `latest` 会忽略 `new-session -x/-y` 和 `default-size`，窗口总是 80x24。加上 `set -g window-size manual` 后，100x30、20x5、500x200、120x40 都正确。**但这一行不能用**：PR #81 第一次 CI 里，它让 tmux 3.4 上所有终端作业都失败（见文末更正）。CI 的 tmux 3.4 没有尺寸问题，所以现有测试 `pty::runs_in_a_terminal_of_the_given_size` 一直是绿的。

## 必读
- spec §12.12（开头一段和新增的尺寸核对）、§10（退出码 75 的含义见 `crates/ych-cli/src/main.rs` 文件头）
- `crates/ych-platform/src/pty/shim.rs` 的 `run_inner`：写 `tmux.conf`、`new-session`、`pty.go` 之前的 `tmux_display`
- `crates/ych-client/src/lib.rs`：`RESERVE`、`remaining`、`exec`、`wait`、`wait_loop`
- `crates/ych-cli/src/main.rs`：`ExecOpts`、`Cmd::X`、`Cmd::Sh`、`Cmd::Wait`、`render_job`；`crates/ych-cli/src/interact/wait.rs`

## 可改
- crates/ych-platform/src/pty/shim.rs
- crates/ych-client/src/lib.rs：**只**新增 `Client::exec_no_wait`、`Client::limit` 和它们的单测（这个文件归集成者，这是例外；现有函数不动）
- crates/ych-cli/src/main.rs：只改 `ExecOpts`、`Cmd::X`、`Cmd::Sh`、`Cmd::Wait` 两个分支
- crates/ych-cli/src/interact/wait.rs
- crates/ych-cli/tests/conformance_p3/pty.rs、conformance_p3/cli.rs（只新增测试）
- STATUS.md 本卡一行

## 不可改
- ych-proto、spec、ADR、ych-server、docs/AGENT.md（由 #79 改）；不新增依赖；现有测试不删、不放宽

## 已定的做法
1. **终端尺寸**（`pty/shim.rs`）
   - `tmux.conf` 不变，`new-session` 的 `-x/-y` 保留。`new-session` 成功后马上执行 `resize-window -t ych -x <cols> -y <rows>`（限时 2 s，失败按启动失败处理）。这时 gate 还在等 `pty.go`，程序看到的只会是最终尺寸。
   - `pty.go` 之前那次 `tmux_display` 的格式改成 `#{pane_pid} #{pane_tty} #{pane_width} #{pane_height}`，用纯函数解析。宽高和 `pty.cols`、`pty.rows` 不一致就返回错误 `tmux started the terminal at <w>x<h>, not <cols>x<rows>`。这里还没写 `pty.go`，程序不会启动，走现有的启动失败路径（退出码 126，`error` 是这句话）。
2. **`--no-wait`**（`ych x`、`ych sh` 共用的 `ExecOpts`）
   - 说明文字：`Return at once with the job id (exit 75); for services, then use ych wait`。可以和 `--pipe`、`--pty`、`--stdin`、`--timeout` 一起用。
   - `Client::exec_no_wait(args)`：和 `exec` 一样发 `exec`（幂等键、重试都不变），但 `wait_ms` 固定为 `Some(0)`，收到第一次回复就返回，不进 `wait_loop`。
   - 输出和退出码照旧走 `render_job`：运行中 → 状态行、`→ 仍在运行，继续等待: …`，退出码 75。不加新的输出格式。
3. **`ych wait --timeout SECS`**
   - `WaitOpts` 加 `timeout: Option<u64>`，取值至少 1（clap `value_parser` 限制，0 报参数错误）。说明文字：`Wait at most this many seconds (never longer than the budget); exit 75 when reached`。
   - `Client::limit(&mut self, max: Duration)`：把 `deadline` 改成 `min(现在的 deadline, now + max + RESERVE)`，所以 `remaining()` 不超过 `max`，也不会比原来的预算长。
   - 两种形式都生效：`ych wait HOST JOB` 和带条件的 `ych wait`。`WaitOpts::is_empty()` **不看** `timeout`：只有 JOB 和 `--timeout` 时仍走 `job.wait`。
   - 到时间和预算用完一样处理：退出码 75，打印继续等待的命令。`resume_command` 里带上 `--timeout SECS`，放在最后。作业不受影响，照常运行。

## 要跑的命令
```sh
cargo test -p ych-client
cargo test -p ych-platform pty::
cargo test -p ych-cli --test conformance_p3 cli::
./check
# tmux 相关测试看本 PR 的 Linux CI
```

## 完成标准
- [ ] 单测（`pty/shim.rs`）：`pane_size_mismatch_is_an_error`（尺寸一致 → 得到 pid 和 tty；`80 24` 对 100x30 → 错误里有 `80x24` 和 `100x30`；字段数不对 → 错误）
- [ ] `conformance_p3::pty::terminal_size_limits`（spec §12.12）：20x5 和 500x200 各跑一次 `stty size`，输出分别是 `5 20` 和 `200 500`
- [ ] 单测（`ych-client`）：`limit_only_shortens`：预算 90 s 时 `limit(3 s)` 后 `remaining()` ≤ 3 s；再 `limit(1 h)` 后仍 ≤ 3 s
- [ ] `conformance_p3::cli`（Windows 上照同文件其他测试标 `unix-only`）：
  - `no_wait_returns_running`：`ych x t --no-wait -- sleep 30` 在 5 s 内返回，退出码 75，输出有作业号和 `ych wait t <JOB>`；加 `--json` 时 `state` 是 `running`；`ych sh t --no-wait` 同样；最后 `ych kill` 收尾
  - `no_wait_then_wait_until`：`ych sh t --no-wait` 跑 `sleep 1; echo ready; sleep 30`，再 `ych wait t JOB --until ready` → 退出码 0；`job.get` 仍是 `running`；`ych kill` 收尾
  - `wait_timeout_stops_early`：对 `sleep 30` 的作业 `ych wait t JOB --timeout 1` → 退出码 75，5 s 内返回，作业仍 `running`；`ych wait t --port 127.0.0.1:<没有监听的端口> --timeout 1` → 退出码 75，5 s 内返回，输出的继续命令以 `--timeout 1` 结尾；`--timeout 0` → 退出码 2
- [ ] Linux 与 Windows CI 绿；STATUS.md 只改本卡一行

## 不在范围内
- 本 PR 不打 `needs-hark`：两台主机上的终端尺寸和 `--no-wait` 在 #79 的第二次真机验收里一起查
- `Password: ok` 里的 `ok` 被脱敏：不改（见 P3-08 卡“第一次真机验收的集成者裁决”）

## 更正（集成者 2026-12-24，PR #81 第一次 CI 之后）
- 原来定的 `set -g window-size manual` 在 tmux 3.2a 上有效，但 CI 的 tmux 3.4 上 38 个终端测试全部失败（run 51541328572），改用 `resize-window`。它对所有版本走同一条路径，CI 能测到；在 oci 的 3.2a 上用五种尺寸（20x5 到 500x200）各跑 6 次，程序看到的尺寸全部正确。
- 上文“已定的做法”第 1 条和完成标准已照此改写。
