# P2-19 ych token：用自己的 --daemon-config，不受 YCH_CONFIG 影响

- 阶段 / 波次：P2 / 收尾（低优先级）
- 依赖：无
- 建议执行者：任意
- 预估：1 h

## 目标
`ych token new|list|revoke`（spec §6.6，P2-01 已实现）通过全局参数 `--config` 找 daemon.toml。但这个参数的默认值来自环境变量 `YCH_CONFIG`，那是**客户端**配置（`main.rs` 中 `Cli.config`）。在设置了 `YCH_CONFIG` 的主机上，`ych token` 会把客户端配置当成 daemon.toml 读取，然后报错。P2-10 的实施者就因此以为 token 命令还没实现。

## 必读
- AGENTS.md、spec/spec.md §6.6
- crates/ych-cli/src/main.rs：`TokenCmd`、`run_token`、`daemon_config_path`、`Cli.config`
- crates/ych-cli/tests/conformance_p2/p2_harness.rs 的 `ych_local`，以及 `conformance_p2/bearer.rs` 里的 token 用例

## 可改
- crates/ych-cli/src/main.rs（只改 `Token`/`TokenCmd`/`run_token`/`daemon_config_path`）
- crates/ych-cli/tests/conformance_p2/p2_harness.rs（`ych_local`）、crates/ych-cli/tests/conformance_p2/bearer.rs
- deploy/cloudflare.md §2（去掉"见 P2-19"的提示）

## 不可改
- crates/ych-proto/**、spec/**、docs/adr/**；不新增依赖

## 要做的事
1. 给 `Cmd::Token` 加参数 `--daemon-config <PATH>`，默认值为 `$HOME/.config/ych/daemon.toml`，与现在 `daemon_config_path` 的默认值相同。**不读** `YCH_CONFIG`，也不读全局 `--config`。
2. 找不到 daemon.toml 时，报错信息写明 "pass --daemon-config"。
3. 更新 `ych_local`：它目前给所有本机命令都传 `--config <daemon.toml>`，token 用例要改成 `--daemon-config`。先确认 `ych_local` 还被哪些命令使用；`secret`、`lockdown` 等如果也靠 `--config` 找 daemon.toml，就在 PR 里列出来，不要顺手改。

## 测试
- 新增一个用例：设置环境变量 `YCH_CONFIG=<一个客户端配置>`，执行 `ych token new x --out F --daemon-config <daemon.toml>`，必须成功，并且 tokens 文件多出一行。
- 新增一个用例：设置 `HOME=<临时目录>`，并把 daemon.toml 放在 `<临时目录>/.config/ych/` 下，不传参数直接执行 `ych token list`，必须读到它。
- 原有 token 用例照旧通过。

## 完成标准
- [ ] 上述测试通过；`./check` 通过
- [ ] STATUS.md：本卡标 ✅

## 不在范围内
- 其他本机命令的配置路径（如果发现同样的问题，在 PR 里列出，由集成者决定）

## 集成者决定（PR #46 第 1 轮熔断）
第 2 轮只做以下几项。可改范围扩大到 `crates/ych-cli/src/main.rs` 里的 `Cli`、全部读取 `cli.config` 的地方和 `local_state_dir`，`crates/ych-cli/src/enroll.rs` 里读取 `cli.config` 的那一行，以及 conformance_p2 中 lockdown 和 token 的用例与 harness。

**A. `YCH_CONFIG` 为空字符串时当作没设（所有命令）。** 这是 main 上早就有的问题：`YCH_CONFIG= ych hosts` 也会以退出码 2 失败，不是本卡引入的，但在这里一起修。
- 去掉 `Cli.config` 上的 clap `env = "YCH_CONFIG"`，`--config` 只表示命令行上显式给出的值。
- 新增 `Cli::client_config(&self) -> Option<PathBuf>`：优先用 `--config`；否则用非空的 `YCH_CONFIG`；都没有就返回 `None`，由调用方沿用现在的默认值（`.ych/config.toml`）。原来读 `cli.config` 的地方全部改用它，行为不变。
- `--config` 的帮助文字保留 "default: $YCH_CONFIG or ./.ych/config.toml"，并说明空值会被忽略。

**B. `lockdown`、`panic`、`unlock` 和 `token` 一样改用 `--daemon-config`。**
- 这三个命令各加 `--daemon-config <PATH>`，默认值同 `token`（`$HOME/.config/ych/daemon.toml`），复用 `daemon_config_path`。不读 `YCH_CONFIG`。
- 命令行上显式给了 `--config` 时直接报错："ych lockdown uses --daemon-config; --config is the client config"（按命令替换名字）。这样旧写法不会被悄悄忽略、转而去锁默认路径的另一个守护进程。
- `ych_local` 一律传 `--daemon-config`，去掉按子命令分支的写法。
- spec §17.4 由集成者在合并时同步：`(--config DAEMON_TOML)` 改为 `(--daemon-config, default ~/.config/ych/daemon.toml)`。

**C. 测试。**
- `YCH_CONFIG=""` 时：`ych token list --daemon-config <daemon.toml>` 成功；`ych hosts --config <客户端配置>` 成功；不带参数、`HOME` 下有默认 daemon.toml 时，`ych token list` 也成功。
- `ych lockdown --daemon-config <daemon.toml>` 在设置了 `YCH_CONFIG=<客户端配置>` 的情况下成功加锁；`ych unlock --config <daemon.toml>` 报上面的错误，退出码非 0，并且没有解锁。
- 原有 lockdown、panic 和 token 用例照旧通过。
