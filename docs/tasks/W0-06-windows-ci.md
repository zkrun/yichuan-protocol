# W0-06 Windows CI：同一次 Actions 运行里加 windows job

- 阶段 / 波次：P4 / 波次 0（Windows 线的前置）
- 依赖：W-00
- 执行者：`yichuan-implementer`（难度：中等）
- 预估：3 h

## 目标
`check.yml` 多一个 `windows` job（windows-latest），在 Git Bash 里跑同一个 `./check`（fmt、clippy `-D warnings`、全部测试）。Windows 上现在跑不过的测试全部归类标记，Linux 结果不变；建好 Windows 一致性测试 `conformance_win` 的骨架；Windows 结果另发一条置顶 PR 评论。合并后 集成者核对的那一次运行（`check.yml` 的 `conclusion`）同时覆盖 Linux 和 Windows，合并规则一个字不用改。

## 必读
- AGENTS.md “Building and testing”、docs/tasks/README.md 规则 3 和“全自动流程”第 5 步
- docs/tasks/W0-05-linux-ci.md（尤其“第 1 轮审查后的裁决”：结论看运行，不看评论；评论只是诊断）
- docs/tasks/W-00-windows-profile.md “共同约定”、spec §12.3
- `.github/workflows/check.yml`、`.github/scripts/check-summary.sh`（照原样复用，不改）、`crates/ych-cli/tests/conformance_p2/p2_harness.rs`（只读）

## 可改
- `.github/workflows/check.yml`：新增 `windows` job；`comment` job 改成 `needs: [check, windows]` 并加第二个步骤。`check` job 一行不动。
- `.gitattributes`（新）
- 现有测试上**只加** `#[cfg_attr(windows, ignore = "…")]` 这一行（`crates/**/tests/**` 和 `#[cfg(test)]` 模块）；不改测试体
- 只为让 Windows 上的 clippy `-D warnings` 通过的最小改动：`#[cfg(windows)]` / `#[cfg(not(unix))]` 分支里的未用变量、导入之类（不碰任何在 Linux 上编译的行），每处在 PR 里列出
- `crates/ych-cli/tests/conformance_win/**`（新）
- AGENTS.md “Building and testing” 里讲 Windows 的那一条；STATUS.md 本卡一行

## 不可改
- `check` 脚本、`check-summary.sh` 及其 testdata、`p2_harness.rs`、其他产品代码
- crates/ych-proto/**、spec/**、docs/adr/**
- 不新增依赖

## 已定的做法
1. **`windows` job**（照 `check` job 的写法，权限只有 `contents: read`）：
   - `runs-on: windows-latest`，`timeout-minutes: 60`，`defaults.run.shell: bash`，`env` 与 `check` job 相同，`outputs.summary` 同样来自 summarize 步骤。
   - 步骤：checkout（同一个 SHA 钉住的 action，`fetch-depth: 1`，`persist-credentials: false`）→ **行尾检查**：`git ls-files --eol` 里工作区一列出现 `w/crlf` 或 `w/mixed` 就失败 → `rustup toolchain install`，打印 `rustc -V`、`cargo -V`、`pwsh -v`、`powershell.exe -NoProfile -Command '$PSVersionTable.PSVersion.ToString()'` → cache restore（key `check-windows-${{ hashFiles('rust-toolchain.toml', 'Cargo.lock') }}-${{ github.run_id }}`，restore-keys 同前缀）→ `Run ./check`（`id: check`；`set -o pipefail; ./check 2>&1 | tee check.log`）→ summarize（`if: ${{ !cancelled() }}`，同 Linux：`check-summary.sh check.log "$CHECK_OUTCOME"`，保留它的退出码；然后第 1 行必须恰好是 `<!-- ych-check -->`，否则失败；把它换成两行 `<!-- ych-check-windows -->` 和 `**Windows（windows-latest）**`；写 `$GITHUB_STEP_SUMMARY` 和 output，分隔符同 Linux 用随机串）→ cache save（只在 push 到 main 且成功时）。
   - 不跑 summary 脚本自测（Linux job 已跑）。
2. **`comment` job**：`needs: [check, windows]`，条件不变（`!cancelled() && pull_request`）。原来的步骤一字不改（只认 `<!-- ych-check -->` 开头的评论）。新增第二个步骤：同样的写法，`SUMMARY` 取 `needs.windows.outputs.summary`，标记是 `<!-- ych-check-windows -->`，查找条件 `startswith("<!-- ych-check-windows -->")`，取不到摘要时发“❌ summary unavailable”（第一行同样是 Windows 标记）。两个标记互不是对方的前缀（从第 15 个字符起就不同），所以两条评论各自更新。
3. **`.gitattributes`**：`* text=auto eol=lf`。仓库里现在没有含 CR 的文本文件（集成者 2026-12-19 用 `git grep -lI $'\r'` 查过），所以不会产生重新规范化的改动；PR 里贴一次 `git add --renormalize . && git status --short` 为空的结果。
4. **测试分类**：在笔记本上和本 PR 的 windows job 里跑 `cargo test --workspace --no-fail-fast`，每个失败的测试在 `#[test]`（或 `#[tokio::test]`）正上方加一行 `#[cfg_attr(windows, ignore = "<标签>: <一句原因>")]`。标签按下面的顺序取第一个符合的：
   - `unix-only`：测试体依赖 POSIX——POSIX 语法的 `sh` 脚本，`printf`、`sleep`、`true`、`false`、`cat`、`env`、`bash`、`sh`、`kill`、`stty`、`tmux` 这类程序，`/tmp`、`/proc`、`/dev/*` 路径，mode、uid、gid，POSIX 信号，sudo，systemd、`enroll.sh`。永久保留，Windows 版写在 `conformance_win`。
   - `W-05`：注册的秘密、私有 state 目录；`W-05b`：文件写入、mode/owner、undo、move；`W-05c`：`host.info`、剩余空间；`W-04`：`job.signal`、lockdown/panic 发信号；`W-02`：其余需要在 Windows 上启动作业、但测试体本身不依赖 POSIX 的。
   - 都不符合：`P4: <错误第一行>`，并在 PR 的“需要集成者决定”里逐个列出。偶发失败的同样处理（`P4: flaky on Windows …`），写明跑了几次、失败几次。
   - 一个测试一行，不在模块或文件级别统一跳过。Linux 上这行不起作用：CI 评论里每个测试二进制的 passed / ignored 数必须和 main 上一次运行完全相同（PR 里贴两次的对比）。
5. **`conformance_win` 骨架**：`crates/ych-cli/tests/conformance_win/main.rs` 以 `#![cfg(windows)]` 开头，`#[path = "../conformance_p2/p2_harness.rs"] mod harness;`，然后每张卡一个模块，每个文件开头一行文档注释写明归哪张卡：`smoke.rs`（本卡）、`argv.rs`（W-02）、`shell.rs`（W-03）、`signal.rs`（W-04）、`secrets.rs`（W-05）、`files.rs`（W-05b）、`machine.rs`（W-05c）、`service.rs`（W-06）。除 `smoke.rs` 外都只有注释，不放占位测试。`smoke.rs` 两个测试（Windows 上现在就要通过）：`daemon_answers_whoami`（`Harness::start()`，`whoami` 返回 `host == "t"`、`proto == "ych/1"`）、`hello_reports_windows`（`hello.host.os == "windows"`，`limits.max_wait_ms == 55000`）。Windows 上 daemon 起不来时停下，写“待集成者决策”。
6. **AGENTS.md**：把 “Windows cannot run the Linux-only parts … `conformance_p1a` fails there until P4” 那句改成：CI 的同一次运行里还有 `windows` job；Windows 上跑不了的测试标着 `unix-only` 或负责它的 W 卡；Windows 结果在 `<!-- ych-check-windows -->` 评论里。

## 要跑的命令
```sh
# 笔记本（Windows，Git Bash；共享 target 目录见 AGENTS.md）
./check
cargo test -p ych-cli --test conformance_win
git ls-files --eol | grep -E 'w/(crlf|mixed)' || echo "eol ok"
# Linux：看本 PR 的 CI（check job），不要在 oci 上跑
```

## Windows 怎么验证
**Actions**：本 PR 自己那次运行的 `windows` job 必须成功（`./check` 在 windows-latest 上全绿，含 `conformance_win` 的 2 个测试），`<!-- ych-check-windows -->` 评论出现。PR 改了 `.github/**`，三关都过后由集成者读 diff 合并（README “全自动流程”第 5 步）。

## 完成标准
- [ ] 本 PR 的 `check.yml` 运行：`check`、`windows`、`comment` 三个 job 都成功；两条置顶评论都在，各自对应自己的标记
- [ ] Linux 每个测试二进制的 passed / ignored 数与 main 上一次运行相同（PR 里贴对比）
- [ ] Windows 上所有被跳过的测试都带上面规定的标签之一；`P4:` 的逐个列在 PR 里
- [ ] `conformance_win` 骨架和 2 个 smoke 测试在 Windows 上通过
- [ ] `.gitattributes` 生效，行尾检查步骤通过
- [ ] STATUS.md 只改本卡一行

## 不在范围内
- 任何 Windows 功能（W-01 起）；`check-summary.sh` 的改动；Windows 上的 fmt 规则差异（rustfmt 与平台无关）

## 备注
- windows-latest 镜像自带 Git Bash、pwsh 7 和 Windows PowerShell 5.1，运行账号是管理员；`$HOME/.cargo/bin` 在 Git Bash 里就是 rustup 的目录，`./check` 开头的 `export PATH` 照样有效。
- 冷缓存的第一次运行可能要 30 分钟以上，`timeout-minutes: 60` 就是为这个留的。
