# W0-05 Linux CI：每个 PR 在 GitHub Actions 上跑 `./check`，结果写成 PR 评论

- 阶段 / 波次：横向（与 P3 无依赖；越早合并越好，之后的 PR 自动带 Linux 结果）
- 依赖：无
- 执行者：`yichuan-implementer`（难度：低到中等；YAML + bash，不改 Rust 代码）
- 预估：2 h

## 背景
合并条件之一是一份 Linux 上的完整 `./check`（docs/tasks/README.md 规则 3）。实现者和审查者在 Windows 笔记本上，集成者的主机不跑编译，所以由 GitHub Actions 的 Ubuntu 机器来跑。

**什么算可信的 CI 结论（第 1 轮审查后的裁决，下面“裁决”一节）**：合并凭据是 Actions 对 PR 头提交那次 `check.yml` 运行的 **conclusion**，由 Lead 通过 Actions API 读取；PR 评论 `<!-- ych-check -->` 只给人看诊断，不是凭据。运行结论只取决于 `./check` 那一步的退出结果，日志内容不能让它变绿。

## 必读
- AGENTS.md（“Building and testing”）、docs/tasks/README.md（规则 3、7）
- `./check`、`rust-toolchain.toml`（`1.100.1`，组件 rustfmt、clippy）、`.github/pull_request_template.md`

## 可改
- `.github/workflows/check.yml`（新建）
- `.github/scripts/check-summary.sh`（新建）
- `.github/scripts/testdata/**`（新建：解析脚本的测试样例、`cases.tsv`、`long-test.sh`）
- `./check`：**只改 test 那一行**（见决定 2）
- STATUS.md：只改本卡那一行

## 不可改
- `crates/**`、`spec/**`、`docs/**`（STATUS 那一行除外）、`Cargo.toml`、`Cargo.lock`、`rust-toolchain.toml`。唯一例外是完成标准里的红灯演示用的临时文件 `crates/ych-text/tests/ci_canary.rs`，它必须在合并前从分支历史里去掉
- 不能用第三方 action：只用 GitHub 官方的 `actions/checkout`、`actions/cache`（`restore` / `save` 子动作）。不用 `dtolnay/rust-toolchain`、`Swatinem/rust-cache` 之类
- CI 里发现测试失败，**不要**改测试、跳过测试、加重试或 `continue-on-error`：在 PR 里写“待集成者决策”，附失败的测试名和日志片段

## 已定的做法
1. **触发与权限**（`check.yml`）：
   - `on:` `pull_request`（目标分支 `main`）、`push`（分支 `main`）、`workflow_dispatch`。
   - 顶层 `permissions: {}`；**两个 job**，各自声明权限（裁决 1）：`check` 只有 `contents: read`，跑仓库代码；`comment` 只有 `pull-requests: write`，**不 checkout、不跑仓库里的任何代码**。不用任何 secret（评论用 `${{ github.token }}`）。
   - `concurrency: { group: check-${{ github.ref }}, cancel-in-progress: true }`。
   - 两个 job 都 `runs-on: ubuntu-24.04`；`check` 的 `timeout-minutes: 40`，`comment` 的 `timeout-minutes: 5`。
   - 每个 `uses:` 都**钉到完整的 40 位提交 SHA**，后面注释版本号，例如 `uses: actions/checkout@<sha> # v4.2.2`。
   - 环境：`CARGO_TERM_COLOR: never`、`CARGO_INCREMENTAL: 0`、`CARGO_PROFILE_DEV_DEBUG: line-tables-only`、`RUST_BACKTRACE: 1`。
2. **`./check` 的 test 行**改成 `cargo test --workspace --no-fail-fast -- --quiet`（原来是 `cargo test -q --workspace`）。原因：去掉 cargo 的 `-q` 后，日志里每组结果前都有 cargo 的 `Running …` / `Doc-tests …` 行，才能按测试二进制汇总；`--no-fail-fast` 让一个二进制失败后其余照跑，一次看到全部失败；`-- --quiet` 让 libtest 每个测试只打一个字符。`./check` 其余部分不动，失败时仍以非零退出。
3. **步骤顺序**：
   1. `actions/checkout`（`fetch-depth: 1`）；
   2. `sudo apt-get update && sudo apt-get install -y tmux`，然后打印 `tmux -V`（P3-04 起的测试需要 tmux ≥ 3.2，spec rev 4 的最低版本）。测试还缺别的系统包时可以加在这里，PR 里列出来并说明是哪个测试要的；
   3. `rustup toolchain install`（**不带参数**：安装 `rust-toolchain.toml` 钉住的版本和组件；新版 rustup 不再自动安装），再打印 `rustc -V`、`cargo -V`；
   4. **恢复缓存** `actions/cache/restore`：路径 `~/.cargo/registry/index`、`~/.cargo/registry/cache`、`~/.cargo/git/db`、`target`；`key: check-linux-${{ hashFiles('rust-toolchain.toml', 'Cargo.lock') }}-${{ github.run_id }}`，`restore-keys:` 依次为 `check-linux-${{ hashFiles('rust-toolchain.toml', 'Cargo.lock') }}-` 和 `check-linux-`；
   5. **解析脚本自测**：按 `testdata/cases.tsv` 逐行（`名字 结局 期望退出码`）跑 `check-summary.sh <名字>.log <结局>`，输出与 `<名字>.md` 逐字节比较、退出码与期望相同，再跑 `bash testdata/long-test.sh`；任何一项不符就让这一步失败；
   6. **跑检查**（`id: check`）：`set -o pipefail; ./check 2>&1 | tee check.log`（`shell: bash`）。这一步失败即整个 job 失败；
   7. **汇总**（`if: ${{ !cancelled() }}`）：环境变量 `CHECK_OUTCOME: ${{ steps.check.outcome }}`，运行 `.github/scripts/check-summary.sh check.log "$CHECK_OUTCOME" > summary.md`；把 `summary.md` 追加到 `$GITHUB_STEP_SUMMARY`、`cat` 到日志里，并写成 job 输出 `summary`（多行写法，分隔符用随机串，例如 `ych_$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')`，因为日志内容来自 PR 代码）。脚本以非零退出时（裁决 2 的“日志对不上”）先照样写输出，再让这一步失败，于是整个运行失败；
   8. **保存缓存** `actions/cache/save`（`if: ${{ success() && github.event_name == 'push' && github.ref == 'refs/heads/main' }}`），key 与第 4 步相同。PR 只读缓存、不写，避免占满仓库 10 GB 的缓存额度。
   9. **写 PR 评论**——单独的 job `comment`：`needs: check`，`if: ${{ !cancelled() && github.event_name == 'pull_request' }}`。用 `env: { SUMMARY: ${{ needs.check.outputs.summary }}, GH_TOKEN: ${{ github.token }}, ... }` 传入，`printf '%s' "$SUMMARY" > summary.md`（**绝不**把 `${{ }}` 表达式直接写进 `run:` 脚本）；`SUMMARY` 为空（汇总没跑成）时写一份最短正文：`<!-- ych-check -->`、`❌ summary unavailable`、空行、和第 4 条同格式的元数据行（提交 = `github.event.pull_request.head.sha`）。然后用 `gh api` 找本 PR 里 `github-actions[bot]` 发的、正文以 `<!-- ych-check -->` 开头的评论：有就 `PATCH` 更新，没有就 `POST` 新建，正文 `-F body=@summary.md`。每个 PR 始终只有这一条评论。
4. **`check-summary.sh LOG OUTCOME`**（bash + awk，不装别的工具；`OUTCOME` 是 `steps.check.outcome`：`success` / `failure` / `cancelled` / `skipped`；缺参数就打印用法并以 2 退出），输出 Markdown 到 stdout，按顺序：
   - 第一行：`<!-- ych-check -->`；
   - 状态行（裁决 2，**只由 `OUTCOME` 决定，日志只能把绿变红、不能把红变绿**）：
     - `success`，并且日志证实：最后一个非空行恰好是 `OK`、至少有一行 `test result:`、总计 failed 为 0 → `✅ ./check passed`，退出码 0；
     - `success` 但日志不证实 → `❌ ./check exited 0 but the log does not confirm it (<原因>)`，`<原因>` 是 `no final OK`、`no test results` 或 `<n> failed` 之一（多个时取第一个），**退出码 1**；
     - `failure` → `❌ ./check failed at <stage>`，`<stage>` 是日志里最后出现的 `== fmt` / `== clippy` / `== test` 标题，一个都没有就写 `before fmt`；退出码 0；
     - 其他 → `❌ ./check did not finish (<OUTCOME>)`；退出码 0。
     日志中间出现的单独一行 `OK` 没有任何意义；
   - 一行元数据：被测提交（环境变量 `HEAD_SHA`，workflow 里设为 `${{ github.event.pull_request.head.sha || github.sha }}`；没有就写 `unknown`）和本次运行的链接（`$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID`；变量缺失时写 `local`）；
   - 表格 `| test binary | passed | failed | ignored |`：每遇到一行 `test result:` 输出一行（表格和失败列表都是诊断，不影响状态行，除了上面的“日志不证实”）。名字取自它前面最近的一行 `Running <源文件> (target/…/deps/<名字>-<哈希>)`，写成 `<名字> (<源文件>)`，例如 `ych_proto (unittests src/lib.rs)`、`conformance_p3 (tests/conformance_p3/main.rs)`；`Doc-tests <crate>` 写成 `<crate> (doc-tests)`。最后一行 `**total**`，三列分别求和；
   - 失败的测试：每一行 `---- <测试名> stdout ----` 记为一条，写成 `- <所在二进制>: <测试名>`；没有就不输出这一节；
   - 状态不是 ✅ 时附日志最后 150 行，放在 `~~~~text` … `~~~~` 围栏里（用波浪线，避免和日志里的反引号冲突）；
   - **长度**（裁决 3）：整个输出不超过 **60 000 字节**（`LC_ALL=C` 下按字节算；GitHub 评论上限约 65 536 字符）。状态行、元数据行、表头和 `**total**` 行**永远保留**，`total` 按完整日志计算。超出时按这个顺序省略，每一步都只省到刚好放得下为止：
     1. 日志片段从上往下删行；一行都放不下时，整个围栏换成一行 `（日志片段因长度省略，见运行链接）`；
     2. 表格里 failed 为 0 的行，从下往上删；
     3. 失败列表从下往上删，末尾加一行 `- …另有 <k> 个失败测试未列出`；
     4. 表格里 failed 不为 0 的行，从下往上删。
     第 2、4 步删过行时，在 `total` 行正上方加一行 `| …省略 <k> 个测试二进制（total 含它们） | | | |`，`<k>` 是两步删掉的行数之和。
5. **测试样例**（`testdata/`）：`cases.tsv` 每行 `名字<TAB>结局<TAB>期望退出码`，每个名字一对 `<名字>.log` + 期望的 `<名字>.md`，至少这几行：
   - `ok	success	0`：全部通过，含至少一个 `Doc-tests` 和一个带 ignored 的二进制；
   - `fail	failure	0`：clippy 通过、test 阶段有一个二进制里 2 个测试失败；
   - `ok-line-in-failure	failure	0`：`fail.log` 的变体，其中一个测试的输出里有单独一行 `OK`：状态行仍是 `❌ ./check failed at test`，两个失败都列出，附日志片段（第 1 轮审查问题 1 的回归）；
   - `success-unconfirmed	success	1`：日志里有 1 个测试失败、没有最后的 `OK`，但结局是 `success`：状态行是 `❌ ./check exited 0 but the log does not confirm it (no final OK)`；
   - `cancelled	cancelled	0`：日志在 test 阶段中途断掉：状态行是 `❌ ./check did not finish (cancelled)`。
   日志内容可以从真实运行的日志里截取再删减，但要保留 `== fmt` / `== clippy` / `== test` 标题行和 `Running` 行的原样格式。期望的 `*.md` 生成时 `HEAD_SHA`、`GITHUB_*` 都不设（元数据写 `unknown` / `local`），第 5 步自测也要在 unset 这些变量的情况下跑。
   - **`long-test.sh`**（第 1 轮审查问题 2 的回归，不提交大样例）：在临时目录生成一份 1 200 个测试二进制的日志（每个 `Running` + `test result:`；名字要长到表格明细本身超过 60 000 字节，例如 `conformance_generated_binary_0001`，生成后先断言这一点，保证真的测到截断；第 600 个和最后一个各有 1 个失败，带 `---- … stdout ----` 段；日志末尾没有 `OK`，结局用 `failure`），跑 `check-summary.sh`，断言：输出 ≤ 60 000 字节；恰好一行 `**total**`，三列等于生成时的总和；有“省略 … 个测试二进制”那一行；两行 failed 不为 0 的明细都在；两个失败测试都在失败列表里。任一不符以非零退出。

## 要跑的命令
在笔记本上（Git Bash 即可，不需要 Linux）：
```sh
cd .github/scripts/testdata
while IFS=$'\t' read -r name outcome want; do
  env -u HEAD_SHA -u GITHUB_SERVER_URL -u GITHUB_REPOSITORY -u GITHUB_RUN_ID \
    bash ../check-summary.sh "$name.log" "$outcome" > "/tmp/$name.out"; got=$?
  diff "/tmp/$name.out" "$name.md" && [ "$got" = "$want" ] && echo "ok $name" || echo "FAIL $name (exit $got)"
done < cases.tsv
bash long-test.sh && echo "ok long"
```
然后推 `task/W0-05`、开 PR，CI 会自动跑——**这次运行本身就是本卡的 Linux 结果**。

## 完成标准
- [ ] 最终 PR 头上的 CI 运行是绿的，PR 里有且只有一条 `<!-- ych-check -->` 评论，表格列出了每个测试二进制，`total` 与日志一致；PR 描述里贴出运行链接
- [ ] **两个 job**：`check` 的权限只有 `contents: read`，`comment` 的权限只有 `pull-requests: write`、没有 checkout 步骤、`run:` 里没有 `${{ }}`；`comment` 在 `check` 失败时也运行
- [ ] 自测覆盖 `cases.tsv` 的 5 行（输出逐字节一致、退出码一致）和 `long-test.sh`
- [ ] **红灯演示**（第 1 轮修复后重做一次，因为评论改由 `comment` job 发）：推一个临时提交，新建 `crates/ych-text/tests/ci_canary.rs`，里面一个 `#[test] fn must_fail() { panic!("ci canary") }`。CI 变红，**同一条**评论更新为 `❌ ./check failed at test`，失败列表里有 `ci_canary … must_fail`。然后用 force-push 去掉这个提交（它不能留在分支历史里），CI 回到绿色。两次运行的链接都贴进 PR
- [ ] 日志里打印了 `tmux -V`（≥ 3.2）、`rustc -V`（1.100.1）
- [ ] PR 里写明冷缓存和热缓存各一次的耗时（热缓存的目标是 15 分钟以内；超出就写明主要耗在哪一步）。注意 PR 不写缓存，“热缓存”要等 main 跑过一次；合并前做不到就写“待合并后由 main 的运行提供”
- [ ] 检查：顶层 `permissions` 只有 `contents: read`、`pull-requests: write`；所有 `uses:` 都钉到完整 SHA；没有 secret
- [ ] 本卡以外的测试在 CI 上失败或不稳定的：一个都不改，在 PR 里按“测试名 / 失败输出 / 本地 Windows 上是否也失败”列出，写“待集成者决策”
- [ ] STATUS.md：只改本卡那一行

## 前置（负责人）
- 仓库 Settings → Actions → General：允许 Actions 运行（至少允许 GitHub 官方的 action），“Workflow permissions”保持默认即可（workflow 里自己声明了权限）。如果第一次推送后 PR 上没有出现运行，先查这里。

## 第 1 轮审查后的裁决（2026-12-19，集成者；PR #49 第 1 轮 gpt-6.2-sol，熔断）
1. **可信的 CI 结论 = Actions 运行的 conclusion，不是评论**（问题 1、3）。同仓 PR 能改工作流和脚本，日志内容来自 PR 代码，有写权限的人还能改别人的评论，所以评论不能自证。Lead 合并前用 Actions API 核对 PR 头提交的 `check.yml` 运行（docs/tasks/README.md “全自动流程”第 5 步）。
   - 改了 `.github/**` 或 `check` 的 PR，运行结论连同工作流本身一起被改了，也不能自证：Lead 照常派审查和修复轮，但**不合并**，停给集成者（集成者读 diff 和 Lead 附上的运行结论再合并）。本 PR 就属于这一类。
   - 跑 PR 代码的 job 没有写权限；发评论的 job 不跑仓库代码。
2. **状态只由 `./check` 那一步的退出结果决定**（问题 1）：日志只能把绿变红，不能把红变绿。退出 0 但日志不证实（没有最后的 `OK`、没有 `test result:`、或有失败）就让汇总步骤失败，整个运行随之失败，评论也是 ❌。
3. **超长时永远保留 `total`**（问题 2）：按完整日志计算，按“日志片段 → 全通过的明细 → 失败列表 → 有失败的明细”的顺序省略，并写明省略了多少；按字节算 60 000。

**修复轮要改的**（实现者；先合并最新 main，卡就是这一版）：
- `check.yml`：顶层 `permissions: {}`；拆成 `check`、`comment` 两个 job（第 1 条、第 3 条第 6–9 步）；`Run ./check` 加 `id: check`；汇总步骤传 `CHECK_OUTCOME`，输出写成 job 输出 `summary`；评论只在 `comment` job 里发，空摘要时发最短正文。
- `check-summary.sh`：改成 `LOG OUTCOME` 两个参数，状态行按第 4 条重写，删掉“任意一行 `OK` 就算通过”；长度规则按第 4 条“长度”重写，按字节计。
- `testdata/`：新增 `cases.tsv`、`ok-line-in-failure`、`success-unconfirmed`、`cancelled` 三对样例和 `long-test.sh`；`ok.md`、`fail.md` 应当不变（结局分别是 `success`、`failure`），变了就说明新逻辑有偏差。
- 自测步骤和“要跑的命令”按上面改；重做一次红灯演示；PR 描述写明 `check`、`comment` 两个 job 的权限，以及每个演示运行的链接和 conclusion。
- 问题 3 不需要实现者再做别的：合并凭据改由 Lead 从 API 读，规则已写进 docs/tasks/README.md。

## 不在范围内
- Windows 上的 CI（P4 再加）；分支保护规则（负责人自行决定是否把这个检查设为必过）；把 conformance 测试按平台拆分
