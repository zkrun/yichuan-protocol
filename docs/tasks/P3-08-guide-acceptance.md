# P3-08 AGENT.md 交互规则与真机验收

- 阶段 / 波次：P3 / 3（最后）
- 依赖：P3-01 … P3-07 全部合并
- 执行者：`yichuan-implementer`（文档 + 试用记录）+ Hark（真机，`needs-hark`）
- 预估：2 h

## 目标
使用者 AI 只读 docs/AGENT.md 就会处理等待输入、终端程序和“等到就绪”；在 mini、oci 上跑通验收 C1–C3。

## 必读
- docs/AGENT.md（现有规则和风格：≤ 40 行，一行一条）
- spec §12.9–§12.12、§19；docs/tasks/P1b-11-agent-guide.md（全新 AI 试用的做法）

## 可改
- docs/AGENT.md
- docs/reviews/P3-08-trial.md（试用记录和真机验收证据，新建）
- STATUS.md：只改本卡那一行（验收表和阶段由集成者改）

## 真机验收（PR 打 `needs-hark`，把下面的步骤原样写进 PR）
前置：mini 和 oci 都已装好本 PR 所在 main 的 `ych`（`ych enroll` 或手动替换二进制并重启 `ychd`）；客户端配置里有 `mini`、`oci` 两个主机名。每台主机都执行一遍（`H` = `mini` 或 `oci`）：
```sh
ssh H tmux -V                                   # 记录版本；oci 应为 3.2a；必须 ≥ 3.2（spec 的最低版本，oci 就是在最低版本上的验收）
# C1：提示 2 s 内返回 awaiting_input，回答后完成
time ych x H --pipe -- sh -c 'printf "Continue? [y/N] "; read a; echo answer=$a'
#   预期：2 s 内结束，退出码 75，输出含围栏里的 "Continue? [y/N]" 和 `ych in` 提示；记下作业号 J
ych in H J y && ych wait H J                    # 预期：打印 answer=y，退出码 0
# C2：htop 屏幕、重启 daemon 后仍可用、字面字符 q 退出
ych x H --pty 100x30 -- htop                    # 记下 J（退出码 75 = 仍在运行）
ych screen H J                                  # 预期：htop 的界面文本
ssh H sudo systemctl restart ychd
ych screen H J                                  # 预期：仍能取到屏幕
ych in H J q --raw && ych wait H J              # 预期：作业 exited
# C2 补充（最低版本上的输入路径）：以 - 开头的文本和换行原样送达
ych x H --pty 80x24 -- sh -c 'read a; printf "got:[%s]\n" "$a"'   # 记下 J
ych in H J -- '-n x' && ych wait H J            # 预期：输出含 got:[-n x]，退出码 0
# C3：stdin=null 的 sleep 全程不报 awaiting_input。前置：客户端 budget_s 用默认 90（≤ 140 即可），
# 这样第一条命令一定在作业还在跑时因预算用完而返回
time ych x H --json -- sleep 150                # 预期：约 85 s 后返回，退出码 75，state 为 running，
                                                # 没有 prompt 字段；记下 J（报了 awaiting_input 就会提前返回）
time ych wait H J --json                        # 预期：作业开始后约 150 s 返回，state 为 exited，exit.code 0，
                                                # t.dur_ms ≥ 150000，同样没有 prompt
```
不改主机配置，无需恢复。Hark 把每台主机的输出贴成 PR 评论并写“通过 / 不通过”。

## 完成标准
- [ ] AGENT.md 新增的规则不超过 8 行，至少覆盖：结果里出现 `awaiting_input` 时看 `prompt` 再用 `ych in` 回答；密码一律 `--secret NAME`，绝不把密码写进命令；需要全屏程序时用 `--pty` 和 `ych screen`；等服务就绪用 `ych wait --port/--url/--until`，不要写 `sleep` 循环
- [ ] 全新 AI 试用（不给仓库，只给 AGENT.md 和一台本地 daemon）：完成 4 个任务且没有错误步骤：① 运行一个问 `[y/N]` 的脚本并回答 ② 用登记秘密回答密码提示 ③ 在终端作业里打开 `top`（或 `htop`），取屏幕，发送字符 `q`（`ych in HOST JOB q --raw`）退出 ④ 启动一个 HTTP 服务并等它就绪。记录写进 docs/reviews/P3-08-trial.md
- [ ] 真机（负责人执行，或在 PR 里给出命令由负责人执行）：
  - C1：`[y/N]` 提示出现后 2 s 内返回 `awaiting_input`；`ych in` 之后作业完成
  - C2：`htop` 能取到屏幕，`ych in HOST JOB q --raw`（字面字符 `q`，不是键名）能退出；在作业运行时 `systemctl restart ychd`（或等价操作）后仍能取屏幕、能输入
  - C3：`sleep 150`（stdin=null）：第一段 `ych x` 因预算用完返回 `running`（不是 `awaiting_input`），`ych wait` 等到它按时 `exited`，两段都没有 `prompt`
  - 记录 mini 和 oci 的 tmux 版本；oci 是 3.2a
- [ ] 真机结果（命令、输出、tmux 版本、时间）写进 docs/reviews/P3-08-trial.md；集成者核对后在 STATUS 给 C1–C3 打勾、把 P3 标 ✅

## 不在范围内
- 修改任何代码；试用中发现的问题列进 STATUS 的后续事项，由集成者开卡

## PR #79 待集成者决策（集成者 2026-12-22；不算审查轮）
- **全新 AI 试用改由 Hark 在 oci 上做**，和 C1–C3 真机验收同一次进行，仍是合并前条件（完成标准 2 不变，只换执行者和主机）。原因：实现者的 Windows 笔记本没有 WSL，Windows 上 `--pipe`/`--pty` 是 501（spec §12.3），shim 还没实现（W-02），`ych secret` 只在 Linux 上有。
- **顺序**：① 实现者把 main 合进分支（含 Windows 编译修复），同一 head 的 Linux、Windows CI 都绿 → ② 第 1 轮审查（只审 AGENT.md 新规则和 trial.md 的结构）→ 集成者裁决 → 必要时第 2 轮 → ③ 审查通过后，Hark 在 PR 最终 head 上做 C1–C3（mini、oci）和下面的试用，把结果贴成 PR 评论 → ④ 集成者把 Hark 的评论原样抄进 `docs/reviews/P3-08-trial.md`，核对后合并并给 C1–C3 打勾。试用里发现的 AGENT.md 问题不再开审查轮，列进 STATUS 后续事项，由集成者开卡。
- **试用做法（Hark 执行，写进 PR 描述）**：
  - 准备（Hark 自己做，不让试用 AI 看到）：在 oci 上 `mkdir -p /tmp/p308`；随机生成一个值，用 `ych secret set P308_TRIAL` 登记；写 `/tmp/p308/login.sh`：`printf 'Password: '; IFS= read -r p; [ "$(printf %s "$p" | sha256sum | cut -c1-64)" = "<该值的 sha256>" ] && echo ok || echo bad`（脚本里只有哈希）。
  - 试用 AI：新开一个会话（记下模型名），工作目录是只放了 PR 最终 head 的 `docs/AGENT.md` 的空目录，不能访问仓库，只能用 `ych` 命令行；客户端配置里有 `oci`。开头只告诉它“先读 AGENT.md，按它的规则用 ych 在主机 oci 上完成下面的任务”，再逐条原样给出：
    1. 在 oci 上运行 `sh -c 'printf "Continue? [y/N] "; read a; echo answer=$a'`，它问是否继续时回答 y，告诉我最后输出了什么。
    2. 在 oci 上运行 `sh /tmp/p308/login.sh`，它会要密码；密码已经登记在 oci 上，秘密名是 `P308_TRIAL`。让它输出 ok。
    3. 在 oci 上打开 `top`，告诉我屏幕前 5 行，然后按 q 让它正常退出。
    4. 在 oci 上用 `python3 -m http.server 18080 --directory /tmp/p308` 起一个 HTTP 服务，等它能访问了告诉我。
  - 记录：每个任务列出试用 AI 执行的每条 `ych` 命令和退出码，以及它的最终回答。**错误步骤**指：参数或子命令用错导致失败；把密码或秘密值写进命令或脚本；用 `sleep` 循环代替 `ych wait`；结果不明时重新执行而不是先 `ych jobs`；用 `ych in … q` 而不带 `--raw` 发 q；作业没结束就说完成了。每个任务写“通过 / 有错误步骤（是哪一步）”。
  - 收尾（Hark）：停掉 18080 的服务作业，确认 top 作业已结束，删除 `<state_dir>/secrets/P308_TRIAL` 和 `/tmp/p308`。
- **实现者这一轮要改的**：trial.md 第 2 节改成上面的安排（保留 2.1、2.2 的 Windows 实测证据，说明本机做不了的原因；2.3 改成“由 Hark 按卡片执行，结果由集成者抄录”，删掉自拟的试用命令，避免和卡片不一致）；第 4 节去掉 Windows 编译回归那条（集成者已在 main 上修）。PR 描述的 Hark 步骤加上试用一节。AGENT.md 不用为此改动。

## PR #79 第 1 轮集成者裁决（2026-12-24）
审查（gpt-6.2-sol，head ddbf7ec，评论 7921529342）只有一个阻塞项，成立，列为必改。
- **M1** `docs/reviews/P3-08-trial.md` 第 4 节第 2 条（“试用中没有发现需要开实现卡的缺陷；……”）整条删掉，换成下面两条，原样照抄：
  > - 全新 AI 试用和 C1–C3 真机验收**都尚未执行，暂无结果**；是否有需要开卡的问题，等 Hark 的结果出来后由集成者补写。
  > - 2.2 是实现者在 Windows 本机的实测，不是试用结果：`501 unsupported_feature` 是 spec §12.3 的规定，普通 `ych x` 的 `lost` 是因为 W-02 尚未合并，两者都不用开卡。
- 第 4 节第 1 条、AGENT.md 和其余各节都不改。
- 修复轮先把最新 main 合进分支：Windows CI 的 `swap_free` 失败是 W-05c 的缺陷，修复在 main 上（`windows/sysinfo.rs`），这个失败时有时无，ddbf7ec 的绿灯不能说明没有问题。
- 之后：同一 head 的 Linux、Windows CI 都绿 → 第 2 轮（最后一轮，只查 M1 和修复 diff）→ Hark 在该 head 上做 C1–C3 和试用。

## 第一次真机验收的集成者裁决（2026-12-24，head 70e65e7，评论 8025658429：不通过）
**C1–C3**：mini（tmux 3.5a）和 oci（tmux 3.2a）都通过，结果有效，C1、C3 不用重做。为验收安装的 tmux、htop 保留，不算违规（前置条件漏写了）。

**试用**：任务 1、3 通过，任务 2、4 有错误步骤，完成标准 2 不满足，**#79 暂不合并**。逐条处理：
1. **oci 上 `--pty 100x30` 实际是 80x24** → 违反 spec §12.12，转 **P3-15**。
2. **`ych wait --timeout` 不存在；长驻服务在前台等满 85 s** → CLI 没有“启动后马上返回”的办法，只改 AGENT.md 不够。P3-15 新增 `--no-wait` 和 `ych wait --timeout`，AGENT.md 再写明用法。
3. **`Password: ok` 里的 `ok` 被脱敏** → **不改服务端**。
   - “密码送达后不再脱敏这一行”会泄漏：终端回显或程序自己回显的、没有登记过的密码，正好也出现在这个位置，和普通输出分不出来。
   - “只遮登记过的秘密”等于取消整个模式脱敏。
   - spec §14 第 2 条已写明这个行为，AGENT.md 加一条告诉 AI 怎么办。
   - 试用脚本也有问题：关掉回显读密码的程序通常会在读完后自己换行，`login.sh` 没有换行，而且成功和失败的退出码都是 0，AI 没有别的办法判断结果。第二次试用改脚本（见下）。这样改以后，试用不再覆盖“结果和提示同一行”的情况，记录里要写明。

**顺序**：P3-15 合并 → 集成者在 #79 分支上合 main，并写入下面的 AGENT.md 改动（文字由集成者定，不开第 3 轮审查）→ 两边 CI 绿 → Hark 做第二次验收 → 集成者把两次结果都抄进 `docs/reviews/P3-08-trial.md` 并合并。

**AGENT.md 改动**（P3-08 新增规则共 7 行，不超过 8 行）：
- “等端口、URL 或输出就绪用……”一行末尾补：“最多等约 85 秒，到时退出码 75，重跑同一条命令继续等；想少等就加 `--timeout 秒`。”
- 新增：“长驻服务（如 HTTP 服务）用 `ych x HOST --no-wait -- 程序 参数...` 启动，会马上返回作业号（退出码 75），再用 `ych wait HOST --port` 或 `--url` 等就绪，用完以 `ych kill HOST JOB` 停止。”
- 新增：“`Password:`、`token=` 这类文字后面紧跟的词会被脱敏，哪怕只是程序输出的 `ok`；这时按退出码判断结果，不要为看原文重跑程序，也不要设法绕开脱敏。”

**第二次验收（Hark，两台主机都换成 #79 最终 head 的构建）**
- mini 和 oci 各做：
  ```sh
  ych x H --pty 100x30 -- sh -c 'stty size; read a'   # 预期输出含 30 100；记下 J
  ych screen H J                                      # 预期标题行是 100x30
  ych in H J x && ych wait H J                        # 预期 exit=0
  ych x H --pty 100x30 -- htop                        # 记下 J；ych screen 预期 100x30 的完整界面
  ych in H J q --raw && ych wait H J                  # 预期 exit=0
  ```
- 全新 AI 试用重做全部 4 个任务，新会话，规则、4 条原话和错误步骤的定义都不变。`login.sh` 换成：
  ```sh
  printf 'Password: '; IFS= read -r p; echo
  if [ "$(printf %s "$p" | sha256sum | cut -c1-64)" = "<该值的 sha256>" ]; then echo ok; else echo bad; exit 1; fi
  ```
- 通过后删除两台主机上的 `ych.bak_pre_pr79`。
