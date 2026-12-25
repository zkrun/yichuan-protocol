# P2-18 enroll.sh：SELinux 主机上给 ych 打 bin_t 标签

- 阶段 / 波次：P2 / 收尾（低优先级）
- 依赖：无
- 建议执行者：任意
- 预估：1.5 h

## 目标
P2-10 在 oci（Oracle Linux，SELinux enforcing）上发现：`~/.config/ych/ych` 的标签是 `config_home_t`，systemd 不能执行它，`ychd.service` 启动失败，报 `203/EXEC Permission denied`。手动修法见 `deploy/cloudflare.md` §1（`semanage fcontext -t bin_t` 加 `restorecon`）。`ych enroll` 应当自动完成这一步，让 SELinux 主机一次装好。

## 必读
- AGENTS.md
- deploy/enroll.sh、deploy/ychd.service、crates/ych-cli/src/enroll.rs（脚本经 `include_str!` 嵌进 CLI，通过 ssh 在远端执行）
- deploy/cloudflare.md §1

## 可改
- deploy/enroll.sh
- crates/ych-cli/src/enroll.rs（只在需要时补测试）
- deploy/cloudflare.md §1（改成"enroll 会自动处理"，保留手动命令作为备用）

## 不可改
- crates/ych-proto/**、spec/**、docs/adr/**；不新增依赖

## 要做的事
1. 在 `mv -T "$tmp/ych" ych` 之后、`systemctl restart` 之前，判断 SELinux 是否启用：`command -v selinuxenabled >/dev/null && selinuxenabled`。没启用就跳过，其他系统的行为完全不变。
2. 启用时：
   - 路径正则里的点要转义（`$HOME` 已被脚本限制为 `[a-zA-Z0-9_./-]`，只需把 `.` 换成 `\.`）。
   - 有 `semanage` 时：执行 `sudo -n semanage fcontext -a -t bin_t "<转义后的 $HOME>/\.config/ych/ych"`；规则已存在时 `-a` 会失败，改用 `-m` 重试。然后执行 `sudo -n restorecon -F "$HOME/.config/ych/ych"`。
   - 没有 `semanage`（缺少 policycoreutils-python-utils）时：执行 `sudo -n chcon -t bin_t "$HOME/.config/ych/ych"`，并在 stderr 打印一行提示：这个标签在整盘 relabel 后会丢失，建议安装 semanage 后重新 enroll。
   - 上述命令失败时，退出码沿用脚本现有的约定（新增一个码，并在 `enroll.rs` 里映射成可读的错误）。不能静默继续，否则用户还是会看到 203/EXEC。
3. 重复执行必须安全：再跑一次 enroll，规则和标签保持不变，也不报错。

## 测试
- 在 SELinux enforcing 的主机上实测，例如 oci，或者集成者的 Linux 机器（同样是 Oracle Linux，enforcing）：
  - 全新 enroll 后，`ls -Z ~/.config/ych/ych` 显示 `bin_t`，`systemctl status ychd` 为 active；
  - 再 enroll 一次，结果相同；
  - 把实测输出贴进 PR。
- 非 SELinux 主机（mini）上再 enroll 一次，行为不变。
- 如果 `enroll.rs` 现有测试会对比脚本内容，相应更新。

## 完成标准
- [ ] 上面的实测结果贴在 PR 里
- [ ] `./check` 通过
- [ ] STATUS.md：本卡标 ✅

## 不在范围内
- 守护进程运行时的 SELinux 策略（例如自定义 domain）；目前以 `unconfined_service_t` 运行即可
- 家目录不在 `/home` 下的特殊布局

## 集成者决定（PR #45 第 1 轮熔断）
第 2 轮只做以下几项。

**A. 指纹通道只放指纹。** `semanage`、`restorecon`、`chcon` 的 stdout 一律 `>/dev/null`，stderr 不变，退出状态照常判断。新版 `semanage fcontext -a` 遇到已有规则时会向 stdout 打印 "already defined, modifying instead" 并返回 0，不能让这行混进指纹。

**B. 按真实路径注册，并核对结果。**
- `bin=$(readlink -f "$HOME/.config/ych/ych")`，规则用 `$bin` 注册。转义要覆盖所有正则特殊字符（`.[]^$*+?(){}|\`），不能只转义点。
- `restorecon -F "$bin"`（或 `chcon`）之后、`systemctl restart` 之前，用 `stat -c %C "$bin" | cut -d: -f3` 核对类型。不是 `bin_t` 就 `exit 5`。管理员的其他规则一律不动。

**C. 降级提示要在 CLI 里看得到：新增成功退出码 6。**
- 走 `chcon` 分支时，脚本照常在 stdout 打印指纹，然后 `exit 6`（不再自己往 stderr 打印提示）。
- `enroll.rs`：`Some(6)` 按成功处理，指纹校验照旧。校验通过后，在本地 stderr 打印一行**固定**文本："warning: ych is labelled bin_t with chcon only; a full relabel removes it. Install policycoreutils-python-utils and run `ych enroll` again."。不透传远端 stderr。
- 本卡"可改"扩大到 `enroll.rs` 里退出码处理和这行提示的代码，并给 6 补一个单元测试（例如把退出码到结果的映射抽成纯函数后测试）。

**D. 文档（审查低 1）。** `deploy/cloudflare.md` §1 的手动步骤要写明：规则已存在时改用 `-m`；用 `restorecon -F`；装好 semanage 之后要重新 enroll，原来 `chcon` 打的标签不会自动变成持久的。

**E. 验收。**
- 实现者：Windows 上跑 `sh -n deploy/enroll.sh` 和 `git diff --check`，并用桩脚本覆盖 A（新版 `-a` 往 stdout 打印提示）、B（类型不符时返回 5）、C（返回 6）三种情况，把输出贴进 PR。
- 真实 SELinux 主机：由 owner 在 oci 上执行，集成者没有 sudo 密码，做不了这一步。依次运行：首次 `ych enroll`、再 enroll 一次、`ls -Z ~/.config/ych/ych`（应为 `bin_t`）、`systemctl status ychd`（应为 active）、`sudo semanage fcontext -l -C | grep ych`（两次 enroll 后只有一条规则）。另外在 mini 上 enroll 一次，确认非 SELinux 主机行为不变。
- Linux 上的 `./check` 由集成者在合并前跑。
