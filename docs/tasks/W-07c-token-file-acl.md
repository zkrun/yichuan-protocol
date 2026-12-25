# W-07c `ych token new --out` 在 Windows 上写出只有本人和 SYSTEM 能读的文件

- 阶段 / 波次：P4 收尾（#89 真机验收评论 8065139546 的后续）
- 依赖：W-07；和 W-07a、W-07b 放在同一个 PR
- 执行者：集成者（claude-opus-5-6，负责人 2026-12-25 指派）；审查者必须是别的模型

## 目标
spec §6.6 要求 `--out` 的文件以 0600 创建。Linux 上是这样；Windows 上 `create_new_private` 只是普通建文件，权限从所在目录继承。放在别人可读的目录里，明文 token 也就别人可读。

做完之后，Windows 上这个文件从创建那一刻起就带受保护的 DACL：只有当前账号和 SYSTEM，不继承目录权限。

## 可改
- crates/ych-cli/src/main.rs：只改 `create_new_private`
- crates/ych-platform/src/windows/fsx.rs：只把 `create_private_file_new` 改成 `pub`
- crates/ych-cli/tests/conformance_win/secrets.rs：新增一个测试
- deploy/windows/install.ps1：两处“下一步”提示补上必填的 `<NAME>` 和 `--out`
- STATUS.md 本卡一行

## 已定的做法
- 复用 `create_private_file_new`（`CREATE_NEW` + 显式 SDDL），不新写 ACL 代码，也不是先建文件再收紧。
- **`tokens` 文件不改**，继续继承目录权限：它只存 SHA-256；服务方式可以用 `-Account` 指定另一个账号运行 ychd，收紧成“当前账号 + SYSTEM”会让守护进程读不到它。

## 完成标准
- [ ] 新测试 `secrets::token_out_file_is_private` 在 Windows 上通过：目录对 Users 可读时，`--out` 文件仍是私有的；同名文件已存在时拒绝，内容不变
- [ ] Linux 行为不变，`./check` 通过

不需要 `needs-hark`。

## 不在范围内
- `ych keygen` 写的私钥（`write_private`）在 Windows 上同样继承目录权限；默认放在用户目录下，另行决定
