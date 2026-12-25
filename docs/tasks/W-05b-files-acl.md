# W-05b Windows 文件写入：保留 DACL、`mode` → 501、undo 重建为私有

- 阶段 / 波次：P4 / 4
- 依赖：W-05
- 执行者：`yichuan-implementer`（难度：中等）
- 预估：4 h

## 目标
`fs.write`、`fs.edit`、`put.commit` 和 `undo` 在 Windows 上按 spec §12.3 “Files”处理权限：暂存文件在创建时就带显式受保护 DACL（只服务账号与 SYSTEM，不继承目录 ACL），内容发布之前其他账号打不开；上传的 spool 由 `put.begin` 创建、续传时重开，也用显式 `SECURITY_ATTRIBUTES` 的受保护 DACL，放在状态根下的私有暂存目录（不放在目标目录），`put.commit` 在最终名称就位之后才恢复继承；替换文件保留原文件的 DACL 和属性，新文件取目录给的 ACL（继承只在最终名称就位后恢复），`undo` 重建的文件是私有的；新内容发布前的失败保持目标不变、xfer 可续传，发布后的失败不再续传，DACL 用 `SetSecurityInfo` 写回，写回失败则目标设为私有受保护 DACL 并保留备份报错（不自动换回旧字节）。`mode` 参数明确回答 501，不再悄悄忽略。

## 必读
- spec §12.3（“Files”“Private files and secrets”）、§15.4、§15.9、§16.1、§17.3
- docs/tasks/W-00-windows-profile.md 决定 B
- `crates/ych-platform/src/fsx.rs`（`Attrs` 五种取值、Unix 实现、`#[cfg(not(unix))] mod fallback`、`SpoolCommit`）、`windows/acl.rs`（W-05）
- `crates/ych-server/src/fs/write.rs`（`mode` 校验：fs.write 第 424 行附近、fs.mkdir 第 766 行附近；跨卷移动第 549–555 行）、`xfer.rs`（`put.begin` 的 `mode` 第 99 行附近、`target_attrs` 第 861–894 行）、`cas.rs` 的 `replace`（第 156 行起）

## 可改
- crates/ych-platform/src/windows/fsx.rs（新）、windows/mod.rs（只加 `mod` 行）、fsx.rs（只改 `cfg`：Windows 用 `windows::fsx`，`fallback` 留给其他平台）
- crates/ych-server/src/fs/write.rs、xfer.rs、cas.rs：只改第 1、2、3 条写明的几处
- crates/ych-cli/tests/conformance_win/files.rs；现有测试上 `ignore = "W-05b: …"` 的那一行
- crates/ych-cli/tests/conformance_p2/fs_write.rs、transfer.rs：只做卡末“PR #84 停下裁决”写明的改动
- crates/ych-server/src/fs/edit.rs、cas.rs 的 `undo`：只做卡末第 1 轮裁决 M4 写明的改动
- crates/ych-cli/tests/conformance_win/signal.rs：只做卡末 M6 的 diff
- STATUS.md 本卡一行

## 不可改
- fsx.rs 的 Unix 实现、journal.rs 与 journal/**（P3 期间归集成者）、ych-proto、spec、ADR、`p2_harness.rs`
- 不新增依赖

## 已定的做法
1. **`windows/fsx.rs`**：`publish(target, bytes, attrs)` 和 `SpoolCommit` 对外接口与 Unix 版相同。
   - **私有暂存目录与暂存文件**：在目标所在目录里建私有暂存目录 `.ych-stage-<pid>-<n>`（同一卷；目录与其中的文件都用显式 `SECURITY_ATTRIBUTES` 创建，受保护 DACL 只含服务账号与 SYSTEM，**不继承目标目录 ACL**）。用 `CreateFileW(..., CREATE_NEW, FILE_ATTRIBUTE_NORMAL, &sa)` 建暂存文件 `f`，创建时就带该受保护 DACL；**写完所有字节并 `flush` + `sync_all`（`FlushFileBuffers`）之后**才改名发布。改名之前其他用户（即使目标目录可写、可列目录）也打不开 `f`。
   - **spool 发布前私有**：`put.begin` 创建 spool、续传重开 spool 时同样用显式 `SECURITY_ATTRIBUTES`（受保护 DACL 只含服务账号与 SYSTEM，不继承目录 ACL；`xfer.rs` 的 `create_fresh_spool` 与重开 spool 的路径都走它）；**重开既有 spool 时不信任传入的安全描述符**：打开后在该句柄上读回实际 DACL（`GetSecurityInfo`），用**专用的 spool 校验函数**（如 `validate_spool_acl`，**不用**通用 `is_private`）：要求 DACL 带 `SE_DACL_PROTECTED`，且 ACE 集合与创建 spool 时写入的集合**完全相等**（服务账号 SID + SYSTEM，与创建一致；创建不含 Administrators 则不得接受它）；多一条、少一条、未保护（无保护位或带继承 ACE）均拒绝续传并报错（`expected private spool`，提示按文档修复，不改 ACL）。spool 放在 `<state_dir>` 下的私有暂存目录（如 `.ych-spool-<pid>-<n>`，目录本身也是私有 DACL），**不放在目标目录**；`put.commit` 的私有暂存目录必须与目标**同卷**——目标与状态根不同卷时，在目标所在卷建同级私有暂存目录（如 `<目标目录>\.ych-spool-<pid>-<n>`，同样受保护 DACL）存放 spool，**无法创建则 `put.begin` 失败（不降级）**；`put.commit` 在新内容发布前失败（如注入 `commit_fail`、`1175`、`1176` 或 `1177` 移回成功）不丢已写入的 chunk，目标不变，可用同一 xfer/have 续传成功（已有 chunk 未丢、未重传）；发布之后（含 `1177` 移回失败）xfer 结束、不可续传。`put.chunk` 之后、`put.commit` 之前，其他账号打开 spool 必须得到拒绝访问；续传重开后的 spool 同样。Unix 保持 `0600`。
   - **按 `Attrs` 发布**：
     - `Keep(_)`（目标已存在）：`ReplaceFileW(target, tmp, backup, 0, NULL, NULL)`，`backup` 是**同一暂存目录**里的备份名；**绝不传 `REPLACEFILE_IGNORE_MERGE_ERRORS`**。保留被替换目标的 DACL 与属性；
     - `New`：先 `MoveFileExW(tmp, target, MOVEFILE_WRITE_THROUGH)` 把最终名称就位，**之后**才对目标 `SetNamedSecurityInfoW(…, DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION, 空显式 ACE)` 恢复成继承目录 ACL（绝不用 NULL DACL，绝不在改名前恢复）；
     - `Private` 和 `Recreate { .. }`：保持暂存文件的受保护私有 DACL，`MoveFileExW(tmp, target, MOVEFILE_WRITE_THROUGH)`；
     - `Mode(_)` → `io::ErrorKind::Unsupported`（服务端在这之前已经回 501，到这里就是调用方的错误）。
     `New` 的 `MoveFileExW` 因目标已存在而失败（`ERROR_ALREADY_EXISTS` / `ERROR_FILE_EXISTS`）→ 改走上面 `Keep` 的 `ReplaceFileW`。`Private` 和 `Recreate` 不改走 `Keep`，直接返回错误（见卡末第 1 轮裁决 M2）。
   - **替换失败与处理**：`ReplaceFileW` 的备份名必须在**同一私有暂存目录**里，且绝不传 `REPLACEFILE_IGNORE_MERGE_ERRORS`。调用 `ReplaceFileW` 之前，先在目标句柄上读出原 DACL（`GetSecurityInfo`，记作 `old_dacl`）。新内容发布（`ReplaceFileW` 成功，或 `New` 的 `MoveFileExW` 成功）**之前**失败时，目标保持不变、xfer 保留、可以续传：`commit_fail`（注入在 `ReplaceFileW` 之前）、`1175`（`ERROR_UNABLE_TO_REMOVE_REPLACED`，目标仍在）、`1176`（`ERROR_UNABLE_TO_MOVE_REPLACEMENT`，有备份名时原名不变）只清理临时文件与暂存目录；`1177`（`ERROR_UNABLE_TO_MOVE_REPLACEMENT_2`，旧目标已改名到备份）用 `MoveFileExW(backup, target)` 把备份移回原名，移回成功就清理（目标字节与 DACL 与调用前一致），xfer 保留可续传。新内容发布**之后**，xfer 结束、不能再续传：读回目标 DACL 与 `old_dacl` 比较，相等就删除备份、返回成功；不等就调用 `SetSecurityInfo` 把 `old_dacl` 写回目标，再读回一次，一致就删除备份、返回成功；写回失败或写回后仍不一致时，把目标设成私有受保护 DACL（只含服务账号和 SYSTEM，不继承目录 ACL），**保留备份**（不删）、返回错误，`detail` 与日志里写出备份路径；不把旧字节自动换回去（写进 spec §12.3 的已知限制）。只有 `1177` 移回失败时目标才会缺失：保留备份（不删）、返回错误并在 `detail` 与日志写出备份路径，xfer 结束。正常替换成功后清理 `ReplaceFileW` 的备份与临时文件；对 `New`，`MoveFileExW` 成功前失败同样保持目标不变、xfer 可续传，成功后按继承规则恢复 DACL，xfer 结束；恢复继承失败时目标留在原位、保持暂存时的受保护私有 DACL（只会比预期更严，不会更松），返回错误并在 `detail` 与日志写出目标路径，**不删除目标**，xfer 结束；`New` 等没有旧目标的情形发布前失败时清理暂存文件与暂存目录，不留下目标。**不要**在 `ReplaceFileW` 前/后做笼统的“目标不存在且备份存在就移回”以外的猜补；不做独立保留硬链接，也不把旧字节换回去。
   - **测试故障注入**（只在 `cfg(debug_assertions)` 下，环境变量 `YCH_TEST_FSX_FAIL`；都用真实错误码并只触发一次）：`=commit_fail` 让 `put.commit` 在 `ReplaceFileW` 之前失败一次（针对已有至少一个 chunk 的上传/跨卷上传；可续传）；`=replace_1175` 报 `ERROR_UNABLE_TO_REMOVE_REPLACED`（1175，目标仍在，只清理）；`=replace_1176` 在传出备份名后报 `ERROR_UNABLE_TO_MOVE_REPLACEMENT`（1176，有备份名时原名不变，只清理）；`=replace_1177` 先把目标改名为暂存目录里的备份名，再报 `ERROR_UNABLE_TO_MOVE_REPLACEMENT_2`（1177，旧目标已改名到备份，实现立即 `MoveFileExW(backup, target)` 移回，移回成功就清理）；`=move_back_fail` 在 `replace_1177` 后让 `MoveFileExW(backup, target)` 移回失败（目标缺失、保留备份、xfer 结束）；`=replace_dacl_mismatch` 让 `ReplaceFileW` 放入成功但把目标 DACL 改成与 `old_dacl` 不符（读回不等 → `SetSecurityInfo` 写回 `old_dacl` 并再读回一致 → 删除备份、返回成功）；`=dacl_fix_fail` 让 `replace_dacl_mismatch` 的 `SetSecurityInfo` 写回失败或写回后读回仍不符（把目标设成私有受保护 DACL、保留备份、返回错误并在 `detail` 和日志写出备份路径）；`=inherit_fail` 让 `New` 在 `MoveFileExW` 就位之后的 `SetNamedSecurityInfoW`（恢复继承）失败一次（目标留在原位且私有、返回错误、xfer 结束）；`=spool_dir_fail` 让 `put.begin` 的私有暂存目录创建失败（跨卷时目标所在卷的那个；断言 `put.begin` 失败、不降级且未建 spool/目录）；`YCH_TEST_FSX_HOLD=<ready>,<go>` 在暂存文件写完并 `sync_all` 之后把暂存文件路径写进 `ready` 并轮询等 `go` 出现（最多 10 s）再发布。都只触发一次。
   - `SpoolCommit`（`put.commit`）：同样的发布规则（`put.begin`/续传的 spool 在状态根私有暂存目录，目标跨卷时在目标所在卷的私有暂存目录；commit 把 spool 移进目标目录的私有暂存目录后走同一套发布规则），重开既有 spool 按上面的专用 `validate_spool_acl` 校验（保护位 + ACE 集合完全相等）；新内容发布前的失败（`commit_fail`、`1175`、`1176`、`1177` 移回成功）保留 spool 与已有 chunk，供同一 xfer/have 续传，“发布前失败时把 spool 放回去”的语义与 Unix 版的文档一致；发布后的结果（成功、DACL 写回失败等）结束 xfer，不保留续传，`1177` 移回失败时按上面保留备份并在 `detail` 与日志写出备份路径。
   - 不做目录 fsync（spec §12.3 已知限制）。
2. **`mode` → 501**（spec §12.3）：Windows 上 `fs.write`、`fs.mkdir`、`put.begin` 的参数里有 `mode` → `501 unsupported_feature`，`detail: {feature: "mode"}`。检查放在现有的 `mode` 范围检查同一处（先于任何文件操作），用 `#[cfg(windows)]`。`fs.stat` 已经不给 `mode`（`mode_of` 在非 Unix 返回 `None`），不用改。
3. **调用方的 `Attrs`**：
   - `xfer.rs` 的 Windows `target_attrs`：目标是已有的普通文件 → `Keep(meta)`；不存在 → `New`（取代现在的 `Private`）。
   - `cas.rs` 的 `replace`：把 `#[cfg(unix)]` 的 `Restore` 分支改成 `#[cfg(any(unix, windows))]`。Windows 上已有文件 → `Keep`，缺失 → `Recreate`（在 Windows 上就是私有），与 spec §17.3 “没有属主记录 → 只给属主权限”对应。对应的 `#[cfg(not(unix))]` 改成 `#[cfg(not(any(unix, windows)))]`。
   - fs.write / fs.edit 的现有 `Attrs` 选择在 Windows 上不变（已有文件 `Keep`，新文件 `New`）；有疑问就停下。
4. **跨卷移动**：`fs.move` 的 Windows 判断已在 write.rs 第 553 行附近；确认 `ERROR_NOT_SAME_DEVICE`（17）映射到 `cross_device`，没有就补上（测试见下）。

## 要跑的命令
```sh
# 笔记本（Windows）
cargo test -p ych-platform windows::fsx
cargo test -p ych-cli --test conformance_win files::
cargo test -p ych-cli --test conformance_p2 -- fs_write journal transfer
./check
# Linux：看本 PR 的 CI（fsx 的 Unix 测试、conformance_p2 fs_write/journal/transfer 必须照旧通过）
```

## Windows 怎么验证
**Actions**：`check.yml` 的 `windows` job。跨卷移动要第二个卷，Actions 的 windows-latest 有 `D:`；没有第二个卷时那一个测试跳过并打印（在 PR 里写明跑没跑）。

## 完成标准
- [ ] `windows::fsx` 单元测试：
  - **暂存期间对第二账号不可访问**：建一个临时本地标准用户（`net user ych-test-<pid> <随机密码> /add`，失败就跳过并打印；`Drop` 里 `/delete`），用 `CreateProcessWithLogonW` 以该账号运行 `cmd /c type <path>`。设 `YCH_TEST_FSX_HOLD` 把发布停在暂存文件写完之后：第二账号打开暂存文件得到拒绝访问（退出码非零，输出含拒绝访问）；放行发布后读回最终 DACL 与预期一致（`New` 与目录继承的一致，`Private` 为 `is_private`），再以第二账号打开目标：目录原本允许时成功，`Private` 时被拒。暂存目录在发布或失败后不留；
  - 替换一个带额外显式 ACE（`icacls /grant *S-1-5-32-545:R`）的文件 → 新内容、ACE 仍在、只读等属性仍在；新文件的 DACL 与同目录里 `std::fs::write` 新建的文件一致（都继承）；`Private`、`Recreate` 发布后 `is_private` 为真；
  - **发布前失败（可续传，每个键一条）**：`YCH_TEST_FSX_FAIL=commit_fail`（注入在 `ReplaceFileW` 之前）、`replace_1175`、`replace_1176`、`replace_1177`：先写入至少一个 chunk（目标已有旧文件），`put.commit` 报错，目标字节与 DACL 与调用前一致（ACE 仍在），暂存目录与临时文件不留；`commit_fail`/`1175`/`1176` 无备份保留，`replace_1177` 的备份已移回原名；去掉注入后用**同一个 xfer** 续传成功，断言 `have` 与已写入的 chunk 完全相等（已有 chunk 未重传）、最终字节正确；
  - **发布后失败（不可续传，每个键一条）**：`YCH_TEST_FSX_FAIL=replace_dacl_mismatch`：替换成功但目标 DACL 与 `old_dacl` 不符 → `SetSecurityInfo` 写回 `old_dacl` 并读回一致，删除备份、返回成功；断言目标为新字节、DACL 等于 `old_dacl`、备份不存在、xfer 结束（同一 xfer 不能再续传）；`YCH_TEST_FSX_FAIL=dacl_fix_fail`：写回失败或写回后仍不一致 → 返回错误，目标仍为新字节但 DACL 为私有受保护 DACL（只有服务账号与 SYSTEM）、旧字节未被换回，备份保留且字节/DACL 为旧值，`detail` 与日志写出备份路径，xfer 结束（同一 xfer 不能再续传）；`YCH_TEST_FSX_FAIL=move_back_fail`：`1177` 后移回失败 → 返回错误，目标缺失，备份保留且字节/DACL 为旧值，`detail` 与日志写出备份路径，xfer 结束（同一 xfer 不能再续传）；`YCH_TEST_FSX_FAIL=inherit_fail`（目标原本不存在，走 `New`）：返回错误，目标在原位且为新字节、`is_private` 为真（暂存时的受保护 DACL），没有备份，`detail` 与日志写出目标路径，xfer 结束（同一 xfer 不能再续传）；每个键都断言目标字节、DACL、备份去留及 `detail`/日志路径；
  - **spool 发布前私有、续传与跨卷**：`put.begin` + `put.chunk` 之后、`put.commit` 之前，第二账号打开 spool 得到拒绝访问；续传重开 spool（再次 `put.begin`）之后同样被拒；**预置不合规 spool 均被拒**：分别预置带 Administrators 允许项、未保护（去掉 `SE_DACL_PROTECTED` 或带继承 ACE）、带额外 Users 允许项的 spool 后再次 `put.begin` 续传 → 均拒绝续传并报错（`expected private spool`），ACL 完全未改（各 ACE/保护位保持预置状态）；**已有 chunk 的续传**：先写入至少一个 chunk，使跨卷 `put.commit` 在 `ReplaceFileW` 之前失败（`YCH_TEST_FSX_FAIL=commit_fail`，发布前）→ 返回错误且 spool 与已有 chunk 保留；再用同一 xfer/have 续传成功，断言已有 chunk 未丢（最终文件字节完整）、未重传（不要求再次发送已有 chunk）；`put.commit` 成功后目标按 `New`/`Keep` 继承规则；**跨卷**（目标与状态根不同卷，需要第二个卷；没有时跳过并打印）：`put.begin` 的 spool 建在目标所在卷的私有暂存目录、`put.chunk` 后第二账号打开被拒、`put.commit` 期间与成功后私有性正确；该目录无法创建（`YCH_TEST_FSX_FAIL=spool_dir_fail`）→ `put.begin` 失败、不降级（未建 spool/目录；目录创建失败的“重试”不算续传）；Unix 保持 `0600`；
  - 发布中途失败（目标目录只读之类可构造的失败）后目标不变、临时文件与暂存目录不留
- [ ] `conformance_win/files.rs`（每个测试注明对应 spec 哪一句）：
  - `write_keeps_dacl`：对加了 Users 读权限的文件做 `fs.write` 和 `fs.edit` → ACE 仍在
  - `mode_is_501`：`fs.write`、`fs.mkdir`、`put.begin` 带 `mode` → `501`，`detail.feature == "mode"`，没有创建任何文件
  - `put_commit_new_file_inherits`：上传一个新文件 → DACL 与目录新建的文件一致；上传覆盖已有文件 → 保留原 DACL
  - `undo_recreate_is_private`：`fs.write` 新建、`fs.remove`、`undo` 删除那一步 → 文件回来，`is_private` 为真
  - `move_across_volumes`：有第二个卷时，跨卷 `fs.move` → `400`，`reason: cross_device`
- [ ] 所有 `ignore = "W-05b: …"` 的测试在 Windows 上通过并去掉标记；Linux 照旧（CI）；STATUS.md 只改本卡一行

## 不在范围内
- 短路径显示、目录 fsync 的替代做法、NTFS 备用数据流

## 备注
- `ReplaceFileW` 不保证保留属主；spec 只要求保留 DACL 和属性。

## PR #84 停下裁决（集成者 2026-12-24，head 1096f86；不计审查轮次）
两处冲突都是旧测试写死了 Unix 行为，实现符合 spec §12.3，**实现不改**。不加 `ignore`：整条忽略会让 Windows 失去这两个测试里其余的断言（mkdir / move / remove 的结果和 journal，xfer 确定性、乱序续传、重放、abort）。改成按平台断言，Linux 的断言不放宽。

1. **`fs_write.rs` 的 `move_remove_mkdir`**：只有带 `parents` 的那次 `fs.mkdir`，在 Windows 上不传 `mode`。`mode` → 501 由 `conformance_win::files::mode_is_501` 覆盖。
2. **`transfer.rs`**：新增 `spool_of`，从 `xfer/<xfer>.json` 读 `spool_path` 并按平台断言位置（Unix：目标目录的 `.ych-<xfer>.part`；Windows：状态根下的 `.ych-spool-*` 目录，且目标目录里没有）。
   - `put_begin_deterministic_xfer` 的两处（开始、abort）和 `put_commit_rejects_bad_hash` 改用它。后两处现在在 Windows 上没有失败，但只是因为查的路径从来不存在，断言是空的。
   - `put_resumes_without_partial_target` 的残留检查加上状态根。

照下面的 diff 原样应用（已按 `rustfmt.toml` 排版），这两个文件不做别的改动：

```diff
--- a/crates/ych-cli/tests/conformance_p2/fs_write.rs
+++ b/crates/ych-cli/tests/conformance_p2/fs_write.rs
@@ -561,7 +561,13 @@
     let nested = h.work("mk/a/b");
     let mn = h.call("fs.mkdir", &json!({"path": pstr(&nested)?}))?;
     assert_eq!(err_code(&mn), Some("not_found"), "{mn}");
-    let mp = h.call("fs.mkdir", &json!({"path": pstr(&nested)?, "parents": true, "mode": 0o700}))?;
+    // `mode` is 501 on Windows (spec §12.3), covered by conformance_win `mode_is_501`.
+    let mk_args = if cfg!(windows) {
+        json!({"path": pstr(&nested)?, "parents": true})
+    } else {
+        json!({"path": pstr(&nested)?, "parents": true, "mode": 0o700})
+    };
+    let mp = h.call("fs.mkdir", &mk_args)?;
     assert_eq!(err_code(&mp), None, "{mp}");
     assert_eq!(mp["created"], true);
     assert!(nested.is_dir());
--- a/crates/ych-cli/tests/conformance_p2/transfer.rs
+++ b/crates/ych-cli/tests/conformance_p2/transfer.rs
@@ -1,6 +1,6 @@
 use std::io::{Read, Write};
 use std::net::{TcpListener, TcpStream};
-use std::path::Path;
+use std::path::{Path, PathBuf};
 use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
 use std::sync::{Arc, Mutex};
 use std::thread::JoinHandle;
@@ -39,6 +39,41 @@
     format!("x{}", d[..16].iter().map(|b| format!("{b:02x}")).collect::<String>())
 }
 
+/// The spool named by the transfer metadata, checked to be where the spec puts
+/// it: `.ych-<xfer>.part` in the target directory (§16.1), or on Windows in a
+/// private `.ych-spool-*` directory under the state root (§12.3 "Files"; the
+/// harness keeps target and state root on one volume).
+fn spool_of(h: &Harness, xfer: &str) -> Res<PathBuf> {
+    let meta: serde_json::Value =
+        serde_json::from_slice(&std::fs::read(h.state_dir().join(format!("xfer/{xfer}.json")))?)?;
+    let spool = PathBuf::from(meta["spool_path"].as_str().ok_or("missing spool_path")?);
+    assert!(spool.is_file(), "spool must exist: {spool:?}");
+    let in_target_dir = h.work(&format!(".ych-{xfer}.part"));
+    if cfg!(windows) {
+        assert!(!in_target_dir.exists(), "no spool in the target directory on Windows");
+        let dir = spool.parent().ok_or("spool parent")?;
+        let name = dir.file_name().and_then(|n| n.to_str()).ok_or("spool dir name")?;
+        assert!(name.starts_with(".ych-spool-"), "spool directory name: {name}");
+        let root = dir.parent().ok_or("spool dir parent")?;
+        assert_eq!(std::fs::canonicalize(root)?, std::fs::canonicalize(h.state_dir())?);
+    } else {
+        assert_eq!(std::fs::canonicalize(&spool)?, std::fs::canonicalize(&in_target_dir)?);
+    }
+    Ok(spool)
+}
+
+/// Names of `.ych-*` entries (spools, staging directories) left in `dir`.
+fn ych_leftovers(dir: &Path) -> Res<Vec<String>> {
+    let mut names = Vec::new();
+    for entry in std::fs::read_dir(dir)? {
+        let name = entry?.file_name().to_string_lossy().into_owned();
+        if name.starts_with(".ych-") {
+            names.push(name);
+        }
+    }
+    Ok(names)
+}
+
 fn client_fingerprint(h: &Harness) -> Res<String> {
     let out = std::process::Command::new(YCH).args(["fp"]).arg(h.dir.path().join("client/client.cert.pem")).output()?;
     Ok(String::from_utf8(out.stdout)?.trim().to_owned())
@@ -465,8 +500,7 @@
     assert_eq!(r1["have"], serde_json::json!([]));
     assert_eq!(r1["done"], false);
     assert_eq!(r1["untrusted"], serde_json::json!(BEGIN_UNTRUSTED));
-    let spool = h.work(&format!(".ych-{xfer}.part"));
-    assert!(spool.exists(), "spool must exist in target dir");
+    let spool = spool_of(&h, &xfer)?;
     assert!(h.state_dir().join(format!("xfer/{xfer}.json")).exists());
     assert!(!target.exists(), "target must not exist before commit");
 
@@ -560,10 +594,11 @@
         }),
     )?;
     let axfer = ab["xfer"].as_str().ok_or("missing abort xfer")?.to_owned();
+    let aspool = spool_of(&h, &axfer)?;
     let _ = rt.block_on(client.put_chunk(&axfer, 0, vec![1u8; 100]))?;
     let res = h.call("put.abort", &serde_json::json!({"xfer": axfer}))?;
     assert_eq!(res["aborted"], true);
-    assert!(!h.work(&format!(".ych-{axfer}.part")).exists());
+    assert!(!aspool.exists(), "put.abort must remove the spool");
     assert!(!h.state_dir().join(format!("xfer/{axfer}.json")).exists());
     let res2 = h.call("put.abort", &serde_json::json!({"xfer": axfer}))?;
     assert_eq!(res2["aborted"], false);
@@ -733,12 +768,11 @@
          (remaining_bytes={remaining_bytes}, MAX_INFLIGHT*PUT_CHUNK={}, overhead<=1 MiB)",
         MAX_INFLIGHT * PUT_CHUNK
     );
-    // No leftover .ych-*.part files in target dir.
-    let leftover: Vec<_> = std::fs::read_dir(h.dir.path().join("work"))?
-        .filter_map(Result::ok)
-        .filter(|e| e.file_name().to_string_lossy().starts_with(".ych-"))
-        .collect();
-    assert!(leftover.is_empty(), "leftover spools: {leftover:?}");
+    // No spool or staging directory left in the target directory or the state root.
+    for dir in [h.dir.path().join("work"), h.state_dir()] {
+        let leftover = ych_leftovers(&dir)?;
+        assert!(leftover.is_empty(), "leftover spools in {dir:?}: {leftover:?}");
+    }
     Ok(())
 }
 
@@ -1120,7 +1154,7 @@
         }),
     )?;
     let xfer1 = b1["xfer"].as_str().ok_or("missing xfer1")?.to_owned();
-    let spool1 = h.work(&format!(".ych-{xfer1}.part"));
+    let spool1 = spool_of(&h, &xfer1)?;
     rt.block_on(client.put_chunk(&xfer1, 0, vec![b'Z'; 1024]))?;
     let c1 = h.call("put.commit", &serde_json::json!({"xfer": xfer1}))?;
     assert_eq!(err_code(&c1), Some("conflict"), "{c1}");
```

**确认的实现细节**：在 `ReplaceFileW` 前打开暂存文件的 `READ_CONTROL | WRITE_DAC` 句柄，换名后在同一句柄上读回、用 `SetSecurityInfo` 写回 `old_dacl`，符合 spec §12.3，保留。`replace_dacl_mismatch` 等注入测试照旧。

**顺序**：合入最新 main（#80、#83 已合并）→ 应用 diff → 跑 `cargo test -p ych-cli --test conformance_p2 -- fs_write journal transfer` 和 `./check` → 同一 head 的 Linux、Windows CI 都绿 → 第 1 轮审查。CI 上还有别的既有测试失败，就停下来列出。

## PR #84 第 1 轮裁决（集成者 2026-12-24，审查评论 8038195842，head d023a9f）
审查的三条都成立（M1–M3），低优先级建议也在本轮做（M5）。M4 和 M1 的写回方式是集成者核对源码时补的。第 2 轮只核对 M1–M5 和修复差异带来的回归，之后没有第 3 轮。与上文冲突时以本节和 spec §12.3 为准。

**M1 DACL 按原样比较、按原样写回**（`windows/fsx.rs`）
1. `DaclSnapshot::aces()` 去掉 `sort()`：`equal` 比较保护位和**按原顺序**的 ACE 原始字节。spool 校验走 `private_acl_problem`，不受影响。
2. `set_dacl_handle` 不再用 `SetSecurityInfo`。它会丢掉传入的继承 ACE，按当前目录重新算。文件从别的目录移过来、或目录 ACL 改过而没有传播时，文件上的继承 ACE 与当前目录不同，写回后就永远不等于 `old_dacl`：一次正常的 `fs.write` 会报错，目标被设成私有。改用 `SetKernelObjectSecurity(handle, DACL_SECURITY_INFORMATION, &sd)`，它原样写入：
   - `sd` 是栈上的 `SECURITY_DESCRIPTOR`：`InitializeSecurityDescriptor`（版本 1）→ `SetSecurityDescriptorDacl(present = 1, snap.acl_ptr(), 0)` → `SetSecurityDescriptorControl`；
   - 控制位：`snap.protected` → `SE_DACL_PROTECTED`；原来有 `SE_DACL_AUTO_INHERITED` → `SE_DACL_AUTO_INHERIT_REQ | SE_DACL_AUTO_INHERITED`（只给后者会被系统清掉）。`DaclSnapshot` 为此加字段 `auto_inherited`，从 `GetSecurityDescriptorControl` 的结果取，**不参与** `equal`；
   - 函数都在已启用的 `Win32_Security` 里，不加 feature。
   设成私有 DACL 和 `New` 恢复继承的函数不改。
3. 测试（`windows::fsx`）：
   - `dacl_equal_is_ordered`：两份 SDDL 的 ACE 相同、顺序不同 → 不相等；相同顺序 → 相等；
   - `dacl_write_back_is_exact`：读一个普通文件的快照，把文件设成私有，再 `set_dacl_handle` 写回并读出 → `equal`，`protected` 和 `auto_inherited` 也相同；
   - `replace_keeps_noncanonical_order`：目标的 DACL 设成 `D:P(A;;FA;;;SY)(A;;FA;;;<当前用户>)(D;;FR;;;BG)`（允许在拒绝之前），`publish(Keep)` 后 `equal`；
   - `replace_keeps_stale_inherited_aces`：目录 A 用 `icacls /grant *S-1-5-32-545:(OI)(CI)R` 加可继承 ACE，在 A 里新建文件，`std::fs::rename` 到没有这条 ACE 的目录 B（同一卷），`publish(Keep)` → 成功、DACL 与改写前 `equal`、不留备份。**先在当前实现上跑这一条**，把结果写进 PR 回复；无论结果如何都按第 2 点改。

**M2 `Recreate` 遇到并发创建要拒绝**（`windows/fsx.rs` 的 `publish_staged`）
原卡写的“目标已存在就改走 Keep”对它是错的，已改。`Private` 和 `Recreate` 的 `MoveFileExW` 因目标已存在而失败时，走 `before_failure` 返回原错误，不碰已存在的文件。`undo` 现有的映射会把它报成 `409 conflict`。`New` 不变。
测试 `recreate_race_keeps_the_other_file`（`Recreate` 和 `Private` 各一次）：用 `YCH_TEST_FSX_HOLD` 停在暂存文件写完之后，在目标路径建一个带 Users 读权限的文件，再放行 → 错误的 `kind()` 是 `AlreadyExists`；那个文件的字节和 DACL 不变；暂存目录不留。

**M3 恢复属性失败要报告**（`windows/fsx.rs`）
1. `replace_existing`：把 `open_security_handle(&stage.file(), …)` 移到清除只读属性**之前**。现在它失败时直接返回，只读属性已经被清掉、没有恢复。
2. `handle_replace_error` 里两处对**目标**的 `let _ = set_file_attributes(target, old_attrs)` 改成检查结果。恢复失败时返回带目标路径的错误：文字包含原来的替换错误、目标路径和恢复失败的原因；`error_path` 给出 `("path", 目标)`。其他行为不变：仍是发布前失败，目标字节和 DACL 不变，spool 放回，可以续传。
3. `PathDetail` 加 `reason: &'static str`，`error_path` 一起返回，服务端不再从键名猜：`backup_kept`、`inherit_failed`、`attributes_not_restored`。
4. 新注入键 `attr_restore_fail`（同样只触发一次）：清除只读属性之后，当作 `ReplaceFileW` 报 1175 进入 `handle_replace_error`，并让恢复属性失败一次。
5. 测试：只读目标 + `attr_restore_fail` → 错误的 reason 是 `attributes_not_restored`、路径是目标，字节和 DACL 不变，暂存目录不留；只读目标 + `replace_1177` → 移回后字节、DACL 和只读属性都与原来一致。

**M4 `fs.write`、`fs.edit`、`undo` 也要报出备份路径**（`fs/write.rs`、`fs/edit.rs`、`cas.rs`、`xfer.rs`）
现在只有 `put.commit` 会在 `detail` 和日志里写出路径。另外三个只回 `filesystem error` 或 `journal operation failed`，日志里也没有；而 DACL 修复失败或 1177 移回失败时，旧内容只剩那一份备份。spec §12.3 对所有写文件的操作都这样要求。
1. 在 `fs/write.rs` 加一个共用函数，例如
   ```rust
   /// 错误带路径时：500 internal，detail = {reason, backup|path}，并写一行日志；否则用 `other` 映射。
   pub(crate) fn map_publish_io(op: &str, target: &Path, e: io::Error, other: impl FnOnce(io::Error) -> ErrorBody) -> ErrorBody
   ```
   带路径的分支用 `#[cfg(windows)]`，其他平台直接 `other(e)`，Unix 行为不变。日志在这里写，早于 `txn.end`。
2. 调用处：`fs.write` 和 `fs.edit` 的 `atomic_write(…)`（`other` = `map_io`）；`cas.rs` 的 `undo` 里 `restore(…)` 的错误（`other` = 现有的 `match`）；`put.commit` 的 `Before` 和 `After` 两个分支（`other` = `map_io_err`）。`map_commit_io_err` 和 `After` 分支里的那行 `eprintln!` 由它取代，`detail` 的键和 reason 不变。
3. 测试（`conformance_win/files.rs`）`write_edit_undo_name_the_backup`：注入 `dacl_fix_fail`，`fs.write`、`fs.edit`、`undo`（撤销一次对已有文件的改写）各一次。注入键每个 daemon 只触发一次，所以各起一个 daemon；`undo` 那次先不带注入做改写，再用同一状态目录、带注入重启 daemon。每次断言：`internal`、`detail.reason == "backup_kept"`、`detail.backup` 指向的文件是改写前的字节、日志里有这个路径。`undo` 若因夹具不支持重启而做不了，就在 `cas.rs` 或 `xfer.rs` 的单元测试里直接验证 `map_publish_io`，并在 PR 里写明。

**M5 metadata 写失败时清理新 spool**（`xfer.rs` 的 `put_begin_blocking`）
新建 spool 后 `write_meta_atomic` 失败 → Windows 上先 `remove_spool(&meta.spool_path)` 再返回错误。Windows 的 spool 目录名每次都不同，重试不会覆盖它，留下就没有人清理。Unix 不变。
测试（`conformance_win/files.rs`）`put_begin_meta_failure_leaves_no_spool`：`put.begin` 取得 xfer 编号 → `put.abort` → 在 `<state>/xfer/<xfer>.json` 建一个同名**目录** → 再 `put.begin` 报错，状态根下没有 `.ych-spool-*`；删掉那个目录后再 `put.begin` 成功。

**不改**：`undo` 遇到 `AlreadyExists` 时的文字仍是 `directory not empty`，错误码 409 是对的。

**顺序**：合入最新 main → 修 M1–M5 → 跑卡上的命令和 `./check` → 同一 head 的 Linux、Windows CI 都绿 → 第 2 轮审查。

## PR #84 第 1 轮裁决补充 M6（集成者 2026-12-24，head 25df740，run 51620463016；不计审查轮次）
M1–M5 的修复不用再改。Windows CI 唯一的失败 `signal::tampered_records_refused` 不是本卡引起的：`exec` 不经过本卡改的代码。原因是 `signal.rs` 的时间余量太小：客户端预算 8 s，扣掉固定预留 5 s 后让服务端等 3 s，而请求在 5.5 s 超时，守护进程启动任务和回答只剩 2.5 s。这次的 runner 明显偏慢（`conformance_win` 用了 105 s），就超时了。加大预算没有用，`ych x` 等满预算时这 2.5 s 是固定的。

**M6 `signal.rs` 启动任务不再等满预算**：`start_job` 改用 `exec` 加 `wait_ms: 1000` 和默认预算，请求超时约 27 s，并等到 `pid.json` 出现再返回。`ych x` 在任务运行时返回 75 仍由 `conformance_win::argv::job_survives_daemon_restart` 覆盖。照下面的 diff 原样应用（已按 `rustfmt.toml` 排版），不改别处：

```diff
--- a/crates/ych-cli/tests/conformance_win/signal.rs
+++ b/crates/ych-cli/tests/conformance_win/signal.rs
@@ -22,11 +22,12 @@
 use ych_platform::windows::security::current_user_sid;
 use ych_platform::{EXIT_FILE, ExitInfo, PID_FILE, PidInfo};
 
-use super::harness::{Harness, Opts, R, Res, YCH, err_code};
+use super::harness::{Harness, R, Res, YCH, err_code};
 
-/// Client budget 8 s: `ych x` returns 75 while the job keeps running.
+/// Default client budget: a short one leaves the daemon only 2.5 s beyond the
+/// job wait to answer, which a loaded CI runner can exceed.
 fn start() -> Res<Harness> {
-    Harness::start_with(Opts { budget_s: Some(8), ..Opts::default() })
+    Harness::start()
 }
 
 /// Write the test-only `service.json` (`sid` = current token SID,
@@ -164,13 +165,15 @@
     h.call("job.signal", &json!({ "job": job, "signal": sig }))
 }
 
-/// Start a long-running job through the CLI (`ych x` returns 75 while it
-/// runs) and return its id.
+/// Start a long-running job, wait until the shim has published `pid.json` and
+/// return the job id.
 fn start_job(h: &Harness) -> Res<String> {
-    let out = h.ych(&["--json", "x", "t", "--", "ping", "-n", "60", "127.0.0.1"], None)?;
-    assert_eq!(out.status.code(), Some(75), "ych x must return 75 while the job runs: {}", stderr_of(&out));
-    let v: Value = serde_json::from_slice(&out.stdout)?;
-    Ok(v["job"].as_str().ok_or("job id in exec result")?.to_owned())
+    let v = h.call("exec", &json!({ "argv": ["ping", "-n", "60", "127.0.0.1"], "wait_ms": 1000 }))?;
+    assert_eq!(err_code(&v), None, "{v}");
+    assert_eq!(v["state"], "running", "{v}");
+    let job = v["job"].as_str().ok_or("job id in exec result")?.to_owned();
+    wait_pid(h, &job, Duration::from_secs(10))?;
+    Ok(job)
 }
 
 fn wait_daemon_state(h: &Harness, job: &str, want: &str, within: Duration) -> Res<Value> {
@@ -241,8 +244,7 @@
 #[test]
 fn kill_and_term_end_job() -> R {
     let h = start()?;
-    let out = h.ych(&["x", "t", "--", "ping", "-n", "60", "127.0.0.1"], None)?;
-    assert_eq!(out.status.code(), Some(75), "{}", stderr_of(&out));
+    assert_eq!(start_job(&h)?, "j1");
     let v = signal(&h, "j1", "KILL")?;
     assert_eq!(v["delivered"], true, "{v}");
     let out = h.ych(&["wait", "t", "j1"], None)?;
@@ -256,8 +258,7 @@
     assert!(v["exit"]["code"].is_null(), "{v}");
 
     // TERM: the job becomes killed with exit.signal TERM.
-    let out = h.ych(&["x", "t", "--", "ping", "-n", "60", "127.0.0.1"], None)?;
-    assert_eq!(out.status.code(), Some(75), "{}", stderr_of(&out));
+    assert_eq!(start_job(&h)?, "j2");
     let v = signal(&h, "j2", "TERM")?;
     assert_eq!(v["delivered"], true, "{v}");
     let v = wait_daemon_state(&h, "j2", "killed", Duration::from_secs(5))?;
```

推送后会重新跑 CI，不用单独重跑旧的。同一 head 的 Linux、Windows CI 都绿 → 第 2 轮审查，核对 M1–M6。CI 若再出现别的既有测试失败，停下来列出。
