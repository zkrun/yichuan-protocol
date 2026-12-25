# P2-17 文件写入在私有暂存目录里准备好再发布

- 阶段 / 波次：P2 / 3（低优先级，排在 P2-16 之后）
- 依赖：PR #29（wave-2 收尾）合并后
- 建议执行者：中等以上模型
- 预估：3 h

## 目标
现在所有写文件的路径都在目标目录里建一个具名临时文件，写完先改属主和权限，再 fsync、rename。属主不是守护进程时，旧属主在 rename 之前就能打开并改写这个临时文件。结果是日志和返回值里的 `sha256` 可能与发布出去的字节不符。

后果有限：之后的 undo 会比对当前哈希和记录的 `post`，不符就返回 `409 conflict`，不会恢复出错误的内容，也没有提权。但 spec §4 第 5 条承诺“写入的就是 fsync 过的新内容”，这里应当做到。这个问题在 PR #29 第 4 份审查中提出（中 2），涉及所有写路径，不属于 #29 引入的改动。

## 必读
- AGENTS.md
- spec/spec.md §4 第 5 条、§15.4、§15.5、§16.1（put.commit）、§17.3
- crates/ych-server/src/fs/write.rs `atomic_write`
- crates/ych-server/src/cas.rs `replace`
- crates/ych-server/src/xfer.rs（put.commit 的提交路径）
- crates/ych-platform/src/lib.rs（已依赖 `nix`，features 含 `fs`）

## 可改
- crates/ych-platform/src/fsx.rs（新建）、crates/ych-platform/src/lib.rs（只加 `pub mod fsx;`）、crates/ych-platform/Cargo.toml（只在 `nix` 的 features 里补本卡需要的项）
- crates/ych-server/src/fs/write.rs、crates/ych-server/src/cas.rs、crates/ych-server/src/xfer.rs：只改上述三处写入，改为调用新函数
- 这三个模块的测试

## 不可改
- crates/ych-proto/**、spec/**（spec 措辞由集成者在合并时同步，见“备注”）、docs/adr/**
- 不新增依赖（`nix` 已在 ych-platform）

## 要做的事（做法已定）
新函数（Unix），放在 `ych_platform::fsx`：

```rust
/// 在 `target` 所在目录里准备并发布一个文件（spec §4 第 5 条）。
pub fn publish(target: &Path, bytes: &[u8], attrs: Attrs) -> io::Result<()>;
pub enum Attrs { Keep(Metadata), Mode(u32), Recreate { mode: u32, owner: Option<(u32, u32)> }, Private }
```

1. 用 `O_DIRECTORY | O_NOFOLLOW` 打开目标的父目录，得到 `parent_fd`。
2. 在父目录里用 `mkdirat` 新建 `.ych-stage-<pid>-<序号>`，模式 0700，属主是守护进程。然后用 `O_DIRECTORY | O_NOFOLLOW` 打开它，得到 `stage_fd`。之后只通过这两个 fd 操作，不再按路径查找，所以别人改名或替换这个子目录也没有影响。
3. `openat(stage_fd, "f", O_CREAT | O_EXCL | O_WRONLY, 0600)`，写入，按 `attrs` 执行 `fchown` 和 `fchmod`（先 chown 后 chmod，因为 chown 会清掉 set-ID 位），然后 `fsync`。0700 目录挡住了所有其他用户，所以改属主和权限不再有窗口。
4. `renameat(stage_fd, "f", parent_fd, <目标文件名>)`，`fsync(parent_fd)`。
5. `unlinkat(parent_fd, <暂存目录名>, AT_REMOVEDIR)`。失败就忽略，留下的是一个空的 0700 目录。
6. 第 4 步的 `renameat` 之前任何一步出错：尽力删掉 `stage_fd` 里的 `f` 和暂存目录，返回错误，目标保持不变。`renameat` 成功后 `fsync(parent_fd)` 出错：目标可能已经变了，返回错误，由调用方按 §17.1 重查（`Txn::end`）。（第 1 轮熔断后修订，见文末）

接入：
- `atomic_write`（fs.write、fs.edit）、`cas::replace` 的 `Restore` 分支（undo）、put.commit 的发布步骤都改用 `publish`。三处现有的属性规则（`Keep`、`Mode`、§17.3 的 `Recreate`）原样映射到 `Attrs`，语义不变。
- put.commit 的 spool 仍按 §16.1 放在 `.ych-<xfer>.part`（属主是守护进程，模式 0600，可以续传）。提交时：
  1. 用 `openat(parent_fd, spool 名, O_RDONLY | O_NOFOLLOW)` 打开 spool，经这个 fd 核对哈希；
  2. `renameat(parent_fd, spool 名, stage_fd, "f")` 把它移进暂存目录；
  3. 比较 `fstat(fd)` 与 `fstatat(stage_fd, "f")` 的 `(dev, ino)`，不同就中止，说明 spool 在核对之后被换掉了；
  4. 之后按第 3–5 步处理（改属主和权限、`fsync`、`renameat` 到目标）。

  这样不用复制数据。`publish` 为此提供一个接收已有 spool 的变体，例如 `publish_spool(target, spool_name, attrs)`。
- 非 Unix 平台保持现状（同目录临时文件加 rename）。

## 测试
- 单元测试（Unix）：`publish` 之后目标的内容、模式、属主（非 root 时用自己的 uid/gid）正确；父目录里没有残留的 `.ych-stage-*`；在 rename 前注入故障时目标不变，也没有残留。
- 窗口测试（Unix，以 root 运行时执行，否则跳过并打印原因）：以另一个 uid 的属主写入；在 `fchown` 之后、rename 之前的测试故障点，用 `setuid` 子进程尝试按路径打开暂存文件，断言失败（`EACCES`）。
- 原有 fs.write、fs.edit、undo、put.commit 的测试全部照旧通过。

## 完成标准
- [ ] 上述测试通过；`./check` 通过
- [ ] 三处写入路径都只通过 `fsx::publish` 发布
- [ ] STATUS.md：本卡标 ✅

## 不在范围内
- 父目录路径上的符号链接竞争（这是通用问题，另行处理）
- 清理崩溃后残留的 `.ych-stage-*` 目录（P5 运维）

## 备注
- 合并时由集成者同步 spec：§4 第 5 条、§15.4、§16.1、§17.3 中的“同一目录的临时文件”改为“目标目录内仅守护进程可访问（0700）的暂存目录中的临时文件，属性设置完毕后一次 rename 发布”。

## 集成者决定（PR #42 第 1 轮熔断）
以下各项覆盖上文中与之冲突的写法。第 2 轮只做这些和审查列出的两项测试修正，不要另想办法。

**A. put.commit 的 `fchown` 失败：报错，与 fs.write 一致。**
- 替换已有目标（`Attrs::Keep`）时，三处写入用同一条规则：属主不同就 `fchown`，失败就返回错误，目标不变。旧 put.commit 静默忽略 chown 失败，会把文件属主换成守护进程、权限位照旧，等于悄悄放宽了访问。不再保留这个行为。
- 错误码沿用现有映射（`map_io_err`），不新增 wire 字段。spool 按 D 保留，用户修好权限后可以用同一个 xfer 重新 commit。
- undo 重建已删除的文件（`Attrs::Recreate`）仍按 §17.3：`fchown` 失败时只保留属主权限位。这是另一种情形，规则不变。

**B. 暂存目录的身份和清理（审查实现第 2 条）。**
- `mkdirat` 遇到 `EEXIST` 就换下一个序号，最多试 16 次，然后返回错误。
- `openat(parent_fd, 名字, O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` 之后，用 `fstat(stage_fd)` 校验：是目录、属主是 `geteuid()`、`mode & 0o077 == 0`。任何一项不符就返回错误，不往里写，也不按名字删除它。校验通过后 `fchmod(stage_fd, 0o700)`（umask 可能拿掉了属主的 x 位）。
- 删除暂存目录时，先 `fstatat(parent_fd, 名字, AT_SYMLINK_NOFOLLOW)`，`(dev, ino)` 与 `fstat(stage_fd)` 相同才 `unlinkat(…, AT_REMOVEDIR)`；不同就留着。`f` 始终通过 `stage_fd` 删除。

**C. 所有路径都用 canonical 路径（审查实现第 4 条后半）。**
- 三处调用传给 fsx 的目标路径，就是路径锁用的 `canonical(...)` 结果。fsx 打开它的父目录，仍用 `O_DIRECTORY | O_NOFOLLOW`。canonical 路径里没有符号链接，所以父路径里有稳定的目录链接时，也不会再被拒绝。

**D. put.commit 改为两步接口，替代 `publish_spool` 回调（审查实现第 3、4、5 条）。**
```rust
pub struct SpoolCommit { /* spool 目录 fd、spool fd、spool 名、目标父目录 fd、目标名 */ }
impl SpoolCommit {
    /// 打开并校验 spool。spool 目录 = canonical(meta.spool_path 的父目录)，
    /// 目标 = C 里的 canonical 目标；两者可以在不同目录（同一文件系统）。
    pub fn open(spool: &Path, target: &Path) -> io::Result<SpoolCommit>;
    /// 用来哈希的同一个 fd。
    pub fn file(&self) -> &File;
    /// 移入暂存目录、校验 inode、设置属性、fsync、rename 到目标。
    pub fn publish(self, attrs: Attrs) -> Result<(), SpoolError>;
}
pub enum SpoolError {
    /// 没有走到最后的 rename：目标不变。`spool_kept` 为 true 时，spool 已放回原名，属主是守护进程，权限 0600。
    Before { err: io::Error, spool_kept: bool },
    /// rename 已完成，之后的 fsync(parent) 失败：目标状态未知。
    After(io::Error),
}
```
- **打开 spool**：`openat(spool_dir_fd, 名字, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)`，然后 `fstat(fd)` 必须满足：普通文件、属主是 `geteuid()`、`mode & 0o077 == 0`、`nlink == 1`。不满足就按"spool 不存在"处理（删 xfer 元数据，`not_found`，与现有路径一致），但不删除那个文件。`publish` 里 `(dev, ino)` 的比较保留，作为第二道检查。
- **commit 顺序恢复 §16.1**：`SpoolCommit::open` → 经 `file()` 哈希（不符：409 `sha256`，删 spool 和元数据，与现在一样） → 读目标状态、检查 `if_match`（失败时 spool 不动） → 内容相同就不记 journal，删 spool，标记 committed → `journal.begin` → **这时**才用 `std::fs::metadata(target)` 算 `Attrs` → `publish(attrs)` → `txn.end`。不再在哈希之前取属性。
- **发布前失败要保留 spool**：`publish` 在最后的 rename 之前出错时，先通过 fd 把属主恢复成守护进程（属主变过才需要），`fchmod 0600`，再 `renameat(stage_fd, "f", spool_dir_fd, spool 名)` 放回原处，返回 `Before { spool_kept: true }`。恢复或放回失败时，通过 `stage_fd` 删除 `f`，返回 `Before { spool_kept: false }`。调用方先 `txn.end(Err)`；`spool_kept == false` 时再删 xfer 元数据，下次 commit 得到 `not_found`，客户端重新上传。
- `After`：`txn.end(Err)`，由 §17.1 重查决定结果，与现在 rename 失败的处理一样。
- `EXDEV`（spool 与目标不在同一文件系统）发生在把 spool 移入暂存目录时，spool 原地不动，按 `Before { spool_kept: true }` 处理。

**E. 默认权限与 umask（审查实现第 6 条）。**
- fs.write 创建新文件且没有指定 `mode` 时：`openat(stage_fd, "f", O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0o644)`，**不再 `fchmod`**，由内核应用真实的 umask，与旧行为相同，也不读 `/proc`。为此给 `Attrs` 加一个变体 `New`，含义是按 0644 创建，umask 由内核扣除。（带 `O_CREAT | O_EXCL` 的创建调用不受新文件权限位影响，umask 拿掉属主读写位也能拿到 fd。）
- put.commit 新建目标且没有 `mode` 时：spool 已经存在，只能显式 `fchmod`。权限取 `0o644 & !umask`，umask 从 `/proc/self/status` 读；**读不到就用 0600**，不能回退到 022 那样更宽的权限。

**F. 测试。**
- 审查测试第 1 条照改：`.ych-stage-` 是文件名前缀，要在文件名上比较字符串，不能用 `Path::starts_with`。root 窗口测试加一组正对照：同一个 uid 能打开原目标。
- 新增：B 的重试（预先建好 `.ych-stage-<pid>-<下一个序号>`，断言跳过它照常发布，且不删除它）；B 的校验写成纯函数（例如 `check_stage(&Metadata, euid)`），直接测属主不符和 0755 两种拒绝；D 的打开校验（spool 换成 FIFO 不会卡住，换成 0644 或 `nlink == 2` 会被拒绝）；D 的发布前失败（在移入暂存目录后用测试故障点让 `fchmod` 失败，断言 spool 放回原名、权限 0600、同一 xfer 重新 commit 成功）；E 的 umask（创建出的新文件权限等于 `0o644 & !umask`，测试里用当前 umask 计算期望值）。

**G. 编译与验证。**
- 实现者在 Windows 上编译不到 `cfg(unix)` 的代码。提交前必须跑交叉检查 `cargo check -p ych-platform --all-targets --target x86_64-unknown-linux-gnu`，审查者已证明在 Windows 上能跑通，并把输出贴进 PR。`ych-server` 的交叉检查如果卡在 ring 的 C 交叉编译器上，就如实写明。
- Linux 上的 `./check` 和非 root、root 两种身份的测试，由集成者在合并前跑。
- spec 措辞（§4 第 5 条、§15.4、§16.1、§17.3，以及 A、E 两条）由集成者在合并时同步。

## 集成者决定（PR #42 第 2 轮熔断）
两个问题的根源都在第 1 轮决定写得不完整（D 没写明回滚用哪个 fd，B 没考虑 umask 去掉属主读位的情况），不是实现者的问题。第 3 轮只做以下三项；第 4 轮是 4 轮熔断前的最后一轮。

**H. 回滚只用已持有的 spool fd，不重新打开（覆盖 D 的"发布前失败要保留 spool"）。**
- 移入暂存目录后 inode **一致**：出错时通过 `SpoolCommit` 里一直持有的 spool fd 恢复。属主不是 euid/egid 时 `fchown(fd, euid, egid)`，然后 `fchmod(fd, 0o600)`，再 `renameat(stage_fd, "f", spool_dir_fd, spool 名)`。这些都不需要读权限，所以 `mode: 0200` 这类上传也能放回去。三步里任何一步失败：通过 `stage_fd` 删除 `f`，返回 `spool_kept: false`。
- inode **不一致**（核对之后 spool 被换掉了）：换进来的不是这次上传，不改它的属主和权限，直接 `renameat` 放回原名。放不回就留在暂存目录里，不删，暂存目录也随之留下。一律返回 `spool_kept: false`。
- `spool_kept: false` 时，调用方只删除 xfer 元数据，不按路径删除 spool 名下的任何东西。
- 现有测试 `fsx.rs:700–725` 对换入对象断言 `spool_kept == true`，改为 `false`，并断言换入的文件放回了原名、属主和权限没被改动。

**I. umask 去掉属主读位：列为已知限制，干净地报错（覆盖 B 的打开顺序）。**
- 规则：守护进程的 umask 不能去掉属主的 r 位。umask 只去掉 w 或 x 位时，打开目录仍然成功，随后的 `fchmod(stage_fd, 0o700)` 会补回来，这条路径照旧。
- 新建的暂存目录 `openat` 失败（例如 umask `0400` 时，非 root 得到 `EACCES`）：用 `unlinkat(parent_fd, 名字, AT_REMOVEDIR)` 按名字删除它，然后返回错误，错误信息写明 "daemon umask removes owner read permission"。按名字执行 rmdir 是安全的：它只删空目录，也不跟随符号链接（遇到链接返回 `ENOTDIR`）。即使这个名字已被别人换成他们的空目录，删掉的也只是对方本来就能自己删的东西。这与 B 的规则不冲突：B 禁止的是对**校验失败**的目录按名字操作，那一条照旧。
- 不用 `O_PATH`（只有 Linux 有，而且对它执行 `fchmod` 会返回 `EBADF`），也不改进程的 umask。
- spec 由集成者在合并时补进 §15.4 的已知限制。

**J. 测试。**
- **服务端层、同一 xfer 重试**（ych-server `xfer.rs` 的单元测试，`cfg(unix)`）：
  - 用 `Journal::open(临时目录, [7; 32])`、`PathLocks` 和 `AuthorizedClient` 字面量（参照 `journal.rs` 的测试）直接调用 commit 的阻塞函数。上传带 `mode: 0o200`，在 fsx 应用属性之后、最后 rename 之前注入一次失败。
  - 断言：commit 返回错误；spool 回到原名，属主是自己，权限 0600；xfer 元数据还在；目标不变；journal 里这条记录按 §17.1 重查后释放。
  - 不清除注入，再调用一次 commit：成功，目标内容正确，权限为 0200。
- **跨 crate 的故障点**：这次允许改两个 `Cargo.toml`：
  - ych-platform 加 `[features] test-hooks = []`；
  - ych-server 的 `[dev-dependencies]` 加 `ych-platform = { path = "../ych-platform", features = ["test-hooks"] }`。
  - fsx 现有的 `#[cfg(test)]` 故障点改为 `#[cfg(any(test, feature = "test-hooks"))]`，再提供 `#[doc(hidden)] pub` 的设置函数。故障点默认不生效：`cargo test` 时特性合并可能把它编进守护进程，但不设置就不改变行为。
- **umask 测试**放在 fork 出的子进程里设置 umask，不在并行的测试进程里改全局 umask。可以沿用 root 窗口测试的 fork 写法。
  - umask `0o027`：用 `Attrs::New` 新建文件，权限必须是 `0o640`。
  - umask `0o400`（非 root）：`publish` 返回错误，错误信息含 umask 说明，父目录里没有 `.ych-stage-*` 残留。以 root 运行时，root 不受权限位限制，改为断言发布成功。
  - 子进程用退出码报告结果。
- 交叉检查同 G。Windows 上 `conformance_p1a` 的 7 项失败不在本卡范围（另行确认是否基线问题），集成者在 Linux 上跑完整 `./check`。
