# W-05 私有 state 目录与 Windows 秘密存储

- 阶段 / 波次：P4 / 3
- 依赖：W-02
- 执行者：`yichuan-implementer`（难度：中等偏高（秘密与权限））
- 预估：5 h

## 目标
Windows 上 `<state_dir>` 用私有 DACL 保护，作用相当于 Linux 的 0700。注册的秘密（`<state>\secrets\<name>`）在 Windows 上同样能载入，打码覆盖作业输出、journal、文件读取和占位符（spec §14、§15.6），权限不对的秘密文件同样拒绝。`ych secret set` 在 Windows 控制台上不回显地输入。shim 在作业运行期间持有秘密的共享锁，与 Linux 相同。

## 必读
- spec §12.3（“Private files and secrets”）、§12.7、§14 第 1、3、6 条、§15.6
- docs/tasks/W-00-windows-profile.md 决定 A
- `crates/ych-platform/src/shim/sudo.rs`（Linux 的 `private_dir`、`read_secret`、`registered`，只读）、`secret_store.rs` 和 `windows/secrets.rs`（W-01 的桩）、`windows/security.rs`、`windows/shim.rs`（W-02；Linux shim 里载入秘密的那段在 `shim.rs` 第 108–130 行，照抄逻辑）
- 服务端用到秘密的地方：`lib.rs`（`mod secrets`、`handle_authorized`）、`jobs/store.rs`（`new`、`refresh_secrets`、`refresh_redactor`）、`journal.rs`（`mask`）、`machine.rs`（`current_redactor`）、`fs/read.rs`（`load_secrets`）、`fs/write.rs`（`load_registered_secrets`、`lock_secrets`、`SecretsGuard::lookup`）、`secrets.rs`（`set`、`prompt`、`askpass`）；`ych-cli/src/main.rs` 的 `Cmd::Secret`

## 可改
- crates/ych-platform/src/windows/secrets.rs、windows/acl.rs（新）、windows/console.rs（新）、windows/mod.rs（只加 `mod` 行）、windows/shim.rs（只加载入秘密那一段）、Cargo.toml（只在缺 feature 时加一项）
- 服务端：上面“必读”列出的函数里，**只改** `#[cfg(...)]` 条件（`target_os = "linux"` → `any(target_os = "linux", windows)`，对应的 `not(...)` 同步）和 `ych_platform::shim::sudo::{private_dir, read_secret, registered}` → `ych_platform::secret_store::…` 的路径；`lib.rs` 的 `run` / `run_with_ready` 启动第一步（读配置后、`hostid::init` 之前）加 `#[cfg(windows)] ych_platform::windows::acl::prepare_private_root(&cfg.state_dir)?`（第 3 条：先于 `hostid::init`、`JobStore::new`、日志、`service.json`）；`JobStore::new` 不得在根准备前 `create_dir_all` 任何子目录（Windows 由启动第一步保证；不得先建目录，第 3 条）；`secrets.rs` 按第 5 条拆平台。`lib.rs`、`jobs/store.rs`、`journal.rs` 在 P3 期间归集成者，本卡只能动这里写明的几行
- crates/ych-cli/src/main.rs：只改 `Cmd::Secret` 及其处理分支的 `cfg`（`askpass` 仍只在 Linux）
- crates/ych-cli/tests/conformance_win/secrets.rs；现有测试上 `ignore = "W-05: …"` 的那一行
- STATUS.md 本卡一行

## 不可改
- `jobs/exec.rs`（sudo 环境仍只在 Linux）、`shim/sudo.rs`、`shim.rs`、ych-text、ych-proto、spec、ADR、`p2_harness.rs`
- 不新增依赖

## 已定的做法
1. **私有 DACL**（`acl.rs`）：
   - `PRIVATE_SDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;<当前用户 SID>)"`；
   - `fn create_private_root(root) -> io::Result<()>`（2026-12-24 改，取代 `make_private`，见文末 M1）：把上面的 SDDL 转成安全描述符，放进 `SECURITY_ATTRIBUTES`，用 `CreateDirectoryW` 一步建好**新建**的 `<state_dir>` 根。目录从出现起就带固定受保护 DACL（`SE_DACL_PROTECTED` 只在根上，子项正常创建并继承，不要求子项带保护位）；目录已存在时返回 `AlreadyExists`，什么都不改。
   - `pub fn prepare_private_root(root) -> io::Result<()>`：启动时区分“新建根”与“既有根”，并且是 Windows 上 daemon 启动的**第一步**（`crates/ych-server/src/lib.rs` 的 `run` / `run_with_ready` 读配置后、`hostid::init` 之前；先于 `hostid::init`、创建任何子目录、开日志、写安装身份记录）：`root` 不存在 → 先建好父目录，再用 `create_private_root` 建根；若它返回 `AlreadyExists`（检查之后别人建了根），转为按既有根校验；`root` 已存在 → 只按 `is_private_root` **逐 ACE 校验**有效 DACL，发现除服务账号、SYSTEM、Administrators 之外的任何允许项 → 返回错误（列出多余 ACE 的 SID/账号并提示按文档修复），**不修改任何 ACL**（绝不调用 `SetNamedSecurityInfoW` 覆盖既有根）；通过则不动 ACL。新建根绝不会被当成既有根来校验；启动第一步走这个入口，成功之前不调用 `hostid::init`、不建任何子目录（`JobStore::new` 不得先 `create_dir_all`）；
   - `pub fn is_private(path) -> io::Result<bool>`：`GetNamedSecurityInfoW` 取属主和有效 DACL：DACL 必须存在（NULL DACL → 假）；**逐 ACE** 检查有效 DACL（显式 ACE 与继承的 ACE 都算）：每一条允许类 ACE 的 SID 都必须是 SYSTEM、Administrators 或当前用户（拒绝类 ACE 不限），属主是这三者之一；子项不要求 `SE_DACL_PROTECTED`。`pub fn is_private_root(path) -> io::Result<bool>` 供 `<state_dir>` 根用，另要求 `SE_DACL_PROTECTED`。校验失败时调用方返回明确错误（说明哪个对象、提示按文档修复其权限），**绝不静默清除**多余的 ACE。
2. **秘密存储**（`windows/secrets.rs`，签名与 Linux 相同）：
   - `private_dir(state) -> io::Result<File>`：建好 `state\secrets`（`create_dir_all`），`is_private` 为假 → 错误 `expected private secrets directory`；打开（没有就创建）`state\secrets\.lock` 并返回它。调用方对返回值的 `lock_shared` / `try_lock` 语义不变（Linux 锁目录，Windows 锁这个文件）。
   - `read_secret(path)`：先以 `FILE_FLAG_OPEN_REPARSE_POINT` 打开句柄（重解析点 → 错误，相当于 `O_NOFOLLOW`）；在**这个句柄上**用 `GetFileInformationByHandle` 验证对象类型是普通文件（不是目录/设备），并用 `GetSecurityInfo`（对象句柄）验证属主与有效 DACL 符合第 1 条的 `is_private`，不通过 → `expected private secret file`（错误文字提示按文档修复权限，不修改任何 ACL）；然后**从同一句柄**读取内容。内容规则与 Linux 完全相同（最多读 4097 字节，去掉一个结尾 `\n`，空、超过 4095、含 NUL/CR/LF → `invalid secret`）。
   - `registered(state)`：与 Linux 相同（跳过以 `.` 开头的名字，所以 `.lock` 不算）。
3. **启动顺序（`lib.rs` 启动第一步）**：Windows 上 daemon 启动在 `run` / `run_with_ready` 读配置后**第一步**调用 `ych_platform::windows::acl::prepare_private_root(&cfg.state_dir)?`（state 路径已解析为绝对路径；在 `hostid::init` 之前）——新建根 → 创建并应用固定受保护 DACL；既有根 → 逐 ACE 校验，发现额外允许项拒绝启动并列出，且不改任何 ACL；失败 → daemon 启动失败，与 Linux 设 0700 失败相同。**在它成功之前不调用 `hostid::init`（`host_id` 文件不创建、不改动）、不创建任何子目录（`jobs`、`secrets` 等）、不开日志、不写安装身份记录（`service.json`）**；`JobStore::new` 是后续步骤，不得先 `create_dir_all` 子目录。`sudo::install` 仍只在 Linux。
4. **服务端调用点**：按“可改”里的规则把 Linux 专有的 `cfg` 放宽到 Windows，路径换成 `secret_store`。之后 Windows 与 Linux 走同一套逻辑：每个请求先刷新秘密（失败 → `500 cannot load private secrets`），journal、`host.info`、`fs.read`、`fs.read_bytes`、占位符都用同一份秘密。
5. **`secrets.rs`**：`askpass` 只在 Linux（`#[cfg(target_os = "linux")]`）。`set` 两个平台共用：名字规则不变；`prompt()` Linux 照旧用 `stty`，Windows 用 `windows::console::read_hidden_line("Secret: ")`（`GetStdHandle(STD_INPUT_HANDLE)` + `GetConsoleMode` / `SetConsoleMode`，逐字符读，用 `Drop` 恢复，做法见文末 M2；stdin 或 stderr 不是控制台 → `secret set requires a local terminal`）；输入规则不变（拒绝 NUL、CR、Ctrl-C）。临时文件在 `secrets` 目录里 `create_new`（继承私有 DACL），写入并 `sync_all`，`std::fs::rename` 覆盖目标；Linux 的 `mode(0o600)` 和目录 fsync 只在 Linux。
6. **shim**（`windows/shim.rs`）：启动子进程之前照 Linux 的做法载入秘密：`secret_store::private_dir(state)?.try_lock_shared()`，`registered(state)`，锁一直持有到 shim 结束；失败 → `exit.json` `code: 126`、`error: "cannot load private secrets"`（与 Linux 相同）。

## 要跑的命令
```sh
# 笔记本（Windows）
cargo test -p ych-platform windows::
cargo test -p ych-cli --test conformance_win secrets::
./check
# Linux：看本 PR 的 CI（conformance_p1b 的秘密 / sudo 测试、conformance_p2 的打码测试必须照旧通过）
```

## Windows 怎么验证
**Actions**：`check.yml` 的 `windows` job。`ych secret set` 要真控制台，Actions 上测不了，放进 W-06 的笔记本真机步骤（本卡只要求 `read_hidden_line` 在非控制台时报上面的错误）。

## 完成标准
- [ ] 单元测试（`cfg(all(test, windows))`）：
  - 干净安装/新建根：`prepare_private_root(dir)` 后 `is_private_root(dir)` 为真（根带 `SE_DACL_PROTECTED`）；在目录里正常新建的文件与 `secrets` 子目录 `is_private` 为真（**不带保护位**，靠继承）；
  - **既有根带额外允许项被拒**：预先建好 state 根（或对已有根）用 `icacls <root> /grant *S-1-5-32-545:R` 加显式允许项 → `prepare_private_root(root)` / daemon 启动返回错误并列出该多余 ACE/SID，**该 ACE 仍在**（ACL 完全未改），`is_private_root` 为假；手动移除后启动成功；
  - **启动顺序**：`prepare_private_root` 对不存在的根按新建处理（创建 + 固定受保护 DACL，绝不被当作既有根）；对既有根校验失败时，调用方（daemon 启动）在 `prepare_private_root` 返回错误之前没有调用 `hostid::init`、没有创建/改动 `host_id` 文件、没有创建任何子目录或日志（`jobs`、`secrets`、日志文件都不存在；已有 `host_id` 内容不变）；成功后才依次允许 `hostid::init` 创建 `host_id`、`JobStore::new` 建子目录、开日志、写 `service.json`；
  - 既有树里存在额外显式 ACE：`icacls <file> /grant *S-1-5-32-545:R` 后 `is_private` 为假；`read_secret` 拒绝该文件并报错（错误提示按文档修复），且 ACE 仍在（没有被静默清除）；私有文件被接受；继承的 `secrets\<name>`（不额外设 ACL）通过；
  - 重解析点（`mklink` 建的符号链接，没有权限就跳过并打印）被拒绝；内容规则与 Linux 的同名测试一致
- [ ] `conformance_win/secrets.rs`（每个测试注明对应 spec 哪一句）：
  - `state_dir_is_private`：daemon 启动后 `is_private_root(state_dir)` 为真（新建的根带保护位；既有根通过校验不作修改），作业目录里的 `spec.json` 和 `secrets` 下的秘密文件 `is_private` 为真（继承，不要求保护位）；既有根预先加 Users 允许项时 daemon 启动失败并列出该 ACE，ACE 仍在（见上单元测试）
  - `startup_prepares_private_root_first`：给 daemon 一个**尚不存在**的 state 路径启动 → 目录是新建根（`is_private_root` 为真且带 `SE_DACL_PROTECTED`），`host_id`、`jobs/`、`secrets/` 等子目录与日志都继承私有 DACL（子项不带保护位），即断言真实启动顺序先准备新根、再 `hostid::init` / 创建子目录与日志；另给一个已存在且带 Users 允许项的根 → daemon 在启动阶段失败，`host_id` 未被创建/未被改动（预先有则哈希不变）、`jobs/`、`secrets/`、日志一个都没创建，ACE 仍在（现有根不被当成新根覆盖）
  - `registered_secret_masked`：测试直接往 `<state>\secrets\tok` 写 `s3cr3t-value-123456`（目录私有，文件继承）→ `cmd /c echo s3cr3t-value-123456` 的 `out.view` 含 `[REDACTED:` 而不含原值；`fs.read` 一个含该值的文件同样被打码；`fs.read_bytes` 读那段 → `403 registered_secret`
  - `placeholder_resolves_secret`：`fs.write` 的文本带 `tok` 的占位符（spec §15.6 的写法）→ 磁盘上是原值，响应里没有原值
  - `public_secret_file_refused`：给秘密文件加 Users 读权限（既有树里的额外显式 ACE）→ 下一个请求 `500`，`msg` 为 `cannot load private secrets`；ACE 仍在（daemon 没有静默清除；手动修复权限后正常）
  - `shim_holds_shared_lock`：作业运行期间，对 `secrets\.lock` 的 `try_lock`（独占）失败；作业结束后成功
- [ ] Linux 上秘密、sudo、打码相关测试照旧通过（CI）
- [ ] 所有 `ignore = "W-05: …"` 的测试在 Windows 上通过并去掉标记；STATUS.md 只改本卡一行

## 不在范围内
- 文件写入的 DACL 规则（W-05b）、sudo（Windows 不提供）、`ych secret set` 的真机验收（W-06）

## 备注
- Administrators 算“私有”的一方：Linux 上 root 同样能读 0600 文件；笔记本是负责人自己的机器。
- 只要 `<state_dir>` 是私有的（新建根由启动应用固定受保护 DACL；既有根通过逐 ACE 校验、发现多余允许项就拒绝启动且不改 ACL），里面新建的文件（`write_json_atomic`、`session.rs` 的 `write_private`、`secrets` 目录里的临时文件）自动继承，不用逐个设置；受保护位只在根上。既有文件（或根）多出显式允许项时拒绝并报错让用户修，不静默清除。

## PR #82 第 1 轮裁决（集成者 2026-12-24）
M1、M2 都必改。第 2 轮只核对这两条和修复差异带来的回归，之后没有第 3 轮。

**M1 新建根的竞态**（`windows/acl.rs`）
1. 删掉 `make_private` 和 `SetNamedSecurityInfoW` 的用法，改为第 1 条里的 `create_private_root`。不再有“先建目录、后设 ACL”的中间状态。
2. `prepare_private_root` 的顺序：
   - `metadata(root)` 成功 → 按既有根校验（现有逻辑，抽成 `validate_existing_root`）；
   - `NotFound` → 父目录非空时 `create_dir_all(parent)`，然后 `create_private_root(root)`；
   - 创建成功 → 再用 `inspect_path(root)` 核对一次 `is_private(true)`，不符就返回错误（例如不支持 ACL 的文件系统会忽略安全描述符）；
   - `AlreadyExists` → 调一次 `validate_existing_root(root)`，按它的结果返回，不重试，不改 ACL；
   - 其他错误原样返回。
3. 测试：
   - `create_private_root_refuses_existing`：先建普通目录并加 Users 允许项 → `create_private_root` 返回 `AlreadyExists`，`icacls` 文本前后一致；
   - `concurrent_prepare_yields_private_root`：8 个线程用 `Barrier` 同时对同一个不存在的根调 `prepare_private_root` → 全部成功，`is_private_root` 为真；
   - 现有 `new_root_gets_protected_private_dacl` 等测试原样通过。

**M2 隐藏输入**（`windows/console.rs`）
只关 `ENABLE_PROCESSED_INPUT` 不够：保留行输入时，退格不再由控制台处理，会变成秘密里的一个字符。改成自己逐字符读：
1. `fn hidden_mode(original: u32) -> u32`：清掉 `ENABLE_ECHO_INPUT`、`ENABLE_LINE_INPUT`、`ENABLE_PROCESSED_INPUT`、`ENABLE_VIRTUAL_TERMINAL_INPUT`，其他位不变。
2. 顺序：设模式 → 立即建 `EchoGuard` → 打印提示 → 读 → 恢复 → 换行。`EchoGuard` 建好之后的每条返回路径都经过它的 `Drop`。
3. 不再用 `io::stdin()`；直接在输入句柄上 `ReadConsoleW`，每次读 1 个 UTF-16 单元，交给不依赖控制台的状态机：
   - `\r` 或 `\n` → 结束；
   - `\x03` → 立即取消，不用等回车；
   - `\x08`、`\x7f` → 删掉最后一个字符（代理对整对删），空时忽略；
   - 其他 → 追加；超过 4095 个单元后不再保存，只记下“过长”，继续读到行尾，免得剩下的内容落进 shell；
   - 读到 0 个单元 → 取消；`ReadConsoleW` 失败 → 返回该错误。
4. 结束后转成 UTF-8（无效的代理项 → 拒绝）。空、超过 4095 字节、含 NUL、过长、取消，都返回 `invalid or cancelled input`。
5. 测试：
   - 状态机单元测试：普通输入、退格（含代理对和空缓冲）、Ctrl-C、NUL、空行、4095 与 4096 字节、无效代理项；`hidden_mode` 只清那四位；
   - `hidden_line_on_real_console`：测试用 `current_exe()` 加 `CREATE_NO_WINDOW` 起自己的一个辅助测试（stdio 为 null，用环境变量启用，没有该变量就直接返回，不标 ignore）。辅助进程打开 `CONIN$` / `CONOUT$`，用 `SetStdHandle` 设为标准输入和标准错误，用 `WriteConsoleInputW` 写按键，再调 `read_hidden_line`，把结果和前后的控制台模式写进文件。两种情况：`a b 退格 c 回车` → `ac`；`a b Ctrl-C`（**后面没有回车**）→ `invalid or cancelled input`。两次之后控制台模式都与调用前相同。父测试最多等 20 s，超时就杀掉辅助进程并判失败。
   - 如果这个测试在 Actions 上因为没有控制台而跑不起来，停下来写明错误，不要改成跳过。
6. **不修**：Ctrl-Break、关闭窗口、进程被强杀时不恢复回显。这些情况进程直接终止，Linux 版被强杀时也一样。

可改范围不变（`Cargo.toml` 仍只在缺 feature 时加一项）。Ctrl-C 的真机核对加进了 W-06 第 6 步。
