# W0-02 P2 契约：文件、传输、journal、bearer、机器状态

- 阶段 / 波次：P2 / 波次 0（可以在第 1 波进行时由集成者做）
- 依赖：W0-01
- 建议执行者：**集成者**
- 预估：6 h

## 目标
定好 P2 全部接口和测试骨架，让第 2 波可以并行。

## 必读
- 设计文档 v0.5 变更表、§2.3、§2.5、§3.7.1、§3.8–3.11、§2.8；ADR-0006、0010

## 可改
- crates/ych-proto/**、crates/ych-text（签名部分）、spec/**、docs/adr/**、crates/ych-cli/tests/conformance_p2.rs、spec/vectors/**

## 要定下来的东西
1. **proto 类型**：
   - `fs.*`（stat/list/read/read_bytes/hash/write/edit/move/remove/mkdir），带 `redactions`、`encoding`、`eol`、`bom` 字段；
   - `put.*`；`hist.*`、`undo`、`op.get`；
   - `host.info` 机器状态结构，**每个列表都带 `omitted` 计数**；
   - `whoami`/`hello` 加 `host_id`。
2. **错误码**：`unknown_placeholder`、`encoding_mismatch`、`host_mismatch`、`locked`（已有）。
3. **请求头**：`Ych-Expected-Host`。bearer 监听配置的结构。
4. **二进制 op 的 HTTP 细节**：query 参数名、响应头名。
5. **ADR**：服务端如何组织 journal 和 CAS 的目录（只定格式，不定实现）。
6. **测试骨架**：
   - `conformance_p2.rs`：每张 P2 卡至少一个 `#[ignore]` 测试；
   - 测试向量 `spec/vectors/encoding/`（UTF-8、UTF-8 BOM、UTF-16LE、GBK、混合非法字节）；
   - 测试向量 `spec/vectors/placeholder/`（编辑还原、跨文件 id 被拒）。

## 完成标准
- [x] `./check` 通过
- [x] 每张 P2 卡点名的测试与向量都存在
- [x] STATUS.md 打开第 2 波（合并 #19 时完成）

## 结果（2026-12-15）
- spec rev 3：§5.8–5.10、§6.6、§7.1、§8、§14.6、§15–§17、§18.3
- proto：`fs`、`xfer`、`hist`、`machine` 模块；错误码 `unknown_placeholder`/`host_mismatch`/`encoding_mismatch`；`OpSpec.binary`；`journal.verify`
- ych-text：`encoding` 补 EOL 签名；新增 `edit`（占位符还原、替换、diff）
- ADR-0012（journal/CAS/键的目录）、0013（P2 依赖）、0014（字节读取遇登记秘密拒绝）
- 测试：conformance_p2.rs（49 个 ignored 槽位 + 4 个契约测试）+ 共享 harness `tests/p2_harness/`；向量 `encoding/` 12、`placeholder/` 12（masked 部分已对现有打码引擎验证）、`lines/` 10
- 例外：P2-02、P2-11 的纯函数测试在 ych-text 的测试里；P2-10 是人工部署，没有自动测试
- 审查（#19，gpt-6.3-astra）之后：§7.1/§17.1 改成六步顺序 + `journal/ops` + `unknown` 结局；键按 op 分域；move 两端状态和 `dir`/`other`；§14.6 精确到字节；§14.5 明列 untrusted 表；§13.2 窗口起点补上下文；§16.1 传输锁
- 第二轮审查后：`begin` 之后的失败由 journal 核对现场决定（删键或 `unknown`）；键绑定按 `seq` 对齐；`recursive` 写进 journal；跨页私钥块的保守规则；host.info 头部按转义字节截断（最坏 974 字节）；untrusted 断言改为逐项相等；job.output 原始读取的审计、`journal::background`、二进制响应绕过打码都已预接，P2 只有 P2-01 改 lib.rs
- 第三轮审查后：§13.2 规则 2 改为只看前文 P 和本次读取 R 的判定（纯函数 `redact::region::inside_key_block`，向量 `region/` 24 个），与分页位置无关；第四轮后加入“前文被截断时丢掉首行”；第五轮后改为“未截断且无标记即块外”，回退判定按打码器认可的行形状（base64、PEM 头字段、空行），并修复截断加密私钥的打码漏洞（P1b）；job.output 原始读取先校验作业再审计；audit.log 保留兼容；补上 `end_err_rechecks_states`、`budget_with_hostile_headers` 骨架
- 脚手架：`routes.rs` 统一路由、各卡模块的空实现、journal 钩子已接到 exec 和请求入口、`fs::{resolve, canonical, lock}`、`hostid`/`lockdown` 检查点、`ych_platform::disk_free`；各卡只填自己的文件
