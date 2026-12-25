# P2-09 host.info 机器状态（有长度上限）

- 阶段 / 波次：P2 / 2
- 依赖：W0-02、P1b-02
- 建议执行者：任意
- 预估：3 h

## 目标
一次调用返回系统、运行时长、负载、内存、磁盘、监听端口及其进程、失败的 systemd 单元、内核和 journal 的近期错误。

## 必读
- spec §18.3；`ych_proto::machine`

## 规则
- 每个列表默认最多 20 条，并带 `omitted` 计数；日志行截断到 200 字符；整体不超过 view budget（默认 4 KB）。
- 读不到的部分记一条 note，不算失败。
- 日志文本标为 `untrusted`，并过模式打码。

## 可改
- crates/ych-server/src/machine.rs（填 `handle`）
- crates/ych-cli/tests/conformance_p2.rs 的 `mod machine`

## 完成标准
- [ ] conformance_p2 `mod machine` 全部通过：`host_info_bounded`（人为造 500 个监听端口时，输出仍 ≤ 预算）、`host_info_partial_ok`
- [ ] `./check` 通过

## 契约要点（W0-02）
- 预算按紧凑 JSON 的字节数算；`host`、`os.*` 截到 JSON 转义后 64 字节，其他字符串 200 字符；超预算时按 errors → listeners → failed_units → disks → notes 的顺序从末尾删，并计入 `omitted`。
- 外部命令单个 2 s、整体 5 s；磁盘可用空间用 `ych_platform::disk_free`。`untrusted` 用 `INFO_UNTRUSTED`。
- 头部字符串按 JSON 转义后的字节数截到 64（spec §18.3）；填 machine.rs 里已有的 ignored 单测 `budget_with_hostile_headers`：多字节字符、引号和控制字符组成的 host/os 字符串，加上空列表，预算 1024 时结果仍 ≤ 1024。
- 路由、模块入口、journal 钩子、`fs::{resolve, canonical, lock}`、`ych_platform::disk_free` 都由 W0-02 建好，**不要改 lib.rs 的请求入口和 routes.rs**；需要新接口就在 PR 里写明，交给集成者。
