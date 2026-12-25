# P2-20 ych enroll 保留已有的 daemon.toml 和单元文件

- 阶段 / 波次：P2 / 收尾（低优先级）
- 依赖：P2-18
- 建议执行者：集成者（owner 让集成者直接修）
- 预估：1 h

## 目标
`ych enroll` 原来要求主机上已有的 `daemon.toml` 和 `ychd.service` 与它生成的内容逐字节相同，否则以退出码 3 中止。oci 和 mini 用的是 P2-10 手写的 bearer 配置，每次重新 enroll（例如升级二进制、补 SELinux 标签）都得先把配置挪开再恢复（P2-18 验收就是这么做的）。

## 做法（第 3 轮修订，PR #47 第 2 轮审查）
`enroll.sh` 分两个阶段。

**检查阶段**：除了临时目录，不写任何东西。
- 已有单元时：先 `daemon-reload`，再读 systemd 实际加载的值（drop-in 覆盖也算在内）：`systemctl show` 的 `KillMode` 必须是 `process`、`User` 必须是当前用户；`ExecStart` 通过 `busctl get-property … ExecStart` 读取，D-Bus 输出里每个 argv 元素单独加引号，要求恰好一条命令，可执行文件为 `<家目录>/.config/ych/ych`，argv 恰好是 `ych`、`daemon`、`<家目录>/.config/ych/daemon.toml` 这三个元素。`systemctl show` 会用空格拼接 argv，区分不了两个参数和一个含空格的参数，所以 ExecStart 不用它读。不符就退出码 3。单元始终不改写。
- 已有 `daemon.toml` 时，拍快照，由隐藏子命令 `ych enroll-config SNAPSHOT ADDR OUT` 判断：
  - 自定义的 `cert`、`key`、`authorized_clients` 路径：退出码 9。
  - 7022 端口上有可能重叠的监听（按规范化后的地址比较：IPv4 映射的 IPv6 地址就是对应的 IPv4 地址；任一方是通配地址也算重叠，包括跨族）：只有原始地址相同、或同族通配地址上开了 TLS 的 key 监听才原样保留，否则退出码 7。
  - 没有重叠：追加一个 `[[listen]]` 块。追加后原有各项必须不变、正好多一个 TLS key 监听，否则（内联数组、无效文件）退出码 8。
- 主机密钥缺失时只生成到临时目录。在这里完成指纹和 pin 的核对（退出码 4），authorized_clients 也在临时目录里准备好。

**提交阶段**：
1. 现文件必须仍等于快照（"保留"和"替换"都核对；原来没有 `daemon.toml` 时，现在也必须没有），否则退出码 10。
2. 全新安装时，第一个写入是单元文件：写入后 `daemon-reload` 并核对实际生效值。不符就删掉这个刚写的单元，再 `daemon-reload`，退出码 3。
3. 然后依次写密钥、配置（有改动时备份快照为 `daemon.toml.before-enroll`）、authorized_clients、二进制，打 SELinux 标签，最后 reload、enable、restart。

**保证与限制**：退出码 3、4、7–10 都发生在部署文件写入之前（全新单元的那次写入会被撤销），部署文件逐字节不变，systemd 只做 reload。不拿 `.enroll.lock` 的写入方（例如手动编辑）仍可能在提交阶段的各步之间改文件，enroll 不承诺排除这种竞态。提交阶段后段（SELinux、systemctl）出错时不回滚，与原来相同。CLI 对每个退出码打印固定说明。

## 验证
- 单元测试（`enroll::tests`）：追加后原有各项和新增的 TLS key 监听都正确（含 IPv6）、重复执行保留、同族通配地址覆盖、不同具体地址互不影响、bearer 冲突（有无 TLS）、双栈冲突、内联数组、无效文件、三种自定义路径、退出码映射。
- `crates/ych-cli/tests/enroll_script.rs`（Linux）：真实的 `enroll.sh`、真实的 ych，`sudo`/`systemctl` 用桩。覆盖：全新安装；已有 bearer 配置（含重复执行，并核对身份保留、二进制更新）；端口、双栈和 IPv4 映射地址冲突；自定义路径、内联数组、无效文件；drop-in 覆盖 `KillMode`/`User`、`ExecStart` 的可执行文件不同、两条或零条 `ExecStart`、含空格的单个参数；全新单元加载不符时先写入、再删除（由 sudo 调用日志证明），每次都伴随 reload；pin 不匹配（退出码 4）；"保留"和"替换"两个分支在执行期间配置被改。每个拒绝场景预置好已有的密钥、二进制、客户端、备份和单元，断言所有部署文件逐字节不变（读取出错就让测试失败），systemctl 只出现 reload。各项都做过变异检查。
- 真实主机：在 oci 上直接重新 enroll，不再挪开配置（owner 验收）。
