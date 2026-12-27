# Windows：安装、隧道与已知限制（任务方式 / 服务方式）

Windows 10 / 11（Server 2016+）。`ychd` 以主机所有者自己的账号运行，两种安装方式
互斥（spec §12.3 "Accounts"、ADR-0018）：

- **任务方式（默认，推荐）**：计划任务 `\ych`，登录类型 S4U，最高权限。安装时**不询问
  也不保存任何 password**，改密码、改 PIN 都不用重装。
- **服务方式（`-Mode Service`）**：W-06 的 Windows 服务（SCM），以账号的password登录；
  只给需要网络凭据、DPAPI 或映射盘的作业使用（见“作业的凭据限制”）。

安装记录把账号 SID、state 绝对路径和安装方式写进 `<state_dir>\service.json`
（`{"sid","state_dir","mode"}`，受私有 DACL 保护；`mode` 是 `task` 或 `service`）。

## 一条命令安装（推荐）

用将来执行命令的那个账号，在普通的 PowerShell 里运行：

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/zkrun/yichuan-protocol/main/deploy/install.ps1))) up
```

它下载 `ych.exe` 并核对校验值，再运行 `ych up`：写好配置，弹一次管理员确认窗口（装计划任务、开防火墙），
自己连一次并试跑一条命令，跑通了才打印配对信（ADR-0024）。末尾的 `up` 按连接方式换：

| 连接方式 | 末尾写 | 事先准备 | 防火墙 7022 |
|---|---|---|---|
| Tailscale 或同一个内网 | `up` | 走 Tailscale 的话，两边装好 | 只对 Tailscale 网段或内网网段开放 |
| 主机有公网地址或域名 | `up --addr 地址` | 路由器或云控制台放行 TCP 7022 | 对所有来源开放 |
| Funnel 或 Cloudflare 隧道 | `up --url https://…` | 先开好 [Funnel](funnel.zh-CN.md) 或隧道（见下面的 cloudflared 一节） | 不开 |
| 自建中继 | `up --relay '…'` | 先[架好中继](relay.zh-CN.md) | 不开 |

- 重复运行是安全的：没有变化就不重装、不重启、不弹窗，只打印一封新信。内网地址变了，再运行一次就行，
  但已接入的 agent 要用新的信重新连接。
- 升级：末尾换成 `up --no-code`。
- 再接一个 agent：`ych pair`。只走隧道时加 `--url https://…`，只走中继时直接运行。
- 确认窗口点了“否”或超时，什么都不会装，再运行一次即可。窗口显示“未知发布者”，因为 `ych.exe` 没有签名。
- 已经用 `-Mode Service` 装过的主机，`ych up` 不会改动它，会说明怎么换。

下面各节讲安装脚本本身的细节，命令用的是自己编译的 `ych.exe`；一般用不到。

## 目录布局

```
%LOCALAPPDATA%\ych\bin\ych.exe              # 安装脚本复制到的二进制
%LOCALAPPDATA%\ych\bin\ych.exe.old-<时间>    # 升级时改名留下的旧二进制（能删就删）
$HOME\.config\ych\
  daemon.toml                                # bearer-only 配置（见 deploy/cloudflare.zh-CN.md）
  host.cert.pem host.key.pem                 # ych keygen --name host --out .
  authorized_clients                         # 可为空（只走 bearer）
  tokens                                     # 只有 token 哈希，见下
  state\
    service.json                             # {"sid":"S-1-...","state_dir":"C:\\...\\state","mode":"task"}
    daemon.json                              # {"pid":…,"start":…,"ready":…}，任务方式运行中的守护进程
    ychd.log                                 # 守护进程 stderr（超过 10 MiB 轮转为 ychd.log.1）
    host_id jobs\ sessions\ secrets\ ...     # daemon 创建，继承私有 DACL
```

`state_dir` 以 `daemon.toml` 所在目录为基准解析相对路径；安装时把
`service.json` 的 `state_dir` 写为解析后的绝对路径。

## 安装（任务方式，默认）

在管理员 PowerShell 里运行一条命令，**全程不会提示输入 Windows 或微软账户密码**：

```powershell
.\deploy\windows\install.ps1 -Binary .\target\release\ych.exe
```

- 管理员 PowerShell 里运行；不是管理员时打印原因并以 2 退出。
- 只能用**运行脚本的账号自己**安装（给别的账号建 S4U 任务需要那个账号的密码）。
  `-Account` 指向别人会报错退出；换那个账号登录再运行，或用 `-Mode Service`。
- 二进制：目标 `%LOCALAPPDATA%\ych\bin\ych.exe` 内容相同就跳过；不同时先把旧文件改名为
  `ych.exe.old-<时间戳>` 再放新的（运行中的 shim 占着旧文件，不能覆盖），旧文件能删就删。
- 配置、密钥、`tokens`、state：**已存在就保留**，不覆盖也不报错退出（`daemon.toml`、
  `host.key.pem`、`tokens`、state 都不动）；只有缺失时才写新的 bearer-only 配置
  （`name` = 小写 `%COMPUTERNAME`，`run_as` = 账号名）、建空的 `authorized_clients` / `tokens`、
  运行 `ych keygen --name host --out <目录>`。state 根不存在时创建并应用固定受保护 DACL
  （账号、SYSTEM、Administrators），已存在时只逐 ACE 校验、不改 ACL，发现额外允许项就拒绝。
- 用现有 LSA 代码确保账号有 `SeBatchLogonRight`（“作为批处理作业登录”）。
- 经 `Schedule.Service` 的 `RegisterTask` 注册 `\ych`：S4U、最高权限、账号 SID；触发器两个：
  `BootTrigger` 和每分钟重复（不设期限）的 `TimeTrigger`；`IgnoreNew`、无时限、
  优先级 5、电池和空闲停止关闭、可迟启动。不写 `RestartOnFailure`。任务本身的 SDDL
  只允许 SYSTEM、Administrators 和该账号。
- 注册后启动任务，用新的 `ych.exe` 反复调用 `ych daemonctl status`，30 s 内就绪才算成功；
  否则打印 `ychd.log` 末尾 20 行并以 1 退出。不用 `LastTaskResult` 判断成败。
- **重复运行 = 修复或升级**：重新注册任务，再 `ych daemonctl restart`；运行中的作业不受影响。
- **换方式**：已有另一种安装时，先停掉并删除它（只删服务或任务本身），再装这一种；
  配置、密钥、state 都不动。`-Mode Service` 先拿到密码再删任务。
- 查不出任务 `\ych` 是否存在时（“找不到”以外的查询错误）报错并以 1 退出，不做任何改动。
- `-PrintBinaryPath` 按 `-Mode` 打印一行后退出，不做管理员检查、不写文件、不碰服务或任务、
  不读凭据。`Task` 是
  `"<安装路径>" daemon --task --daemon-config "<daemon.toml>"`；`Service` 是
  `"<安装路径>" daemon --service --daemon-config "<daemon.toml>"`。

## `ych daemonctl`（任务方式控制）

```powershell
ych daemonctl status  --daemon-config "$HOME\.config\ych\daemon.toml"
ych daemonctl stop    --daemon-config "$HOME\.config\ych\daemon.toml"
ych daemonctl restart --daemon-config "$HOME\.config\ych\daemon.toml"
```

`--daemon-config` 缺省是 `$HOME\.config\ych\daemon.toml`（和 `ych lockdown` 相同）。
守护进程在 `<state>\daemon.json` 记录 `{"pid","start","ready"}`，停止事件名是
`Global\ych-daemon-<pid>-<start>`：事件还能打开就表示进程还活着，进程一结束事件就消失。

- `status`：活着且 `ready` 时退出 0，否则 1；打印一行 JSON：`{"running":…,"ready":…,"pid":…}`。
- `stop`：触发停止事件，等事件消失（最多 30 s，超时退出 1）；本来就没在运行退出 0。
  成功后提示：任务会在一分钟内再次启动守护进程；要一直停着，先在管理员 PowerShell 里运行
  `Disable-ScheduledTask ych`。
- `restart`：`stop` 后用 `schtasks.exe /Run /TN \ych` 启动任务，等新的 `pid`/`start` 就绪
  （最多 90 s，否则退出 1 并打印 `ychd.log` 路径）。运行中的作业不受影响。
- 如果安装的是服务方式（`service.json` 的 `mode` 是 `service`），`stop` / `restart`
  以 2 退出并提示用 `Stop-Service ych` / `Restart-Service ych`。
- **新装的软件改了 `PATH` 后要 `ych daemonctl restart` 才生效**：作业继承的是守护进程
  启动时的环境（新加的目录或 `pwsh` 要重启守护进程后才会被看到）。

## 作业的凭据限制（S4U 的后果）

任务方式走 S4U 登录，**作业没有该用户的 Windows 身份凭据**（ADR-0018 “Consequences”）：

- 作业里的 Git Credential Manager、`gh`、已保存的浏览器会话、映射盘、EFS 加密文件以及
  用 DPAPI 保护的用户秘密（Credential Manager 等）都会失败。
- 放在文件里的令牌、文件里的 SSH 密钥和 `ych secret` 正常工作。
- 需要上述凭据的作业，请改用 `-Mode Service`（以账号password登录的服务）。

**DPAPI 风险与恢复**：S4U 登录可能影响该用户保存的凭据（Windows 10 2004 的一个旧缺陷
已由 KB4598291 修复；微软账户只登录 PIN 的主机上仍有未经证实的一例报告）。安装前负责人
应已知晓或重置过微软账户密码：如果 DPAPI 真的被弄坏，恢复需要**用该账号的password登录一次**，
这一点无法在 ych 中自动解决。真机验收第 9 步会检查登录后 DPAPI 样本还能解开。

## 服务方式（`-Mode Service`）

```powershell
.\deploy\windows\install.ps1 -Mode Service -Binary .\target\release\ych.exe
```

- 行为与 W-06 相同：管理员 PowerShell 运行，默认账号 `$env:USERDOMAIN\$env:USERNAME`，也可用
  `-Account` 指定（见“Microsoft 账户”）。
- 提示输入的是该账号的**账户密码，不是 PIN**（`Get-Credential` 提示
  “Windows account password ... (not your PIN)”）。密码只交给 SCM/`ChangeServiceConfigW`，
  脚本不写盘、不打印、不放进任何命令行。任务方式全程不调用 `Get-Credential`。
- 全新安装：写 bearer-only 配置（缺失时）、按私有根规则处理 state 根（不改既有根的 ACL）、
  写 `service.json`（`mode` 为 `service`）、授予 `SeServiceLogonRight`、用 `New-Service`
  注册 `ych` 并设置失败重启
  （`sc.exe failure ych reset= 86400 actions= restart/5000/restart/5000/restart/5000`）。
- 服务已存在时重复运行是**凭据恢复**：只用 `ChangeServiceConfigW` 更新
  `lpServiceStartName` / `lpPassword`（`lpBinaryPathName` = NULL，ImagePath 不变），
  不删除、不重建服务，不复制二进制，`daemon.toml`、`host.key.pem` 和 state 里的作业与秘密
  一律不动；先校验 `service.json` 的 SID 与 state 绝对路径仍一致，不一致就报错退出且不改它们。
  写入 `service.json` 的 `mode` 为 `service`。
- 服务不存在、也没有任务安装、而 `-DaemonConfig` 已存在时不覆盖，报错并以非零退出（先卸载）。
- 30 s 内进入 `Running` 才算成功，否则打印 `ychd.log` 最后 20 行并以 1 退出。

## 卸载

在管理员 PowerShell 里运行：

```powershell
$s = "$env:TEMP\ych-uninstall.ps1"
irm https://raw.githubusercontent.com/zkrun/yichuan-protocol/main/deploy/windows/uninstall.ps1 -OutFile $s
powershell -ExecutionPolicy Bypass -File $s
```

有源码的话，直接运行 `.\deploy\windows\uninstall.ps1`。它还会删掉 `ych up` 加的防火墙规则（`ych-7022-*`）。


装的是哪种就删哪种：

- 任务方式依次：禁用任务（`schtasks /Change /DISABLE`）→ `ych daemonctl stop`
  （失败就停任务）→ 删除计划任务 `\ych`。
- 服务方式：停止并用 `sc.exe delete` 删除服务 `ych`。
- 查不出任务是否存在时报错并以 1 退出，什么都不删；任务可能还在，排除错误后再运行一次。

配置目录、`daemon.toml`、密钥、`service.json` 和 state 原样保留，正在跑的作业不结束
（shim 已脱离任务/服务的 Job），并打印保留项的路径。需要彻底清除时手工删除
`$HOME\.config\ych` 和 state 目录。

## Token

调用方能运行 `ych` 时不用手抄 token：隧道通了以后，在主机上运行
`ych up --url https://ych-win.<domain>`，把打印的信发给它。下面的做法只给由平台代附 token 的调用方。

```powershell
ych token new <NAME> --daemon-config "$HOME\.config\ych\daemon.toml" --out .\win.token
```

`<NAME>` 是调用方的名字，必填，只能用字母、数字和 `.` `_` `-`；`list` 和 `revoke` 用的也是它。

把 `win.token` 里的值放进调用方（AI 侧）的秘密存储，不要贴进聊天或日志；
`tokens` 只保存 `sha256:<hex>`。`ych token list` / `ych token revoke <NAME>`
管理同一个文件。

## cloudflared（Windows 服务）

以管理员 PowerShell 安装 cloudflared 为服务（token 来自 Cloudflare 隧道，
只在主机本地输入）：

```powershell
Invoke-WebRequest -Uri https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-amd64.exe -OutFile .\cloudflared.exe
.\cloudflared.exe service install <TUNNEL_TOKEN>
sc.exe query cloudflared
Start-Service cloudflared
```

远端管理隧道的 ingress 在 Cloudflare 控制台/API 配置（见
[cloudflare.zh-CN.md](cloudflare.zh-CN.md) 的“开通”），在最后一条 catch-all 之前加：

```
hostname: ych-win.<domain>
service:  http://127.0.0.1:7023
```

并加一条 proxied DNS 记录 `ych-win` → `CNAME <tunnel-id>.cfargotunnel.com`。
不加 token 自检（预期 401，证明路由到达 ychd）：

```powershell
curl.exe -s https://ych-win.<domain>/v1/whoami
```

## AI 侧 client 配置（bearer URL）

client 配置里该主机不写 `fp`（空/缺省即 bearer 模式），`host_id` 在第一次
`whoami` 后记下并作为 `Ych-Expected-Host` 发送（ADR-0010）：

```toml
[hosts.win]
url = "https://ych-win.<domain>"
host_id = "<whoami 返回的 host_id>"
```

Token 以 `Authorization: Bearer` 头注入。客户端机器上 `ych whoami win`
应返回 200 与 `proto: ych/1`（P2-10 的 win 部分）。

## 已知限制

- **无桌面**：任务和服务都在 session 0 运行，GUI 程序的窗口不可见。
- **INT / HUP 不投递**：`job.signal` 的 `INT`、`HUP` 返回 `delivered: false`；
  只有 `KILL` / `TERM` 终止作业。
- **路径显示为 `\\?\`**：作业工作目录、sticky 与输出里的规范路径是扩展长度
  形式（`\\?\C:\...`），属于已知限制，显示成短路径不在 P4。
- **P3 功能不提供**：`pty`、`job.input`、`awaiting_input`、`job.screen`
  与 `stdin: "pipe"` 在 Windows 上一律返回 `501 unsupported_feature`，
  `hello.features` 不列出；只支持 `exec.stdin: {text}`。
- **Microsoft 账户登录的主机（日常用 PIN）**：任务方式是默认，**不需要输入密码或 PIN**；
  只有 `-Mode Service` 才需要账户凭证，此时用该账户在本机的**本地账号名**
  （`-Account <本地账号名>`）安装，提示输入的是该账户的**账户密码，不是 PIN**。
  注意 Windows 账户密码与 PIN 不同。
- **任务方式的 Job 限制**：任务计划程序把任务放在一个 Job Object 里。作业默认会脱离它，所以重启 `ychd`
  不影响正在跑的作业。有些电脑不允许脱离，作业就在里面运行，`ychd.log` 会写一行
  `ychd: Windows keeps the jobs in a Job Object around ychd …`。在这种电脑上，停止或重启 `ychd`
  可能会结束正在跑的作业，它们的状态会是 `lost`；重启前先等作业跑完。
- **任务方式的 `ych panic` 要在管理员窗口运行**：ychd 和它的作业是提权运行的。普通窗口里的
  `ych panic` 能锁住主机，但结束不了作业：打印 `could not stop …`，以 1 退出，主机保持锁定，
  作业还在跑。在管理员 PowerShell 里再运行一次，退出码为 0 才表示作业都已结束。
- **已知限制（终止/文件）**：程序自己以哨兵退出码退出会被记成被杀；不提供
  目录 fsync；`mode` 为 `501`；详见 spec §12.3。

## 恢复

- 卸载并清除：运行 `deploy\windows\uninstall.ps1`，如不再保留则删除
  `$HOME\.config\ych`（及 cloudflared 的 ingress 规则）。
- 任务一直停着：管理员 PowerShell 运行 `Disable-ScheduledTask ych`；恢复用
  `Enable-ScheduledTask ych` 或重新运行安装脚本。
- **账户改密码后的恢复（服务方式）**：管理员 PowerShell 重跑 `.\deploy\windows\install.ps1 -Mode Service -Binary .\target\release\ych.exe`（只用 `ChangeServiceConfigW` 更新凭据，不删不重建服务、不复制二进制，`daemon.toml` 与密钥不动），然后 `Start-Service ych`（以 PowerShell 提示为准）。任务方式改密码或 PIN 不需要重装。
- state 根权限被改动（出现额外允许项）时守护进程会拒绝启动并列出多余的
  ACE/SID：按提示只授予 SYSTEM、Administrators 和当前用户，再启动服务或任务。
