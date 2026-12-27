# 驿传 Yichuan (`ych`)

[English](README.md) · **简体中文** · [项目介绍页](https://yichuan-protocol.pages.dev/)

驿传是给 AI agent 用的远程执行协议。远端主机上的守护进程保管作业、输出和传输进度，
命令行工具 `ych` 走 HTTPS + JSON，用完即走。连接断了，或者撞上 60 到 120 秒的工具调用
上限，agent 都可以凭作业号回来接着等。

```console
$ ych x demo -- cargo test --workspace
● demo j7 running 88.0s cwd=/home/demo/app  out 1.2KB  err 9.8KB  163 lines
→ still running, keep waiting: ych wait demo j7 --since 11241
$ ych wait demo j7 --since 11241
● demo j7 exit=101 412.6s cwd=/home/demo/app  out 183.0KB  err 11.4KB  2210 lines
```

示意，省略了作业输出。

## 能做什么

- **作业不随调用结束。** `ych x` 和 `ych sh` 启动作业，`ych wait` 凭作业号续等。`cd` 和
  `export` 可以带到下一次脚本。
- **输出适合 agent 读。** 长输出只送回首尾和疑似报错附近的行，其余用 `ych out` 在主机上
  搜索或翻页。
- **脱敏。** 识别到的秘密换成 `[REDACTED:…]`。
- **文件。** 改动记入日志，可以撤销；上传中断后接着传。
- **等待和交互。** 等端口、URL、文件或某行输出；回答程序的提问，操作全屏程序（Linux 主机）。
- **四种接入方式。** 直连或经[自建中继](deploy/relay.zh-CN.md)，用核对指纹的 Ed25519 密钥加 TLS 1.3；经
  [Tailscale Funnel](deploy/funnel.zh-CN.md) 或 [Cloudflare Tunnel](deploy/cloudflare.zh-CN.md) 走 HTTPS，用令牌。
- **MCP。** `ych mcp` 让 [MCP 客户端](docs/mcp.md)也能执行命令、管理作业、读写文本文件。

## 和 SSH、Tailscale 的区别

Tailscale 让两台机器连得上，SSH 在其中一台上打开 shell，驿传保管干活的过程：作业、输出、
退出码和文件改动。它们可以一起用：密钥模式能走 Tailscale 的网络，也可以用
`ych enroll` 借现有的 SSH 一步装好。

| | SSH | SSH + tmux | 驿传 |
|---|---|---|---|
| 工具调用超时 | 后面的输出和退出码拿不到 | 提前放进 tmux 才能跑完 | 继续跑，凭作业号续等 |
| 回复丢了 | 不知道执行了没有 | 进会话里翻 | 自动重试返回同一个作业，`ych jobs` 也查得到 |
| 引号和转义 | 拼成一行，远端 shell 再解析一遍 | 外面再套一层 | 参数按数组传，脚本走标准输入 |
| 几千行输出 | 全部送回 | 抓屏，或自己筛日志 | 首尾和报错附近，其余在主机上搜 |
| 输出里的秘密 | 原样显示 | 原样显示 | 识别到的会遮住 |
| 改错了文件 | 自己备份 | 自己备份 | `ych undo` |
| 沙箱里放什么 | SSH 私钥 | SSH 私钥 | 一把私钥；平台能代附令牌时什么都不用放 |

自己登录干活、端口转发、使用 git、rsync、Ansible 这类工具，或者不想多装一个守护进程时，
用 SSH 更合适。

## 进度

还在早期：版本 0.6.0。Linux、Windows（x86_64）和 macOS（Apple 芯片）有[编译好的文件](https://github.com/zkrun/yichuan-protocol/releases)，其他系统需要自己编译。

| 主机 | 状态 |
|---|---|
| Linux | 以上全部 |
| macOS | 实验性，还没在真的 Mac 上用过；不支持终端作业。见 [deploy/macos.zh-CN.md](deploy/macos.zh-CN.md) |
| Windows | 作业（PowerShell）、文件和免密码安装；不支持交互输入和终端作业。见 [deploy/windows.md](deploy/windows.md) |

## 安全

作业拥有守护进程账号的全部权限。脱敏只防无意泄露，程序如果先把秘密变形再打印，拦不住。
紧急情况下，在主机上运行 `ych lockdown` 或 `ych panic`。

## 文档

- 让 agent 上手：`ych guide`，也就是[使用指南](docs/AGENT.zh-CN.md)，另有[英文版](docs/AGENT.md)。
- 协议：[spec/spec.md](spec/spec.md)（英文）。设计决定：[docs/adr/](docs/adr/)（英文）。
- 自己写客户端：[docs/client.md](docs/client.md)（英文，用 `curl` 讲解）和一个很小的
  [Python 示例](examples/python/ych_core.py)。
- 部署：[Tailscale Funnel](deploy/funnel.zh-CN.md)、[Cloudflare Tunnel](deploy/cloudflare.zh-CN.md)、[中继](deploy/relay.zh-CN.md)、
  [Windows](deploy/windows.md)、[macOS](deploy/macos.zh-CN.md)。
- 参与开发：[AGENTS.md](AGENTS.md) 和 [STATUS.md](STATUS.md)。
- 设计笔记：[docs/design/](docs/design/)。

## 接上一台主机

主机是要让 agent 来操作的那台电脑。主机上的 AI 可以替你做：把[介绍页上的那段话](https://yichuan-protocol.pages.dev/#start)发给它，
再把它给你的信转给要连进来的 agent。自己动手也是这几步。

**给执行安装的 AI：** 动手前先问使用者一个问题：“要连进来的 agent 在哪里运行？”按回答选路线，
告诉使用者选了哪条、需要他做什么，等他同意再开始。

| 回答 | 路线 |
|---|---|
| 自己的电脑或服务器，能装软件 | Tailscale：两边都装好，登录同一个账号。用 `tailscale status` 检查这台电脑，没装好就带使用者装 |
| 网页版 AI 或云端沙箱，装不了 Tailscale | [Tailscale Funnel](deploy/funnel.zh-CN.md)：只有这台电脑要装 Tailscale。先说明它会在公网开一个入口，没有令牌的人用不了；沙箱也要允许访问 `*.ts.net`。不适合传几十 MB 以上的大文件 |
| 不清楚 | 请使用者把这句话发给那个 agent，再把回答拿回来：“你运行命令的机器能装 Tailscale 吗？能访问任意 HTTPS 网址吗？文件会保留到下次对话吗？” |

- 不能运行命令，或访问不了外部网址的 agent，两条路都接不上，直接告诉使用者。
- 下面这条命令支持 Windows 10/11（x86_64）、带 systemd 的 Linux，以及 macOS 13 或更新版本（Apple 芯片）。macOS 是
  实验性的，先看 [deploy/macos.zh-CN.md](deploy/macos.zh-CN.md)。
- 用平时的账号运行，不要在前面加 `sudo`。`sudo` 要密码而你没有终端可输时，把命令交给使用者运行。
  Windows 会弹出管理员确认窗口：先告诉使用者，要在两分钟内点“是”。
- 信里的配对码等于这个账号的全部权限：原样交给使用者，不要自己用，也不要发到别处。

在主机上运行一条命令，把它打印的信发给 agent，就这两步。Windows 上要有管理员权限，Linux 和 macOS 上要能用 `sudo`。

1. **在主机上**，用将来执行命令的那个账号登录，运行：

   Windows，在 PowerShell 里：

   ```powershell
   & ([scriptblock]::Create((irm https://raw.githubusercontent.com/zkrun/yichuan-protocol/main/deploy/install.ps1))) up
   ```

   Linux 和 macOS：

   ```sh
   curl -fsSL https://raw.githubusercontent.com/zkrun/yichuan-protocol/main/deploy/install.sh | sh -s -- up
   ```

   它下载最新版并核对校验值，装好 `ych` 和服务，然后打印信。Windows 上会弹一次管理员确认窗口，不用输入
   密码。在 Windows 和 macOS 上，它会先试跑一条命令，跑通了才打印信。没成功的话，它会说明原因；处理好以后再运行同一条命令。
   **agent 的机器要能连到主机**，按你的情况换掉末尾的 `up`：

   | 你的情况 | 末尾写 |
   |---|---|
   | 两边在同一个 Tailscale 网络（最省事）或同一个内网 | `up` |
   | 主机有公网地址，能在防火墙和云控制台放行 TCP 7022 | `up --addr 公网地址` |
   | 主机开不了端口，或 agent 只能访问 HTTPS | [先开 Funnel](deploy/funnel.zh-CN.md)，或用自己的域名设好 [Cloudflare 隧道](deploy/cloudflare.zh-CN.md)，再用 `up --url https://…` |
   | 两边都不能接受连接，但你有一台两边都连得到的服务器 | 在那台服务器上[架一个中继](deploy/relay.zh-CN.md)，再用 `up --relay …` |

   云主机自己看到的往往只是内网地址，外面的机器连不上；这时 `ych up` 会提醒你。

2. **把打印出来的信发给 agent。** 信里写了怎么安装、怎么接入、规则在哪里看（`ych guide`）。
   配对码 10 分钟内有效，只能用一次。

接好之后：

- **换个目录也能用。** 主机信息和私钥存在 `~/.config/ych/client/`。`ych` 用哪份配置：先看
  `--config`，再看 `YCH_CONFIG`，再看当前目录的 `./.ych/config.toml`（存在才用），最后是
  `~/.config/ych/client/config.toml`。沙箱只保留工作目录的话，让
  agent 用 `ych join --here` 存进当前目录的 `.ych/`，并且不要把它提交到 git。
- **再接一个 agent：** 在主机上运行 `ych pair`，会打印一封新的信。
- **谁能用这台主机：** `ych clients` 列出来，`ych revoke 名字` 撤销，立刻生效。agent 说配对码已被
  用过，而你没给过别人，就在这里撤销不认识的那个。
- **升级：** agent 的机器上再运行一次安装脚本，主机上把末尾换成 `up --no-code`。已接入的 agent
  和运行中的作业不受影响。
- **卸载：** Linux 和 macOS 主机上运行 `ych uninstall`；加 `--purge` 会停掉作业，连密钥和历史一起删除。
  Windows 主机见 [deploy/windows.md](deploy/windows.md#卸载)。

**不想把脚本直接交给 `sh`：** 从 [Releases](https://github.com/zkrun/yichuan-protocol/releases) 下载
对应的文件和 `SHA256SUMS`，核对后自己放好，再运行 `ych up`。脚本是
[deploy/install.sh](deploy/install.sh) 和 [deploy/install.ps1](deploy/install.ps1)。

**agent 的机器是 Windows（x86_64）：** 信里的第 1 步换成在 PowerShell 里运行这条命令，升级也用它，
不需要管理员权限：

```powershell
irm https://raw.githubusercontent.com/zkrun/yichuan-protocol/main/deploy/install.ps1 | iex
```

这个窗口里已经能用 `ych`。在别处用完整路径 `%LOCALAPPDATA%\Programs\ych\ych.exe`，或者在 Windows 设置里
把这个目录加进用户的 `PATH`。

**其他系统：** 用 Rust 工具链编译。首次编译比较久，工具调用有时限的话放到后台跑。

```sh
git clone https://github.com/zkrun/yichuan-protocol.git
cd yichuan-protocol
cargo install --locked --path crates/ych-cli
```

**已经有 SSH：** agent 的机器已经能用密钥登录主机，而且那里的 `sudo` 不用输密码时，
一条 `ych enroll demo --via-ssh me@server` 就够了。它把本机的 `ych` 传过去；本机不是 Linux，或者
两边 CPU 架构不同时，从 [Releases](https://github.com/zkrun/yichuan-protocol/releases) 下载主机对应的文件，加上 `--binary 文件`。

只能访问 HTTPS 的沙箱见 [deploy/funnel.zh-CN.md](deploy/funnel.zh-CN.md)；凭证由平台附上的，见
[deploy/cloudflare.zh-CN.md](deploy/cloudflare.zh-CN.md)。

### Windows 主机

上面那条命令已经包办了一切。另外要知道：

- 服务是一个计划任务，电脑重启后没人登录也会运行。
- 走 Tailscale 时，7022 端口只对你的 Tailscale 网络开放，并且会让 Tailscale 在没人登录时也连着。
- 管理员确认窗口会显示“未知发布者”，因为 `ych.exe` 没有签名。
- 作业用不了 Windows 里保存的登录凭据，例如 Git Credential Manager；原因和其他限制见
  [deploy/windows.md](deploy/windows.md)。

## 在本机试一遍

```sh
cargo build
Y=target/debug/ych
HFP=$($Y keygen --out /tmp/y/host --name host)
CFP=$($Y keygen --out /tmp/y/client --name client)
echo "$CFP name=me role=admin" > /tmp/y/host/authorized_clients
cat > /tmp/y/host/daemon.toml <<EOF
name = "local"
state_dir = "state"
cert = "host.cert.pem"
key = "host.key.pem"
authorized_clients = "authorized_clients"
[[listen]]
addr = "127.0.0.1:7022"
EOF
cat > /tmp/y/client/config.toml <<EOF
cert = "client.cert.pem"
key = "client.key.pem"
[hosts.local]
url = "https://127.0.0.1:7022"
fp = "$HFP"
EOF
$Y daemon /tmp/y/host/daemon.toml &
export YCH_CONFIG=/tmp/y/client/config.toml
$Y x local -- uname -a
$Y sh local <<'EOF'
for i in 1 2 3; do echo tick $i; sleep 1; done
EOF
```

agent 的沙箱只能经代理访问 Tailscale 网络时，用 `ych join 配对码 --proxy http://地址:端口` 接入
（也支持 `socks5h://`；从 v0.4.1 起）。代理的账号密码会变时，
用 `--proxy-auth-env HTTPS_PROXY` 指明它们在哪个环境变量里，每次运行都会重新读取。
变量的值可以是代理网址，密码里的特殊字符要按网址规则转义（`@` 写成 `%40`）；也可以是 `账号:密码`，按原文读取，不要转义。
已经接入的主机，例如经 Tailscale 用户态网络连接的，在主机条目里加
`proxy = "socks5h://localhost:1055"`，还可以在顶层加
`preconnect = "<重启 tailscaled 的命令>"`。

## 许可证

[MIT](LICENSE)
