# 驿传 Yichuan (`ych`)

[English](README.md) · **简体中文** · [项目介绍页](https://yichuan-protocol.pages.dev/)

驿传是给 AI agent 用的远程执行协议。远端主机上的守护进程保管作业、输出和传输进度，
命令行工具 `ych` 走 HTTPS + JSON，用完即走。连接断了，或者撞上 60 到 120 秒的工具调用
上限，agent 都可以凭作业号回来接着等。

```console
$ ych x demo -- cargo test --workspace
● demo j7 running 88.0s cwd=/home/demo/app  out 1.2KB  err 9.8KB  163 lines
→ still running, keep waiting: ych wait demo j7
$ ych wait demo j7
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
- **两种接入方式。** 核对指纹的 Ed25519 密钥加 TLS 1.3，或经 Cloudflare Tunnel 使用令牌。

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

还在早期：版本 0.2.0。Linux 和 Windows（x86_64，v0.3.0 起）有[编译好的文件](https://github.com/zkrun/yichuan-protocol/releases)，其他系统需要自己编译。

| 主机 | 状态 |
|---|---|
| Linux | 以上全部 |
| Windows | 作业（PowerShell）、文件和免密码安装；不支持交互输入和终端作业。见 [deploy/windows.md](deploy/windows.md) |

## 安全

作业拥有守护进程账号的全部权限。脱敏只防无意泄露，程序如果先把秘密变形再打印，拦不住。
紧急情况下，在主机上运行 `ych lockdown` 或 `ych panic`。

## 文档

- 让 agent 上手：[使用指南](docs/AGENT.zh-CN.md)，另有[英文版](docs/AGENT.md)。
- 协议：[spec/spec.md](spec/spec.md)（英文）。设计决定：[docs/adr/](docs/adr/)（英文）。
- 自己写客户端：[docs/client.md](docs/client.md)（英文，用 `curl` 讲解）和一个很小的
  [Python 示例](examples/python/ych_core.py)。
- 部署：[Cloudflare Tunnel](deploy/cloudflare.md)（英文）、[Windows](deploy/windows.md)。
- 参与开发：[AGENTS.md](AGENTS.md) 和 [STATUS.md](STATUS.md)。
- 设计笔记：[docs/design/](docs/design/)。

## 接上一台主机

两边各一条命令。主机要是带 systemd 的 Linux，你能用 `sudo`。

**先确认 agent 的机器能连到主机**，再选第 2 步在主机上运行的命令：

| 你的情况 | 主机上运行 |
|---|---|
| 两边在同一个 Tailscale 网络（最省事）或同一个内网 | `ych up` |
| 主机有公网地址，能在防火墙和云控制台放行 TCP 7022 | `ych up --addr 公网地址` |
| 主机开不了端口，或 agent 只能访问 HTTPS | [先设好隧道](deploy/cloudflare.md)，再 `ych up --url https://…`（v0.3.0 起） |

云主机自己看到的往往只是内网地址，不加参数的 `ych up` 就会用它，外面的机器连不上。

1. **在 agent 的机器上**装好 `ych`。Linux（x86_64 或 aarch64，不限发行版）下载一个文件就行，
   `~/.local/bin` 要在 `PATH` 里：

   ```sh
   f=ych-linux-$(uname -m)
   base=https://github.com/zkrun/yichuan-protocol/releases/latest/download
   curl -fLO "$base/$f" && curl -fLO "$base/SHA256SUMS"
   sha256sum -c --ignore-missing SHA256SUMS && install -D -m 755 "$f" ~/.local/bin/ych
   ```

   Windows（x86_64，v0.3.0 起）在 PowerShell 里运行下面的命令，它会下载一个文件，核对校验和，
   再装到当前账号下：

   ```powershell
   $f = 'ych-windows-x86_64.exe'
   $base = 'https://github.com/zkrun/yichuan-protocol/releases/latest/download'
   $dir = "$env:LOCALAPPDATA\Programs\ych"
   $ProgressPreference = 'SilentlyContinue'
   Invoke-WebRequest "$base/$f" -OutFile $f -UseBasicParsing
   Invoke-WebRequest "$base/SHA256SUMS" -OutFile SHA256SUMS -UseBasicParsing
   $want = "$((Select-String -Path SHA256SUMS -Pattern " $f$").Line)".Split(' ')[0]
   if ((Get-FileHash $f -Algorithm SHA256).Hash -eq $want) {
     New-Item -ItemType Directory -Force $dir | Out-Null
     Move-Item -Force $f "$dir\ych.exe"
     $env:Path += ";$dir"
     ych --version
   } else { Write-Error 'Checksum mismatch: nothing was installed.' }
   ```

   这个窗口里已经能用 `ych`。想以后也能用，在 Windows 设置里把 `%LOCALAPPDATA%\Programs\ych`
   加进用户的 `PATH`。

   其他系统用 Rust 工具链编译。首次编译比较久，工具调用有时限的话放到后台跑。macOS 没有测试过。

   ```sh
   git clone https://github.com/zkrun/yichuan-protocol.git
   cd yichuan-protocol
   cargo install --locked --path crates/ych-cli
   ```

2. **在主机上**，用将来执行命令的那个账号登录，运行：

   ```sh
   curl -fLo ych https://github.com/zkrun/yichuan-protocol/releases/latest/download/ych-linux-$(uname -m)
   chmod +x ych && ./ych up      # 或上表里带参数的写法
   ```

   它会装好服务（sudo 可能会问你密码），给出一行带配对码的 `ych join`。配对码 10 分钟内
   有效，只能用一次。以后再接别的 agent，运行 `~/.config/ych/ych pair`。

3. **在 agent 的机器上**，回到 agent 干活的目录，运行那一行并确认。`--as` 是你给主机取的名字。

   ```sh
   ych join ychp1,… --as demo
   ych x demo -- uname -a
   ```

4. 不要把 `.ych/` 提交到 git，里面有主机条目和你的私钥。`ych` 只在当前目录找它；要在别的
   目录使用，把环境变量 `YCH_CONFIG` 设成 `.ych/config.toml` 的完整路径。

5. 让 agent 读[使用指南](docs/AGENT.zh-CN.md)，并在自己的说明文件（例如 `AGENTS.md` 或
   `CLAUDE.md`）里记下：在这台主机上执行命令都用 `ych`。

如果配对码被别人抢先用了，你的 agent 会接入失败：在主机的 `~/.config/ych/authorized_clients`
里删掉不认识的那一行，再重启 `ychd.service`。

**用 SSH 代替第 2、3 步：** agent 的机器已经能用密钥登录主机，而且那里的 `sudo` 不用输密码时，
一条 `ych enroll demo --via-ssh me@server` 就够了。它把本机的 `ych` 传过去；本机不是 Linux，或者
两边 CPU 架构不同时，从 [Releases](https://github.com/zkrun/yichuan-protocol/releases) 下载主机对应的文件，加上 `--binary 文件`。

Windows 主机见 [deploy/windows.md](deploy/windows.md)；只能访问 HTTPS 的沙箱见
[deploy/cloudflare.md](deploy/cloudflare.md)（英文），配好后在主机上运行 `ych pair --url https://…`。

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

经 Tailscale 用户态网络连接主机时，在主机条目里加
`proxy = "socks5h://localhost:1055"`，还可以在顶层加
`preconnect = "<重启 tailscaled 的命令>"`。

## 许可证

[MIT](LICENSE)
