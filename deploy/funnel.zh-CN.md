# 用 Tailscale Funnel 接入

[English](funnel.md)

适合装不了 Tailscale 的 agent，例如网页版 AI 和云端沙箱。只有主机要装 Tailscale，不用域名，也不用开端口。
agent 的机器要能运行 `ych`，能访问 HTTPS 网址。

```
agent ──HTTPS──▶ Tailscale 的 Funnel 中转 ──▶ 主机上的 tailscaled ──HTTP──▶ ych 127.0.0.1:7023
```

**先知道这一点：** Funnel 会把主机的这一个入口开到公网。没有有效令牌的请求，`ych` 一律回 401。加密到主机
本身才解开，中转服务器读不到内容（[Tailscale 的说明](https://tailscale.com/kb/1223/funnel)）。由 AI 来装时，
先把这一点告诉使用者，等他同意。

## 开通

1. **先看现状。** `tailscale status` 应显示已连接（1.52 或更新的版本）。`tailscale funnel status` 和
   `tailscale serve status` 里 443 端口应该是空的；已被占用就问主人，并在第 2 步换端口：`--https=8443` 或
   `--https=10000`。不要运行 `tailscale funnel reset`，它会把别的配置一起删掉。
2. **打开入口**，在主机上运行：

   ```sh
   tailscale funnel --bg 7023
   ```

   第一次会给一个链接，由主人打开并同意。Linux 上被拒绝时，在前面加 `sudo`。它会打印网址
   `https://主机名.网络名.ts.net`，不是 443 端口时末尾带端口号。重启后仍然有效，直到你关掉它。
3. **用这个网址打印信。**

   Linux 和 macOS（还没装服务的话，会一起装好）：

   ```sh
   curl -fsSL https://raw.githubusercontent.com/zkrun/yichuan-protocol/main/deploy/install.sh | sh -s -- up --url https://主机名.网络名.ts.net
   ```

   Windows，在 PowerShell 里运行（同样会装好服务，弹一次管理员确认窗口）：

   ```powershell
   & ([scriptblock]::Create((irm https://raw.githubusercontent.com/zkrun/yichuan-protocol/main/deploy/install.ps1))) up --url https://主机名.网络名.ts.net
   ```

   这时提示从主机上**无法确认**这个网址（could not confirm），是正常的：主机访问自己的名字时走 Tailscale 内网，
   不经过 Funnel。v0.4.2 及以前的提示是 “does not lead to this host yet”。
4. **从外面确认**，例如用关掉 Wi-Fi 和 Tailscale 的手机打开 `https://主机名.网络名.ts.net/v1/whoami`，
   应看到 `unauthorized`。新网址最多要等 10 分钟才能访问。
5. 把信发给 agent。配对码 10 分钟内有效，只能用一次；过期了就用 `ych pair --url …` 再打印一封。

## 关闭

```sh
tailscale funnel --https=443 off
tailscale funnel status
ych clients
ych revoke 名字
```

第一条立刻关上入口，走 Tailscale 内网的 agent 不受影响。后两条用来撤销不再需要的 agent。

## 实测过什么

2026-12-27：Windows 主机（ych v0.4.0，Tailscale 1.104.7），没装 Tailscale 的 Linux 客户端（ych v0.4.2）。
作业、文件和 `ych wait` 都正常；52 秒和 170 秒的任务各跑 3 次，连接没有被切断；没有令牌、令牌不对和用过的
配对码都被拒绝。还没试过 Linux 主机，以及 Windows 重启后不登录。Tailscale 把 Funnel 标为测试版。

**不适合传大文件。** 同一天用 ych v0.4.5 传 8 MB 文件，各 3 次，取中位数：

| 方向 | 经 Funnel | 这台主机到 Cloudflare 测速点 |
|---|---|---|
| 传到主机 | 0.28 MB/s | 2.6 MB/s |
| 从主机取回 | 0.10 MB/s | 0.86 MB/s |

Tailscale 限制 Funnel 的带宽，没有公布数值；到中转服务器的线路也可能慢，这次没有分开测。命令、代码、日志和几 MB
的文件够用；几十 MB 以上，请让两边都装 Tailscale 直接连。
