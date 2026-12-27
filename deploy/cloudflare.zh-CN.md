# 用 Cloudflare 隧道接入

[English](cloudflare.md)

适合只能访问 HTTPS 的 agent，而且你有自己的域名，托管在 Cloudflare。没有域名，平台也不会代附令牌时，
用 [Tailscale Funnel](funnel.zh-CN.md) 更简单。

```
agent ──HTTPS──▶ Cloudflare ──隧道──▶ 主机上的 cloudflared ──HTTP──▶ ych 127.0.0.1:7023
```

**先知道这一点：** 加密在 Cloudflare 那里就解开了，所以 Cloudflare 看得到内容；由平台代附令牌时，平台也看得到。
没有有效令牌的请求，`ych` 一律回 401。

下面用 `ych-主机.example.com` 代表你给主机起的域名。

## 开通

需要 v0.3.0 或更新的版本。

1. **设好隧道。** 主机上已经有 `cloudflared` 隧道就接着用，加一条规则就行。改之前先备份隧道配置。
   用 `cloudflared tunnel run --token-file …` 运行的隧道，规则在 Cloudflare 后台或 API 里改，
   本地的 `config.yml` 不起作用。在最后那条兜底规则之前加：

   ```
   hostname: ych-主机.example.com
   service:  http://127.0.0.1:7023
   ```

   再加一条开启代理的 DNS 记录：`ych-主机` → `CNAME 隧道ID.cfargotunnel.com`。
2. **打印信**，在主机上运行：

   ```sh
   ych up --url https://ych-主机.example.com
   ```

   它会设好只在本机监听的 7023 端口，打印一封带配对码的信。Windows 主机的做法见
   [windows.md](windows.md) 的 cloudflared 一节。
3. **检查。** 在另一台机器上运行，应该返回 401，说明这条路通到了 `ych`：

   ```sh
   curl -s https://ych-主机.example.com/v1/whoami
   ```

   ```
   {"error":{"code":"unauthorized","msg":"invalid or missing bearer token","retry":false}}
   ```
4. **把信原样发给 agent。** 它运行 `ych join`，自己生成令牌，就接上了。

## 由平台代附令牌

有些平台会替沙箱在请求里加上令牌，沙箱里就什么都不用放。这时不用配对码，自己生成令牌：

1. 在主机上运行 `ych token new 调用方 --out 文件`。令牌写进这个文件，只有你能读；主机上只存它的哈希，
   改动对下一个请求就生效。一台主机用一个令牌。
2. 把令牌存进平台的密钥管理，不要贴进聊天或日志。
3. 在平台上把令牌只绑定到 `ych-主机.example.com`，方式选 Bearer，验证身份的网址填
   `https://ych-主机.example.com/v1/whoami`。
4. 附上令牌后，`whoami` 返回 200，里面有 `host` 和 `host_id`。记下 `host_id`，以后每次请求都放在
   `Ych-Expected-Host` 里，用来确认连到的是这台主机。

`ych token list` 列出名字和哈希，`ych token revoke 调用方` 撤销。这几条命令读 `~/.config/ych/daemon.toml`，
放在别处时用 `--daemon-config 路径` 指定。

## 手动配置主机

`ych up --url` 已经包含这一步，想自己写配置时才需要。用主机上平时登录的账号操作，文件放在 `~/.config/ych/`：

```
ych                            # 程序
daemon.toml
host.cert.pem host.key.pem     # ych keygen --name host --out .
authorized_clients             # 只用令牌时可以是空的
tokens                         # 只存哈希
state/
```

只用令牌的 `daemon.toml`：

```toml
name = "主机名"
run_as = "用户名"
state_dir = "state"
cert = "host.cert.pem"
key = "host.key.pem"
authorized_clients = "authorized_clients"
tokens = "tokens"

[[listen]]
addr = "127.0.0.1:7023"
auth = "bearer"
tls = false            # 只允许用在本机地址上，否则拒绝启动
```

- 密钥模式的监听（`auth = "key"`，例如 Tailscale 地址的 7022 端口）可以同时保留，一个监听只用一种方式。
- systemd 用 [ychd.service](ychd.service)，填好 `User=` 和两个路径。
- 以后运行 `ych enroll` 会保留这份配置，只在 SSH 地址没有监听时加一个，旧文件存为 `daemon.toml.before-enroll`。

**SELinux（Oracle Linux、RHEL、Fedora）：** 服务报 `203/EXEC Permission denied`，是程序文件的标签不对。
`ych enroll` 会自动处理；手动修复：

```sh
sudo semanage fcontext -a -t bin_t '/home/用户名/\.config/ych/ych' \
  || sudo semanage fcontext -m -t bin_t '/home/用户名/\.config/ych/ych'
sudo restorecon -F /home/用户名/.config/ych/ych
```

没有 `semanage` 时，`ych enroll` 改用 `chcon`，这样的标签不持久。装好 `policycoreutils-python-utils` 后再运行一次
`ych enroll`。

## 实测过什么

2026-12-18，一条隧道，Oracle ARM 主机：

| 内容 | 结果 |
|---|---|
| 经隧道访问 `whoami`，由平台代附令牌 | 200 |
| 对运行中的作业等 55 秒（服务端上限） | 约 55 秒后返回 200，作业仍是 `running` |
| 主机拖 60、95、105 秒才回复 | 200 |
| 主机拖 130 秒才回复 | 约 125 秒后 Cloudflare 返回 `524` |

Cloudflare 在 120 到 125 秒左右切断请求。`ych` 单次请求最多等 50 秒，余量足够，不用调整。
