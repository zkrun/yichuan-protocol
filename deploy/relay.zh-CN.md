# 用自建中继接入

[English](relay.md)

适合主机和 agent 都只能往外连的情况。中继运行在你的一台服务器上，两边都要能用 HTTPS 连到它。
能用 Tailscale、能开端口，或能用 `ych up --url` 时，先用那些办法：中继要多维护一个服务。

```
agent ──WSS──▶ 中继 ◀──WSS── 主机
       └── 端到端加密，两边核对密钥 ──┘
```

中继只转发密文。它知道谁在什么时候连接、传了多少，读不到内容，也伪造不了请求。

主机、中继和 agent 都要 v0.4.0 或更新的版本。主机是 Linux（要有 systemd 和 sudo）、Windows 或 macOS 都行。

## 1. 在服务器上

用 [README](../README.zh-CN.md) 里的脚本安装 `ych`，不带 `-s -- up`。然后用你自己的域名运行：

```sh
ych relay init --url wss://relay.example.com/v1/relay
```

它写好 `~/.config/ych/relay.toml`，并打印两条命令：一条启动中继，监听 `127.0.0.1:7024`；另一条拿到主机上用。
用 systemd 之类的服务管理让中继一直运行，前面再放一个带证书的反向代理。用 Caddy 的话，整段配置就是：

```
relay.example.com {
    reverse_proxy 127.0.0.1:7024
}
```

不用反向代理时，在 `relay.toml` 里填 `cert` 和 `key`（PEM 文件），并把 `listen` 改成公网地址。

## 2. 在主机上

同样装好 `ych`，运行刚才打印的那条命令：

```sh
ych up --relay ych-relay-v1,…
```

`--relay` 后面那串包含中继的两个令牌，要像密码一样保管，不要发给 agent。命令会打印一封信，把信发给 agent。

## 3. 在 agent 的机器上

agent 照信里写的做（`ych join ychr1,…`）。设了 `HTTPS_PROXY` 就会走这个代理，除非 `NO_PROXY` 里列了中继的地址。

## 更多主机和 agent

- **再加一台主机：** 在服务器上运行 `ych relay add-room --url wss://relay.example.com/v1/relay`，重启中继，
  再用新命令做第 2 步。一台主机一个房间。
- **给同一台主机再加一个 agent：** 在主机上运行 `ych pair --relay`。
- **移除一个 agent：** 在主机上运行 `ych revoke 名字`。只有中继令牌的人只能进房间，进不了主机。
