# T-01 接入实测：两步接入，以及 Tailscale Funnel

给执行实测的 AI。只测试和记录，**不改代码，不提交**。测两件事：别人照着说明能不能接上；
Funnel 能不能承受驿传的长等待。

**要准备的（由项目主人指定）：** 一台可以随便折腾的 Linux 主机（有 systemd，能用 sudo），一台
没装过 `ych` 的客户端。动手前先说清楚你要用哪台主机，得到同意再开始。

**记录规则：** 这个仓库是公开的。报告里不写真实主机名、IP、`.ts.net` 域名、配对码、令牌和
用户名，用 `<host>` 之类代替。每一步写下原样命令、退出码和关键输出；卡住了也要写，
不要自己绕过去再说“通过”。

## A. 两步接入（v0.2.0 及以后）

**A 的客户端必须能直接连到主机的 7022 端口**：两台在同一个 Tailscale 网络或同一个内网；或者主机
放行 TCP 7022，并用 `ych up --addr 公网地址`。两样都做不到就跳过 A，等 v0.3.0 做 B。
另外从 v0.3.0 起，请先故意用一次连不上的内网地址，看 `ych up` 的警告和 `ych join` 的报错能不能
让你知道下一步做什么。

1. 主机：记下 `systemctl status ychd.service` 的结果，确认原来没有装过。
2. 只看[介绍页](https://yichuan-protocol.pages.dev/)和 README 的“接上一台主机”，照着做，不看别的文档。
3. 记录：总共用了几条命令、几分钟，哪一句看不懂，哪一步靠猜。
4. （`demo` 换成信里的主机名。）客户端运行 `ych x demo -- uname -a`，再运行
   `ych sh demo <<'EOF'`，内容为 `for i in $(seq 1 90); do echo $i; sleep 1; done`。
   中途断开客户端网络 20 秒再恢复，用 `ych wait demo <作业号>` 接着等。应看到 1 到 90，不缺不重。
5. 用同一个配对码在另一个空目录里再运行一次 `ych join --here <配对码>`（v0.2.0 没有 `--here`，去掉它），
   应该被拒绝，说配对码无效、已用过或过期。
6. 主机重启后，`ych x demo -- uptime` 应该直接可用。
7. v0.3.0 起：换一个目录再运行 `ych x demo -- uptime`，应该照样可用。主机上 `ych clients` 找到这个
   客户端，`ych revoke <名字>` 之后，客户端应该立刻被拒绝。

## B. Tailscale Funnel（`ych up --url`，v0.3.0 及以后）

Funnel 会把主机上的一个端口开到公网。**先运行 `tailscale funnel status` 和 `tailscale serve status`**，
如果已有别的配置，停下来问主人；不要用 `tailscale funnel reset`，它会清掉别人的配置。

1. 主机：`tailscale funnel --bg 7023`，记下它给出的网址。提示要先在后台开启 Funnel 的话，请主人开。
2. 主机：`ych up --url https://<那个网址>`。记录有没有 “does not lead to this host yet” 警告。
3. 主机：`ss -ltnp` 里 7023 只应监听 `127.0.0.1`；新装的主机不应有 7022。
4. 客户端**退出 Tailscale**（或用一台没装 Tailscale 的机器），运行 `ych join <配对码> --as pub`。
5. 长等待，每项做 3 次，记录实际耗时：
   - `time ych sh pub <<'EOF'`，内容为 `sleep 52; echo ok`；
   - 同样方式运行 `sleep 170; echo ok`，返回 75 时用 `ych wait` 接着等，直到得到 `ok`。

   主要看单个请求等 50 秒左右会不会被 Funnel 切断。
6. 传一个 50 MB 的文件上去再取回来，核对 sha256，记录速度。
7. 不带令牌访问 `https://<网址>/v1/whoami`，应得到 401。
8. 收尾：`tailscale funnel --https=443 off`，确认 `tailscale funnel status` 里没有它了，并从公网
   再访问一次，应该连不上。

## 交付

一份表格：步骤、结果（通过 / 失败 / 没做）、耗时、备注；另附你认为说明里最该改的三处。
B 的第 5 步没有全部通过之前，README 和介绍页不推荐 Funnel。
