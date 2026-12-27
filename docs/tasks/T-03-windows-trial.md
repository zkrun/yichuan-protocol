# T-03 Windows 主机实测：Tailscale 默认路线，以及 Funnel

给 Windows 电脑上的 AI。只测试和记录，**不改代码，不提交**。测两件事：

- **A**：照 README 的“Windows 主机”一节，能不能把这台电脑接给另一个 agent。A 通过才合并 PR #19。
- **B**：agent 装不了 Tailscale 时，能不能用 Tailscale Funnel 代替“自己的域名加隧道”。B 通过后，
  README 和介绍页才推荐它。

**要准备的：** 这台 Windows 10/11（x86_64）电脑，已登录 Tailscale，使用者在旁边点管理员确认；
一个 A 用的客户端（云端 agent，在同一个 Tailscale 网络里）；一个 B 用的客户端（**没有**连 Tailscale
的机器或沙箱，能访问外部 HTTPS）。没有 B 的客户端就只做到 B 的第 4 步，其余写“没做”。

**分工：** 标“主机”的由你做。标“客户端”的写成一段话，由使用者转给那边的 agent，再把结果带回来。

**规则：**

- 这个仓库是公开的。报告里不写真实主机名、IP、`.ts.net` 域名、配对码、令牌和用户名，用 `<host>`
  之类代替。
- 每一步记下原样命令、退出码、关键输出和耗时。失败了就停下来报告，不要自己绕过去再说“通过”。
- 配对码等于这个账号的全部权限：只交给使用者，不写进报告。

## A. Tailscale 默认路线

先在 PowerShell 里设好，后面都用它：`$ych = "$env:LOCALAPPDATA\Programs\ych\ych.exe"`。

1. 主机：确认原来没有装过。`Test-Path "$HOME\.config\ych"` 应为 `False`，`schtasks /Query /TN \ych`
   应报找不到。装过就停下来问使用者。
2. 主机：只看 [README 的“接上一台主机”](../../README.zh-CN.md#接上一台主机)，照“Windows 主机”的第 1 到
   3 步做。你应当先问使用者 agent 在哪里运行；这次的回答是“自己的服务器，能装 Tailscale”。
   记录：弹了几次管理员确认，第 2 步的退出码（应为 `0`），`daemonctl status` 的输出（应有
   `"ready":true`），哪一句看不懂，哪一步靠猜。
3. 主机：检查监听和防火墙。

   ```powershell
   Get-NetTCPConnection -State Listen | Where-Object LocalPort -in 7022,7023 | Select-Object LocalAddress,LocalPort
   Get-NetFirewallRule -DisplayName ych | Get-NetFirewallAddressFilter | Select-Object RemoteAddress
   ```

   7022 只应在 Tailscale 地址上，7023 只应在 `127.0.0.1` 上；规则应当只有一条，来源是
   `100.64.0.0/10`（可能显示成带掩码的写法）。
4. 使用者把信发给客户端。客户端照信做，`ych x <host> -- hostname` 应返回这台电脑的名字。
5. 客户端：跑一个长作业，中途断网 20 秒再恢复。返回 75 时用 `ych wait` 接着等，最后应看到 1 到 90，
   不缺不重。

   ```sh
   ych sh <host> <<'EOF'
   1..90 | ForEach-Object { $_; Start-Sleep 1 }
   EOF
   ```

6. 主机重启，**先不登录 Windows**，等 3 分钟。客户端运行 `ych x <host> -- hostname`，应直接成功。
   失败的话，登录后再试一次，两次结果都写下来。

## B. Tailscale Funnel（2026-12-27 通过，第 7 步没做）

Funnel 会把这台电脑的一个端口开到公网，外人没有令牌就进不来。**开始前向使用者说明这一点，得到同意
再做。** 先运行 `tailscale funnel status` 和 `tailscale serve status`，已有别的配置就停下来问使用者；
不要用 `tailscale funnel reset`，它会清掉别人的配置。

1. 主机：`tailscale funnel --bg 7023`，记下网址。第一次会给一个网页，请使用者打开并同意。
   记录需不需要管理员窗口。
2. 客户端（没连 Tailscale 的那台）：先看网址是不是真的走公网，`nslookup <网址里的域名>` 的结果
   **不能**是 `100.` 开头的地址，否则这次测的不是 Funnel。新网址最多要等 10 分钟才能解析。
3. 客户端：`curl -s -w '\n%{http_code}\n' https://<网址>/v1/whoami`，不带令牌，应得到 401。
4. 主机：`& $ych pair --url https://<网址>`。应打印一封信，不应有
   “does not lead to this host yet” 警告。（2026-12-27 实测：有这个警告是正常的，v0.4.3 起改了措辞，见
   [deploy/funnel.zh-CN.md](../../deploy/funnel.zh-CN.md)。）
5. 客户端：照信安装，再运行 `ych join <配对码> --as pub` 和 `ych x pub -- hostname`。
6. 客户端：长等待，每项做 3 次，记录实际耗时。

   ```sh
   time ych sh pub <<'EOF'
   Start-Sleep 52; 'ok'
   EOF
   ```

   再把 52 换成 170，返回 75 时用 `ych wait` 接着等，直到得到 `ok`。**主要看一次请求等 50 秒左右会不会
   被切断**；有重试或连接错误，原样写下来。
7. 主机重启，先不登录，等 3 分钟。客户端运行 `ych x pub -- hostname`，应直接成功。

## 收尾

1. 主机：`tailscale funnel --https=443 off`，确认 `tailscale funnel status` 里没有它了；客户端再访问一次
   网址，应该连不上。
2. 主机：`& $ych clients` 列出客户端，用 `& $ych revoke <名字>` 撤销 B 的那个。客户端再运行
   `ych x`，应该失败。
3. 问使用者 A 的连接要不要留。不留的话，在管理员 PowerShell 里运行仓库的
   `deploy\windows\uninstall.ps1`，再运行 `Remove-NetFirewallRule -DisplayName ych`。配置目录会保留，
   脚本会打印路径。

## 交付

一份表格：步骤、结果（通过 / 失败 / 没做）、耗时、备注；写明 Windows 版本、`ych --version` 和
`tailscale version`。另附你认为说明里最该改的三处。
