# P2-10 Cloudflare 部署文档与实测

- 阶段 / 波次：P2 / 3
- 依赖：P2-01
- 建议执行者：**需要能访问你的机器和 Cloudflare 账号，所以由你本人或你指定的 AI 在你的环境里执行**
- 预估：2 h

## 目标
- mini：在现有隧道里加 ingress；oci 和 win 各自部署 cloudflared。
- 子域名用 `ych-<host>.<域名>`；在平台上逐个登记主机名和 token，`/v1/whoami` 探测返回 2xx。
- 实测平台代理的单次请求最长能撑多久、是否支持 WebSocket，据此调整 `MAX_POLL`。

## 可改
- deploy/cloudflare.md（新建）、STATUS.md

## 完成标准
- [ ] 三台主机的 whoami 经平台注入都能成功
- [ ] 代理超时实测值记入 STATUS；如果需要改 `MAX_POLL`，交给集成者处理
- [ ] 文档里不出现真实域名、token 或 IP
