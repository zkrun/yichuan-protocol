# 用 Mac 当主机

[English](macos.md)

**实验性支持。** 全部测试、安装过程和每种连接方式都在 CI 的 macOS 15 上跑过，但还没有人在真的 Mac 上用过。
遇到问题请提 issue。

需要 Apple 芯片、macOS 13 或更新的版本，以及管理员账号。Intel 的 Mac 要自己编译：
`cargo install --locked --git https://github.com/zkrun/yichuan-protocol ych-cli`，再运行 `ych up`。

用将来执行命令的那个账号打开“终端”，运行下面这条命令，前面不要加 `sudo`：

```sh
curl -fsSL https://raw.githubusercontent.com/zkrun/yichuan-protocol/main/deploy/install.sh | sh -s -- up
```

安装服务时，`sudo` 会问一次这个账号的密码。`up` 后面能加的选项见
[README](../README.zh-CN.md#接上一台主机)。

## 长期用之前要知道

- **睡眠。** Mac 睡着了就连不上。想让它插着电时不睡：`sudo pmset -c sleep 0`。笔记本合上盖子还是会睡。
- **重启。** 服务随系统启动，不用登录。开了 FileVault 的话，要先有人在 Mac 前输入密码。
- **Tailscale。** 它的 app 要等用户登录后才连接，所以重启后、登录前，走 Tailscale 连不上。
- **受保护的文件夹。** macOS 不让后台程序读写桌面、文稿、下载、外接磁盘和其他 app 的数据，命令会报
  `Operation not permitted`。可以换个文件夹干活，例如 `~/code`；或者在“系统设置 > 隐私与安全性 >
  完全磁盘访问权限”里加上 `~/.config/ych/ych`。`ych` 没有开发者签名，升级后可能要重新加一次。
- **桌面会话。** 命令不在桌面会话里运行，可能用不了登录钥匙串，也就用不了里面存的 Git 密码和签名密钥；
  带窗口的程序也可能打不开。

## 还缺什么

不支持终端作业（`--pty`）。程序在等输入却没打印提示时，发现不了。用 `--pipe` 和 `ych in` 回答提示是可以的。
脚本用 `PATH` 里第一个 `bash` 运行，macOS 自带的是 3.2 版。

## 文件和命令

| | |
|---|---|
| 升级 | 上面那条命令，末尾换成 `up --no-code` |
| 卸载 | `ych uninstall`；加 `--purge` 会停掉作业，连密钥和历史一起删除 |
| 服务 | `/Library/LaunchDaemons/io.github.zkrun.ychd.plist` |
| 状态 | `sudo launchctl print system/io.github.zkrun.ychd` |
| 日志 | `~/.config/ych/state/ychd.log` |
