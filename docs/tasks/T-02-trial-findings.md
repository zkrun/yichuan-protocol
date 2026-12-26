# T-02 T-01 接入实测发现的三个问题

实测版本：main 648d8b4，ych 0.2.0。主机 Linux x86_64（经 Tailscale 直连 7022），客户端
Windows 笔记本，PowerShell。交付：一个草稿 PR，每个问题一个提交，附复现步骤和测试。
不改协议格式；如确需改，先在 PR 里说明。

## 1. `--stdin` 启动的作业立即结束（最优先）

- 现象：在 Windows 上用 `ych x demo --stdin` 启动长作业（循环输出 1 到 90，每秒一行），约 0.1 秒
  结束，输出 0 字节。同一脚本用 PowerShell 管道送入时正常，中途断网约 21 秒也能续上。
- 要求：先复现并查明原因，再修。读不到内容时报错退出，不启动空作业。
- 查明：`--stdin 文件` 是**作业的输入**，不是脚本。`ych sh HOST --stdin 脚本` 仍从本机标准输入
  读脚本；从工具里调用时标准输入是空的而且不是终端，于是发出一个空脚本，主机立即以退出码 0
  结束它。与操作系统无关，Linux 上同样复现。空文件给 `--stdin` 的结果相同。
- 处理：脚本或 `--stdin` 文件没有内容时，客户端在发请求之前报错，退出码 255。

## 2. Windows 脚本带 CRLF

- 现象：PowerShell 管道送的脚本末尾带 `\r`，远端 bash 报 `$'\r': command not found`，退出码 127。
- 要求：客户端送脚本给 Linux 主机前把 CRLF 转成 LF，或检测到 `\r` 时明确提示；理由写在 PR 里。
- 处理：`ych sh` 的脚本含 CRLF 时查一次 `hello`（有缓存），主机不是 Windows 就转成 LF，并去掉开头的
  BOM；主机是 Windows 则原样发送。`--stdin` 文件是数据，不改，只在标准错误里提示。

## 3. Windows 客户端没有预编译版本

- 现象：没有 MSVC `link.exe` 的 Windows 上 `cargo install` 失败，普通用户装不上。
- 要求：Release 的 CI 增加 Windows x86_64 构建，产物 `ych-windows-x86_64.exe`，写入 `SHA256SUMS`；
  README 补上 Windows 的下载和校验方法。不手传本地构建的文件。
- 处理：`release.yml` 增加 `windows` 作业（全部测试、静态链接 C 运行时、按 README 的命令安装并冒烟），
  见 ADR-0021。下一个版本（v0.3.0）起才有这个文件。

不在本卡：内网地址警告，已在 PR #8。
