# A Mac as the host

[中文](macos.zh-CN.md)

**Experimental.** The full tests, the installation and every way to connect run on macOS 15 in
CI, but nobody has used it on a real Mac yet. If something fails, please open an issue.

You need macOS 13 or later on Apple silicon and an administrator account. On an Intel Mac, build
it with `cargo install --locked --git https://github.com/zkrun/yichuan-protocol ych-cli`, then
run `ych up`.

In Terminal, as the account the agent's commands shall use, without `sudo` in front:

```sh
curl -fsSL https://raw.githubusercontent.com/zkrun/yichuan-protocol/main/deploy/install.sh | sh -s -- up
```

`sudo` asks for the password of the account once, to install the service. The options after `up`
are those of the [README](../README.md#connect-a-host).

## Before you rely on it

- **Sleep.** A sleeping Mac cannot be reached. To keep it awake while it has power:
  `sudo pmset -c sleep 0`. A closed laptop sleeps all the same.
- **Restart.** The service starts with the Mac, before anyone signs in. With FileVault that is
  only after somebody has typed a password at the Mac.
- **Tailscale.** The app connects when its user signs in, so after a restart the Mac cannot be
  reached over Tailscale until then.
- **Protected folders.** macOS keeps the Desktop, Documents, Downloads, external disks and other
  apps' data from background programs. Commands there end with `Operation not permitted`. Work in
  another folder, such as `~/code`, or add `~/.config/ych/ych` under System Settings > Privacy &
  Security > Full Disk Access. This may be needed again after an update, because `ych` is not
  signed with a developer certificate.
- **Desktop session.** Commands run outside it. The login keychain, and with it saved Git
  passwords and signing keys, may not be available, and programs with windows may not start.

## What is missing

Terminal jobs (`--pty`) are not supported. A program that waits for input without printing a
prompt is not noticed. Answering prompts with `--pipe` and `ych in` works. Scripts run in the
`bash` found first in `PATH`; the one that comes with macOS is version 3.2.

## Files and commands

| | |
|---|---|
| Update | the command above, with `up --no-code` at the end |
| Remove | `ych uninstall`; with `--purge` it also stops all jobs and deletes keys and history |
| Service | `/Library/LaunchDaemons/io.github.zkrun.ychd.plist` |
| State | `sudo launchctl print system/io.github.zkrun.ychd` |
| Log | `~/.config/ych/state/ychd.log` |
