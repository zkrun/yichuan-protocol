//! `ych up` and `ych uninstall` on macOS (ADR-0026). The daemon is a launchd
//! system service that runs as this account, so that it also runs while
//! nobody is signed in. Only installing it needs sudo.
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, ensure};
use ych_platform::shim::sudo::effective_uid;

use super::host::{Setup, WorkDir, say};
use super::{UpOptions, valid_name};

const LABEL: &str = "io.github.zkrun.ychd";
pub(crate) const PLIST: &str = "/Library/LaunchDaemons/io.github.zkrun.ychd.plist";

/// `sh -c INSTALL sh NEW_PLIST PLIST LABEL BINARY`, as root. `bootout` returns
/// before the old daemon has gone, and until then `bootstrap` fails. The
/// application firewall, if it is on, lets only listed programs in, and
/// forgets a program that was replaced.
const INSTALL: &str = r#"
set -eu
umask 022
install -o root -g wheel -m 644 "$1" "$2"
launchctl enable "system/$3"
launchctl bootout "system/$3" 2>/dev/null || :
n=0
until out=$(launchctl bootstrap system "$2" 2>&1); do
    n=$((n + 1))
    if test "$n" -ge 60; then echo "$out" >&2; exit 1; fi
    sleep 0.5
done
fw=/usr/libexec/ApplicationFirewall/socketfilterfw
if "$fw" --getglobalstate 2>/dev/null | grep -qi enabled; then
    "$fw" --add "$4" >/dev/null && "$fw" --unblockapp "$4" >/dev/null ||
        echo "warning: the firewall of macOS did not accept ych; allow $4 in System Settings > Network > Firewall" >&2
fi
"#;

const REMOVE: &str = r#"
launchctl bootout "system/$2" 2>/dev/null
n=0
while launchctl print "system/$2" >/dev/null 2>&1; do
    n=$((n + 1))
    if test "$n" -ge 60; then echo "the service does not stop" >&2; exit 1; fi
    sleep 0.5
done
/usr/libexec/ApplicationFirewall/socketfilterfw --remove "$3" >/dev/null 2>&1
rm -f "$1"
"#;

fn xml(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// The property list of the service. Jobs live in process groups of their own
/// and outlast it (ADR-0005). launchd gives programs 256 open files, which
/// the jobs would inherit.
fn plist(account: &str, home: &Path, dir: &Path, shell: &str, log: &Path) -> String {
    let string = |s: &str| format!("<string>{}</string>", xml(s));
    let path = |p: &Path| string(&p.to_string_lossy());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>{label}
    <key>ProgramArguments</key>
    <array>
        {binary}
        <string>daemon</string>
        {config}
    </array>
    <key>UserName</key>{account}
    <key>EnvironmentVariables</key>
    <dict>
        <key>HOME</key>{home}
        <key>USER</key>{account}
        <key>LOGNAME</key>{account}
        <key>SHELL</key>{shell}
        <key>PATH</key><string>/usr/bin:/bin:/usr/sbin:/sbin</string>
    </dict>
    <key>WorkingDirectory</key>{home}
    <key>RunAtLoad</key><true/>
    <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
    <key>AbandonProcessGroup</key><true/>
    <key>ProcessType</key><string>Interactive</string>
    <key>Umask</key><integer>63</integer>
    <key>SoftResourceLimits</key><dict><key>NumberOfFiles</key><integer>10240</integer></dict>
    <key>StandardOutPath</key>{log}
    <key>StandardErrorPath</key>{log}
</dict>
</plist>
"#,
        label = string(LABEL),
        binary = path(&dir.join("ych")),
        config = path(&dir.join("daemon.toml")),
        account = string(account),
        home = path(home),
        shell = string(shell),
        log = path(log),
    )
}

/// Whether the service in `text` runs the daemon of this directory.
pub(crate) fn runs_daemon_of(text: &str, dir: &Path) -> bool {
    let arg = |name: &str| format!("<string>{}</string>", xml(&dir.join(name).to_string_lossy()));
    text.contains(&arg("ych")) && text.contains(&arg("daemon.toml"))
}

fn line_of(program: &str, args: &[&str]) -> Result<String> {
    let out =
        Command::new(program).args(args).stdin(Stdio::null()).output().with_context(|| format!("run {program}"))?;
    ensure!(out.status.success(), "{program} failed ({})", out.status);
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn host_name(opts: &UpOptions) -> Result<String> {
    let name = match &opts.host_name {
        Some(name) => name.clone(),
        None => line_of("/bin/hostname", &["-s"])?.to_lowercase(),
    };
    ensure!(valid_name(&name), "the host name {name:?} cannot go into a code; pass --host-name");
    Ok(name)
}

fn as_root(script: &str, args: &[&Path], label: &str) -> Result<()> {
    // The label goes between the plist and the binary, see the scripts.
    let (binary, files) = args.split_last().context("no binary")?;
    let status = Command::new("/usr/bin/sudo")
        .args(["/bin/sh", "-c", script, "sh"])
        .args(files)
        .arg(label)
        .arg(binary)
        .status()
        .context("run sudo")?;
    ensure!(
        status.success(),
        "sudo did not do it ({status}). The account must be an administrator of this Mac, and sudo asks for its \
         password in the terminal: if there was no question, the owner runs the same command in Terminal"
    );
    Ok(())
}

pub(crate) fn remove_service(binary: &Path) -> Result<()> {
    as_root(REMOVE, &[Path::new(PLIST), binary], LABEL)
}

/// The Mac cannot be reached while it sleeps.
fn sleep_note(cli: &crate::Cli) {
    let settings = line_of("/usr/bin/pmset", &["-g"]).unwrap_or_default();
    let minutes =
        settings.lines().find_map(|l| l.trim().strip_prefix("sleep ")?.split_whitespace().next()?.parse().ok());
    if minutes.is_some_and(|m: u32| m > 0) {
        say(
            cli,
            "note: this Mac goes to sleep when it is not used, and cannot be reached then. To keep it awake while it \
             has power: sudo pmset -c sleep 0",
        );
    }
}

/// Install the daemon on this Mac, try it, and print a pairing code.
pub(crate) async fn up(cli: &crate::Cli, opts: &UpOptions) -> Result<u8> {
    ensure!(
        effective_uid() != 0 || std::env::var_os("SUDO_USER").is_none(),
        "run ych up without sudo, as the account that the agent's commands shall use; it calls sudo itself"
    );
    let account = line_of("/usr/bin/id", &["-un"])?;
    let home = crate::home_dir().context("HOME is not set")?;
    // Checked first: everything after this changes something.
    let old = fs::read_to_string(PLIST).ok();
    let dir = home.join(".config/ych");
    ensure!(
        old.as_deref().is_none_or(|text| runs_daemon_of(text, &dir)),
        "{PLIST} runs the daemon of another account; only one can use this Mac. Nothing was changed"
    );
    let setup = Setup::prepare(opts, || host_name(opts), || Ok(account.clone()))?;

    let binary = setup.dir.join("ych");
    let new = fs::read(std::env::current_exe()?)?;
    let log = setup.cfg.state_dir.join("ychd.log");
    let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/zsh".into());
    // SHELL may differ from one terminal to the next; that is no reason to
    // ask for a password again.
    let wanted = plist(&account, &home, &setup.dir, &shell, &log);
    let same = |text: &str| {
        let but_shell = |t: &str| t.lines().filter(|l| !l.contains("<key>SHELL</key>")).collect::<Vec<_>>().join("\n");
        but_shell(text) == but_shell(&wanted)
    };
    let loaded = line_of("/bin/launchctl", &["print", &format!("system/{LABEL}")]).is_ok();

    let work = WorkDir::create(&setup.dir)?;
    if setup.unfinished().await
        || !loaded
        || !old.as_deref().is_some_and(same)
        || fs::read(&binary).ok().as_ref() != Some(&new)
    {
        setup.mark()?;
        eprintln!(
            "Installing ych as a service that also runs while nobody is signed in; sudo may ask for the password of \
             this account."
        );
        let file = work.0.join("ychd.plist");
        fs::write(&file, &wanted)?;
        // A rename, because macOS kills a program whose file was changed in place.
        let staged = work.0.join("ych");
        fs::OpenOptions::new().write(true).create_new(true).mode(0o700).open(&staged)?.write_all(&new)?;
        // launchd opens the log; it must exist as a file of this account.
        crate::create_config_dir(&setup.cfg.state_dir)?;
        fs::OpenOptions::new().append(true).create(true).mode(0o600).open(&log)?;
        let previous = work.0.join("ych.previous");
        let had = fs::rename(&binary, &previous).is_ok();
        fs::rename(&staged, &binary)?;
        if let Err(e) = as_root(INSTALL, &[&file, Path::new(PLIST), &binary], LABEL) {
            // The daemon that still runs keeps its program and its config.
            if had {
                fs::rename(&previous, &binary)?;
            }
            setup.undo()?;
            return Err(e);
        }
    } else {
        say(cli, "ych is installed and runs already; no installation needed.");
    }
    sleep_note(cli);
    if setup.tailnet() && Path::new("/Applications/Tailscale.app").is_dir() {
        say(
            cli,
            "note: the Tailscale app connects when its user signs in. After a restart this Mac cannot be reached over \
             Tailscale before that.",
        );
    }
    setup.finish(cli, opts, work).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_service_runs_this_accounts_daemon() -> Result<()> {
        let home = Path::new("/Users/a & b");
        let dir = home.join(".config/ych");
        let text = plist("ab", home, &dir, "/bin/zsh", &dir.join("state/ychd.log"));
        assert!(runs_daemon_of(&text, &dir));
        assert!(!runs_daemon_of(&text, Path::new("/Users/c/.config/ych")));
        let file = std::env::temp_dir().join(format!("ych-plist-{}.plist", std::process::id()));
        fs::write(&file, &text)?;
        let lint = line_of("/usr/bin/plutil", &["-lint", &file.to_string_lossy()]);
        let label = line_of("/usr/bin/plutil", &["-extract", "Label", "raw", &file.to_string_lossy()]);
        fs::remove_file(&file)?;
        lint?;
        assert_eq!(label?, LABEL);
        assert!(PLIST.ends_with(&format!("/{LABEL}.plist")));
        Ok(())
    }
}
