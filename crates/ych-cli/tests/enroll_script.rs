//! deploy/enroll.sh against stubbed sudo/systemctl (card P2-20): existing
//! daemon.toml and unit handling, refusal codes, and that a refusal leaves
//! every deployment file byte-identical and only reloads systemd. Linux only
//! (bash, flock, the real ych binary).
#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

type R = Result<(), Box<dyn std::error::Error>>;
type State = BTreeMap<String, Option<Vec<u8>>>;

const YCH: &str = env!("CARGO_BIN_EXE_ych");
const CLIENT: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const SSH: &str = "198.51.100.9 50000 100.64.0.7 22";
const FILES: [&str; 6] =
    ["daemon.toml", "daemon.toml.before-enroll", "host.cert.pem", "host.key.pem", "ych", "authorized_clients"];

const BEARER: &str = "name = \"oci\"\nstate_dir = \"state\"\ncert = \"host.cert.pem\"\nkey = \"host.key.pem\"\n\
authorized_clients = \"authorized_clients\"\ntokens = \"tokens\"\n\n[[listen]]\naddr = \"127.0.0.1:7023\"\n\
auth = \"bearer\"\ntls = false\n";
const KEY_BLOCK: &str = "\n[[listen]]\naddr = \"100.64.0.7:7022\"\nauth = \"key\"\n";

struct Host {
    root: PathBuf,
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

struct Run {
    code: Option<i32>,
    stdout: String,
}

fn read_opt(path: &Path) -> Option<Vec<u8>> {
    match std::fs::read(path) {
        Ok(b) => Some(b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => panic!("read {}: {e}", path.display()),
    }
}

impl Host {
    fn new(tag: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let root = std::env::temp_dir().join(format!("ych-enroll-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("bin"))?;
        std::fs::create_dir_all(root.join("home/.config/ych"))?;
        let host = Host { root };
        // sudo logs each command, then runs it.
        host.stub(
            "sudo",
            &format!("[ \"$1\" = -n ] && shift\necho \"$*\" >> \"{}/sudo.log\"\nexec \"$@\"\n", host.root.display()),
        )?;
        // ExecStart over D-Bus: busctl_ExecStart, or no command when unset.
        host.stub(
            "busctl",
            &format!("cat \"{0}/busctl_ExecStart\" 2>/dev/null || echo 'a(sasbttttuii) 0'\n", host.root.display()),
        )?;
        host.stub("selinuxenabled", "exit 1\n")?;
        // `show -p PROP --value UNIT` prints show_PROP (systemd's default for
        // an unknown unit when unset); other verbs are logged.
        host.stub(
            "systemctl",
            &format!(
                "if [ \"$1\" = show ]; then cat \"{0}/show_$3\" 2>/dev/null || echo control-group; exit 0; fi\n\
                 echo \"$*\" >> \"{0}/systemctl.log\"\n",
                host.root.display()
            ),
        )?;
        host.set_show("KillMode", "process")?;
        host.set_show("User", &whoami()?)?;
        host.set_exec_start(&host.cfg().join("ych"))?;
        Ok(host)
    }

    fn stub(&self, name: &str, body: &str) -> R {
        let path = self.root.join("bin").join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}"))?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
        Ok(())
    }

    fn set_show(&self, prop: &str, value: &str) -> R {
        std::fs::write(self.root.join(format!("show_{prop}")), format!("{value}\n"))?;
        Ok(())
    }

    /// `ExecStart` as `busctl get-property` prints it.
    fn set_busctl_exec(&self, commands: &[(&Path, &[&str])]) -> R {
        let mut out = format!("a(sasbttttuii) {}", commands.len());
        for (path, argv) in commands {
            out.push_str(&format!(" \"{}\" {}", path.display(), argv.len()));
            for a in *argv {
                out.push_str(&format!(" \"{a}\""));
            }
            out.push_str(" false 0 0 0 0 0 0 0");
        }
        std::fs::write(self.root.join("busctl_ExecStart"), format!("{out}\n"))?;
        Ok(())
    }

    fn set_exec_start(&self, path: &Path) -> R {
        let (bin, toml) = (self.cfg().join("ych"), self.cfg().join("daemon.toml"));
        let (bin, toml) = (bin.display().to_string(), toml.display().to_string());
        self.set_busctl_exec(&[(path, &[bin.as_str(), "daemon", toml.as_str()])])
    }

    fn cfg(&self) -> PathBuf {
        self.root.join("home/.config/ych")
    }

    fn unit(&self) -> PathBuf {
        self.root.join("ychd.service")
    }

    /// The unit enroll.sh would write.
    fn rendered_unit(&self) -> Result<String, Box<dyn std::error::Error>> {
        Ok(include_str!("../../../deploy/ychd.service")
            .replace("$run_as", &whoami()?)
            .replace("$HOME", &self.root.join("home").display().to_string()))
    }

    fn write(&self, name: &str, text: &str) -> R {
        std::fs::write(self.cfg().join(name), text)?;
        Ok(())
    }

    /// Existing host keys, binary, clients, backup and unit, so a refusal
    /// can be shown to replace none of them.
    fn seed_installed(&self) -> R {
        let out = Command::new(YCH).args(["keygen", "--name", "host", "--out"]).arg(self.cfg()).output()?;
        assert!(out.status.success());
        self.write("ych", "old binary\n")?;
        self.write("authorized_clients", "SHA256:old role=admin\n")?;
        self.write("daemon.toml.before-enroll", "old backup\n")?;
        std::fs::write(self.unit(), self.rendered_unit()?)?;
        Ok(())
    }

    fn state(&self) -> State {
        let mut s: State = FILES.iter().map(|f| (f.to_string(), read_opt(&self.cfg().join(f)))).collect();
        s.insert("unit".into(), read_opt(&self.unit()));
        s
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.root.join("systemctl.log")).unwrap_or_default()
    }

    fn read(&self, name: &str) -> Option<String> {
        read_opt(&self.cfg().join(name)).map(|b| String::from_utf8_lossy(&b).into_owned())
    }

    /// Run enroll.sh as `ych enroll` would, with `binary` as the upload.
    fn enroll(&self, binary: &Path) -> Result<Run, Box<dyn std::error::Error>> {
        self.enroll_pinned(binary, "")
    }

    fn enroll_pinned(&self, binary: &Path, pin: &str) -> Result<Run, Box<dyn std::error::Error>> {
        self.run(binary, CLIENT, pin, "")
    }

    /// As `ych up --url` would: no client, a bearer listener on loopback.
    fn up_bearer(&self) -> Result<Run, Box<dyn std::error::Error>> {
        self.run(Path::new(YCH), "", "", "1")
    }

    fn run(&self, binary: &Path, client: &str, pin: &str, bearer: &str) -> Result<Run, Box<dyn std::error::Error>> {
        let script = include_str!("../../../deploy/enroll.sh")
            .replace("@UNIT@", include_str!("../../../deploy/ychd.service").trim_end())
            .replace("/etc/systemd/system/ychd.service", &self.unit().display().to_string());
        let bytes = std::fs::read(binary)?;
        let mut child = Command::new("bash")
            .arg("-c")
            .arg(&script)
            .env_clear()
            .env("HOME", self.root.join("home"))
            .env("PATH", format!("{}:/usr/bin:/bin", self.root.join("bin").display()))
            .env("SSH_CONNECTION", SSH)
            .env("YCH_UP_BEARER", bearer)
            .env("REAL_YCH", YCH)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let mut stdin = child.stdin.take().ok_or("stdin")?;
        stdin.write_all(format!("oci\n{client}\n{pin}\n{}\n", bytes.len()).as_bytes())?;
        stdin.write_all(&bytes)?;
        drop(stdin);
        let out = child.wait_with_output()?;
        Ok(Run { code: out.status.code(), stdout: String::from_utf8_lossy(&out.stdout).into_owned() })
    }

    /// A refusal: exit `code`, nothing on stdout, every deployment file as in
    /// `before`, and systemd only reloaded.
    fn assert_refused(&self, tag: &str, run: &Run, code: i32, before: &State) {
        assert_eq!(run.code, Some(code), "{tag}: stdout {:?}", run.stdout);
        assert_eq!(run.stdout, "", "{tag}: a refusal prints no fingerprint");
        let after = self.state();
        for (name, was) in before {
            assert_eq!(after.get(name), Some(was), "{tag}: {name} changed");
        }
        let log = self.log();
        assert!(log.lines().all(|l| l == "daemon-reload"), "{tag}: systemctl beyond reload: {log:?}");
    }
}

fn whoami() -> Result<String, Box<dyn std::error::Error>> {
    Ok(String::from_utf8(Command::new("id").arg("-un").output()?.stdout)?.trim().to_owned())
}

fn fingerprint(run: &Run) -> bool {
    run.stdout.starts_with("SHA256:") && run.stdout.lines().count() == 1
}

/// The upload wraps the real binary and appends to daemon.toml right after
/// the decision, as another tool saving the file would.
fn racing_wrapper(h: &Host) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let wrapper = h.root.join("wrapper");
    std::fs::write(
        &wrapper,
        "#!/bin/sh\nif [ \"$1\" = enroll-config ]; then \"$REAL_YCH\" \"$@\"; rc=$?; \
         printf '# edited\\n' >> \"$HOME/.config/ych/daemon.toml\"; exit $rc; fi\nexec \"$REAL_YCH\" \"$@\"\n",
    )?;
    Ok(wrapper)
}

#[test]
fn fresh_install_writes_config_and_unit() -> R {
    let h = Host::new("fresh")?;
    let run = h.enroll(Path::new(YCH))?;
    assert_eq!(run.code, Some(0));
    assert!(fingerprint(&run), "{:?}", run.stdout);
    assert!(h.read("daemon.toml").ok_or("daemon.toml")?.contains("addr = \"100.64.0.7:7022\""));
    assert_eq!(std::fs::read_to_string(h.unit())?.trim_end(), h.rendered_unit()?.trim_end());
    assert!(h.read("host.key.pem").is_some() && h.read("authorized_clients").is_some());
    assert!(h.log().contains("restart ychd.service"));
    Ok(())
}

#[test]
fn up_with_a_public_url_listens_on_loopback_only() -> R {
    let h = Host::new("url")?;
    let run = h.up_bearer()?;
    assert_eq!(run.code, Some(0));
    let config = h.read("daemon.toml").ok_or("daemon.toml")?;
    assert!(config.ends_with("[[listen]]\naddr = \"127.0.0.1:7023\"\nauth = \"bearer\"\ntls = false\n"), "{config}");
    assert_eq!(config.matches("[[listen]]").count(), 1, "{config}");
    assert_eq!(h.read("authorized_clients").as_deref(), Some(""), "no client yet");
    // Again: nothing changes. An enrolled host keeps its key listener.
    assert_eq!(h.up_bearer()?.code, Some(0));
    assert_eq!(h.read("daemon.toml"), Some(config));
    let h = Host::new("url-added")?;
    assert_eq!(h.enroll(Path::new(YCH))?.code, Some(0));
    let clients = h.read("authorized_clients");
    assert_eq!(h.up_bearer()?.code, Some(0));
    let config = h.read("daemon.toml").ok_or("daemon.toml")?;
    assert!(config.contains("100.64.0.7:7022") && config.contains("127.0.0.1:7023"), "{config}");
    assert_eq!(h.read("authorized_clients"), clients);
    Ok(())
}

#[test]
fn hand_written_bearer_config_gains_a_key_listener_once() -> R {
    let h = Host::new("bearer")?;
    h.seed_installed()?;
    std::fs::remove_file(h.cfg().join("daemon.toml.before-enroll"))?;
    h.write("daemon.toml", BEARER)?;
    // A hand-written unit that differs from the template but loads correctly.
    std::fs::write(h.unit(), "[Service]\n# hand-written\n")?;
    let keys = (h.read("host.cert.pem"), h.read("host.key.pem"));
    let run = h.enroll(Path::new(YCH))?;
    assert_eq!(run.code, Some(0));
    assert!(fingerprint(&run));
    let merged = format!("{BEARER}{KEY_BLOCK}");
    assert_eq!(h.read("daemon.toml").as_deref(), Some(merged.as_str()));
    assert_eq!(h.read("daemon.toml.before-enroll").as_deref(), Some(BEARER));
    assert_eq!(std::fs::read_to_string(h.unit())?, "[Service]\n# hand-written\n", "unit is never rewritten");
    assert_eq!((h.read("host.cert.pem"), h.read("host.key.pem")), keys, "host identity kept");
    assert_eq!(std::fs::read(h.cfg().join("ych"))?, std::fs::read(YCH)?, "binary updated");
    assert!(h.read("authorized_clients").ok_or("clients")?.contains(CLIENT));
    // Again: nothing changes.
    std::fs::remove_file(h.cfg().join("daemon.toml.before-enroll"))?;
    let again = h.enroll(Path::new(YCH))?;
    assert_eq!(again.code, Some(0));
    assert_eq!(h.read("daemon.toml").as_deref(), Some(merged.as_str()));
    assert!(h.read("daemon.toml.before-enroll").is_none());
    Ok(())
}

#[test]
fn config_refusals_change_nothing() -> R {
    let cases: [(&str, String, i32); 6] = [
        (
            "port",
            BEARER.replace("127.0.0.1:7023\"\nauth = \"bearer\"\ntls = false", "100.64.0.7:7022\"\nauth = \"bearer\""),
            7,
        ),
        ("dualstack", format!("{BEARER}\n[[listen]]\naddr = \"[::]:7022\"\nauth = \"bearer\"\n"), 7),
        ("mapped", format!("{BEARER}\n[[listen]]\naddr = \"[::ffff:100.64.0.7]:7022\"\nauth = \"bearer\"\n"), 7),
        ("paths", BEARER.replace("cert = \"host.cert.pem\"", "cert = \"/etc/ych/host.cert.pem\""), 9),
        (
            "inline",
            "name = \"h\"\nstate_dir = \"s\"\ncert = \"host.cert.pem\"\nkey = \"host.key.pem\"\n\
             authorized_clients = \"authorized_clients\"\n\
             listen = [{ addr = \"127.0.0.1:7023\", auth = \"bearer\", tls = false }]\n"
                .to_owned(),
            8,
        ),
        ("invalid", "name = 1\n".to_owned(), 8),
    ];
    for (tag, config, code) in cases {
        let h = Host::new(tag)?;
        h.seed_installed()?;
        h.write("daemon.toml", &config)?;
        let before = h.state();
        let run = h.enroll(Path::new(YCH))?;
        h.assert_refused(tag, &run, code, &before);
    }
    Ok(())
}

#[test]
fn units_systemd_loads_differently_are_refused() -> R {
    // Each case: a drop-in makes systemd load the template-identical unit
    // differently.
    for tag in ["killmode", "user", "path", "two-execstart", "spaced-arg", "no-execstart"] {
        let h = Host::new(&format!("unit-{tag}"))?;
        h.seed_installed()?;
        h.write("daemon.toml", BEARER)?;
        let (bin, toml) = (h.cfg().join("ych"), h.cfg().join("daemon.toml"));
        let (b, t) = (bin.display().to_string(), toml.display().to_string());
        let joined = format!("daemon {t}");
        match tag {
            "killmode" => h.set_show("KillMode", "control-group")?,
            "user" => h.set_show("User", "someone-else")?,
            "path" => h.set_exec_start(Path::new("/usr/local/bin/other"))?,
            "two-execstart" => {
                let argv: &[&str] = &[&b, "daemon", &t];
                h.set_busctl_exec(&[(&bin, argv), (&bin, argv)])?
            }
            // One argument holding "daemon <toml>": `systemctl show` would
            // print the same text as the real three arguments.
            "spaced-arg" => h.set_busctl_exec(&[(&bin, &[b.as_str(), joined.as_str()])])?,
            _ => h.set_busctl_exec(&[])?,
        }
        let before = h.state();
        let run = h.enroll(Path::new(YCH))?;
        h.assert_refused(tag, &run, 3, &before);
    }
    Ok(())
}

#[test]
fn fresh_unit_loaded_differently_is_removed_again() -> R {
    let h = Host::new("fresh-dropin")?;
    h.set_show("KillMode", "control-group")?;
    let before = h.state();
    let run = h.enroll(Path::new(YCH))?;
    h.assert_refused("fresh-dropin", &run, 3, &before);
    // Every privileged step in order (reloads go through sudo too): write
    // the unit, reload, check fails, remove it, reload. Nothing else.
    let unit = h.unit().display().to_string();
    let sudo = std::fs::read_to_string(h.root.join("sudo.log"))?;
    let expected = [
        format!("sh -c set -C; umask 022; cat > {unit}"),
        "systemctl daemon-reload".to_owned(),
        format!("rm -f {unit}"),
        "systemctl daemon-reload".to_owned(),
    ];
    assert_eq!(sudo.lines().collect::<Vec<_>>(), expected, "privileged steps out of order");
    assert!(!h.unit().exists());
    Ok(())
}

#[test]
fn config_edited_during_enroll_is_not_overwritten() -> R {
    // Replace branch (key block needed) and keep branch (already served).
    for (tag, config) in [("race-replace", BEARER.to_owned()), ("race-keep", format!("{BEARER}{KEY_BLOCK}"))] {
        let h = Host::new(tag)?;
        h.write("daemon.toml", &config)?;
        let mut before = h.state();
        before.insert("daemon.toml".into(), Some(format!("{config}# edited\n").into_bytes()));
        let run = h.enroll(&racing_wrapper(&h)?)?;
        h.assert_refused(tag, &run, 10, &before);
        assert!(!h.unit().exists() && h.read("host.key.pem").is_none(), "{tag}: no unit or identity written");
    }
    Ok(())
}

#[test]
fn pin_mismatch_changes_nothing() -> R {
    let h = Host::new("pin")?;
    h.seed_installed()?;
    h.write("daemon.toml", BEARER)?;
    let before = h.state();
    let run = h.enroll_pinned(Path::new(YCH), "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")?;
    h.assert_refused("pin", &run, 4, &before);
    Ok(())
}
