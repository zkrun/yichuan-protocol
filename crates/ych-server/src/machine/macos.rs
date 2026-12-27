//! `host.info` on macOS (spec §18.3, ADR-0025), from the system's own tools.
//! They are called by full path: a service started by launchd has a short PATH.

use std::collections::BTreeMap;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use ych_proto::machine::{Bounded, DiskInfo, HostInfoResult, INFO_UNTRUSTED, Listener, MemInfo, OsInfo};

use super::{command_error, parse_df, read_cpus, round2, run_command, segment_stall};

const FAILED_UNITS_NOTE: &str = "failed_units: no systemd on macOS";
const ERRORS_NOTE: &str = "errors: the macOS system log is not read";

pub(super) fn collect(fallback_host: &str, deadline: Instant) -> HostInfoResult {
    let mut notes = Vec::new();
    let names =
        ["kern.hostname", "kern.osproductversion", "kern.osrelease", "kern.boottime", "vm.loadavg", "hw.memsize"];
    let mut args = names.to_vec();
    args.push("vm.swapusage");
    let text = output("sysctl", "/usr/sbin/sysctl", &args, deadline, &mut notes);
    let values = parse_sysctl(&text);
    let mut value = |name: &str| {
        let found = values.get(name).copied().filter(|v| !v.is_empty());
        if found.is_none() {
            notes.push(format!("sysctl: no {name}"));
        }
        found.unwrap_or_default()
    };
    let host = Some(value("kern.hostname")).filter(|h| !h.is_empty()).unwrap_or(fallback_host).to_owned();
    let os = OsInfo {
        name: format!("macOS {}", value("kern.osproductversion")).trim_end().to_owned(),
        kernel: value("kern.osrelease").to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
    };
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let uptime_s = boot_time(value("kern.boottime")).map_or(0, |boot| now.saturating_sub(boot));
    let load = parse_load(value("vm.loadavg"));
    let total = value("hw.memsize").parse().unwrap_or(0);
    let (swap_total, swap_free) = parse_swap(value("vm.swapusage"));
    let available = parse_vm_stat(&output("mem", "/usr/bin/vm_stat", &[], deadline, &mut notes));
    let mem = MemInfo { total, available, swap_total, swap_free };
    let cpus = read_cpus(&mut notes);
    let disks = collect_disks(&mut notes, deadline);
    let listeners = collect_listeners(&mut notes, deadline);
    notes.extend([FAILED_UNITS_NOTE.to_owned(), ERRORS_NOTE.to_owned()]);
    HostInfoResult {
        host,
        os,
        uptime_s,
        load,
        cpus,
        mem,
        disks: Bounded { items: disks, omitted: 0 },
        listeners: Bounded { items: listeners, omitted: 0 },
        failed_units: Bounded { items: Vec::new(), omitted: 0 },
        errors: Bounded { items: Vec::new(), omitted: 0 },
        notes: Bounded { items: notes, omitted: 0 },
        untrusted: INFO_UNTRUSTED.iter().map(|field| (*field).to_owned()).collect(),
    }
}

/// What `program` printed; a failure becomes a note under `field`.
fn output(field: &str, program: &str, args: &[&str], deadline: Instant, notes: &mut Vec<String>) -> String {
    match run_command(program, args, deadline) {
        Ok(out) => {
            // sysctl fails as a whole when it does not know one name, but
            // prints the others.
            if !out.success && out.stdout.is_empty() {
                notes.push(format!("{field}: {}", command_error(program, &out)));
            }
            out.stdout
        }
        Err(e) => {
            notes.push(format!("{field}: {e}"));
            String::new()
        }
    }
}

/// `name: value` lines.
fn parse_sysctl(text: &str) -> BTreeMap<&str, &str> {
    text.lines().filter_map(|l| l.split_once(": ")).map(|(k, v)| (k, v.trim())).collect()
}

/// `{ sec = 1766000000, usec = 0 } Wed Dec …`
fn boot_time(value: &str) -> Option<u64> {
    let (_, rest) = value.split_once("sec = ")?;
    rest.split(',').next()?.trim().parse().ok()
}

/// `{ 1.52 1.60 1.71 }`; the decimal sign follows the locale.
fn parse_load(value: &str) -> [f64; 3] {
    let mut numbers = value.split_whitespace().filter_map(|w| w.replace(',', ".").parse::<f64>().ok()).map(round2);
    [(); 3].map(|()| numbers.next().unwrap_or(0.0))
}

/// `total = 2048.00M  used = 1024.00M  free = 1024.00M  (encrypted)`
fn parse_swap(value: &str) -> (u64, u64) {
    let field = |name: &str| -> Option<u64> {
        let word = value.split_once(name)?.1.trim_start_matches([' ', '=']).split_whitespace().next()?;
        let mib: f64 = word.strip_suffix('M')?.replace(',', ".").parse().ok()?;
        Some((mib * 1_048_576.0) as u64)
    };
    (field("total").unwrap_or(0), field("free").unwrap_or(0))
}

/// Free, speculative and inactive pages: what programs can get without swapping.
fn parse_vm_stat(text: &str) -> u64 {
    let page: u64 = text
        .split_once("page size of ")
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .unwrap_or(4096);
    let pages: u64 = text
        .lines()
        .filter_map(|l| l.split_once(':'))
        .filter(|(name, _)| matches!(*name, "Pages free" | "Pages speculative" | "Pages inactive"))
        .filter_map(|(_, n)| n.trim().trim_end_matches('.').parse::<u64>().ok())
        .sum();
    pages.saturating_mul(page)
}

fn collect_disks(notes: &mut Vec<String>, deadline: Instant) -> Vec<DiskInfo> {
    segment_stall(deadline);
    let mounts = output("disks", "/sbin/mount", &[], deadline, notes);
    let mut totals = BTreeMap::new();
    // Local disks only: a dead network share would block df.
    parse_df(&output("disks", "/bin/df", &["-l", "-P", "-k"], deadline, notes), &mut totals);
    let mut disks: Vec<DiskInfo> = mounts
        .lines()
        .filter_map(parse_mount)
        .filter_map(|(mount, fs)| {
            let (size, avail) = *totals.get(mount)?;
            Some(DiskInfo { mount: mount.to_owned(), fs: fs.to_owned(), size, avail })
        })
        .collect();
    disks.sort_by(|a, b| a.mount.cmp(&b.mount));
    disks
}

/// Mount point and file system of `/dev/disk3s1s1 on / (apfs, sealed, …)`.
/// The volumes under /System belong to macOS and mostly share the space of `/`.
fn parse_mount(line: &str) -> Option<(&str, &str)> {
    let (device, rest) = line.split_once(" on ")?;
    let (mount, options) = rest.rsplit_once(" (")?;
    if !device.starts_with("/dev/") || mount.starts_with("/System/") {
        return None;
    }
    Some((mount, options.split([',', ')']).next()?))
}

/// TCP or not, IPv6 or not, port.
type SocketKey = (bool, bool, u16);

fn collect_listeners(notes: &mut Vec<String>, deadline: Instant) -> Vec<Listener> {
    segment_stall(deadline);
    let mut listeners = Vec::new();
    for proto in ["tcp", "udp"] {
        parse_netstat(
            &output("listeners", "/usr/sbin/netstat", &["-anW", "-p", proto], deadline, notes),
            &mut listeners,
        );
    }
    // Without root lsof sees the processes of this account only, as on Linux.
    let args = ["-nP", "-iTCP", "-sTCP:LISTEN", "-iUDP", "-FpctPn"];
    let owners = match run_command("/usr/sbin/lsof", &args, deadline) {
        Ok(out) => parse_lsof(&out.stdout),
        Err(e) => {
            notes.push(format!("listeners: {e}"));
            BTreeMap::new()
        }
    };
    for l in &mut listeners {
        if let Some((pid, process)) = owners.get(&(l.proto.starts_with("tcp"), l.proto.ends_with('6'), l.port)) {
            l.pid = Some(*pid);
            l.process = Some(process.clone()).filter(|p| !p.is_empty());
        }
    }
    listeners.sort_by(|a, b| (&a.proto, &a.addr, a.port).cmp(&(&b.proto, &b.addr, b.port)));
    listeners.dedup_by(|a, b| (&a.proto, &a.addr, a.port) == (&b.proto, &b.addr, b.port));
    listeners
}

/// `tcp4  0  0  127.0.0.1.7022  *.*  LISTEN`; UDP has no state.
fn parse_netstat(text: &str, out: &mut Vec<Listener>) {
    for line in text.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        let [proto, _, _, local, foreign, rest @ ..] = &words[..] else { continue };
        let tcp = proto.starts_with("tcp");
        if !(tcp && rest.first() == Some(&"LISTEN") || proto.starts_with("udp") && *foreign == "*.*") {
            continue;
        }
        let Some((addr, port)) = local.rsplit_once('.') else { continue };
        let Ok(port) = port.parse::<u16>() else { continue };
        let v6 = proto.ends_with('6');
        let addr = match (addr, v6) {
            ("*", true) => "::",
            ("*", false) => "0.0.0.0",
            _ => addr,
        };
        let proto = format!("{}{}", if tcp { "tcp" } else { "udp" }, if v6 { "6" } else { "" });
        out.push(Listener { proto, addr: addr.to_owned(), port, pid: None, process: None });
    }
}

/// `lsof -F`: one field per line, named by its first character.
fn parse_lsof(text: &str) -> BTreeMap<SocketKey, (u32, String)> {
    let mut owners = BTreeMap::new();
    let (mut pid, mut process, mut v6, mut tcp) = (0u32, String::new(), false, false);
    for line in text.lines() {
        let mut chars = line.chars();
        let (field, value) = (chars.next(), chars.as_str());
        match field {
            Some('p') => pid = value.parse().unwrap_or(0),
            Some('c') => value.clone_into(&mut process),
            Some('t') => v6 = value == "IPv6",
            Some('P') => tcp = value == "TCP",
            Some('n') if !value.contains("->") => {
                if let Some(port) = value.rsplit_once(':').and_then(|(_, p)| p.parse().ok()) {
                    owners.entry((tcp, v6, port)).or_insert_with(|| (pid, process.clone()));
                }
            }
            _ => {}
        }
    }
    owners
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sysctl_values() {
        let text = "kern.hostname: mac.local\nkern.boottime: { sec = 1766000000, usec = 5 } Wed Dec 17 19:33:20 2025\n\
                    vm.loadavg: { 1.52 1,60 1.714 }\n\
                    vm.swapusage: total = 2048.00M  used = 1024.00M  free = 1024.00M  (encrypted)\n";
        let v = parse_sysctl(text);
        assert_eq!(v["kern.hostname"], "mac.local");
        assert_eq!(boot_time(v["kern.boottime"]), Some(1_766_000_000));
        assert_eq!(parse_load(v["vm.loadavg"]), [1.52, 1.6, 1.71]);
        assert_eq!(parse_swap(v["vm.swapusage"]), (2 << 30, 1 << 30));
        assert_eq!((boot_time(""), parse_load(""), parse_swap("")), (None, [0.0; 3], (0, 0)));
    }

    #[test]
    fn memory_disks_and_sockets() {
        let vm = "Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPages free:      10.\nPages active: 99.\n\
                  Pages inactive:  20.\nPages speculative:  3.\n";
        assert_eq!(parse_vm_stat(vm), 33 * 16384);
        assert_eq!(parse_mount("/dev/disk3s1s1 on / (apfs, sealed, local)"), Some(("/", "apfs")));
        assert_eq!(parse_mount("/dev/disk4s1 on /Volumes/My (1) (hfs, local)"), Some(("/Volumes/My (1)", "hfs")));
        assert_eq!(parse_mount("/dev/disk3s5 on /System/Volumes/Data (apfs, local)"), None);
        assert_eq!(parse_mount("devfs on /dev (devfs, local)"), None);

        let mut found = Vec::new();
        let text = "Active Internet connections (including servers)\n\
                    Proto Recv-Q Send-Q  Local Address  Foreign Address  (state)\n\
                    tcp4  0  0  127.0.0.1.7022  *.*  LISTEN\n\
                    tcp4  0  0  10.0.0.2.5555  10.0.0.3.443  ESTABLISHED\n\
                    tcp46 0  0  *.8080  *.*  LISTEN\n\
                    udp4  0  0  *.*  *.*\n\
                    udp4  0  0  *.5353  *.*\n";
        parse_netstat(text, &mut found);
        let short: Vec<_> = found.iter().map(|l| (l.proto.as_str(), l.addr.as_str(), l.port)).collect();
        assert_eq!(short, [("tcp", "127.0.0.1", 7022), ("tcp6", "::", 8080), ("udp", "0.0.0.0", 5353)]);

        let owners = parse_lsof(
            "p42\ncych\nf9\ntIPv4\nPTCP\nn127.0.0.1:7022\nf10\ntIPv6\nPUDP\nn*:5353\nf11\nn[::1]:1->[::1]:2\n",
        );
        assert_eq!(owners[&(true, false, 7022)], (42, "ych".to_owned()));
        assert_eq!(owners[&(false, true, 5353)].0, 42);
        assert_eq!(owners.len(), 2);
    }
}
