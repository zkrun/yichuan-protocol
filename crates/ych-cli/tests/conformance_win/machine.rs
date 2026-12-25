//! W-05c: `host.info` and `disk_free` on Windows.

use super::harness::{Harness, R, err_code};

const LOAD_NOTE: &str = "load: not available on Windows";
const LISTENERS_NOTE: &str = "listeners: not collected on Windows (P4)";
const FAILED_UNITS_NOTE: &str = "failed_units: no systemd on Windows";
const ERRORS_NOTE: &str = "errors: Windows event logs are not read (P4)";

/// Spec §12.3 "Machine state": `host.info` on Windows reads the OS name and
/// version, uptime, CPU count, memory and fixed drives; `load` is
/// `[0, 0, 0]`, and `listeners`, `failed_units` and `errors` are empty, each
/// of these four adding one line to `notes`.
#[test]
fn host_info_on_windows() -> R {
    let h = Harness::start()?;
    let res = h.call("host.info", &serde_json::json!({}))?;
    assert!(err_code(&res).is_none(), "unexpected error: {res}");

    let os_name = res["os"]["name"].as_str().ok_or("os.name")?;
    assert!(os_name.starts_with("Windows"), "os.name must start with Windows: {res}");
    let os_kernel = res["os"]["kernel"].as_str().ok_or("os.kernel")?;
    assert!(!os_kernel.is_empty(), "os.kernel must not be empty: {res}");
    assert!(res["cpus"].as_u64().ok_or("cpus")? >= 1, "cpus must be at least 1: {res}");
    assert!(res["mem"]["total"].as_u64().ok_or("mem.total")? > 0, "mem.total must be positive: {res}");

    let disks = res["disks"]["items"].as_array().ok_or("disks.items")?;
    let c = disks
        .iter()
        .find(|disk| disk["mount"].as_str().is_some_and(|mount| mount.eq_ignore_ascii_case("C:\\")))
        .ok_or_else(|| format!("disks.items must contain C:\\: {res}"))?;
    assert!(!c["fs"].as_str().unwrap_or_default().is_empty(), "filesystem name must be non-empty: {res}");
    let size = c["size"].as_u64().ok_or("disk.size")?;
    let avail = c["avail"].as_u64().ok_or("disk.avail")?;
    assert!(avail <= size, "disk avail {avail} > size {size}: {res}");

    let load = res["load"].as_array().ok_or("load")?;
    assert_eq!(load.len(), 3, "load must have three values: {res}");
    assert!(load.iter().all(|v| v.as_f64() == Some(0.0)), "load must be [0, 0, 0]: {res}");

    assert_eq!(res["listeners"]["items"], serde_json::json!([]), "{res}");
    assert_eq!(res["failed_units"]["items"], serde_json::json!([]), "{res}");
    assert_eq!(res["errors"]["items"], serde_json::json!([]), "{res}");

    let notes: Vec<&str> =
        res["notes"]["items"].as_array().into_iter().flatten().filter_map(serde_json::Value::as_str).collect();
    assert_eq!(notes.len(), 4, "notes must hold exactly the four fixed Windows lines: {res}");
    for expected in [LOAD_NOTE, LISTENERS_NOTE, FAILED_UNITS_NOTE, ERRORS_NOTE] {
        assert!(notes.contains(&expected), "notes missing {expected:?}: {res}");
    }
    assert_eq!(
        res["untrusted"],
        serde_json::json!(ych_proto::machine::INFO_UNTRUSTED),
        "untrusted must equal INFO_UNTRUSTED (spec §14.5, §18.3)"
    );
    Ok(())
}

/// Spec §18.3: "the result with empty lists then always fits 1024 bytes" —
/// with `budget: 1024` the compact JSON result stays within 1024 bytes.
#[test]
fn host_info_respects_budget() -> R {
    let h = Harness::start()?;
    let res = h.call("host.info", &serde_json::json!({"budget": 1024}))?;
    assert!(err_code(&res).is_none(), "unexpected error: {res}");
    let compact = serde_json::to_vec(&res)?.len();
    assert!(compact <= 1024, "1024-byte budget exceeded: {compact} > 1024: {res}");
    Ok(())
}

/// Spec §16.1: "Too little free space is `413 too_large` with
/// `detail.reason: \"disk_space\"`." `put.begin` whose `size` exceeds the
/// daemon's available space (`disk_free` of the target directory's volume) is
/// refused with that detail; a small upload succeeds.
#[test]
fn upload_checks_disk_space() -> R {
    let h = Harness::start()?;
    let work_dir = h.work("");
    std::fs::create_dir_all(&work_dir)?;
    let free = ych_platform::disk_free(&work_dir)?;
    assert!(free > 0, "disk_free on the work directory must be positive");

    let target = h.work("too-big.bin");
    let target_str = target.to_string_lossy().into_owned();
    let size = free.saturating_add(64 * 1024 * 1024);
    assert!(size > free, "test size must exceed disk_free");
    let sha256 = "a".repeat(64);
    let res = h.call("put.begin", &serde_json::json!({"path": target_str, "size": size, "sha256": sha256}))?;
    assert_eq!(err_code(&res), Some("too_large"), "put.begin must be refused: {res}");
    assert_eq!(res["error"]["msg"], "insufficient disk space", "{res}");
    let detail = &res["error"]["detail"];
    assert_eq!(detail["reason"], "disk_space", "{res}");
    assert_eq!(detail["required"], size, "{res}");
    assert_eq!(
        detail.as_object().map(|object| object.len()),
        Some(3),
        "detail must hold exactly reason, available and required: {res}"
    );
    let available = detail["available"].as_u64().ok_or("detail.available")?;
    assert!(available < size, "detail.available {available} must be below required {size}: {res}");
    assert!(!target.exists(), "refused put.begin must not create the target");

    // A small upload succeeds and produces the exact bytes.
    let data = b"small windows upload\n";
    let local = h.dir.path().join("client/small-upload.txt");
    std::fs::write(&local, data)?;
    let remote = h.work("small-uploaded.txt");
    let remote_arg = format!("t:{}", remote.to_string_lossy());
    let local_arg = local.to_string_lossy().into_owned();
    let out = h.ych(&["put", &local_arg, &remote_arg], None)?;
    assert!(
        out.status.success(),
        "small put failed: stdout {} stderr {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(std::fs::read(&remote)?, data);
    Ok(())
}
