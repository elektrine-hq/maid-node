use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(target_os = "linux")]
const TMPFS_MAGIC_U64: u64 = 0x0102_1994;
#[cfg(target_os = "linux")]
const RAMFS_MAGIC_U64: u64 = 0x8584_58f6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RamHardeningReport {
    pub rlimit_core_zero: bool,
    pub mlockall_active: bool,
}

pub fn harden_process_ram() -> Result<RamHardeningReport, String> {
    #[cfg(target_os = "linux")]
    {
        let rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: rlim is initialized and valid for the duration of the call.
        let rc_rlim = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &rlim) };
        let rlimit_core_zero = rc_rlim == 0 && check_rlimit_core_zero();
        if !rlimit_core_zero {
            eprintln!("WARN: setrlimit(RLIMIT_CORE, 0) did not lock core dumps to zero");
        }

        // SAFETY: PR_SET_DUMPABLE takes a single integer flag.
        let rc_prctl = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
        if rc_prctl != 0 {
            return Err("prctl(PR_SET_DUMPABLE, 0) failed".to_string());
        }

        // SAFETY: locks current and future mappings; failure is checked via return value.
        let rc_mlock = unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) };
        let mlockall_active = rc_mlock == 0;
        if !mlockall_active {
            eprintln!(
                "WARN: mlockall(MCL_CURRENT | MCL_FUTURE) denied ({}); ensure CAP_IPC_LOCK / LimitMEMLOCK=infinity",
                std::io::Error::last_os_error()
            );
        }

        Ok(RamHardeningReport {
            rlimit_core_zero,
            mlockall_active,
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(RamHardeningReport {
            rlimit_core_zero: check_rlimit_core_zero(),
            mlockall_active: false,
        })
    }
}

pub fn verify_ram_only_hardening(hardening: &RamHardeningReport) -> Result<(), String> {
    if !hardening.mlockall_active {
        return Err(
            "RAM_ONLY=1 requires mlockall(MCL_CURRENT | MCL_FUTURE) to succeed (grant CAP_IPC_LOCK / LimitMEMLOCK=infinity)"
                .to_string(),
        );
    }
    if !hardening.rlimit_core_zero {
        return Err("RAM_ONLY=1 requires RLIMIT_CORE=0 to succeed".to_string());
    }
    Ok(())
}

pub fn enforce_ram_only_host(
    state_dir: &Path,
    hardening: &RamHardeningReport,
) -> Result<(), String> {
    verify_ram_only_hardening(hardening)?;

    let existing_ancestor = find_existing_ancestor(state_dir).ok_or_else(|| {
        format!(
            "RAM_ONLY=1 cannot resolve existing ancestor for STATE_DIR ({})",
            state_dir.display()
        )
    })?;
    if !path_on_tmpfs(&existing_ancestor) {
        return Err(format!(
            "RAM_ONLY=1 refuses to create STATE_DIR ({}) because existing ancestor ({}) is not on tmpfs/ramfs",
            state_dir.display(),
            existing_ancestor.display()
        ));
    }

    fs::create_dir_all(state_dir)
        .map_err(|e| format!("RAM_ONLY=1 failed to create {}: {e}", state_dir.display()))?;

    verify_and_lock_tmpfs_dir(state_dir)?;

    let swap_now = read_swap_bytes_checked()
        .map_err(|e| format!("RAM_ONLY=1 cannot verify swap state (/proc/swaps): {e}"))?;
    if swap_now > 0 {
        let status = Command::new("swapoff").arg("-a").status();
        match status {
            Ok(s) if s.success() => {}
            _ => {
                return Err(format!(
                    "RAM_ONLY=1 failed to disable active swap ({swap_now} bytes)"
                ));
            }
        }
        let swap_after = read_swap_bytes_checked()
            .map_err(|e| format!("RAM_ONLY=1 cannot re-verify swap after swapoff: {e}"))?;
        if swap_after > 0 {
            return Err(format!(
                "RAM_ONLY=1 swap still active after swapoff ({swap_after} bytes)"
            ));
        }
    }

    Ok(())
}

fn find_existing_ancestor(path: &Path) -> Option<PathBuf> {
    let mut cur = path.to_path_buf();
    loop {
        if fs::symlink_metadata(&cur).is_ok() {
            return Some(cur);
        }
        if !cur.pop() {
            return None;
        }
    }
}

#[cfg(target_os = "linux")]
fn verify_and_lock_tmpfs_dir(state_dir: &Path) -> Result<(), String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let cpath = CString::new(state_dir.as_os_str().as_bytes())
        .map_err(|_| format!("invalid STATE_DIR path: {}", state_dir.display()))?;
    // SAFETY: cpath is NUL-terminated; O_DIRECTORY | O_NOFOLLOW ensures we open a real directory.
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "RAM_ONLY=1 refused to open STATE_DIR ({}) safely: {}",
            state_dir.display(),
            std::io::Error::last_os_error()
        ));
    }

    let res = (|| -> Result<(), String> {
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: fd is open and st is a valid statfs buffer.
        if unsafe { libc::fstatfs(fd, &mut st) } != 0 {
            return Err(format!(
                "RAM_ONLY=1 fstatfs failed on {}: {}",
                state_dir.display(),
                std::io::Error::last_os_error()
            ));
        }
        let ftype = (st.f_type as u64) & 0xFFFF_FFFF;
        if ftype != TMPFS_MAGIC_U64 && ftype != RAMFS_MAGIC_U64 {
            return Err(format!(
                "RAM_ONLY=1 requires STATE_DIR ({}) to reside on tmpfs/ramfs (f_type=0x{:x})",
                state_dir.display(),
                ftype
            ));
        }
        // SAFETY: fd is an open directory descriptor owned by us.
        if unsafe { libc::fchmod(fd, 0o700) } != 0 {
            return Err(format!(
                "RAM_ONLY=1 failed to chmod 0700 {}: {}",
                state_dir.display(),
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    })();

    // SAFETY: closing descriptor opened above.
    unsafe { libc::close(fd) };
    res
}

#[cfg(not(target_os = "linux"))]
fn verify_and_lock_tmpfs_dir(state_dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            format!(
                "RAM_ONLY=1 failed to chmod 0700 {}: {e}",
                state_dir.display()
            )
        })?;
    }
    if !path_on_tmpfs(state_dir) {
        return Err(format!(
            "RAM_ONLY=1 requires STATE_DIR ({}) to reside on tmpfs/ramfs",
            state_dir.display()
        ));
    }
    Ok(())
}

pub fn check_rlimit_core_zero() -> bool {
    let mut rlim = libc::rlimit {
        rlim_cur: 1,
        rlim_max: 1,
    };
    // SAFETY: rlim is initialized and valid for writes.
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut rlim) };
    rc == 0 && rlim.rlim_cur == 0 && rlim.rlim_max == 0
}

pub fn read_swap_bytes() -> u64 {
    match read_swap_bytes_checked() {
        Ok(bytes) => bytes,
        Err(_) => {
            if cfg!(target_os = "linux") {
                u64::MAX
            } else {
                0
            }
        }
    }
}

fn read_swap_bytes_checked() -> Result<u64, std::io::Error> {
    let content = fs::read_to_string("/proc/swaps")?;
    Ok(parse_proc_swaps(&content))
}

pub fn parse_proc_swaps(content: &str) -> u64 {
    let mut total_kib: u64 = 0;
    for line in content.lines().skip(1) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(size_str) = trimmed.split_whitespace().nth(2) {
            total_kib = total_kib.saturating_add(size_str.parse::<u64>().unwrap_or(1));
        } else {
            total_kib = total_kib.saturating_add(1);
        }
    }
    total_kib.saturating_mul(1024)
}

#[cfg(target_os = "linux")]
pub fn path_on_tmpfs(path: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return false;
    }
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: cpath is a NUL-terminated path; O_NOFOLLOW refuses symlink traversal.
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd >= 0 {
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: fd is valid and st is properly sized.
        let rc = unsafe { libc::fstatfs(fd, &mut st) };
        unsafe { libc::close(fd) };
        if rc == 0 {
            let ftype = (st.f_type as u64) & 0xFFFF_FFFF;
            return ftype == TMPFS_MAGIC_U64 || ftype == RAMFS_MAGIC_U64;
        }
        return false;
    }
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: cpath is NUL-terminated and st is properly sized.
    if unsafe { libc::statfs(cpath.as_ptr(), &mut st) } == 0 {
        let ftype = (st.f_type as u64) & 0xFFFF_FFFF;
        return ftype == TMPFS_MAGIC_U64 || ftype == RAMFS_MAGIC_U64;
    }
    false
}

#[cfg(not(target_os = "linux"))]
pub fn path_on_tmpfs(path: &Path) -> bool {
    let Ok(content) = fs::read_to_string("/proc/mounts") else {
        return false;
    };
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let target = resolved.to_string_lossy();
    matches!(
        parse_proc_mounts_fstype(&content, &target).as_deref(),
        Some("tmpfs" | "ramfs")
    )
}

pub fn parse_proc_mounts_fstype(content: &str, target: &str) -> Option<String> {
    let mut best_len = 0usize;
    let mut best_fs: Option<String> = None;
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let _dev = parts.next();
        let Some(mp) = parts.next() else { continue };
        let Some(fstype) = parts.next() else { continue };
        let matches = mp == "/"
            || target == mp
            || target
                .strip_prefix(mp)
                .is_some_and(|rest| rest.starts_with('/'));
        if matches && mp.len() >= best_len {
            best_len = mp.len();
            best_fs = Some(fstype.to_string());
        }
    }
    best_fs
}

pub fn check_readonly_root() -> bool {
    let Ok(content) = fs::read_to_string("/proc/mounts") else {
        return false;
    };
    parse_proc_mounts_ro_root(&content)
}

pub fn parse_proc_mounts_ro_root(content: &str) -> bool {
    let mut ro = false;
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let _dev = parts.next();
        let mount_point = parts.next();
        let _fstype = parts.next();
        let options = parts.next();
        if mount_point == Some("/")
            && let Some(opts) = options
        {
            ro = opts.split(',').any(|o| o == "ro");
        }
    }
    ro
}

pub fn check_volatile_journal() -> bool {
    let mut config_contents: Vec<String> = Vec::new();
    if let Ok(main_conf) = fs::read_to_string("/etc/systemd/journald.conf") {
        config_contents.push(main_conf);
    }

    // systemd drop-in precedence: filenames are applied in lexicographical order,
    // with /etc overriding /run overriding /usr/lib for identical filenames.
    let mut drop_ins: BTreeMap<String, PathBuf> = BTreeMap::new();
    for dir in [
        "/usr/lib/systemd/journald.conf.d",
        "/run/systemd/journald.conf.d",
        "/etc/systemd/journald.conf.d",
    ] {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.extension().is_some_and(|ext| ext == "conf")
                    && let Some(fname) = p.file_name().and_then(|n| n.to_str())
                {
                    drop_ins.insert(fname.to_string(), p);
                }
            }
        }
    }

    for (_name, path) in drop_ins {
        if let Ok(contents) = fs::read_to_string(&path) {
            config_contents.push(contents);
        }
    }

    let effective_storage = evaluate_journald_storage(config_contents.iter().map(|s| s.as_str()));
    match effective_storage.as_deref() {
        Some("volatile") | Some("none") => true,
        Some("persistent") => false,
        Some("auto") | None => check_var_log_journal_empty_or_absent(Path::new("/var/log/journal")),
        Some(_) => false,
    }
}

pub fn check_var_log_journal_empty_or_absent(path: &Path) -> bool {
    match fs::read_dir(path) {
        Err(err) if err.kind() == ErrorKind::NotFound => true,
        Err(_) => false,
        Ok(mut entries) => entries.next().is_none(),
    }
}

pub fn evaluate_journald_storage<'a>(configs: impl IntoIterator<Item = &'a str>) -> Option<String> {
    let mut last_storage: Option<String> = None;
    for contents in configs {
        let mut in_journal_section = false;
        for line in contents.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                in_journal_section = trimmed == "[Journal]";
                continue;
            }
            if !in_journal_section {
                continue;
            }
            if let Some((key, val)) = trimmed.split_once('=')
                && key.trim() == "Storage"
            {
                let v = val.trim();
                if let Some(first) = v.split_whitespace().next() {
                    last_storage = Some(first.to_ascii_lowercase());
                } else {
                    last_storage = None;
                }
            }
        }
    }
    last_storage
}

pub fn journald_config_is_volatile(contents: &str) -> bool {
    matches!(
        evaluate_journald_storage([contents]).as_deref(),
        Some("volatile" | "none")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_proc_mounts_fstype_picks_longest_prefix() {
        let mounts = "\
/dev/vda1 / ext4 rw,relatime 0 0
tmpfs /run tmpfs rw,nosuid,nodev,mode=755 0 0
tmpfs /run/elektrine-maid tmpfs rw,nosuid,nodev,mode=700 0 0
";
        assert_eq!(
            parse_proc_mounts_fstype(mounts, "/run/elektrine-maid").as_deref(),
            Some("tmpfs")
        );
        assert_eq!(
            parse_proc_mounts_fstype(mounts, "/run/elektrine-maid/sub").as_deref(),
            Some("tmpfs")
        );
        assert_eq!(
            parse_proc_mounts_fstype(mounts, "/var/lib/elektrine-maid").as_deref(),
            Some("ext4")
        );
    }

    #[test]
    fn parse_proc_swaps_handles_empty_and_active_swap() {
        assert_eq!(
            parse_proc_swaps("Filename\tType\tSize\tUsed\tPriority\n"),
            0
        );
        assert_eq!(
            parse_proc_swaps(
                "Filename\tType\tSize\tUsed\tPriority\n/swapfile\tfile\t1024\t0\t-2\n"
            ),
            1024 * 1024
        );
    }

    #[test]
    fn parse_proc_mounts_ro_root_detects_ro() {
        assert!(parse_proc_mounts_ro_root(
            "overlay / overlay ro,relatime 0 0\n"
        ));
        assert!(!parse_proc_mounts_ro_root(
            "overlay / overlay rw,relatime 0 0\n"
        ));
    }

    #[test]
    fn journald_config_respects_section_and_last_override() {
        assert!(journald_config_is_volatile("[Journal]\nStorage=volatile\n"));
        assert!(journald_config_is_volatile(
            "[Journal]\n  Storage = volatile  \n"
        ));
        assert!(!journald_config_is_volatile(
            "[Journal]\n# Storage=volatile\nStorage=persistent\n"
        ));
        // Overriding volatile with persistent in the same file or a later drop-in must win.
        assert!(!journald_config_is_volatile(
            "[Journal]\nStorage=volatile\nStorage=persistent\n"
        ));
        assert_eq!(
            evaluate_journald_storage([
                "[Journal]\nStorage=volatile\n",
                "[Journal]\nStorage=persistent\n",
            ])
            .as_deref(),
            Some("persistent")
        );
        // Storage outside [Journal] section is ignored.
        assert_eq!(
            evaluate_journald_storage(["[Other]\nStorage=volatile\n"]),
            None
        );
    }

    #[test]
    fn ram_only_hardening_fails_closed_when_mlockall_or_rlimit_missing() {
        assert!(
            verify_ram_only_hardening(&RamHardeningReport {
                rlimit_core_zero: true,
                mlockall_active: true,
            })
            .is_ok()
        );
        assert!(
            verify_ram_only_hardening(&RamHardeningReport {
                rlimit_core_zero: true,
                mlockall_active: false,
            })
            .is_err()
        );
        assert!(
            verify_ram_only_hardening(&RamHardeningReport {
                rlimit_core_zero: false,
                mlockall_active: true,
            })
            .is_err()
        );
    }

    #[test]
    fn var_log_journal_check_handles_missing_empty_nonempty() {
        let base = std::env::temp_dir().join(format!("maid-jtest-{}", uuid::Uuid::new_v4()));
        assert!(check_var_log_journal_empty_or_absent(&base.join("missing")));
        fs::create_dir_all(&base).unwrap();
        assert!(check_var_log_journal_empty_or_absent(&base));
        fs::write(base.join("machine-id"), b"log").unwrap();
        assert!(!check_var_log_journal_empty_or_absent(&base));
        let _ = fs::remove_dir_all(&base);
    }
}
