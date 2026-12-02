use std::fs;
use std::path::Path;
use std::process::Command;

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

pub fn enforce_ram_only_host(state_dir: &Path) -> Result<(), String> {
    fs::create_dir_all(state_dir)
        .map_err(|e| format!("RAM_ONLY=1 failed to create {}: {e}", state_dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700));
    }

    if !path_on_tmpfs(state_dir) {
        return Err(format!(
            "RAM_ONLY=1 requires STATE_DIR ({}) to reside on tmpfs/ramfs",
            state_dir.display()
        ));
    }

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
    if has_volatile_journal_config(Path::new("/etc/systemd/journald.conf")) {
        return true;
    }
    if let Ok(entries) = fs::read_dir("/etc/systemd/journald.conf.d") {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().is_some_and(|ext| ext == "conf") && has_volatile_journal_config(&p) {
                return true;
            }
        }
    }
    match fs::read_dir("/var/log/journal") {
        Err(_) => true,
        Ok(mut entries) => entries.next().is_none(),
    }
}

fn has_volatile_journal_config(path: &Path) -> bool {
    let Ok(contents) = fs::read_to_string(path) else {
        return false;
    };
    journald_config_is_volatile(&contents)
}

pub fn journald_config_is_volatile(contents: &str) -> bool {
    contents.lines().any(|line| {
        let trimmed = line.trim();
        trimmed
            .strip_prefix("Storage=")
            .is_some_and(|val| val.split_whitespace().next() == Some("volatile"))
    })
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
    fn journald_config_volatile_matches_setting() {
        assert!(journald_config_is_volatile("[Journal]\nStorage=volatile\n"));
        assert!(journald_config_is_volatile("  Storage=volatile  \n"));
        assert!(!journald_config_is_volatile(
            "# Storage=volatile\nStorage=persistent\n"
        ));
    }
}
