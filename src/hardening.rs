use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;

use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const RUNTIME_INVARIANTS_VERSION: &str = "zero-log-invariants-v1";

pub const FORBIDDEN_SHELL_PATHS: &[&str] = &[
    "/usr/sbin/sshd",
    "/sbin/sshd",
    "/usr/bin/ssh",
    "/usr/sbin/dropbear",
    "/usr/bin/dropbear",
    "/usr/sbin/telnetd",
    "/usr/sbin/in.telnetd",
    "/usr/sbin/rshd",
    "/usr/sbin/in.rshd",
    "/usr/bin/sudo",
    "/usr/bin/doas",
    "/bin/su",
    "/usr/bin/su",
    "/bin/login",
    "/usr/bin/login",
    "/sbin/agetty",
    "/usr/sbin/agetty",
    "/usr/bin/gdb",
    "/usr/bin/strace",
    "/usr/bin/ltrace",
    "/usr/bin/tcpdump",
    "/usr/sbin/tcpdump",
    "/bin/nc",
    "/usr/bin/nc",
    "/usr/bin/ncat",
    "/usr/bin/socat",
    "/usr/bin/scp",
    "/usr/bin/sftp",
    "/usr/sbin/rsyslogd",
    "/usr/sbin/syslog-ng",
    "/usr/sbin/auditd",
];

/// Explicit alias for `FORBIDDEN_SHELL_PATHS`: audits remote-login and
/// privilege-escalation binaries (system `/bin/sh` and `/bin/bash` are
/// required by Debian minbase/systemd and are not part of this list).
pub const FORBIDDEN_REMOTE_LOGIN_OR_PRIV_ESC_PATHS: &[&str] = FORBIDDEN_SHELL_PATHS;

// Synthetic `/proc/net` row pointing at syslog port 514 (0x0202) in ESTABLISHED
// state, used to fail closed when `/proc/net/*` tables cannot be read while
// preserving `verify_digest()` consistency (`zero_unauthorized_outbound_sockets
// == unauthorized_outbound_ports.is_empty()`).
#[cfg(any(target_os = "linux", test))]
const UNREADABLE_PROC_NET_SENTINEL: &str =
    "   0: 00000000:0000 00000000:0202 01 0:0 0:0 0 0 0 0 1\n";

pub const FORBIDDEN_TELEMETRY_PORTS: &[u16] = &[
    22,    // SSH remote access / exfiltration
    23,    // Telnet
    161,   // SNMP
    162,   // SNMP trap
    514,   // syslog (UDP/TCP)
    1514,  // rsyslog alt
    2003,  // Graphite plaintext
    2004,  // Graphite pickle
    2020,  // Fluent Bit
    3100,  // Grafana Loki
    4317,  // OpenTelemetry OTLP gRPC
    4318,  // OpenTelemetry OTLP HTTP
    5044,  // Logstash Beats
    6514,  // syslog over TLS
    8125,  // StatsD
    8126,  // Datadog APM
    9090,  // Prometheus
    9091,  // Prometheus Pushgateway
    9093,  // Alertmanager
    9200,  // Elasticsearch HTTP
    9300,  // Elasticsearch transport
    9411,  // Zipkin
    9997,  // Splunk forwarder
    12201, // Graylog GELF
    14250, // Jaeger gRPC
    14268, // Jaeger HTTP
    24220, // Fluentd monitor
    24224, // Fluentd
    55680, // OpenTelemetry legacy gRPC
    55681, // OpenTelemetry legacy HTTP
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeInvariants {
    pub version: String,
    pub zero_writable_block_mounts: bool,
    pub writable_non_tmpfs_mounts: Vec<String>,
    pub swap_total_kb: u64,
    pub zero_swap: bool,
    /// Wire-format compatibility field for `zero-log-invariants-v1`.
    /// Audits absence of remote-login and privilege-escalation binaries
    /// (`FORBIDDEN_REMOTE_LOGIN_OR_PRIV_ESC_PATHS`), not `/bin/sh`.
    pub zero_shell_or_ssh_binaries: bool,
    /// Accurate schema field mirroring `zero_shell_or_ssh_binaries`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zero_remote_login_or_priv_esc_binaries: Option<bool>,
    pub found_shell_paths: Vec<String>,
    /// Wire-format compatibility field for `zero-log-invariants-v1`.
    /// Audits absence of outbound sockets targeting known telemetry/logging
    /// ports (`FORBIDDEN_TELEMETRY_PORTS`), not all outbound sockets.
    pub zero_unauthorized_outbound_sockets: bool,
    /// Accurate schema field mirroring `zero_unauthorized_outbound_sockets`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zero_known_telemetry_port_sockets: Option<bool>,
    pub unauthorized_outbound_ports: Vec<u16>,
    pub all_passed: bool,
    pub invariants_digest_hex: String,
}

impl RuntimeInvariants {
    pub fn from_inputs(
        proc_mounts: &str,
        proc_meminfo: &str,
        present_shell_paths: &[&str],
        proc_net_contents: &[&str],
    ) -> Self {
        let (zero_writable_block_mounts, writable_non_tmpfs_mounts) =
            audit_proc_mounts(proc_mounts);
        let swap_total_kb = parse_proc_meminfo_swap_kb(proc_meminfo);
        let zero_swap = swap_total_kb == 0;
        let (zero_shell_or_ssh_binaries, found_shell_paths) =
            audit_shell_paths(present_shell_paths);
        let (zero_unauthorized_outbound_sockets, unauthorized_outbound_ports) =
            audit_proc_net_outbound_sockets(proc_net_contents);
        let all_passed = zero_writable_block_mounts
            && zero_swap
            && zero_shell_or_ssh_binaries
            && zero_unauthorized_outbound_sockets;

        let mut inv = Self {
            version: String::from(RUNTIME_INVARIANTS_VERSION),
            zero_writable_block_mounts,
            writable_non_tmpfs_mounts,
            swap_total_kb,
            zero_swap,
            zero_shell_or_ssh_binaries,
            zero_remote_login_or_priv_esc_binaries: Some(zero_shell_or_ssh_binaries),
            found_shell_paths,
            zero_unauthorized_outbound_sockets,
            zero_known_telemetry_port_sockets: Some(zero_unauthorized_outbound_sockets),
            unauthorized_outbound_ports,
            all_passed,
            invariants_digest_hex: String::new(),
        };
        inv.invariants_digest_hex = inv.compute_digest_hex();
        inv
    }

    pub fn canonical_digest_input(&self) -> String {
        let mut mounts = self.writable_non_tmpfs_mounts.clone();
        mounts.sort();
        mounts.dedup();

        let mut shells = self.found_shell_paths.clone();
        shells.sort();
        shells.dedup();

        let mut ports = self.unauthorized_outbound_ports.clone();
        ports.sort_unstable();
        ports.dedup();
        let ports_str: Vec<String> = ports.iter().map(u16::to_string).collect();

        format!(
            "{version}\n\
             all_passed={all_passed}\n\
             found_shell_paths={found_shell_paths}\n\
             swap_total_kb={swap_total_kb}\n\
             unauthorized_outbound_ports={unauthorized_outbound_ports}\n\
             writable_non_tmpfs_mounts={writable_non_tmpfs_mounts}\n\
             zero_shell_or_ssh_binaries={zero_shell_or_ssh_binaries}\n\
             zero_swap={zero_swap}\n\
             zero_unauthorized_outbound_sockets={zero_unauthorized_outbound_sockets}\n\
             zero_writable_block_mounts={zero_writable_block_mounts}\n",
            version = self.version,
            all_passed = self.all_passed,
            found_shell_paths = shells.join(","),
            swap_total_kb = self.swap_total_kb,
            unauthorized_outbound_ports = ports_str.join(","),
            writable_non_tmpfs_mounts = mounts.join(","),
            zero_shell_or_ssh_binaries = self.zero_shell_or_ssh_binaries,
            zero_swap = self.zero_swap,
            zero_unauthorized_outbound_sockets = self.zero_unauthorized_outbound_sockets,
            zero_writable_block_mounts = self.zero_writable_block_mounts,
        )
    }

    pub fn compute_digest_hex(&self) -> String {
        let canonical = self.canonical_digest_input();
        let digest = Sha256::digest(canonical.as_bytes());
        HEXLOWER.encode(&digest)
    }

    pub fn verify_digest(&self) -> bool {
        if self.version != RUNTIME_INVARIANTS_VERSION {
            return false;
        }
        let expected_all = self.zero_writable_block_mounts
            && self.zero_swap
            && self.zero_shell_or_ssh_binaries
            && self.zero_unauthorized_outbound_sockets;
        if self.all_passed != expected_all {
            return false;
        }
        if self.zero_writable_block_mounts != self.writable_non_tmpfs_mounts.is_empty() {
            return false;
        }
        if self.zero_swap != (self.swap_total_kb == 0) {
            return false;
        }
        if self.zero_shell_or_ssh_binaries != self.found_shell_paths.is_empty() {
            return false;
        }
        if let Some(v) = self.zero_remote_login_or_priv_esc_binaries
            && v != self.zero_shell_or_ssh_binaries
        {
            return false;
        }
        if self.zero_unauthorized_outbound_sockets != self.unauthorized_outbound_ports.is_empty() {
            return false;
        }
        if let Some(v) = self.zero_known_telemetry_port_sockets
            && v != self.zero_unauthorized_outbound_sockets
        {
            return false;
        }
        let expected = self.compute_digest_hex();
        constant_time_eq(self.invariants_digest_hex.as_bytes(), expected.as_bytes())
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

struct MountEntry<'a> {
    device: &'a str,
    mount_point: &'a str,
    fstype: &'a str,
    options: &'a str,
}

pub fn audit_proc_mounts(content: &str) -> (bool, Vec<String>) {
    let mut mounts = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(device) = parts.next() else { continue };
        let Some(mount_point) = parts.next() else {
            continue;
        };
        let Some(fstype) = parts.next() else { continue };
        let Some(options) = parts.next() else {
            continue;
        };
        mounts.push(MountEntry {
            device,
            mount_point,
            fstype,
            options,
        });
    }

    let mut writable = Vec::new();
    for entry in &mounts {
        let is_ro = entry.options.split(',').any(|o| o == "ro");
        let is_rw = entry.options.split(',').any(|o| o == "rw") || !is_ro;
        if !is_rw {
            continue;
        }

        if is_persistent_block_device(entry.device) {
            writable.push(entry.mount_point.to_string());
        } else if entry.fstype == "overlay" {
            if !overlay_upper_is_volatile(entry.options, &mounts) {
                writable.push(entry.mount_point.to_string());
            }
        } else if !is_allowed_volatile_or_pseudo_fs(entry.fstype) {
            writable.push(entry.mount_point.to_string());
        }
    }

    writable.sort();
    writable.dedup();
    (writable.is_empty(), writable)
}

fn is_persistent_block_device(device: &str) -> bool {
    device.starts_with("/dev/sd")
        || device.starts_with("/dev/vd")
        || device.starts_with("/dev/nvme")
        || device.starts_with("/dev/mmcblk")
        || device.starts_with("/dev/xvd")
        || device.starts_with("/dev/mapper/")
        || device.starts_with("/dev/dm-")
        || device.starts_with("/dev/md")
        || device.starts_with("/dev/nbd")
        || device.starts_with("/dev/rbd")
        || device.starts_with("/dev/drbd")
        || device.starts_with("/dev/zvol/")
}

fn is_allowed_volatile_or_pseudo_fs(fstype: &str) -> bool {
    // Exclude `efivarfs`: writable UEFI NVRAM persists across reboots.
    // Read-only `efivarfs` mounts still pass because `audit_proc_mounts` skips `ro`.
    fstype.starts_with("cgroup")
        || matches!(
            fstype,
            "tmpfs"
                | "ramfs"
                | "rootfs"
                | "proc"
                | "sysfs"
                | "devtmpfs"
                | "devpts"
                | "securityfs"
                | "squashfs"
                | "erofs"
                | "bpf"
                | "configfs"
                | "fusectl"
                | "mqueue"
                | "hugetlbfs"
                | "autofs"
                | "nsfs"
                | "binfmt_misc"
                | "selinuxfs"
        )
}

fn overlay_upper_is_volatile(options: &str, mounts: &[MountEntry<'_>]) -> bool {
    let Some(upper_path) = options
        .split(',')
        .find_map(|opt| opt.strip_prefix("upperdir="))
        .filter(|p| !p.is_empty())
    else {
        return false;
    };

    if path_backed_by_volatile_fs(upper_path, mounts) {
        return true;
    }

    if let Some(stripped) = upper_path.strip_prefix("/newroot")
        && stripped.starts_with('/')
    {
        return path_backed_by_volatile_fs(stripped, mounts);
    }

    false
}

fn path_backed_by_volatile_fs(path: &str, mounts: &[MountEntry<'_>]) -> bool {
    let mut best_len = 0usize;
    let mut best_fs: Option<&str> = None;
    for entry in mounts {
        if entry.fstype == "overlay" {
            continue;
        }
        let mp = entry.mount_point;
        let matches = mp == "/"
            || path == mp
            || path
                .strip_prefix(mp)
                .is_some_and(|rest| rest.starts_with('/'));
        if matches && mp.len() >= best_len {
            best_len = mp.len();
            best_fs = Some(entry.fstype);
        }
    }

    matches!(best_fs, Some("tmpfs" | "ramfs"))
}

pub fn parse_proc_meminfo_swap_kb(content: &str) -> u64 {
    for line in content.lines() {
        if let Some(rest) = line.trim_start().strip_prefix("SwapTotal:") {
            return rest
                .split_whitespace()
                .next()
                .and_then(|num| num.parse::<u64>().ok())
                .unwrap_or(u64::MAX);
        }
    }
    0
}

pub fn audit_shell_paths(present_paths: &[&str]) -> (bool, Vec<String>) {
    let mut found = Vec::new();
    for raw in present_paths {
        let trimmed = raw.trim();
        if FORBIDDEN_SHELL_PATHS.contains(&trimmed) {
            found.push(trimmed.to_string());
        }
    }
    found.sort();
    found.dedup();
    (found.is_empty(), found)
}

pub fn audit_proc_net_outbound_sockets(proc_net_contents: &[&str]) -> (bool, Vec<u16>) {
    if proc_net_contents.is_empty() {
        return (false, vec![514]);
    }
    let mut listen_ports = std::collections::HashSet::new();
    for content in proc_net_contents {
        for line in content.lines() {
            let mut cols = line.split_whitespace();
            let Some(sl) = cols.next() else { continue };
            if !sl.ends_with(':') {
                continue;
            }
            let Some(local_addr) = cols.next() else {
                continue;
            };
            let Some(_rem_addr) = cols.next() else {
                continue;
            };
            let Some(st_hex) = cols.next() else {
                continue;
            };
            if let Ok(0x0A) = u8::from_str_radix(st_hex, 16)
                && let Some((_ip, port_hex)) = local_addr.rsplit_once(':')
                && let Ok(port) = u16::from_str_radix(port_hex, 16)
                && port != 0
            {
                listen_ports.insert(port);
            }
        }
    }

    let mut ports = Vec::new();
    for content in proc_net_contents {
        for line in content.lines() {
            let mut cols = line.split_whitespace();
            let Some(sl) = cols.next() else { continue };
            if !sl.ends_with(':') {
                continue;
            }
            let Some(local_addr) = cols.next() else {
                continue;
            };
            let Some(rem_addr) = cols.next() else {
                continue;
            };
            let Some(st_hex) = cols.next() else {
                continue;
            };
            let local_port = local_addr
                .rsplit_once(':')
                .and_then(|(_, p)| u16::from_str_radix(p, 16).ok())
                .unwrap_or(0);
            let Some((_rem_ip, rem_port_hex)) = rem_addr.rsplit_once(':') else {
                continue;
            };
            let Ok(rem_port) = u16::from_str_radix(rem_port_hex, 16) else {
                continue;
            };
            let Ok(state) = u8::from_str_radix(st_hex, 16) else {
                continue;
            };
            // Exempt accepted inbound connections targeting our own listening sockets
            // (where the remote client's ephemeral source port may coincide with a forbidden port).
            if state == 0x01 && listen_ports.contains(&local_port) {
                continue;
            }
            if rem_port != 0
                && matches!(state, 0x01 | 0x02 | 0x07)
                && FORBIDDEN_TELEMETRY_PORTS.contains(&rem_port)
            {
                ports.push(rem_port);
            }
        }
    }
    ports.sort_unstable();
    ports.dedup();
    (ports.is_empty(), ports)
}

#[cfg(any(target_os = "linux", test))]
fn read_proc_net_tables(paths: &[(&str, bool)]) -> Vec<String> {
    let mut proc_net_owned = Vec::new();
    let mut read_failed = false;

    for &(path, required) in paths {
        match fs::read_to_string(path) {
            Ok(content) => proc_net_owned.push(content),
            Err(err) if !required && err.kind() == ErrorKind::NotFound => {
                // IPv6 kernel module disabled; IPv4 tables are still required.
            }
            Err(_) => {
                read_failed = true;
            }
        }
    }

    if read_failed || proc_net_owned.is_empty() {
        proc_net_owned.push(String::from(UNREADABLE_PROC_NET_SENTINEL));
    }

    proc_net_owned
}

#[cfg(target_os = "linux")]
pub fn collect_live_runtime_invariants() -> RuntimeInvariants {
    let proc_mounts = fs::read_to_string("/proc/mounts")
        .unwrap_or_else(|_| String::from("/dev/unknown / unknown rw 0 0\n"));

    let proc_meminfo = match fs::read_to_string("/proc/meminfo") {
        Ok(content) if content.contains("SwapTotal:") => content,
        _ => format!("SwapTotal: {} kB\n", u64::MAX),
    };

    let present_shells: Vec<&str> = FORBIDDEN_SHELL_PATHS
        .iter()
        .copied()
        .filter(|path| fs::symlink_metadata(path).is_ok())
        .collect();

    let proc_net_owned = read_proc_net_tables(&[
        ("/proc/net/tcp", true),
        ("/proc/net/tcp6", false),
        ("/proc/net/udp", true),
        ("/proc/net/udp6", false),
    ]);
    let proc_net_refs: Vec<&str> = proc_net_owned.iter().map(String::as_str).collect();

    RuntimeInvariants::from_inputs(&proc_mounts, &proc_meminfo, &present_shells, &proc_net_refs)
}

#[cfg(not(target_os = "linux"))]
pub fn collect_live_runtime_invariants() -> RuntimeInvariants {
    // Non-Linux hosts cannot inspect `/proc/mounts` or `/proc/meminfo`; fail
    // closed instead of fabricating `all_passed = true`.
    RuntimeInvariants::from_inputs(
        "/dev/unknown / unknown rw 0 0\n",
        &format!("SwapTotal: {} kB\n", u64::MAX),
        &[],
        &[],
    )
}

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

/// Linux `/dev/sev-guest` `SNP_GET_DERIVED_KEY` ioctl command (`_IOWR('S', 0x01, struct snp_guest_request_ioctl)`).
pub const SNP_GET_DERIVED_KEY_IOCTL: u32 = 0xC020_5301;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

/// Builds an irreversible 9-instruction cBPF seccomp filter that:
/// 1. Rejects non-native syscall ABIs (preventing 32-bit compat syscall bypasses).
/// 2. Rejects `ioctl(_, SNP_GET_DERIVED_KEY, _)` (`0xC0205301`) with `EPERM`,
///    preventing `maid-node` (which opens `/dev/sev-guest` for `SNP_GET_REPORT`)
///    from ever deriving the AMD SEV-SNP VCEK vault sealing key.
/// 3. Allows all other syscalls and ioctls (including `SNP_GET_REPORT`).
pub const fn build_sev_snp_derived_key_seccomp_filter(
    audit_arch: u32,
    sys_ioctl: u32,
) -> [SockFilter; 11] {
    const BPF_LD_W_ABS: u16 = 0x20;
    const BPF_JMP_JEQ_K: u16 = 0x15;
    const BPF_JMP_JGE_K: u16 = 0x35;
    const BPF_RET_K: u16 = 0x06;
    const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;
    const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0001; // SECCOMP_RET_ERRNO | EPERM (1)
    const X32_SYSCALL_BIT: u32 = 0x4000_0000;
    const OFF_NR: u32 = 0;
    const OFF_ARCH: u32 = 4;
    const OFF_ARG1_LO: u32 = 24;

    [
        SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: OFF_ARCH,
        },
        SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 1,
            jf: 0,
            k: audit_arch,
        },
        SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO_EPERM,
        },
        SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: OFF_NR,
        },
        SockFilter {
            code: BPF_JMP_JGE_K,
            jt: 0,
            jf: 1,
            k: X32_SYSCALL_BIT,
        },
        SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO_EPERM,
        },
        SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 0,
            jf: 3,
            k: sys_ioctl,
        },
        SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: OFF_ARG1_LO,
        },
        SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 0,
            jf: 1,
            k: SNP_GET_DERIVED_KEY_IOCTL,
        },
        SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO_EPERM,
        },
        SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        },
    ]
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn is_single_threaded_linux() -> bool {
    fs::read_to_string("/proc/self/status").ok().and_then(|s| {
        s.lines()
            .find_map(|line| line.strip_prefix("Threads:"))
            .and_then(|v| v.trim().parse::<u32>().ok())
    }) == Some(1)
}

/// Irreversibly blocks `/dev/sev-guest` `SNP_GET_DERIVED_KEY` across all threads.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub fn block_sev_snp_derived_key_ioctl() -> Result<(), String> {
    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    const SECCOMP_SET_MODE_FILTER: libc::c_long = 1;
    const SECCOMP_FILTER_FLAG_TSYNC: libc::c_long = 1;

    #[cfg(target_arch = "x86_64")]
    const ARCH_AND_SYSCALLS: (u32, u32, libc::c_long) = (0xC000_003E, 16, 317);
    #[cfg(target_arch = "aarch64")]
    const ARCH_AND_SYSCALLS: (u32, u32, libc::c_long) = (0xC000_00B7, 29, 277);

    let (audit_arch, sys_ioctl, sys_seccomp) = ARCH_AND_SYSCALLS;
    let filter = build_sev_snp_derived_key_seccomp_filter(audit_arch, sys_ioctl);
    let prog = SockFprog {
        len: filter.len() as u16,
        filter: filter.as_ptr(),
    };

    // SAFETY: PR_SET_NO_NEW_PRIVS takes scalar arguments only.
    if unsafe {
        libc::prctl(
            libc::PR_SET_NO_NEW_PRIVS,
            1 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    } != 0
    {
        return Err(format!(
            "prctl(PR_SET_NO_NEW_PRIVS) failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    // SAFETY: `prog` references the valid stack-allocated 11-instruction cBPF filter for the syscall duration.
    let rc = unsafe {
        libc::syscall(
            sys_seccomp,
            SECCOMP_SET_MODE_FILTER,
            SECCOMP_FILTER_FLAG_TSYNC,
            std::ptr::addr_of!(prog) as libc::c_long,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let tsync_err = std::io::Error::last_os_error();

    if is_single_threaded_linux() {
        // SAFETY: `prog` remains valid for the prctl fallback while single-threaded.
        if unsafe {
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER as libc::c_ulong,
                std::ptr::addr_of!(prog) as libc::c_ulong,
            )
        } == 0
        {
            return Ok(());
        }
    }

    Err(format!(
        "failed to install seccomp SNP_GET_DERIVED_KEY filter (tsync rc={rc}, err={tsync_err})"
    ))
}

#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "x86_64", target_arch = "aarch64"))
))]
pub fn block_sev_snp_derived_key_ioctl() -> Result<(), String> {
    Err("unsupported Linux architecture for SEV-SNP seccomp filter".to_string())
}

#[cfg(not(target_os = "linux"))]
pub fn block_sev_snp_derived_key_ioctl() -> Result<(), String> {
    Ok(())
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

    #[test]
    fn runtime_invariants_parsers_and_digest_verification() {
        let clean_mounts = "\
rootfs / rootfs rw 0 0
proc /proc proc rw 0 0
tmpfs /run tmpfs rw 0 0
overlay / overlay rw,lowerdir=/ro,upperdir=/run/upper 0 0
";
        let clean_proc_net = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1
";
        let clean = RuntimeInvariants::from_inputs(
            clean_mounts,
            "SwapTotal: 0 kB\n",
            &[],
            &[clean_proc_net],
        );
        assert!(clean.all_passed);
        assert!(clean.verify_digest());
        assert_eq!(
            clean.invariants_digest_hex,
            "a7a33cd6da76a6cd3ba3622ba8d895149c61c8473fd2511b018952ffabf81875"
        );
        // Empty /proc/net inputs must fail closed (matching elektrine-core::runtime_invariants).
        assert_eq!(audit_proc_net_outbound_sockets(&[]), (false, vec![514]));

        let golden_dirty = RuntimeInvariants::from_inputs(
            "/dev/vda1 / ext4 rw 0 0\n/dev/nvme0n1p1 /var/log xfs rw 0 0\n",
            "SwapTotal: 2048 kB\n",
            &["/usr/sbin/sshd", "/usr/bin/sudo", "/bin/sh"],
            &["   0: 0A000002:9000 C0A8010A:1972 01 0:0 0:0 0 0 0 1 1\n\
                1: 0A000002:9001 C0A8010A:0202 07 0:0 0:0 0 0 0 2 1\n"],
        );
        assert!(!golden_dirty.all_passed);
        assert!(golden_dirty.verify_digest());
        assert_eq!(
            golden_dirty.found_shell_paths,
            vec!["/usr/bin/sudo", "/usr/sbin/sshd"]
        );

        let dirty = RuntimeInvariants::from_inputs(
            "/dev/vda1 / ext4 rw 0 0\n",
            "SwapTotal: 1024 kB\n",
            &["/usr/sbin/dropbear", "/usr/sbin/sshd", "/bin/bash"],
            &["   0: 0A000002:9000 C0A8010A:1972 01 0:0 0:0 0 0 0 1 1\n"],
        );
        assert!(!dirty.all_passed);
        assert!(!dirty.zero_writable_block_mounts);
        assert_eq!(dirty.writable_non_tmpfs_mounts, vec!["/"]);
        assert_eq!(dirty.swap_total_kb, 1024);
        assert!(!dirty.zero_swap);
        assert_eq!(
            dirty.found_shell_paths,
            vec!["/usr/sbin/dropbear", "/usr/sbin/sshd"]
        );
        assert_eq!(dirty.unauthorized_outbound_ports, vec![6514]);
        assert!(dirty.verify_digest());

        // Missing required /proc/net table fails closed with sentinel port 514.
        let unreadable_net = read_proc_net_tables(&[("/nonexistent/proc/net/tcp", true)]);
        let net_refs: Vec<&str> = unreadable_net.iter().map(String::as_str).collect();
        let failed_net =
            RuntimeInvariants::from_inputs(clean_mounts, "SwapTotal: 0 kB\n", &[], &net_refs);
        assert!(!failed_net.zero_unauthorized_outbound_sockets);
        assert!(!failed_net.all_passed);
        assert_eq!(failed_net.unauthorized_outbound_ports, vec![514]);
        assert!(failed_net.verify_digest());

        let mut forged = dirty.clone();
        forged.all_passed = true;
        forged.invariants_digest_hex = forged.compute_digest_hex();
        assert!(!forged.verify_digest());

        let live = collect_live_runtime_invariants();
        assert_eq!(live.version, RUNTIME_INVARIANTS_VERSION);
        assert!(live.verify_digest());

        // Writable pstore, debugfs, tracefs, and efivarfs must be rejected;
        // read-only efivarfs is allowed.
        let debug_mounts = "\
pstore /sys/fs/pstore pstore rw,nosuid,nodev,noexec 0 0
debugfs /sys/kernel/debug debugfs rw,nosuid,nodev,noexec 0 0
tracefs /sys/kernel/tracing tracefs rw,nosuid,nodev,noexec 0 0
efivarfs /sys/firmware/efi/efivars efivarfs rw,nosuid,nodev,noexec 0 0
";
        let (dbg_ok, dbg_bad) = audit_proc_mounts(debug_mounts);
        assert!(!dbg_ok);
        assert_eq!(
            dbg_bad,
            vec![
                "/sys/firmware/efi/efivars",
                "/sys/fs/pstore",
                "/sys/kernel/debug",
                "/sys/kernel/tracing",
            ]
        );
        let ro_efivar = "efivarfs /sys/firmware/efi/efivars efivarfs ro,nosuid,nodev,noexec 0 0\n";
        assert_eq!(audit_proc_mounts(ro_efivar), (true, Vec::<String>::new()));

        // Expanded binary and outbound telemetry/SSH port denylists.
        let (bins_ok, found_bins) = audit_shell_paths(&[
            "/usr/bin/doas",
            "/usr/bin/tcpdump",
            "/usr/sbin/rsyslogd",
            "/usr/bin/socat",
            "/bin/sh",
        ]);
        assert!(!bins_ok);
        assert_eq!(
            found_bins,
            vec![
                "/usr/bin/doas",
                "/usr/bin/socat",
                "/usr/bin/tcpdump",
                "/usr/sbin/rsyslogd",
            ]
        );
        // Outbound TCP to port 22 (0x0016) and port 3100 (0x0C1C).
        let (net_ok, bad_ports) = audit_proc_net_outbound_sockets(&[
            "   0: 0A000002:9000 C0A8010A:0016 01 0:0 0:0 0 0 0 0 1\n\
                1: 0A000002:9001 C0A8010A:0C1C 01 0:0 0:0 0 0 0 0 1\n",
        ]);
        assert!(!net_ok);
        assert_eq!(bad_ports, vec![22, 3100]);
    }

    #[test]
    fn sev_snp_derived_key_seccomp_filter_blocks_derived_key_ioctl() {
        let filter = build_sev_snp_derived_key_seccomp_filter(0xC000_003E, 16);
        assert_eq!(filter.len(), 11);
        assert_eq!(filter[1].k, 0xC000_003E);
        assert_eq!(filter[4].k, 0x4000_0000);
        assert_eq!(filter[5].k, 0x0005_0001);
        assert_eq!(filter[6].k, 16);
        assert_eq!(filter[8].k, SNP_GET_DERIVED_KEY_IOCTL);
        assert_eq!(filter[9].k, 0x0005_0001); // SECCOMP_RET_ERRNO | EPERM
        assert_eq!(filter[10].k, 0x7FFF_0000); // SECCOMP_RET_ALLOW
    }
}
