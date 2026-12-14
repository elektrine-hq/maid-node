use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::{BASE64, HEXLOWER};
use serde_json::{Value as JsonValue, json};
use sha2::{Digest, Sha256, Sha512};

use crate::hardening::{
    RamHardeningReport, RuntimeInvariants, check_readonly_root, check_volatile_journal,
    collect_live_runtime_invariants, path_on_tmpfs, read_swap_bytes,
};
use crate::keys::NodeKeys;

pub const ATTESTATION_VERSION: &str = "maid-ram-attest-v1";
pub const SEV_SNP_REPORT_DATA_VERSION: u8 = 2;

#[derive(Clone, PartialEq, Eq)]
struct SevSnpReportBinding {
    wg_public_b64: String,
    attest_public_b64: String,
    agent_sha256: String,
}

#[derive(Clone)]
pub struct AttestationIdentity {
    booted_at: String,
    boot_id: String,
    agent_sha256: String,
    kernel_release: String,
    ram_only: bool,
    mlockall_active: bool,
    rlimit_core_zero: bool,
    cached_sev_snp_report: Option<(SevSnpReportBinding, String)>,
}

pub struct LiveMeasurements {
    pub attested_at: String,
    pub swap_bytes: u64,
    pub state_on_tmpfs: bool,
    pub volatile_journal: bool,
    pub readonly_root: bool,
    pub mlockall_active: bool,
    pub rlimit_core_zero: bool,
    pub sev_snp_report: Option<String>,
    pub runtime_invariants: RuntimeInvariants,
}

impl AttestationIdentity {
    pub fn capture(
        ram_only: bool,
        hardening: &RamHardeningReport,
        keys: &NodeKeys,
    ) -> Result<Self, String> {
        let agent_sha256 = compute_self_binary_sha256()?;
        let binding = SevSnpReportBinding {
            wg_public_b64: keys.wg_public_b64().to_string(),
            attest_public_b64: keys.attest_public_b64().to_string(),
            agent_sha256: agent_sha256.clone(),
        };
        let cached_sev_snp_report = capture_sev_snp_report(
            &binding.wg_public_b64,
            &binding.attest_public_b64,
            &binding.agent_sha256,
        )
        .map(|report| (binding, report));

        Ok(Self {
            booted_at: format_utc_iso8601(SystemTime::now()),
            boot_id: read_boot_id(),
            agent_sha256,
            kernel_release: read_kernel_release(),
            ram_only,
            mlockall_active: hardening.mlockall_active,
            rlimit_core_zero: hardening.rlimit_core_zero,
            cached_sev_snp_report,
        })
    }

    fn cached_report_for(&self, keys: &NodeKeys) -> Option<String> {
        let (cached_binding, report) = self.cached_sev_snp_report.as_ref()?;
        let current = SevSnpReportBinding {
            wg_public_b64: keys.wg_public_b64().to_string(),
            attest_public_b64: keys.attest_public_b64().to_string(),
            agent_sha256: self.agent_sha256.clone(),
        };
        if cached_binding == &current {
            Some(report.clone())
        } else {
            None
        }
    }

    pub fn build_signed_payload(&self, keys: &NodeKeys, state_dir: &Path) -> JsonValue {
        let sev_snp_report = read_sev_snp_report(
            keys.wg_public_b64(),
            keys.attest_public_b64(),
            &self.agent_sha256,
        )
        .or_else(|| self.cached_report_for(keys));
        let live = LiveMeasurements {
            attested_at: format_utc_iso8601(SystemTime::now()),
            swap_bytes: read_swap_bytes(),
            state_on_tmpfs: path_on_tmpfs(state_dir),
            volatile_journal: check_volatile_journal(),
            readonly_root: check_readonly_root(),
            mlockall_active: self.mlockall_active,
            rlimit_core_zero: self.rlimit_core_zero,
            sev_snp_report,
            runtime_invariants: collect_live_runtime_invariants(),
        };
        self.sign_measurements(keys, live)
    }

    pub fn sign_measurements(&self, keys: &NodeKeys, live: LiveMeasurements) -> JsonValue {
        let invariants_digest = live.runtime_invariants.invariants_digest_hex.clone();

        let mut fields = BTreeMap::new();
        fields.insert("agent_sha256".to_string(), self.agent_sha256.clone());
        fields.insert("attested_at".to_string(), live.attested_at.clone());
        fields.insert("boot_id".to_string(), self.boot_id.clone());
        fields.insert("booted_at".to_string(), self.booted_at.clone());
        fields.insert("ephemeral_wg_key".to_string(), self.ram_only.to_string());
        fields.insert("kernel_release".to_string(), self.kernel_release.clone());
        fields.insert(
            "mlockall_active".to_string(),
            live.mlockall_active.to_string(),
        );
        fields.insert("ram_only".to_string(), self.ram_only.to_string());
        fields.insert("readonly_root".to_string(), live.readonly_root.to_string());
        fields.insert(
            "rlimit_core_zero".to_string(),
            live.rlimit_core_zero.to_string(),
        );
        fields.insert(
            "runtime_invariants_digest".to_string(),
            invariants_digest.clone(),
        );
        if let Some(ref report) = live.sev_snp_report {
            fields.insert("sev_snp_report".to_string(), report.clone());
        }
        fields.insert(
            "sev_snp_report_data_version".to_string(),
            SEV_SNP_REPORT_DATA_VERSION.to_string(),
        );
        fields.insert(
            "state_on_tmpfs".to_string(),
            live.state_on_tmpfs.to_string(),
        );
        fields.insert("swap_bytes".to_string(), live.swap_bytes.to_string());
        fields.insert(
            "volatile_journal".to_string(),
            live.volatile_journal.to_string(),
        );
        fields.insert(
            "wg_public_key".to_string(),
            keys.wg_public_b64().to_string(),
        );

        let canonical = build_canonical_payload(&fields);
        let signature_b64 = keys.sign_attestation(canonical.as_bytes());

        let mut body = json!({
            "version": ATTESTATION_VERSION,
            "agent_sha256": self.agent_sha256,
            "attested_at": live.attested_at,
            "boot_id": self.boot_id,
            "booted_at": self.booted_at,
            "ephemeral_wg_key": self.ram_only,
            "kernel_release": self.kernel_release,
            "mlockall_active": live.mlockall_active,
            "ram_only": self.ram_only,
            "readonly_root": live.readonly_root,
            "rlimit_core_zero": live.rlimit_core_zero,
            "runtime_invariants_digest": invariants_digest,
            "runtime_invariants": live.runtime_invariants,
            "sev_snp_report_data_version": SEV_SNP_REPORT_DATA_VERSION,
            "state_on_tmpfs": live.state_on_tmpfs,
            "swap_bytes": live.swap_bytes,
            "volatile_journal": live.volatile_journal,
            "wg_public_key": keys.wg_public_b64(),
            "attestation_pubkey": keys.attest_public_b64(),
            "signature": signature_b64,
        });

        if let Some(report) = live.sev_snp_report
            && let Some(obj) = body.as_object_mut()
        {
            obj.insert("sev_snp_report".to_string(), JsonValue::String(report));
        }

        body
    }
}

pub fn build_canonical_payload(fields: &BTreeMap<String, String>) -> String {
    let mut out = String::from(ATTESTATION_VERSION);
    out.push('\n');
    for (k, v) in fields {
        out.push_str(k);
        out.push('=');
        out.push_str(v);
        out.push('\n');
    }
    out
}

fn read_boot_id() -> String {
    let instance_id = uuid::Uuid::new_v4();
    if let Ok(raw) = fs::read_to_string("/proc/sys/kernel/random/boot_id") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && trimmed.len() <= 90 {
            return format!("{trimmed}:{instance_id}");
        }
    }
    instance_id.to_string()
}

fn read_kernel_release() -> String {
    if let Ok(raw) = fs::read_to_string("/proc/sys/kernel/osrelease") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && trimmed.len() <= 128 {
            return trimmed.to_string();
        }
    }
    format!("{}-{}", env::consts::OS, env::consts::ARCH)
}

fn compute_self_binary_sha256() -> Result<String, String> {
    let path = if cfg!(target_os = "linux") || Path::new("/proc/self/exe").exists() {
        Path::new("/proc/self/exe").to_path_buf()
    } else {
        env::current_exe()
            .map_err(|e| format!("failed to resolve running binary path for attestation: {e}"))?
    };
    hash_file_sha256(&path)
        .map_err(|e| format!("failed to hash running binary {}: {e}", path.display()))
}

fn hash_file_sha256(path: &Path) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(HEXLOWER.encode(&hasher.finalize()))
}

const SEV_SNP_REPORT_BYTES: usize = 1184;
const SEV_SNP_RESP_HEADER_BYTES: usize = 32;

#[repr(C)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct SnpGuestRequestIoctl {
    msg_version: u8,
    req_data: u64,
    resp_data: u64,
    exitinfo2: u64,
}

#[repr(C)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct SnpReportReq {
    user_data: [u8; 64],
    vmpl: u32,
    rsvd: [u8; 28],
}

#[repr(C)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct SnpReportResp {
    data: [u8; 4000],
}

pub fn sev_snp_report_user_data(
    wg_public_b64: &str,
    attest_public_b64: &str,
    agent_sha256: &str,
) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(b"maid-sev-snp-v2\0");
    hasher.update(wg_public_b64.as_bytes());
    hasher.update(b"\0");
    hasher.update(attest_public_b64.as_bytes());
    hasher.update(b"\0");
    hasher.update(agent_sha256.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(&digest);
    out
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn encode_sev_guest_response(resp_data: &[u8]) -> Option<String> {
    if resp_data.len() < SEV_SNP_RESP_HEADER_BYTES + SEV_SNP_REPORT_BYTES {
        return None;
    }
    let status = u32::from_le_bytes(resp_data[0..4].try_into().ok()?);
    let sz = u32::from_le_bytes(resp_data[4..8].try_into().ok()?) as usize;
    if status != 0 || sz != SEV_SNP_REPORT_BYTES {
        return None;
    }
    Some(BASE64.encode(&resp_data[SEV_SNP_RESP_HEADER_BYTES..SEV_SNP_RESP_HEADER_BYTES + sz]))
}

#[cfg(target_os = "linux")]
fn read_sev_snp_report(
    wg_public_b64: &str,
    attest_public_b64: &str,
    agent_sha256: &str,
) -> Option<String> {
    use std::fs::OpenOptions;
    use std::os::fd::AsRawFd;

    const SNP_GET_REPORT: libc::c_ulong = 0xC020_5300;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/sev-guest")
        .ok()?;

    let mut req = SnpReportReq {
        user_data: sev_snp_report_user_data(wg_public_b64, attest_public_b64, agent_sha256),
        vmpl: 0,
        rsvd: [0u8; 28],
    };
    let mut resp = SnpReportResp { data: [0u8; 4000] };
    let mut arg = SnpGuestRequestIoctl {
        msg_version: 1,
        req_data: (&raw mut req) as u64,
        resp_data: (&raw mut resp) as u64,
        exitinfo2: 0,
    };

    // SAFETY: SNP_GET_REPORT takes an initialized SnpGuestRequestIoctl whose req_data and
    // resp_data pointers remain valid for the duration of the synchronous ioctl.
    let rc = unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            SNP_GET_REPORT as _,
            &raw mut arg as *mut libc::c_void,
        )
    };
    if rc != 0 {
        return None;
    }
    encode_sev_guest_response(&resp.data)
}

#[cfg(not(target_os = "linux"))]
fn read_sev_snp_report(
    _wg_public_b64: &str,
    _attest_public_b64: &str,
    _agent_sha256: &str,
) -> Option<String> {
    None
}

fn capture_sev_snp_report(
    wg_public_b64: &str,
    attest_public_b64: &str,
    agent_sha256: &str,
) -> Option<String> {
    read_sev_snp_report(wg_public_b64, attest_public_b64, agent_sha256)
}

pub fn format_utc_iso8601(ts: SystemTime) -> String {
    let secs = ts
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    #[test]
    fn signed_payload_verifies_and_uses_unique_boot_id() {
        let hardening = RamHardeningReport {
            rlimit_core_zero: true,
            mlockall_active: true,
        };
        let keys1 = NodeKeys::ephemeral_in_memory().unwrap();
        let keys2 = NodeKeys::ephemeral_in_memory().unwrap();
        let id1 = AttestationIdentity::capture(true, &hardening, &keys1).unwrap();
        let id2 = AttestationIdentity::capture(true, &hardening, &keys2).unwrap();
        assert_ne!(id1.boot_id, id2.boot_id);
        assert!(id1.boot_id.len() <= 128);
        assert_ne!(id1.agent_sha256, "0".repeat(64));

        let inv = RuntimeInvariants::from_inputs("", "SwapTotal: 0 kB\n", &[], &[]);
        let p = id1.sign_measurements(
            &keys1,
            LiveMeasurements {
                attested_at: "2026-12-02T20:00:00Z".to_string(),
                swap_bytes: 0,
                state_on_tmpfs: true,
                volatile_journal: true,
                readonly_root: true,
                mlockall_active: true,
                rlimit_core_zero: true,
                sev_snp_report: None,
                runtime_invariants: inv.clone(),
            },
        );
        assert_eq!(p["version"], ATTESTATION_VERSION);
        assert_eq!(p["sev_snp_report_data_version"], 2);
        assert_eq!(p["mlockall_active"], true);
        assert_eq!(p["rlimit_core_zero"], true);
        assert_eq!(p["runtime_invariants_digest"], inv.invariants_digest_hex);
        let parsed_inv: RuntimeInvariants =
            serde_json::from_value(p["runtime_invariants"].clone()).unwrap();
        assert!(parsed_inv.verify_digest());
        assert_eq!(parsed_inv.invariants_digest_hex, inv.invariants_digest_hex);

        let pub_bytes = BASE64
            .decode(p["attestation_pubkey"].as_str().unwrap().as_bytes())
            .unwrap();
        let sig_bytes = BASE64
            .decode(p["signature"].as_str().unwrap().as_bytes())
            .unwrap();
        let vk = VerifyingKey::from_bytes(&pub_bytes.try_into().unwrap()).unwrap();
        let sig = Signature::from_bytes(&sig_bytes.try_into().unwrap());

        let obj = p.as_object().unwrap();
        let mut sorted = BTreeMap::new();
        for (k, v) in obj {
            if matches!(
                k.as_str(),
                "version" | "attestation_pubkey" | "signature" | "runtime_invariants"
            ) {
                continue;
            }
            let s = match v {
                JsonValue::String(s) => s.clone(),
                JsonValue::Bool(b) => b.to_string(),
                JsonValue::Number(n) => n.to_string(),
                other => other.to_string(),
            };
            sorted.insert(k.clone(), s);
        }
        let canonical = build_canonical_payload(&sorted);
        assert!(vk.verify(canonical.as_bytes(), &sig).is_ok());

        let mut tampered_sorted = sorted.clone();
        tampered_sorted.insert("runtime_invariants_digest".to_string(), "f".repeat(64));
        let tampered_canonical = build_canonical_payload(&tampered_sorted);
        assert!(vk.verify(tampered_canonical.as_bytes(), &sig).is_err());
    }

    #[test]
    fn sev_snp_v2_report_data_binds_wg_attest_and_agent_hash() {
        let wg = "wg-pubkey";
        let att = "attest-pubkey";
        let sha = "a".repeat(64);
        let actual = sev_snp_report_user_data(wg, att, &sha);

        let mut expected_hasher = Sha512::new();
        expected_hasher.update(format!("maid-sev-snp-v2\0{wg}\0{att}\0{sha}").as_bytes());
        let expected: [u8; 64] = expected_hasher.finalize().into();
        assert_eq!(actual, expected);

        assert_ne!(actual, sev_snp_report_user_data("other-wg", att, &sha));
        assert_ne!(actual, sev_snp_report_user_data(wg, "other-att", &sha));
        assert_ne!(actual, sev_snp_report_user_data(wg, att, &"b".repeat(64)));
    }

    #[test]
    fn cached_sev_snp_report_is_not_reused_when_binding_changes() {
        let hardening = RamHardeningReport {
            rlimit_core_zero: true,
            mlockall_active: true,
        };
        let keys1 = NodeKeys::ephemeral_in_memory().unwrap();
        let keys2 = NodeKeys::ephemeral_in_memory().unwrap();
        let mut id = AttestationIdentity::capture(true, &hardening, &keys1).unwrap();
        id.cached_sev_snp_report = Some((
            SevSnpReportBinding {
                wg_public_b64: keys1.wg_public_b64().to_string(),
                attest_public_b64: keys1.attest_public_b64().to_string(),
                agent_sha256: id.agent_sha256.clone(),
            },
            "fake-report-b64".to_string(),
        ));

        assert_eq!(
            id.cached_report_for(&keys1).as_deref(),
            Some("fake-report-b64")
        );
        assert_eq!(id.cached_report_for(&keys2), None);

        id.agent_sha256 = "f".repeat(64);
        assert_eq!(id.cached_report_for(&keys1), None);
    }

    #[test]
    fn hash_file_sha256_fails_closed_on_missing_file() {
        assert!(hash_file_sha256(Path::new("/nonexistent/maid-node-binary")).is_err());
    }

    #[test]
    fn sev_guest_uapi_structs_match_kernel_abi() {
        assert_eq!(std::mem::size_of::<SnpGuestRequestIoctl>(), 32);
        assert_eq!(std::mem::size_of::<SnpReportReq>(), 96);
        assert_eq!(std::mem::size_of::<SnpReportResp>(), 4000);
        assert_ne!(
            sev_snp_report_user_data("wg-pubkey", "att-pubkey", &"0".repeat(64)),
            [0u8; 64]
        );

        let mut buf = vec![0u8; SEV_SNP_RESP_HEADER_BYTES + SEV_SNP_REPORT_BYTES];
        buf[0..4].copy_from_slice(&0u32.to_le_bytes());
        buf[4..8].copy_from_slice(&(SEV_SNP_REPORT_BYTES as u32).to_le_bytes());
        buf[SEV_SNP_RESP_HEADER_BYTES..SEV_SNP_RESP_HEADER_BYTES + 64].copy_from_slice(&[0xCD; 64]);
        let decoded = BASE64
            .decode(encode_sev_guest_response(&buf).unwrap().as_bytes())
            .unwrap();
        assert_eq!(decoded.len(), SEV_SNP_REPORT_BYTES);
        assert_eq!(&decoded[..64], &[0xCD; 64]);
    }
}
