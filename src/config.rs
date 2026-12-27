use std::env;
use std::fmt;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

use zeroize::{Zeroize, Zeroizing};

const MAX_SECRET_FILE_BYTES: usize = 64 * 1024;

#[derive(Clone)]
pub struct Config {
    pub control_plane_url: String,
    pub fleet_registration_key: Zeroizing<String>,
    pub node_name: String,
    pub node_location: String,
    pub node_country_code: Option<String>,
    pub node_city: Option<String>,
    pub public_ip: Option<String>,
    pub endpoint_host: Option<String>,
    pub endpoint_port: u16,
    pub wg_interface: String,
    pub listen_port: u16,
    pub egress_interface: Option<String>,
    pub egress_interface6: Option<String>,
    pub manage_interface: bool,
    pub poll_interval_secs: u64,
    pub enable_sse_push: bool,
    pub sse_stream_max_time_secs: u64,
    pub active_window_secs: u64,
    pub ram_only: bool,
    pub attest_interval_secs: u64,
    pub credentials_file: Option<PathBuf>,
    pub state_dir: PathBuf,
    pub wg_ipv6_supernet: String,
    pub pq_psk_port: u16,
    pub pq_psk_enabled: bool,
    pub max_users: u64,
    pub dns_filtering_relay: bool,
    pub send_peer_dns_header: bool,
    pub idle_scrub_threshold_secs: u64,
    pub wg_allow_tcp_ports: Vec<u16>,
    pub node_mode: String,
    pub env_file: PathBuf,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("control_plane_url", &self.control_plane_url)
            .field(
                "fleet_registration_key",
                &if self.fleet_registration_key.is_empty() {
                    ""
                } else {
                    "[REDACTED]"
                },
            )
            .field("node_name", &self.node_name)
            .field("node_location", &self.node_location)
            .field("node_country_code", &self.node_country_code)
            .field("node_city", &self.node_city)
            .field("public_ip", &self.public_ip)
            .field("endpoint_host", &self.endpoint_host)
            .field("endpoint_port", &self.endpoint_port)
            .field("wg_interface", &self.wg_interface)
            .field("listen_port", &self.listen_port)
            .field("egress_interface", &self.egress_interface)
            .field("egress_interface6", &self.egress_interface6)
            .field("manage_interface", &self.manage_interface)
            .field("poll_interval_secs", &self.poll_interval_secs)
            .field("enable_sse_push", &self.enable_sse_push)
            .field("sse_stream_max_time_secs", &self.sse_stream_max_time_secs)
            .field("active_window_secs", &self.active_window_secs)
            .field("ram_only", &self.ram_only)
            .field("attest_interval_secs", &self.attest_interval_secs)
            .field("credentials_file", &self.credentials_file)
            .field("state_dir", &self.state_dir)
            .field("wg_ipv6_supernet", &self.wg_ipv6_supernet)
            .field("pq_psk_port", &self.pq_psk_port)
            .field("pq_psk_enabled", &self.pq_psk_enabled)
            .field("max_users", &self.max_users)
            .field("dns_filtering_relay", &self.dns_filtering_relay)
            .field("send_peer_dns_header", &self.send_peer_dns_header)
            .field("idle_scrub_threshold_secs", &self.idle_scrub_threshold_secs)
            .field("wg_allow_tcp_ports", &self.wg_allow_tcp_ports)
            .field("node_mode", &self.node_mode)
            .field("env_file", &self.env_file)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct NodeCredentials {
    pub server_id: u64,
    pub api_key: Zeroizing<String>,
}

impl fmt::Debug for NodeCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeCredentials")
            .field("server_id", &self.server_id)
            .field(
                "api_key",
                &if self.api_key.is_empty() {
                    ""
                } else {
                    "[REDACTED]"
                },
            )
            .finish()
    }
}

pub fn validate_interface_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 15
        || name.starts_with('-')
        || matches!(name, "." | "..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!("invalid network interface name: {name:?}"));
    }
    Ok(())
}

pub fn parse_allow_tcp_ports(raw: Option<&str>) -> Result<Vec<u16>, String> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(Vec::new());
    };
    let mut ports = Vec::new();
    for token in raw.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        let port = token
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| {
                format!("invalid port in MAID_WG_ALLOW_TCP_PORTS: {token:?} (expected 1..=65535)")
            })?;
        ports.push(port);
    }
    ports.sort_unstable();
    ports.dedup();
    Ok(ports)
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let control_plane_url = env_trimmed("CONTROL_PLANE_URL")
            .ok_or_else(|| "CONTROL_PLANE_URL is required".to_string())?;
        if !control_plane_url.starts_with("https://") {
            return Err("CONTROL_PLANE_URL must use https://".to_string());
        }
        let control_plane_url = control_plane_url.trim_end_matches('/').to_string();

        let ram_only = env_bool("RAM_ONLY", false);
        let default_state_dir = if ram_only {
            "/run/elektrine-maid"
        } else {
            "/var/lib/elektrine-maid"
        };
        let state_dir = PathBuf::from(
            env_trimmed("STATE_DIR").unwrap_or_else(|| default_state_dir.to_string()),
        );

        let endpoint_port = env_u16("ENDPOINT_PORT", 51820)?;
        let listen_port = env_u16("LISTEN_PORT", endpoint_port)?;
        let node_name = env_trimmed("NODE_NAME").unwrap_or_else(read_hostname);
        let wg_interface = env_trimmed("WG_INTERFACE").unwrap_or_else(|| "wg0".to_string());
        validate_interface_name(&wg_interface)?;
        let egress_interface = env_trimmed("EGRESS_INTERFACE");
        if let Some(ref iface) = egress_interface {
            validate_interface_name(iface)?;
        }
        let egress_interface6 = env_trimmed("EGRESS_INTERFACE6");
        if let Some(ref iface) = egress_interface6 {
            validate_interface_name(iface)?;
        }

        let node_mode = env_trimmed("MAID_NODE_MODE")
            .unwrap_or_else(|| "exit".to_string())
            .to_ascii_lowercase();
        if !matches!(node_mode.as_str(), "exit" | "entry") {
            return Err(format!(
                "invalid MAID_NODE_MODE: {node_mode:?} (expected exit or entry)"
            ));
        }

        let dns_filtering_relay = env_bool("DNS_FILTERING_RELAY", false);
        let send_peer_dns_header = env_bool("MAID_SEND_PEER_DNS_HEADER", dns_filtering_relay);

        Ok(Self {
            control_plane_url,
            fleet_registration_key: Zeroizing::new(
                env_trimmed("MAID_FLEET_REGISTRATION_KEY").unwrap_or_default(),
            ),
            node_name,
            node_location: env_trimmed("NODE_LOCATION").unwrap_or_else(|| "unknown".to_string()),
            node_country_code: env_trimmed("NODE_COUNTRY_CODE"),
            node_city: env_trimmed("NODE_CITY"),
            public_ip: env_trimmed("PUBLIC_IP"),
            endpoint_host: env_trimmed("ENDPOINT_HOST"),
            endpoint_port,
            wg_interface,
            listen_port,
            egress_interface,
            egress_interface6,
            manage_interface: env_bool("MANAGE_INTERFACE", true),
            poll_interval_secs: env_u64("POLL_INTERVAL", 15)?.max(1),
            enable_sse_push: env_bool("ENABLE_SSE_PUSH", true),
            sse_stream_max_time_secs: env_u64("SSE_STREAM_MAX_TIME", 1800)?.max(60),
            active_window_secs: env_u64("ACTIVE_WINDOW", 180)?,
            ram_only,
            attest_interval_secs: env_u64("ATTEST_INTERVAL", 300)?.max(10),
            credentials_file: env_trimmed("CREDENTIALS_FILE").map(PathBuf::from),
            state_dir,
            wg_ipv6_supernet: env_trimmed("MAID_WG_IPV6_SUPERNET")
                .unwrap_or_else(|| "fd42:4d41:6964::/48".to_string()),
            pq_psk_port: env_u16("MAID_PQ_PSK_PORT", 51821)?,
            pq_psk_enabled: env_bool("MAID_PQ_PSK_ENABLED", false),
            max_users: env_u64("MAID_AGENT_MAX_USERS", 100)?.max(1),
            dns_filtering_relay,
            send_peer_dns_header,
            idle_scrub_threshold_secs: env_u64("MAID_IDLE_SCRUB_THRESHOLD_SECS", 180)?.max(1),
            wg_allow_tcp_ports: parse_allow_tcp_ports(
                env_trimmed("MAID_WG_ALLOW_TCP_PORTS").as_deref(),
            )?,
            node_mode,
            env_file: PathBuf::from(
                env_trimmed("MAID_ENV_FILE")
                    .unwrap_or_else(|| "/etc/elektrine-maid-agent.env".to_string()),
            ),
        })
    }

    pub fn advertises_dns_filtering_relay(&self) -> bool {
        self.dns_filtering_relay && self.send_peer_dns_header
    }

    pub fn is_entry_mode(&self) -> bool {
        self.node_mode == "entry"
    }

    pub fn api_base(&self) -> String {
        format!("{}/api", self.control_plane_url)
    }

    pub fn state_file(&self) -> PathBuf {
        self.state_dir.join("agent.env")
    }

    pub fn wg_private_key_file(&self) -> PathBuf {
        self.state_dir.join("wg-private.key")
    }

    pub fn load_credentials(&self) -> Result<Option<NodeCredentials>, String> {
        let state_file = self.state_file();
        if file_non_empty(&state_file) {
            return read_credentials_file(&state_file).map(Some);
        }
        if let Some(ref cred_file) = self.credentials_file
            && file_non_empty(cred_file)
        {
            return read_credentials_file(cred_file).map(Some);
        }

        let env_server_id = env_trimmed("SERVER_ID").or_else(|| env_trimmed("MAID_SERVER_ID"));
        let env_api_key = env_trimmed("API_KEY").or_else(|| env_trimmed("MAID_API_KEY"));
        parse_credentials_env_pair(env_server_id.as_deref(), env_api_key.as_deref())
    }

    pub fn save_credentials(&self, creds: &NodeCredentials) -> Result<(), String> {
        validate_api_key(&creds.api_key)?;
        if creds.server_id == 0 {
            return Err("invalid SERVER_ID (must be > 0)".to_string());
        }
        let path = self.state_file();
        let content = Zeroizing::new(format!(
            "SERVER_ID={}\nAPI_KEY={}\n",
            creds.server_id,
            creds.api_key.as_str()
        ));
        write_secret_file(&path, content.as_bytes())
    }

    pub fn scrub_fleet_registration_key(&mut self) {
        self.fleet_registration_key.zeroize();
        let env_path = &self.env_file;
        let Ok(contents) = read_secret_file(env_path) else {
            return;
        };
        let mut had_key = false;
        let filtered: Vec<&str> = contents
            .lines()
            .filter(|line| {
                let trimmed = line.trim_start();
                let is_key = trimmed.starts_with("MAID_FLEET_REGISTRATION_KEY=")
                    || trimmed.strip_prefix("export").is_some_and(|rest| {
                        rest.trim_start()
                            .starts_with("MAID_FLEET_REGISTRATION_KEY=")
                    });
                if is_key {
                    had_key = true;
                }
                !is_key
            })
            .collect();
        if !had_key {
            return;
        }
        let mut new_contents = Zeroizing::new(filtered.join("\n"));
        if !new_contents.is_empty() {
            new_contents.push('\n');
        }
        if write_secret_file_inner(env_path, new_contents.as_bytes(), false).is_ok() {
            eprintln!(
                "INFO: scrubbed MAID_FLEET_REGISTRATION_KEY from {}",
                env_path.display()
            );
        }
    }
}

pub fn read_secret_file_opt(path: &Path) -> Result<Option<Zeroizing<String>>, String> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);

    let mut file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(format!(
                "refusing to read symlinked secret file: {}",
                path.display()
            ));
        }
        Err(e) => return Err(format!("failed to open {}: {e}", path.display())),
    };

    let meta = file
        .metadata()
        .map_err(|e| format!("failed to fstat {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "refusing to read non-regular secret file: {}",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions and always succeeds.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(format!(
                "refusing to read secret file {} not owned by current euid ({} != {})",
                path.display(),
                meta.uid(),
                euid
            ));
        }
    }
    if meta.len() > MAX_SECRET_FILE_BYTES as u64 {
        return Err(format!(
            "secret file {} exceeds maximum size ({MAX_SECRET_FILE_BYTES} bytes)",
            path.display()
        ));
    }

    let mut raw = Zeroizing::new(Vec::new());
    let mut limited = (&mut file).take((MAX_SECRET_FILE_BYTES + 1) as u64);
    limited
        .read_to_end(&mut raw)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    if raw.len() > MAX_SECRET_FILE_BYTES {
        return Err(format!(
            "secret file {} exceeds maximum size ({MAX_SECRET_FILE_BYTES} bytes)",
            path.display()
        ));
    }
    let text = String::from_utf8(std::mem::take(&mut *raw))
        .map_err(|_| format!("secret file {} is not valid UTF-8", path.display()))?;
    Ok(Some(Zeroizing::new(text)))
}

pub fn read_secret_file(path: &Path) -> Result<Zeroizing<String>, String> {
    read_secret_file_opt(path)?.ok_or_else(|| format!("secret file not found: {}", path.display()))
}

pub fn read_credentials_file(path: &Path) -> Result<NodeCredentials, String> {
    let content = read_secret_file(path)?;
    parse_credentials_str(&content)
}

pub fn parse_credentials_str(content: &str) -> Result<NodeCredentials, String> {
    let mut server_id: Option<u64> = None;
    let mut api_key: Option<Zeroizing<String>> = None;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            match k.trim() {
                "SERVER_ID" => {
                    let val = v.trim();
                    if !val.is_empty() {
                        let parsed = val
                            .parse::<u64>()
                            .ok()
                            .filter(|&id| id > 0)
                            .ok_or_else(|| "invalid SERVER_ID format".to_string())?;
                        server_id = Some(parsed);
                    }
                }
                "API_KEY" => {
                    let val = v.trim();
                    if !val.is_empty() {
                        validate_api_key(val)?;
                        api_key = Some(Zeroizing::new(val.to_string()));
                    }
                }
                _ => {}
            }
        }
    }
    match (server_id, api_key) {
        (Some(server_id), Some(api_key)) => Ok(NodeCredentials { server_id, api_key }),
        _ => Err("state file missing SERVER_ID or API_KEY".to_string()),
    }
}

pub fn parse_credentials_env_pair(
    server_id_raw: Option<&str>,
    api_key_raw: Option<&str>,
) -> Result<Option<NodeCredentials>, String> {
    let server_id_trimmed = server_id_raw.map(str::trim).filter(|s| !s.is_empty());
    let api_key_trimmed = api_key_raw.map(str::trim).filter(|s| !s.is_empty());
    match (server_id_trimmed, api_key_trimmed) {
        (Some(sid_str), Some(key_str)) => {
            let server_id = sid_str
                .parse::<u64>()
                .ok()
                .filter(|&id| id > 0)
                .ok_or_else(|| "invalid SERVER_ID format".to_string())?;
            validate_api_key(key_str)?;
            Ok(Some(NodeCredentials {
                server_id,
                api_key: Zeroizing::new(key_str.to_string()),
            }))
        }
        (Some(sid_str), None) => {
            // Validate SERVER_ID format early if provided alone; still allow fleet registration fallback.
            sid_str
                .parse::<u64>()
                .ok()
                .filter(|&id| id > 0)
                .ok_or_else(|| "invalid SERVER_ID format".to_string())?;
            Ok(None)
        }
        (None, Some(key_str)) => {
            validate_api_key(key_str)?;
            Ok(None)
        }
        (None, None) => Ok(None),
    }
}

pub fn validate_api_key(key: &str) -> Result<(), String> {
    if key.is_empty()
        || !key.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'+' | b'/' | b'-')
        })
    {
        return Err("invalid API_KEY format".to_string());
    }
    Ok(())
}

pub fn write_secret_file(path: &Path, data: &[u8]) -> Result<(), String> {
    write_secret_file_inner(path, data, true)
}

fn write_secret_file_inner(path: &Path, data: &[u8], lock_parent: bool) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    #[cfg(unix)]
    if lock_parent {
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("failed to chmod 0700 {}: {e}", parent.display()))?;
    }

    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to overwrite symlinked secret file: {}",
                path.display()
            ));
        }
        if !meta.is_file() {
            return Err(format!(
                "refusing to overwrite non-regular secret file: {}",
                path.display()
            ));
        }
    }

    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("secret");
    let tmp_path = parent.join(format!(".{base_name}.tmp.{}", uuid::Uuid::new_v4()));

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);

    let mut file = opts.open(&tmp_path).map_err(|e| {
        format!(
            "failed to create temp secret file {}: {e}",
            tmp_path.display()
        )
    })?;

    let write_res = (|| -> Result<(), String> {
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("failed to fchmod 0600 {}: {e}", tmp_path.display()))?;
        file.write_all(data)
            .map_err(|e| format!("failed to write {}: {e}", tmp_path.display()))?;
        file.sync_all()
            .map_err(|e| format!("failed to sync {}: {e}", tmp_path.display()))?;
        Ok(())
    })();

    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to rename {} -> {}: {e}",
            tmp_path.display(),
            path.display()
        ));
    }
    Ok(())
}

fn file_non_empty(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink() || m.len() > 0)
}

fn env_trimmed(key: &str) -> Option<String> {
    env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn env_bool(key: &str, default: bool) -> bool {
    match env::var(key).ok().map(|s| s.trim().to_string()).as_deref() {
        Some("1" | "true" | "TRUE" | "yes" | "YES") => true,
        Some("0" | "false" | "FALSE" | "no" | "NO") => false,
        _ => default,
    }
}

fn env_u16(key: &str, default: u16) -> Result<u16, String> {
    match env_trimmed(key) {
        Some(raw) => raw
            .parse::<u16>()
            .map_err(|_| format!("invalid integer for {key}: {raw}")),
        None => Ok(default),
    }
}

fn env_u64(key: &str, default: u64) -> Result<u64, String> {
    match env_trimmed(key) {
        Some(raw) => raw
            .parse::<u64>()
            .map_err(|_| format!("invalid integer for {key}: {raw}")),
        None => Ok(default),
    }
}

fn read_hostname() -> String {
    if let Ok(raw) = fs::read_to_string("/proc/sys/kernel/hostname") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    env_trimmed("HOSTNAME").unwrap_or_else(|| "maid-node".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_credentials_rejects_invalid_values() {
        let valid = "SERVER_ID=42\nAPI_KEY=abc.123_~+/-\n";
        assert_eq!(
            parse_credentials_str(valid).unwrap(),
            NodeCredentials {
                server_id: 42,
                api_key: Zeroizing::new("abc.123_~+/-".to_string()),
            }
        );

        assert!(parse_credentials_str("SERVER_ID=abc\nAPI_KEY=ok\n").is_err());
        assert!(parse_credentials_str("SERVER_ID=0\nAPI_KEY=ok\n").is_err());
        assert!(parse_credentials_str("SERVER_ID=1\nAPI_KEY=bad space\n").is_err());
        assert!(parse_credentials_str("SERVER_ID=1\n").is_err());
    }

    #[test]
    fn parse_credentials_env_pair_supports_env_fallback_and_validates() {
        assert_eq!(parse_credentials_env_pair(None, None).unwrap(), None);
        assert_eq!(
            parse_credentials_env_pair(None, Some("only_key_no_id")).unwrap(),
            None
        );
        assert_eq!(parse_credentials_env_pair(Some("12"), None).unwrap(), None);
        assert_eq!(
            parse_credentials_env_pair(Some("42"), Some("uk_key_123")).unwrap(),
            Some(NodeCredentials {
                server_id: 42,
                api_key: Zeroizing::new("uk_key_123".to_string()),
            })
        );
        assert!(parse_credentials_env_pair(Some("0"), Some("uk_key_123")).is_err());
        assert!(parse_credentials_env_pair(Some("abc"), Some("uk_key_123")).is_err());
        assert!(parse_credentials_env_pair(Some("42"), Some("bad space")).is_err());
    }

    #[test]
    fn debug_redacts_secrets() {
        let creds = NodeCredentials {
            server_id: 9,
            api_key: Zeroizing::new("super-secret-api-key".to_string()),
        };
        let dbg = format!("{creds:?}");
        assert!(!dbg.contains("super-secret-api-key"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn validates_interface_names_strictly() {
        assert!(validate_interface_name("wg0").is_ok());
        assert!(validate_interface_name("enp1s0.100").is_ok());
        assert!(validate_interface_name("eth_0-1").is_ok());
        assert!(validate_interface_name("").is_err());
        assert!(validate_interface_name("-wg0").is_err());
        assert!(validate_interface_name("abcdefghijklmnop").is_err()); // 16 chars
        assert!(validate_interface_name("wg0;rm").is_err());
        assert!(validate_interface_name("..").is_err());
        assert!(validate_interface_name(".").is_err());
    }

    #[test]
    #[cfg(unix)]
    fn read_credentials_refuses_symlinks() {
        let dir = env::temp_dir().join(format!("maid-cred-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("real.env");
        let link = dir.join("agent.env");
        fs::write(&target, "SERVER_ID=7\nAPI_KEY=valid_key\n").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let err = read_credentials_file(&link).unwrap_err();
        assert!(err.contains("symlink"), "got {err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(unix)]
    fn write_secret_file_refuses_symlink_and_enforces_0600() {
        let dir = env::temp_dir().join(format!("maid-write-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let secret_path = dir.join("secret.key");
        write_secret_file(&secret_path, b"top-secret\n").unwrap();
        let mode = fs::metadata(&secret_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let dir_mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);

        let target = dir.join("victim");
        let link = dir.join("link.key");
        fs::write(&target, b"untouched").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = write_secret_file(&link, b"overwritten").unwrap_err();
        assert!(err.contains("symlink"), "got {err}");
        assert_eq!(fs::read(&target).unwrap(), b"untouched");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(unix)]
    fn scrub_fleet_registration_key_preserves_parent_dir_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dir = env::temp_dir().join(format!("maid-scrub-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();

        let env_file = dir.join("agent.env");
        fs::write(
            &env_file,
            "MAID_FLEET_REGISTRATION_KEY=secret\nCONTROL_PLANE_URL=https://example.com\n",
        )
        .unwrap();

        let mut cfg = Config {
            control_plane_url: "https://example.com".to_string(),
            fleet_registration_key: Zeroizing::new("secret".to_string()),
            node_name: "test".to_string(),
            node_location: "test".to_string(),
            node_country_code: None,
            node_city: None,
            public_ip: None,
            endpoint_host: None,
            endpoint_port: 51820,
            wg_interface: "wg0".to_string(),
            listen_port: 51820,
            egress_interface: None,
            egress_interface6: None,
            manage_interface: true,
            poll_interval_secs: 15,
            enable_sse_push: true,
            sse_stream_max_time_secs: 1800,
            active_window_secs: 180,
            ram_only: true,
            attest_interval_secs: 300,
            credentials_file: None,
            state_dir: dir.join("state"),
            wg_ipv6_supernet: "fd42:4d41:6964::/48".to_string(),
            pq_psk_port: 51821,
            pq_psk_enabled: false,
            max_users: 100,
            dns_filtering_relay: false,
            send_peer_dns_header: false,
            idle_scrub_threshold_secs: 180,
            wg_allow_tcp_ports: Vec::new(),
            node_mode: "exit".to_string(),
            env_file: env_file.clone(),
        };

        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("secret"));
        assert!(dbg.contains("[REDACTED]"));

        cfg.scrub_fleet_registration_key();

        let dir_mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o755);

        let file_mode = fs::metadata(&env_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600);

        let scrubbed = fs::read_to_string(&env_file).unwrap();
        assert_eq!(scrubbed, "CONTROL_PLANE_URL=https://example.com\n");
        assert!(cfg.fleet_registration_key.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_allow_tcp_ports_validates_sorts_and_dedups() {
        assert_eq!(parse_allow_tcp_ports(None).unwrap(), Vec::<u16>::new());
        assert_eq!(
            parse_allow_tcp_ports(Some("  ")).unwrap(),
            Vec::<u16>::new()
        );
        assert_eq!(
            parse_allow_tcp_ports(Some("8081, 1143, 1025, 8080, 1143")).unwrap(),
            vec![1025, 1143, 8080, 8081]
        );
        assert!(parse_allow_tcp_ports(Some("0")).is_err());
        assert!(parse_allow_tcp_ports(Some("1025,abc")).is_err());
        assert!(parse_allow_tcp_ports(Some("70000")).is_err());
    }
}
