use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};
use tokio::sync::Notify;
use zeroize::Zeroizing;

use crate::config::{Config, NodeCredentials};

const MAX_IPIFY_BYTES: usize = 64;
const MAX_DNS_RESPONSE_BYTES: usize = 65_535;
const MAX_CONTROL_JSON_BYTES: usize = 64 * 1024;
const MAX_PEERS_JSON_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ControlPlaneClient {
    http: reqwest::Client,
    sse_http: reqwest::Client,
    base_url: String,
    send_peer_dns_header: bool,
}

#[derive(Debug, Deserialize)]
pub struct PeersResponse {
    pub server: Option<ServerNetwork>,
    #[serde(default)]
    pub node_mode: Option<String>,
    #[serde(default)]
    pub trunks: Vec<ExitTrunk>,
    #[serde(default)]
    pub peers: Vec<DesiredPeer>,
    #[serde(default)]
    pub remove_peers: Vec<RemovePeer>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct ExitTrunk {
    pub exit_server_id: u64,
    pub endpoint: String,
    pub public_key: String,
    pub local_ip: String,
    #[serde(default)]
    pub local_ipv6: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ServerNetwork {
    pub internal_ip_range: Option<String>,
    pub internal_ipv6_range: Option<String>,
}

fn deserialize_opt_zeroizing_string<'de, D>(
    deserializer: D,
) -> Result<Option<Zeroizing<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    Ok(opt.map(Zeroizing::new))
}

#[derive(Deserialize, Clone)]
pub struct DesiredPeer {
    pub public_key: String,
    pub peer_allowed_ips: Option<String>,
    pub allocated_ip: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_zeroizing_string")]
    pub preshared_key: Option<Zeroizing<String>>,
    #[serde(default)]
    pub exit_server_id: Option<u64>,
}

impl std::fmt::Debug for DesiredPeer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DesiredPeer")
            .field("public_key", &self.public_key)
            .field("peer_allowed_ips", &self.peer_allowed_ips)
            .field("allocated_ip", &self.allocated_ip)
            .field(
                "preshared_key",
                &self.preshared_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("exit_server_id", &self.exit_server_id)
            .finish()
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct RemovePeer {
    pub public_key: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct PeerStatReport {
    pub public_key: String,
    pub bytes_received: u64,
    pub bytes_sent: u64,
    pub last_handshake: Option<u64>,
}

#[derive(Deserialize)]
struct RegisterResponse {
    server_id: u64,
    api_key: String,
}

#[derive(Debug, Deserialize)]
struct StatsResponse {
    #[serde(default)]
    remove_peers: Vec<RemovePeer>,
}

pub struct RegisterParams<'a> {
    pub public_ip: &'a str,
    pub wg_public_b64: &'a str,
    pub attestation: Option<JsonValue>,
}

pub fn is_global_unicast_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_global_unicast_v4(v4),
        IpAddr::V6(v6) => is_global_unicast_v6(v6),
    }
}

fn is_global_unicast_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    if v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_unspecified()
        || v4.is_multicast()
    {
        return false;
    }
    // 0.0.0.0/8 ("this network")
    if o[0] == 0 {
        return false;
    }
    // 100.64.0.0/10 (RFC 6598 CGNAT)
    if o[0] == 100 && (o[1] & 0xC0) == 64 {
        return false;
    }
    // 192.0.0.0/24 (IETF protocol assignments)
    if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        return false;
    }
    // 198.18.0.0/15 (benchmarking)
    if o[0] == 198 && (o[1] & 0xFE) == 18 {
        return false;
    }
    // 240.0.0.0/4 (reserved)
    if o[0] >= 240 {
        return false;
    }
    true
}

fn is_global_unicast_v6(v6: Ipv6Addr) -> bool {
    let seg = v6.segments();
    // Require IANA global unicast 2000::/3
    if (seg[0] & 0xE000) != 0x2000 {
        return false;
    }
    // Reject documentation 2001:db8::/32
    if seg[0] == 0x2001 && seg[1] == 0x0db8 {
        return false;
    }
    // Reject 6to4 2002::/16
    if seg[0] == 0x2002 {
        return false;
    }
    true
}

pub fn parse_global_public_ip(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_IPIFY_BYTES {
        return None;
    }
    let ip: IpAddr = trimmed.parse().ok()?;
    if !is_global_unicast_ip(ip) {
        return None;
    }
    Some(ip.to_string())
}

async fn read_bounded_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(format!(
            "response Content-Length {len} exceeds maximum allowed {max_bytes} bytes"
        ));
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("failed to read response body: {e}"))?
    {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!(
                "response body exceeds maximum allowed {max_bytes} bytes"
            ));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

pub fn is_opt_in_env_enabled(raw: Option<&str>) -> bool {
    raw.is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

pub fn allow_ipify_fallback_from_env() -> bool {
    is_opt_in_env_enabled(std::env::var("MAID_ALLOW_IPIFY_FALLBACK").ok().as_deref())
}

pub fn send_peer_dns_header_from_env() -> bool {
    is_opt_in_env_enabled(std::env::var("MAID_SEND_PEER_DNS_HEADER").ok().as_deref())
}

pub fn resolve_send_peer_dns_header(raw_env: Option<&str>, dns_filtering_relay: bool) -> bool {
    match raw_env.map(str::trim).filter(|s| !s.is_empty()) {
        Some(v) => matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"),
        None => dns_filtering_relay,
    }
}

impl ControlPlaneClient {
    pub fn new(control_plane_url: &str) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .https_only(true)
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|e| format!("failed to build HTTPS client: {e}"))?;

        let sse_http = reqwest::Client::builder()
            .https_only(true)
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .tcp_keepalive(Duration::from_secs(30))
            .build()
            .map_err(|e| format!("failed to build SSE HTTPS client: {e}"))?;

        Ok(Self {
            http,
            sse_http,
            base_url: control_plane_url.trim_end_matches('/').to_string(),
            send_peer_dns_header: send_peer_dns_header_from_env(),
        })
    }

    pub fn with_send_peer_dns_header(mut self, enabled: bool) -> Self {
        self.send_peer_dns_header = enabled;
        self
    }

    pub fn send_peer_dns_header(&self) -> bool {
        self.send_peer_dns_header
    }

    pub async fn detect_public_ip_echo(&self) -> Result<String, String> {
        if !allow_ipify_fallback_from_env() {
            return Err(
                "could not autodetect PUBLIC_IP from routing table and external ipify.org fallback is disabled; set PUBLIC_IP explicitly or set MAID_ALLOW_IPIFY_FALLBACK=1"
                    .to_string(),
            );
        }
        let resp = self
            .http
            .get("https://api.ipify.org")
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .map_err(|e| format!("ipify.org fallback request failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!(
                "ipify.org fallback returned HTTP {}",
                resp.status().as_u16()
            ));
        }
        let body = read_bounded_bytes(resp, MAX_IPIFY_BYTES).await?;
        let text = std::str::from_utf8(&body)
            .map_err(|_| "ipify.org fallback returned non-UTF-8 response".to_string())?;
        parse_global_public_ip(text)
            .ok_or_else(|| "ipify.org fallback did not return a global unicast IP".to_string())
    }

    pub async fn register(
        &self,
        cfg: &Config,
        params: RegisterParams<'_>,
    ) -> Result<NodeCredentials, String> {
        if cfg.fleet_registration_key.is_empty() {
            return Err("not registered and MAID_FLEET_REGISTRATION_KEY is unset".to_string());
        }

        let endpoint_host = cfg.endpoint_host.as_deref().unwrap_or(params.public_ip);
        let mut body = json!({
            "name": cfg.node_name,
            "location": cfg.node_location,
            "public_ip": params.public_ip,
            "protocol": "wireguard",
            "public_key": params.wg_public_b64,
            "endpoint_host": endpoint_host,
            "endpoint_port": cfg.endpoint_port,
            "features": {
                "dns_filtering_relay": cfg.advertises_dns_filtering_relay(),
                "peer_dns_header": cfg.send_peer_dns_header,
            },
        });
        if let Some(obj) = body.as_object_mut() {
            if let Some(ref cc) = cfg.node_country_code {
                obj.insert("country_code".to_string(), json!(cc));
            }
            if let Some(ref city) = cfg.node_city {
                obj.insert("city".to_string(), json!(city));
            }
            if let Some(att) = params.attestation {
                obj.insert("attestation".to_string(), att);
            }
        }

        let url = format!("{}/api/maid/register", self.base_url);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(cfg.fleet_registration_key.as_str())
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("registration request failed: {e}"))?;

        let status = resp.status();
        let raw_bytes = Zeroizing::new(
            read_bounded_bytes(resp, MAX_CONTROL_JSON_BYTES)
                .await
                .map_err(|e| format!("registration response read failed: {e}"))?,
        );
        let text = Zeroizing::new(String::from_utf8_lossy(&raw_bytes).into_owned());
        match status.as_u16() {
            200 | 201 => {
                let parsed: RegisterResponse = serde_json::from_str(&text)
                    .map_err(|_| "registration response missing credentials".to_string())?;
                if parsed.server_id == 0 || parsed.api_key.is_empty() {
                    return Err("invalid credentials returned by registration endpoint".to_string());
                }
                Ok(NodeCredentials {
                    server_id: parsed.server_id,
                    api_key: Zeroizing::new(parsed.api_key),
                })
            }
            409 => Err(format!(
                "public IP already registered (409 Conflict) and no saved credentials found in {}; delete stale record or seed agent.env",
                cfg.state_file().display()
            )),
            401 => Err("registration rejected (401): fleet key invalid or missing".to_string()),
            code => Err(format!(
                "registration failed (HTTP {code}): {}",
                text.chars().take(256).collect::<String>()
            )),
        }
    }

    pub async fn register_key(
        &self,
        creds: &NodeCredentials,
        wg_public_b64: &str,
        attestation: &JsonValue,
    ) -> Result<(), String> {
        let url = format!(
            "{}/api/maid/{}/register-key",
            self.base_url, creds.server_id
        );
        let resp = self
            .http
            .post(&url)
            .bearer_auth(creds.api_key.as_str())
            .json(&json!({
                "public_key": wg_public_b64,
                "attestation": attestation,
            }))
            .send()
            .await
            .map_err(|e| format!("register-key failed: {e}"))?;

        if resp.status().is_success() {
            Ok(())
        } else {
            Err(format!(
                "boot key / RAM attestation sync failed (HTTP {})",
                resp.status().as_u16()
            ))
        }
    }

    pub async fn get_peers(&self, creds: &NodeCredentials) -> Result<PeersResponse, String> {
        let url = format!("{}/api/maid/{}/peers", self.base_url, creds.server_id);
        let resp = self
            .http
            .get(&url)
            .bearer_auth(creds.api_key.as_str())
            .send()
            .await
            .map_err(|e| format!("peer sync failed: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!("HTTP {}", status.as_u16()));
        }
        let body = Zeroizing::new(
            read_bounded_bytes(resp, MAX_PEERS_JSON_BYTES)
                .await
                .map_err(|e| format!("peer snapshot response rejected: {e}"))?,
        );
        serde_json::from_slice::<PeersResponse>(&body)
            .map_err(|e| format!("invalid peer snapshot JSON: {e}"))
    }

    pub async fn post_stats(
        &self,
        creds: &NodeCredentials,
        peers: &[PeerStatReport],
    ) -> Result<Vec<RemovePeer>, String> {
        let url = format!("{}/api/maid/{}/stats", self.base_url, creds.server_id);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(creds.api_key.as_str())
            .json(&json!({ "peers": peers }))
            .send()
            .await
            .map_err(|e| format!("stats push failed: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!("HTTP {}", status.as_u16()));
        }
        let body = read_bounded_bytes(resp, MAX_CONTROL_JSON_BYTES)
            .await
            .map_err(|e| format!("stats response read failed: {e}"))?;
        let parsed = serde_json::from_slice::<StatsResponse>(&body)
            .map_err(|e| format!("stats response JSON parse failed: {e}"))?;
        Ok(parsed.remove_peers)
    }

    pub async fn post_heartbeat(
        &self,
        creds: &NodeCredentials,
        current_users: usize,
        load_score: f64,
        attestation: Option<JsonValue>,
    ) -> Result<(), String> {
        self.post_heartbeat_with_features(creds, current_users, load_score, attestation, None)
            .await
    }

    pub async fn post_heartbeat_with_features(
        &self,
        creds: &NodeCredentials,
        current_users: usize,
        load_score: f64,
        attestation: Option<JsonValue>,
        features: Option<JsonValue>,
    ) -> Result<(), String> {
        let url = format!("{}/api/maid/{}/heartbeat", self.base_url, creds.server_id);
        let mut body = json!({
            "server_id": creds.server_id,
            "current_users": current_users,
            "status": "active",
            "load_score": load_score,
        });
        if let Some(obj) = body.as_object_mut() {
            if let Some(att) = attestation {
                obj.insert("attestation".to_string(), att);
            }
            if let Some(feat) = features {
                obj.insert("features".to_string(), feat);
            }
        }
        let resp = self
            .http
            .post(&url)
            .bearer_auth(creds.api_key.as_str())
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("heartbeat failed: {e}"))?;
        if resp.status().is_success() {
            Ok(())
        } else {
            Err(format!("HTTP {}", resp.status().as_u16()))
        }
    }

    pub async fn post_dns_query(
        &self,
        creds: &NodeCredentials,
        packet: &[u8],
        peer_ip: IpAddr,
    ) -> Option<Vec<u8>> {
        let url = format!("{}/dns-query/maid/{}", self.base_url, creds.server_id);
        let mut req = self
            .http
            .post(&url)
            .timeout(Duration::from_secs(10))
            .bearer_auth(creds.api_key.as_str())
            .header("Content-Type", "application/dns-message")
            .header("Accept", "application/dns-message");
        if self.send_peer_dns_header {
            req = req.header("X-Elektrine-Peer", peer_ip.to_string());
        }
        let resp = req.body(packet.to_vec()).send().await.ok()?;

        if !resp.status().is_success() {
            return None;
        }
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !content_type
            .split(';')
            .next()
            .is_some_and(|ct| ct.trim().eq_ignore_ascii_case("application/dns-message"))
        {
            return None;
        }
        read_bounded_bytes(resp, MAX_DNS_RESPONSE_BYTES).await.ok()
    }

    pub fn spawn_sse_watcher(
        &self,
        creds: NodeCredentials,
        max_time_secs: u64,
        wake_notify: Arc<Notify>,
    ) -> tokio::task::JoinHandle<()> {
        let client = self.sse_http.clone();
        let url = format!("{}/api/maid/{}/events", self.base_url, creds.server_id);
        tokio::spawn(async move {
            let mut backoff_secs = 2u64;
            loop {
                let mut saw_connected = false;
                let stream_res = tokio::time::timeout(Duration::from_secs(max_time_secs), async {
                    let mut resp = client
                        .get(&url)
                        .bearer_auth(creds.api_key.as_str())
                        .header(reqwest::header::ACCEPT, "text/event-stream")
                        .send()
                        .await
                        .ok()?;
                    if !resp.status().is_success() {
                        return Some(false);
                    }
                    let mut line_buf = Vec::with_capacity(256);
                    // Control plane emits SSE keepalives every 25s; time out stalled streams
                    // after 90s without a chunk so dropped connections reconnect promptly.
                    const SSE_CHUNK_READ_TIMEOUT: Duration = Duration::from_secs(90);
                    while let Ok(Ok(Some(chunk))) =
                        tokio::time::timeout(SSE_CHUNK_READ_TIMEOUT, resp.chunk()).await
                    {
                        for &b in &chunk {
                            if b == b'\n' {
                                let line = String::from_utf8_lossy(&line_buf);
                                let trimmed = line.trim_end_matches('\r');
                                if let Some(ev) = trimmed.strip_prefix("event:") {
                                    let ev_name = ev.trim();
                                    if ev_name == "connected" {
                                        saw_connected = true;
                                        backoff_secs = 2;
                                    } else if ev_name == "sync" {
                                        wake_notify.notify_one();
                                    }
                                }
                                line_buf.clear();
                            } else if line_buf.len() < 4096 {
                                line_buf.push(b);
                            }
                        }
                    }
                    Some(saw_connected)
                })
                .await;

                if matches!(stream_res, Ok(Some(true))) || saw_connected {
                    backoff_secs = 2;
                    tokio::time::sleep(Duration::from_secs(1)).await;
                } else {
                    tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
                    backoff_secs = (backoff_secs * 2).min(30);
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_global_public_ip_rejects_private_loopback_and_garbage() {
        assert_eq!(parse_global_public_ip(" 203.0.113.10\n"), None); // TEST-NET-3 documentation
        assert_eq!(parse_global_public_ip("198.51.100.1"), None); // documentation
        assert_eq!(
            parse_global_public_ip("1.1.1.1\n").as_deref(),
            Some("1.1.1.1")
        );
        assert_eq!(
            parse_global_public_ip("2606:4700:4700::1111").as_deref(),
            Some("2606:4700:4700::1111")
        );
        assert_eq!(parse_global_public_ip("127.0.0.1"), None);
        assert_eq!(parse_global_public_ip("10.0.0.1"), None);
        assert_eq!(parse_global_public_ip("192.168.1.1"), None);
        assert_eq!(parse_global_public_ip("169.254.169.254"), None);
        assert_eq!(parse_global_public_ip("100.64.0.1"), None);
        assert_eq!(parse_global_public_ip("0.0.0.0"), None);
        assert_eq!(parse_global_public_ip("255.255.255.255"), None);
        assert_eq!(parse_global_public_ip("::1"), None);
        assert_eq!(parse_global_public_ip("fe80::1"), None);
        assert_eq!(parse_global_public_ip("fd42::1"), None);
        assert_eq!(parse_global_public_ip("2001:db8::1"), None);
        assert_eq!(parse_global_public_ip("not-an-ip"), None);
        assert_eq!(parse_global_public_ip(""), None);
    }

    #[tokio::test]
    async fn ipify_and_peer_dns_header_are_disabled_by_default() {
        assert!(!is_opt_in_env_enabled(None));
        assert!(!is_opt_in_env_enabled(Some("")));
        assert!(!is_opt_in_env_enabled(Some("0")));
        assert!(!is_opt_in_env_enabled(Some("false")));
        assert!(is_opt_in_env_enabled(Some("1")));
        assert!(is_opt_in_env_enabled(Some("true")));
        assert!(is_opt_in_env_enabled(Some("yes")));

        if std::env::var_os("MAID_ALLOW_IPIFY_FALLBACK").is_none() {
            let client = ControlPlaneClient::new("https://elektrine.com").unwrap();
            let err = client.detect_public_ip_echo().await.unwrap_err();
            assert!(err.contains("MAID_ALLOW_IPIFY_FALLBACK"), "got: {err}");
        }
        if std::env::var_os("MAID_SEND_PEER_DNS_HEADER").is_none() {
            assert!(!send_peer_dns_header_from_env());
        }
    }

    #[test]
    fn resolve_send_peer_dns_header_defaults_to_dns_filtering_relay() {
        assert!(!resolve_send_peer_dns_header(None, false));
        assert!(resolve_send_peer_dns_header(None, true));
        assert!(!resolve_send_peer_dns_header(Some("0"), true));
        assert!(!resolve_send_peer_dns_header(Some("false"), true));
        assert!(resolve_send_peer_dns_header(Some("1"), false));
        assert!(resolve_send_peer_dns_header(Some("true"), false));

        let client = ControlPlaneClient::new("https://elektrine.com")
            .unwrap()
            .with_send_peer_dns_header(true);
        assert!(client.send_peer_dns_header());
        let client_off = client.with_send_peer_dns_header(false);
        assert!(!client_off.send_peer_dns_header());
    }

    #[test]
    fn desired_peer_zeroizes_and_redacts_preshared_key_in_debug() {
        let psk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let json = serde_json::json!({
            "public_key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
            "peer_allowed_ips": "10.8.0.2/32",
            "allocated_ip": "10.8.0.2/32",
            "preshared_key": psk,
            "exit_server_id": 7
        });
        let peer: DesiredPeer = serde_json::from_value(json).unwrap();
        assert_eq!(peer.preshared_key.as_deref().map(String::as_str), Some(psk));
        let dbg = format!("{peer:?}");
        assert!(
            !dbg.contains(psk),
            "Debug output leaked preshared_key: {dbg}"
        );
        assert!(
            dbg.contains("[REDACTED]"),
            "expected redacted marker in {dbg}"
        );
    }
}
