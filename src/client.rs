use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};
use tokio::sync::Notify;

use crate::config::{Config, NodeCredentials};

#[derive(Debug, Clone)]
pub struct ControlPlaneClient {
    http: reqwest::Client,
    sse_http: reqwest::Client,
    base_url: String,
}

#[derive(Debug, Deserialize)]
pub struct PeersResponse {
    pub server: Option<ServerNetwork>,
    #[serde(default)]
    pub peers: Vec<DesiredPeer>,
    #[serde(default)]
    pub remove_peers: Vec<RemovePeer>,
}

#[derive(Debug, Deserialize)]
pub struct ServerNetwork {
    pub internal_ip_range: Option<String>,
    pub internal_ipv6_range: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct DesiredPeer {
    pub public_key: String,
    pub peer_allowed_ips: Option<String>,
    pub allocated_ip: Option<String>,
    pub preshared_key: Option<String>,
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

#[derive(Debug, Deserialize)]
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
            .build()
            .map_err(|e| format!("failed to build SSE HTTPS client: {e}"))?;

        Ok(Self {
            http,
            sse_http,
            base_url: control_plane_url.trim_end_matches('/').to_string(),
        })
    }

    pub async fn detect_public_ip_echo(&self) -> Option<String> {
        let resp = self
            .http
            .get("https://api.ipify.org")
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let body = resp.text().await.ok()?;
        let trimmed = body.trim().to_string();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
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
            .bearer_auth(&cfg.fleet_registration_key)
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("registration request failed: {e}"))?;

        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        match status.as_u16() {
            200 | 201 => {
                let parsed: RegisterResponse = serde_json::from_str(&text)
                    .map_err(|_| format!("registration response missing credentials: {text}"))?;
                if parsed.server_id == 0 || parsed.api_key.is_empty() {
                    return Err(format!("invalid credentials returned: {text}"));
                }
                Ok(NodeCredentials {
                    server_id: parsed.server_id,
                    api_key: parsed.api_key,
                })
            }
            409 => Err(format!(
                "public IP already registered (409 Conflict) and no saved credentials found in {}; delete stale record or seed agent.env",
                cfg.state_file().display()
            )),
            401 => Err("registration rejected (401): fleet key invalid or missing".to_string()),
            code => Err(format!("registration failed (HTTP {code}): {text}")),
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
            .bearer_auth(&creds.api_key)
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
            .bearer_auth(&creds.api_key)
            .send()
            .await
            .map_err(|e| format!("peer sync failed: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!("HTTP {}", status.as_u16()));
        }
        resp.json::<PeersResponse>()
            .await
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
            .bearer_auth(&creds.api_key)
            .json(&json!({ "peers": peers }))
            .send()
            .await
            .map_err(|e| format!("stats push failed: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!("HTTP {}", status.as_u16()));
        }
        let parsed = resp.json::<StatsResponse>().await.unwrap_or(StatsResponse {
            remove_peers: vec![],
        });
        Ok(parsed.remove_peers)
    }

    pub async fn post_heartbeat(
        &self,
        creds: &NodeCredentials,
        current_users: usize,
        load_score: f64,
        attestation: Option<JsonValue>,
    ) -> Result<(), String> {
        let url = format!("{}/api/maid/{}/heartbeat", self.base_url, creds.server_id);
        let mut body = json!({
            "server_id": creds.server_id,
            "current_users": current_users,
            "status": "active",
            "load_score": load_score,
        });
        if let Some(att) = attestation
            && let Some(obj) = body.as_object_mut()
        {
            obj.insert("attestation".to_string(), att);
        }
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&creds.api_key)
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
        let resp = self
            .http
            .post(&url)
            .timeout(Duration::from_secs(10))
            .bearer_auth(&creds.api_key)
            .header("X-Elektrine-Peer", peer_ip.to_string())
            .header("Content-Type", "application/dns-message")
            .header("Accept", "application/dns-message")
            .body(packet.to_vec())
            .send()
            .await
            .ok()?;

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
        let bytes = resp.bytes().await.ok()?;
        Some(bytes.to_vec())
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
                        .bearer_auth(&creds.api_key)
                        .header(reqwest::header::ACCEPT, "text/event-stream")
                        .send()
                        .await
                        .ok()?;
                    if !resp.status().is_success() {
                        return Some(false);
                    }
                    let mut line_buf = Vec::with_capacity(256);
                    while let Ok(Some(chunk)) = resp.chunk().await {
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
