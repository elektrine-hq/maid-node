use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::process::Stdio;

use data_encoding::BASE64;
use tokio::process::Command;
use zeroize::Zeroizing;

use crate::client::{DesiredPeer, PeerStatReport, RemovePeer};
use crate::config::Config;
use crate::keys::NodeKeys;

const BLOCKED_IPV4_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "169.254.0.0/16",
    "127.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

const BLOCKED_IPV6_CIDRS: &[&str] = &[
    "::/128",
    "::1/128",
    "::ffff:0:0/96",
    "64:ff9b::/96",
    "100::/64",
    "2002::/16",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
    "fd00:ec2::254/128",
];

pub fn valid_wg_key(key: &str) -> bool {
    if key.len() != 44 {
        return false;
    }
    BASE64
        .decode(key.as_bytes())
        .is_ok_and(|raw| raw.len() == 32)
}

pub fn valid_ipv4_cidr(cidr: &str) -> bool {
    let Some((addr, prefix)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(_ip) = addr.parse::<Ipv4Addr>() else {
        return false;
    };
    let Ok(p) = prefix.parse::<u8>() else {
        return false;
    };
    (8..=32).contains(&p)
}

pub fn valid_ipv6_cidr(cidr: &str) -> bool {
    if cidr.starts_with('-') {
        return false;
    }
    let Some((addr, prefix)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(_ip) = addr.parse::<Ipv6Addr>() else {
        return false;
    };
    let Ok(p) = prefix.parse::<u8>() else {
        return false;
    };
    (16..=128).contains(&p)
}

pub fn valid_peer_allowed_ips(allowed: &str) -> bool {
    if allowed.is_empty() || allowed.starts_with('-') {
        return false;
    }
    let mut count = 0usize;
    for item in allowed.split(',') {
        if item.is_empty() || (!valid_ipv4_cidr(item) && !valid_ipv6_cidr(item)) {
            return false;
        }
        count += 1;
    }
    count > 0
}

pub fn range_to_node_addr(range: &str) -> Result<String, String> {
    let (net, prefix) = range
        .split_once('/')
        .ok_or_else(|| format!("invalid IPv4 range: {range}"))?;
    let ip: Ipv4Addr = net
        .parse()
        .map_err(|_| format!("invalid IPv4 address in range: {range}"))?;
    let [a, b, c, _] = ip.octets();
    Ok(format!("{a}.{b}.{c}.1/{prefix}"))
}

pub fn range_to_ipv6_node_addr(
    ipv4_range: &str,
    ipv6_range: Option<&str>,
    supernet: &str,
) -> Option<String> {
    if let Some(v6) = ipv6_range
        && let Some((base, prefix)) = v6.split_once("::/")
    {
        return Some(format!("{base}::1/{prefix}"));
    }
    let prefix6 = supernet.split("::").next()?;
    let (net, _) = ipv4_range.split_once('/')?;
    let ip: Ipv4Addr = net.parse().ok()?;
    let [_, b, c, _] = ip.octets();
    let subnet_hex = format!("{:x}", ((b as u32) * 256 + (c as u32)) & 0xFFFF);
    Some(format!("{prefix6}:{subnet_hex}::1/64"))
}

pub async fn detect_public_ip_from_route() -> Option<String> {
    let output = Command::new("ip")
        .args(["-4", "route", "get", "1.1.1.1"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_route_token(&String::from_utf8_lossy(&output.stdout), "src")
}

pub async fn detect_egress_interface(v6: bool) -> Option<String> {
    let mut cmd = Command::new("ip");
    if v6 {
        cmd.args(["-6", "route", "get", "2606:4700:4700::1111"]);
    } else {
        cmd.args(["-4", "route", "get", "1.1.1.1"]);
    }
    let output = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_route_token(&String::from_utf8_lossy(&output.stdout), "dev")
}

fn parse_route_token(output: &str, key: &str) -> Option<String> {
    let mut tokens = output.split_whitespace();
    while let Some(tok) = tokens.next() {
        if tok == key {
            return tokens.next().map(|s| s.to_string());
        }
    }
    None
}

pub async fn interface_up(wg_interface: &str) -> bool {
    Command::new("wg")
        .args(["show", wg_interface])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|s| s.success())
}

async fn interface_public_key(wg_interface: &str) -> Option<String> {
    let output = Command::new("wg")
        .args(["show", wg_interface, "public-key"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let key = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if key.is_empty() { None } else { Some(key) }
}

pub async fn ensure_interface(
    cfg: &Config,
    keys: &NodeKeys,
    range: &str,
    ipv6_range: Option<&str>,
) -> Result<(), String> {
    if !cfg.manage_interface {
        return Ok(());
    }
    if interface_up(&cfg.wg_interface).await
        && interface_public_key(&cfg.wg_interface).await.as_deref() == Some(keys.wg_public_b64())
    {
        return Ok(());
    }
    if !valid_ipv4_cidr(range) {
        return Err(format!(
            "refusing invalid IPv4 CIDR from control plane: {range}"
        ));
    }
    let clean_v6_range = ipv6_range.filter(|v6| {
        if valid_ipv6_cidr(v6) {
            true
        } else {
            eprintln!("WARN: ignoring invalid IPv6 CIDR from control plane");
            false
        }
    });

    let node_addr = range_to_node_addr(range)?;
    if !valid_ipv4_cidr(&node_addr) {
        return Err(format!("invalid derived node address: {node_addr}"));
    }
    let node_addr6 = range_to_ipv6_node_addr(range, clean_v6_range, &cfg.wg_ipv6_supernet)
        .filter(|addr| valid_ipv6_cidr(addr));

    eprintln!(
        "INFO: bringing up {} at {}{} (listen {})",
        cfg.wg_interface,
        node_addr,
        node_addr6
            .as_ref()
            .map(|a| format!(" (+{a})"))
            .unwrap_or_default(),
        cfg.listen_port
    );

    let _ = run_cmd(
        "ip",
        &["link", "add", "dev", &cfg.wg_interface, "type", "wireguard"],
    )
    .await;

    let priv_secret = keys.wg_private_line();
    let priv_fd = SecretFd::new("maid-wg-priv", &priv_secret)?;
    let listen_port = cfg.listen_port.to_string();
    let wg_res = run_cmd(
        "wg",
        &[
            "set",
            &cfg.wg_interface,
            "private-key",
            &priv_fd.proc_path(),
            "listen-port",
            &listen_port,
        ],
    )
    .await;
    drop(priv_fd);
    wg_res?;

    run_cmd(
        "ip",
        &["address", "replace", &node_addr, "dev", &cfg.wg_interface],
    )
    .await?;
    if let Some(ref addr6) = node_addr6 {
        let _ = run_cmd(
            "ip",
            &["-6", "address", "replace", addr6, "dev", &cfg.wg_interface],
        )
        .await;
    }
    run_cmd("ip", &["link", "set", &cfg.wg_interface, "up"]).await?;

    enable_forwarding_and_nat(
        cfg,
        range,
        clean_v6_range,
        node_addr6.as_deref(),
        &node_addr,
    )
    .await;

    Ok(())
}

async fn enable_forwarding_and_nat(
    cfg: &Config,
    range: &str,
    ipv6_range: Option<&str>,
    node_addr6: Option<&str>,
    node_addr: &str,
) {
    let egress = match cfg.egress_interface.clone() {
        Some(e) => Some(e),
        None => detect_egress_interface(false).await,
    };
    let Some(egress) = egress.filter(|e| !e.is_empty() && e != &cfg.wg_interface) else {
        eprintln!("WARN: no valid egress interface detected; skipping NAT");
        return;
    };

    let gw_ip = node_addr.split('/').next().unwrap_or("");
    let gw_ip6 = node_addr6.and_then(|a| a.split('/').next());
    let pq_port = cfg.pq_psk_port.to_string();

    let _ = run_cmd("sysctl", &["-q", "-w", "net.ipv4.ip_forward=1"]).await;
    if node_addr6.is_some() {
        let _ = run_cmd("sysctl", &["-q", "-w", "net.ipv6.conf.all.forwarding=1"]).await;
    }

    if cmd_exists("iptables").await {
        flush_rule(
            "iptables",
            &["-D", "FORWARD", "-i", &cfg.wg_interface, "-j", "ACCEPT"],
        )
        .await;
        flush_rule(
            "iptables",
            &["-D", "FORWARD", "-o", &cfg.wg_interface, "-j", "ACCEPT"],
        )
        .await;

        let nat_check = masquerade_args("-C", range, &egress);
        if run_cmd("iptables", &nat_check).await.is_err() {
            let nat_add = masquerade_args("-A", range, &egress);
            match run_cmd("iptables", &nat_add).await {
                Ok(_) => eprintln!("INFO: added NAT MASQUERADE for {range} via {egress}"),
                Err(err) => eprintln!(
                    "WARN: failed to add IPv4 NAT MASQUERADE for {range} via {egress}: {err}"
                ),
            }
        }

        ensure_rule_top(
            "iptables",
            "FORWARD",
            &["-i", &cfg.wg_interface, "-o", &egress, "-j", "ACCEPT"],
        )
        .await;
        ensure_rule_top(
            "iptables",
            "FORWARD",
            &[
                "-i",
                &egress,
                "-o",
                &cfg.wg_interface,
                "-m",
                "conntrack",
                "--ctstate",
                "RELATED,ESTABLISHED",
                "-j",
                "ACCEPT",
            ],
        )
        .await;

        flush_rule(
            "iptables",
            &["-D", "INPUT", "-i", &cfg.wg_interface, "-j", "DROP"],
        )
        .await;
        flush_rule(
            "iptables",
            &[
                "-D",
                "INPUT",
                "-i",
                &cfg.wg_interface,
                "-m",
                "conntrack",
                "--ctstate",
                "RELATED,ESTABLISHED",
                "-j",
                "ACCEPT",
            ],
        )
        .await;
        if !gw_ip.is_empty() {
            flush_rule(
                "iptables",
                &[
                    "-D",
                    "INPUT",
                    "-i",
                    &cfg.wg_interface,
                    "-d",
                    gw_ip,
                    "-p",
                    "udp",
                    "--dport",
                    "53",
                    "-j",
                    "ACCEPT",
                ],
            )
            .await;
            flush_rule(
                "iptables",
                &[
                    "-D",
                    "INPUT",
                    "-i",
                    &cfg.wg_interface,
                    "-d",
                    gw_ip,
                    "-p",
                    "tcp",
                    "--dport",
                    "53",
                    "-j",
                    "ACCEPT",
                ],
            )
            .await;
            flush_rule(
                "iptables",
                &[
                    "-D",
                    "INPUT",
                    "-i",
                    &cfg.wg_interface,
                    "-d",
                    gw_ip,
                    "-p",
                    "tcp",
                    "--dport",
                    &pq_port,
                    "-j",
                    "ACCEPT",
                ],
            )
            .await;
        }

        for cidr in BLOCKED_IPV4_CIDRS {
            flush_rule(
                "iptables",
                &[
                    "-D",
                    "FORWARD",
                    "-i",
                    &cfg.wg_interface,
                    "-d",
                    cidr,
                    "-j",
                    "DROP",
                ],
            )
            .await;
            let _ = run_cmd(
                "iptables",
                &[
                    "-I",
                    "FORWARD",
                    "1",
                    "-i",
                    &cfg.wg_interface,
                    "-d",
                    cidr,
                    "-j",
                    "DROP",
                ],
            )
            .await;
            flush_rule(
                "iptables",
                &[
                    "-D",
                    "INPUT",
                    "-i",
                    &cfg.wg_interface,
                    "-d",
                    cidr,
                    "-j",
                    "DROP",
                ],
            )
            .await;
        }

        let _ = run_cmd(
            "iptables",
            &["-I", "INPUT", "1", "-i", &cfg.wg_interface, "-j", "DROP"],
        )
        .await;
        let _ = run_cmd(
            "iptables",
            &[
                "-I",
                "INPUT",
                "1",
                "-i",
                &cfg.wg_interface,
                "-m",
                "conntrack",
                "--ctstate",
                "RELATED,ESTABLISHED",
                "-j",
                "ACCEPT",
            ],
        )
        .await;

        if !gw_ip.is_empty() {
            let _ = run_cmd(
                "iptables",
                &[
                    "-I",
                    "INPUT",
                    "1",
                    "-i",
                    &cfg.wg_interface,
                    "-d",
                    gw_ip,
                    "-p",
                    "tcp",
                    "--dport",
                    &pq_port,
                    "-j",
                    "ACCEPT",
                ],
            )
            .await;
            if cfg.dns_filtering_relay {
                let _ = run_cmd(
                    "iptables",
                    &[
                        "-I",
                        "INPUT",
                        "1",
                        "-i",
                        &cfg.wg_interface,
                        "-d",
                        gw_ip,
                        "-p",
                        "udp",
                        "--dport",
                        "53",
                        "-j",
                        "ACCEPT",
                    ],
                )
                .await;
                let _ = run_cmd(
                    "iptables",
                    &[
                        "-I",
                        "INPUT",
                        "1",
                        "-i",
                        &cfg.wg_interface,
                        "-d",
                        gw_ip,
                        "-p",
                        "tcp",
                        "--dport",
                        "53",
                        "-j",
                        "ACCEPT",
                    ],
                )
                .await;
            }
        }
    } else {
        eprintln!("WARN: iptables not found; configure NAT for {range} via {egress} manually");
    }

    if cmd_exists("ip6tables").await {
        let egress6 = match cfg
            .egress_interface6
            .clone()
            .or_else(|| cfg.egress_interface.clone())
        {
            Some(e) => Some(e),
            None => detect_egress_interface(true).await,
        };
        let v6_net = ipv6_range.or(node_addr6);
        if let (Some(v6_net), Some(egress6)) = (
            v6_net,
            egress6.filter(|e| !e.is_empty() && e != &cfg.wg_interface),
        ) {
            let nat_check = masquerade_args("-C", v6_net, &egress6);
            if run_cmd("ip6tables", &nat_check).await.is_err() {
                let nat_add = masquerade_args("-A", v6_net, &egress6);
                match run_cmd("ip6tables", &nat_add).await {
                    Ok(_) => eprintln!("INFO: added IPv6 NAT MASQUERADE for {v6_net} via {egress6}"),
                    Err(err) => eprintln!(
                        "WARN: failed to add IPv6 NAT MASQUERADE for {v6_net} via {egress6}: {err}"
                    ),
                }
            }
            ensure_rule_top(
                "ip6tables",
                "FORWARD",
                &["-i", &cfg.wg_interface, "-o", &egress6, "-j", "ACCEPT"],
            )
            .await;
            ensure_rule_top(
                "ip6tables",
                "FORWARD",
                &[
                    "-i",
                    &egress6,
                    "-o",
                    &cfg.wg_interface,
                    "-m",
                    "conntrack",
                    "--ctstate",
                    "RELATED,ESTABLISHED",
                    "-j",
                    "ACCEPT",
                ],
            )
            .await;
        }

        flush_rule(
            "ip6tables",
            &["-D", "INPUT", "-i", &cfg.wg_interface, "-j", "DROP"],
        )
        .await;
        flush_rule(
            "ip6tables",
            &[
                "-D",
                "INPUT",
                "-i",
                &cfg.wg_interface,
                "-m",
                "conntrack",
                "--ctstate",
                "RELATED,ESTABLISHED",
                "-j",
                "ACCEPT",
            ],
        )
        .await;
        if let Some(gw6) = gw_ip6 {
            flush_rule(
                "ip6tables",
                &[
                    "-D",
                    "INPUT",
                    "-i",
                    &cfg.wg_interface,
                    "-d",
                    gw6,
                    "-p",
                    "tcp",
                    "--dport",
                    &pq_port,
                    "-j",
                    "ACCEPT",
                ],
            )
            .await;
        }
        for cidr in BLOCKED_IPV6_CIDRS {
            flush_rule(
                "ip6tables",
                &[
                    "-D",
                    "FORWARD",
                    "-i",
                    &cfg.wg_interface,
                    "-d",
                    cidr,
                    "-j",
                    "DROP",
                ],
            )
            .await;
            let _ = run_cmd(
                "ip6tables",
                &[
                    "-I",
                    "FORWARD",
                    "1",
                    "-i",
                    &cfg.wg_interface,
                    "-d",
                    cidr,
                    "-j",
                    "DROP",
                ],
            )
            .await;
            flush_rule(
                "ip6tables",
                &[
                    "-D",
                    "INPUT",
                    "-i",
                    &cfg.wg_interface,
                    "-d",
                    cidr,
                    "-j",
                    "DROP",
                ],
            )
            .await;
        }
        let _ = run_cmd(
            "ip6tables",
            &["-I", "INPUT", "1", "-i", &cfg.wg_interface, "-j", "DROP"],
        )
        .await;
        let _ = run_cmd(
            "ip6tables",
            &[
                "-I",
                "INPUT",
                "1",
                "-i",
                &cfg.wg_interface,
                "-m",
                "conntrack",
                "--ctstate",
                "RELATED,ESTABLISHED",
                "-j",
                "ACCEPT",
            ],
        )
        .await;
        if let Some(gw6) = gw_ip6 {
            let _ = run_cmd(
                "ip6tables",
                &[
                    "-I",
                    "INPUT",
                    "1",
                    "-i",
                    &cfg.wg_interface,
                    "-d",
                    gw6,
                    "-p",
                    "tcp",
                    "--dport",
                    &pq_port,
                    "-j",
                    "ACCEPT",
                ],
            )
            .await;
        }
    }
}

pub async fn apply_peers(
    wg_interface: &str,
    desired: &[DesiredPeer],
    explicit_remove: &[RemovePeer],
) {
    let mut desired_set: HashSet<String> = HashSet::with_capacity(desired.len());

    for peer in desired {
        if !valid_wg_key(&peer.public_key) {
            eprintln!("WARN: skipping peer with invalid WireGuard public key");
            continue;
        }
        let allowed = peer
            .peer_allowed_ips
            .as_deref()
            .or(peer.allocated_ip.as_deref())
            .unwrap_or("");
        if !valid_peer_allowed_ips(allowed) {
            eprintln!("WARN: skipping peer with invalid allowed_ips");
            continue;
        }
        if let Some(ref psk) = peer.preshared_key
            && !psk.is_empty()
            && !valid_wg_key(psk)
        {
            eprintln!("WARN: skipping peer with invalid preshared_key");
            continue;
        }

        desired_set.insert(peer.public_key.clone());

        let mut args = vec![
            "set".to_string(),
            wg_interface.to_string(),
            "peer".to_string(),
            peer.public_key.clone(),
            "allowed-ips".to_string(),
            allowed.to_string(),
            "persistent-keepalive".to_string(),
            "25".to_string(),
        ];

        let mut _psk_guard: Option<SecretFd> = None;
        if let Some(ref psk) = peer.preshared_key
            && !psk.is_empty()
        {
            let mut secret = Zeroizing::new(Vec::with_capacity(psk.len() + 1));
            secret.extend_from_slice(psk.as_bytes());
            secret.push(b'\n');
            match SecretFd::new("maid-wg-psk", &secret) {
                Ok(fd) => {
                    args.push("preshared-key".to_string());
                    args.push(fd.proc_path());
                    _psk_guard = Some(fd);
                }
                Err(e) => {
                    eprintln!("WARN: failed to prepare preshared key memfd: {e}");
                    continue;
                }
            }
        }

        let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        if let Err(e) = run_cmd("wg", &arg_refs).await {
            eprintln!("WARN: wg set failed for peer ({e}); continuing");
        }
    }

    remove_peers(wg_interface, explicit_remove).await;

    if let Ok(out) = Command::new("wg")
        .args(["show", wg_interface, "peers"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await
        && out.status.success()
    {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let key = line.trim();
            if !key.is_empty() && !desired_set.contains(key) && valid_wg_key(key) {
                let _ = run_cmd("wg", &["set", wg_interface, "peer", key, "remove"]).await;
            }
        }
    }
}

pub async fn remove_peers(wg_interface: &str, removals: &[RemovePeer]) {
    for r in removals {
        if let Some(ref key) = r.public_key
            && valid_wg_key(key)
        {
            let _ = run_cmd("wg", &["set", wg_interface, "peer", key, "remove"]).await;
        }
    }
}

pub async fn read_wg_dump(wg_interface: &str) -> Vec<PeerStatReport> {
    let Ok(out) = Command::new("wg")
        .args(["show", wg_interface, "dump"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    parse_wg_dump(&String::from_utf8_lossy(&out.stdout))
}

pub fn parse_wg_dump(dump: &str) -> Vec<PeerStatReport> {
    let mut out = Vec::new();
    for line in dump.lines().skip(1) {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 7 || cols[0].is_empty() {
            continue;
        }
        let Ok(rx) = cols[5].parse::<u64>() else {
            continue;
        };
        let Ok(tx) = cols[6].parse::<u64>() else {
            continue;
        };
        let hs = cols[4].parse::<u64>().unwrap_or(0);
        out.push(PeerStatReport {
            public_key: cols[0].to_string(),
            bytes_received: rx,
            bytes_sent: tx,
            last_handshake: if hs == 0 { None } else { Some(hs) },
        });
    }
    out
}

pub fn count_active_and_load(
    peers: &[PeerStatReport],
    now_unix: u64,
    active_window: u64,
    max_users: u64,
) -> (usize, f64) {
    let active = peers
        .iter()
        .filter(|p| {
            p.last_handshake
                .is_some_and(|hs| now_unix.saturating_sub(hs) <= active_window)
        })
        .count();
    let cap = max_users.max(1) as f64;
    let score = ((active as f64 / cap) * 100.0).min(100.0);
    (active, (score * 100.0).round() / 100.0)
}

struct SecretFd {
    #[cfg(target_os = "linux")]
    fd: std::os::fd::RawFd,
    #[cfg(not(target_os = "linux"))]
    _phantom: (),
}

impl SecretFd {
    #[cfg(target_os = "linux")]
    fn new(name: &str, data: &[u8]) -> Result<Self, String> {
        use std::ffi::CString;
        let cname = CString::new(name).map_err(|_| "invalid memfd name".to_string())?;
        // SAFETY: Valid NUL-terminated string, flags=0 so child `wg` inherits fd via /proc/self/fd.
        let fd = unsafe { libc::memfd_create(cname.as_ptr(), 0) };
        if fd < 0 {
            return Err(format!(
                "memfd_create failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        let mut offset = 0usize;
        while offset < data.len() {
            // SAFETY: `fd` is open and `data[offset..]` is valid.
            let n = unsafe {
                libc::write(
                    fd,
                    data[offset..].as_ptr().cast::<libc::c_void>(),
                    data.len() - offset,
                )
            };
            if n <= 0 {
                // SAFETY: Closing invalid/errored fd.
                unsafe { libc::close(fd) };
                return Err(format!(
                    "memfd write failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            offset += n as usize;
        }
        // SAFETY: Rewinding open memfd to start before child process reads it.
        if unsafe { libc::lseek(fd, 0, libc::SEEK_SET) } < 0 {
            // SAFETY: Closing errored fd.
            unsafe { libc::close(fd) };
            return Err(format!(
                "memfd lseek failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(Self { fd })
    }

    #[cfg(not(target_os = "linux"))]
    fn new(_name: &str, _data: &[u8]) -> Result<Self, String> {
        Err("WireGuard memfd secrets require Linux".to_string())
    }

    fn proc_path(&self) -> String {
        #[cfg(target_os = "linux")]
        {
            format!("/proc/self/fd/{}", self.fd)
        }
        #[cfg(not(target_os = "linux"))]
        {
            String::new()
        }
    }
}

impl Drop for SecretFd {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        // SAFETY: `self.fd` is owned exclusively by this SecretFd and closed once on drop.
        unsafe {
            libc::close(self.fd);
        }
    }
}

async fn run_cmd(program: &str, args: &[&str]) -> Result<(), String> {
    let status = Command::new(program)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .map_err(|e| format!("failed to spawn {program}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{program} exited with {status}"))
    }
}

async fn cmd_exists(program: &str) -> bool {
    Command::new("sh")
        .args(["-c", &format!("command -v {program} >/dev/null 2>&1")])
        .status()
        .await
        .is_ok_and(|s| s.success())
}

async fn flush_rule(bin: &str, args: &[&str]) {
    while run_cmd(bin, args).await.is_ok() {}
}

fn masquerade_args<'a>(action: &'a str, range: &'a str, egress: &'a str) -> [&'a str; 10] {
    [
        "-t",
        "nat",
        action,
        "POSTROUTING",
        "-s",
        range,
        "-o",
        egress,
        "-j",
        "MASQUERADE",
    ]
}

async fn ensure_rule_top(bin: &str, chain: &str, spec: &[&str]) {
    let mut check = Vec::with_capacity(2 + spec.len());
    check.push("-C");
    check.push(chain);
    check.extend_from_slice(spec);
    if run_cmd(bin, &check).await.is_err() {
        let mut insert = Vec::with_capacity(3 + spec.len());
        insert.push("-I");
        insert.push(chain);
        insert.push("1");
        insert.extend_from_slice(spec);
        let _ = run_cmd(bin, &insert).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validators_match_strict_rules() {
        assert!(valid_wg_key("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="));
        assert!(!valid_wg_key("short"));
        assert!(!valid_wg_key(
            "-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        ));

        assert!(valid_ipv4_cidr("10.8.0.0/24"));
        assert!(!valid_ipv4_cidr("999.0.0.0/24"));
        assert!(!valid_ipv4_cidr("10.8.0.0/7"));

        assert!(valid_ipv6_cidr("fd42:4d41:6964::1/64"));
        assert!(!valid_ipv6_cidr("-fd42::1/64"));
        assert!(!valid_ipv6_cidr("fd42::1/8"));

        assert!(valid_peer_allowed_ips("10.8.0.2/32,fd42::2/128"));
        assert!(!valid_peer_allowed_ips("-j DROP"));
        assert!(!valid_peer_allowed_ips(""));
    }

    #[test]
    fn derives_ipv4_and_ipv6_gateway_addresses() {
        assert_eq!(range_to_node_addr("10.8.3.0/24").unwrap(), "10.8.3.1/24");
        assert_eq!(
            range_to_ipv6_node_addr("10.8.3.0/24", None, "fd42:4d41:6964::/48").as_deref(),
            Some("fd42:4d41:6964:803::1/64")
        );
        assert_eq!(
            range_to_ipv6_node_addr("10.8.3.0/24", Some("fd42:4d41:6964:cafe::/64"), "fd42::/48")
                .as_deref(),
            Some("fd42:4d41:6964:cafe::1/64")
        );
    }

    #[test]
    fn parses_wg_dump_and_computes_active_load() {
        let dump = "\
ifacepriv\tifacepub\t51820\toff
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\t(none)\t1.2.3.4:1234\t10.8.0.2/32\t1700000000\t123\t456\t25
BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\t(none)\t(none)\t10.8.0.3/32\t0\t0\t0\t25
";
        let peers = parse_wg_dump(dump);
        assert_eq!(peers.len(), 2);
        assert_eq!(peers[0].bytes_received, 123);
        assert_eq!(peers[0].last_handshake, Some(1_700_000_000));
        assert_eq!(peers[1].last_handshake, None);

        let (active, score) = count_active_and_load(&peers, 1_700_000_050, 180, 100);
        assert_eq!(active, 1);
        assert_eq!(score, 1.0);
    }

    #[test]
    fn builds_valid_nat_masquerade_args() {
        assert_eq!(
            masquerade_args("-C", "10.8.2.0/24", "eth0"),
            [
                "-t",
                "nat",
                "-C",
                "POSTROUTING",
                "-s",
                "10.8.2.0/24",
                "-o",
                "eth0",
                "-j",
                "MASQUERADE"
            ]
        );
        assert_eq!(
            masquerade_args("-A", "fd42:4d41:6964:802::/64", "eth0"),
            [
                "-t",
                "nat",
                "-A",
                "POSTROUTING",
                "-s",
                "fd42:4d41:6964:802::/64",
                "-o",
                "eth0",
                "-j",
                "MASQUERADE"
            ]
        );
    }
}
