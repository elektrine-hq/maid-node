use std::collections::HashSet;
use std::env;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::Stdio;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use data_encoding::BASE64;
use tokio::process::Command;
use zeroize::Zeroizing;

use crate::client::{DesiredPeer, ExitTrunk, PeerStatReport, RemovePeer};
use crate::config::{Config, validate_interface_name};
use crate::keys::NodeKeys;

const IPTABLES_WAIT_SECS: &str = "5";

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
    "::ffff:0:0:0/96",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "100::/64",
    "2001::/32",
    "2001:db8::/32",
    "2002::/16",
    "fc00::/7",
    "fe80::/10",
    "fec0::/10",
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

fn parse_ascii_prefix(prefix: &str) -> Option<u8> {
    if prefix.is_empty() || prefix.len() > 3 || !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    prefix.parse::<u8>().ok()
}

fn parse_ipv4_cidr(cidr: &str) -> Option<(Ipv4Addr, u8)> {
    if cidr.starts_with('-') {
        return None;
    }
    let (addr, prefix) = cidr.split_once('/')?;
    let ip: Ipv4Addr = addr.parse().ok()?;
    let p = parse_ascii_prefix(prefix)?;
    if (8..=32).contains(&p) {
        Some((ip, p))
    } else {
        None
    }
}

fn parse_ipv6_cidr(cidr: &str) -> Option<(Ipv6Addr, u8)> {
    if cidr.starts_with('-') {
        return None;
    }
    let (addr, prefix) = cidr.split_once('/')?;
    let ip: Ipv6Addr = addr.parse().ok()?;
    let p = parse_ascii_prefix(prefix)?;
    if (16..=128).contains(&p) {
        Some((ip, p))
    } else {
        None
    }
}

pub fn valid_ipv4_cidr(cidr: &str) -> bool {
    parse_ipv4_cidr(cidr).is_some()
}

pub fn valid_ipv6_cidr(cidr: &str) -> bool {
    parse_ipv6_cidr(cidr).is_some()
}

pub fn valid_peer_allowed_ips(allowed: &str) -> bool {
    if allowed.is_empty() || allowed.starts_with('-') {
        return false;
    }
    let mut count = 0usize;
    for item in allowed.split(',') {
        if item.is_empty() {
            return false;
        }
        let valid_v4_host = parse_ipv4_cidr(item).is_some_and(|(_, p)| p == 32);
        let valid_v6_host = parse_ipv6_cidr(item).is_some_and(|(_, p)| p == 128);
        if !valid_v4_host && !valid_v6_host {
            return false;
        }
        count += 1;
    }
    count > 0
}

pub fn valid_peer_allowed_ips_for_ranges(
    allowed: &str,
    ipv4_range: &str,
    ipv6_range: Option<&str>,
) -> bool {
    if !valid_peer_allowed_ips(allowed) {
        return false;
    }
    let Some((v4_net_ip, v4_prefix)) = parse_ipv4_cidr(ipv4_range) else {
        return false;
    };
    if v4_prefix >= 31 {
        return false;
    }
    let v4_mask = u32::MAX << (32 - v4_prefix);
    let v4_net = u32::from(v4_net_ip) & v4_mask;
    let v4_gw = v4_net + 1;
    let v4_bcast = v4_net | !v4_mask;

    let v6_bounds = ipv6_range.and_then(|r| {
        let (ip, prefix) = parse_ipv6_cidr(r)?;
        if prefix >= 127 {
            return None;
        }
        let mask = u128::MAX << (128 - prefix);
        let net = u128::from(ip) & mask;
        let gw = net | 1;
        Some((net, mask, gw))
    });

    for item in allowed.split(',') {
        if let Some((ip, 32)) = parse_ipv4_cidr(item) {
            let ip_u32 = u32::from(ip);
            if (ip_u32 & v4_mask) != v4_net
                || ip_u32 == v4_net
                || ip_u32 == v4_gw
                || ip_u32 == v4_bcast
            {
                return false;
            }
        } else if let Some((ip, 128)) = parse_ipv6_cidr(item) {
            let Some((v6_net, v6_mask, v6_gw)) = v6_bounds else {
                return false;
            };
            let ip_u128 = u128::from(ip);
            if (ip_u128 & v6_mask) != v6_net || ip_u128 == v6_net || ip_u128 == v6_gw {
                return false;
            }
        } else {
            return false;
        }
    }
    true
}

pub fn range_to_node_addr(range: &str) -> Result<String, String> {
    let (ip, prefix) = parse_ipv4_cidr(range)
        .filter(|(_, p)| *p <= 30)
        .ok_or_else(|| format!("invalid IPv4 range: {range}"))?;
    let mask = u32::MAX << (32 - prefix);
    let net = u32::from(ip) & mask;
    let gw = Ipv4Addr::from(net + 1);
    Ok(format!("{gw}/{prefix}"))
}

pub fn range_to_ipv6_node_and_net(
    ipv4_range: &str,
    ipv6_range: Option<&str>,
    supernet: &str,
) -> Option<(String, String)> {
    if let Some(v6) = ipv6_range {
        let (ip, prefix) = parse_ipv6_cidr(v6)?;
        if prefix >= 127 {
            return None;
        }
        let mask = u128::MAX << (128 - prefix);
        let net_u128 = u128::from(ip) & mask;
        let net_addr = Ipv6Addr::from(net_u128);
        let gw_addr = Ipv6Addr::from(net_u128 | 1);
        return Some((
            format!("{gw_addr}/{prefix}"),
            format!("{net_addr}/{prefix}"),
        ));
    }
    let (super_ip, super_prefix) = parse_ipv6_cidr(supernet)?;
    if super_prefix > 48 {
        return None;
    }
    let (v4_ip, _) = parse_ipv4_cidr(ipv4_range)?;
    let [_, b, c, _] = v4_ip.octets();
    let subnet_id = ((b as u128) * 256 + (c as u128)) & 0xFFFF;
    let mask48 = u128::MAX << (128 - 48);
    let base_net = u128::from(super_ip) & mask48;
    let net_u128 = base_net | (subnet_id << 64);
    let net_addr = Ipv6Addr::from(net_u128);
    let gw_addr = Ipv6Addr::from(net_u128 | 1);
    Some((format!("{gw_addr}/64"), format!("{net_addr}/64")))
}

pub fn range_to_ipv6_node_addr(
    ipv4_range: &str,
    ipv6_range: Option<&str>,
    supernet: &str,
) -> Option<String> {
    range_to_ipv6_node_and_net(ipv4_range, ipv6_range, supernet).map(|(gw, _)| gw)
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
    let candidate = parse_route_token(&String::from_utf8_lossy(&output.stdout), "src")?;
    crate::client::parse_global_public_ip(&candidate)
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
    firewall_applied: &mut bool,
) -> Result<(), String> {
    if !cfg.manage_interface {
        *firewall_applied = true;
        return Ok(());
    }
    validate_interface_name(&cfg.wg_interface)?;
    if *firewall_applied
        && interface_up(&cfg.wg_interface).await
        && interface_public_key(&cfg.wg_interface).await.as_deref() == Some(keys.wg_public_b64())
    {
        return Ok(());
    }
    if !valid_ipv4_cidr(range) {
        return Err(format!("refusing invalid IPv4 CIDR from origin: {range}"));
    }
    let clean_v6_range = ipv6_range.filter(|v6| {
        if valid_ipv6_cidr(v6) {
            true
        } else {
            eprintln!("WARN: ignoring invalid IPv6 CIDR from origin");
            false
        }
    });

    let node_addr = range_to_node_addr(range)?;
    if !valid_ipv4_cidr(&node_addr) {
        return Err(format!("invalid derived node address: {node_addr}"));
    }
    let v6_pair = range_to_ipv6_node_and_net(range, clean_v6_range, &cfg.wg_ipv6_supernet)
        .filter(|(addr, net)| valid_ipv6_cidr(addr) && valid_ipv6_cidr(net));
    let node_addr6 = v6_pair.as_ref().map(|(gw, _)| gw.as_str());
    let nat_v6_net = v6_pair.as_ref().map(|(_, net)| net.as_str());

    eprintln!(
        "INFO: bringing up {} at {}{} (listen {})",
        cfg.wg_interface,
        node_addr,
        node_addr6.map(|a| format!(" (+{a})")).unwrap_or_default(),
        cfg.listen_port
    );

    // Ensure interface exists, private key and addresses are configured while still DOWN.
    let _ = run_cmd(
        "ip",
        &["link", "add", "dev", &cfg.wg_interface, "type", "wireguard"],
    )
    .await;

    let priv_secret = keys.wg_private_line();
    let priv_fd = SecretFd::new("maid-wg-priv", &priv_secret)?;
    let listen_port = cfg.listen_port.to_string();
    let wg_res = run_cmd_with_secret_stdin(
        "wg",
        &[
            "set",
            &cfg.wg_interface,
            "private-key",
            &priv_fd.child_stdin_path(),
            "listen-port",
            &listen_port,
        ],
        &priv_fd,
    )
    .await;
    drop(priv_fd);
    wg_res?;

    run_cmd(
        "ip",
        &["address", "replace", &node_addr, "dev", &cfg.wg_interface],
    )
    .await?;
    if let Some(addr6) = node_addr6 {
        run_cmd(
            "ip",
            &["-6", "address", "replace", addr6, "dev", &cfg.wg_interface],
        )
        .await?;
    }

    // Fail closed: install INPUT/FORWARD DROP isolation rules and NAT BEFORE bringing
    // wg0 UP and BEFORE enabling kernel IP forwarding.
    *firewall_applied = false;
    if let Err(err) =
        enable_forwarding_and_nat(cfg, range, nat_v6_net, node_addr6, &node_addr).await
    {
        let _ = run_cmd("ip", &["link", "set", &cfg.wg_interface, "down"]).await;
        return Err(err);
    }

    run_cmd("ip", &["link", "set", &cfg.wg_interface, "up"]).await?;
    *firewall_applied = true;

    Ok(())
}

async fn enable_forwarding_and_nat(
    cfg: &Config,
    range: &str,
    v6_net: Option<&str>,
    node_addr6: Option<&str>,
    node_addr: &str,
) -> Result<(), String> {
    let egress = match cfg.egress_interface.clone() {
        Some(e) => Some(e),
        None => detect_egress_interface(false).await,
    };
    let egress = egress
        .filter(|e| validate_interface_name(e).is_ok() && e != &cfg.wg_interface)
        .ok_or_else(|| {
            "no valid IPv4 egress interface detected; refusing to bring up VPN without isolation"
                .to_string()
        })?;

    if !cmd_exists("iptables") {
        return Err(
            "iptables not found in PATH; refusing to bring up VPN without firewall isolation"
                .to_string(),
        );
    }

    let gw_ip = node_addr.split('/').next().unwrap_or("");
    let gw_ip6 = node_addr6.and_then(|a| a.split('/').next());
    let pq_port = cfg.pq_psk_port.to_string();

    // --- IPv4 firewall & isolation (fail-closed) ---
    flush_iptables_rule(
        "iptables",
        &["-D", "FORWARD", "-i", &cfg.wg_interface, "-j", "ACCEPT"],
    )
    .await;
    flush_iptables_rule(
        "iptables",
        &["-D", "FORWARD", "-o", &cfg.wg_interface, "-j", "ACCEPT"],
    )
    .await;

    if cfg.is_entry_mode() {
        // Zero-egress invariant for Elektrine Grid `maid_entry` co-op nodes:
        // NEVER install NAT MASQUERADE or FORWARD out the public interface.
        // Client WireGuard traffic may ONLY exit via encrypted `wgt*` trunks.
        flush_iptables_rule(
            "iptables",
            &[
                "-D",
                "FORWARD",
                "-i",
                &cfg.wg_interface,
                "-o",
                &egress,
                "-j",
                "ACCEPT",
            ],
        )
        .await;
        ensure_rule_top(
            "iptables",
            "FORWARD",
            &["-i", &cfg.wg_interface, "-o", &egress, "-j", "DROP"],
        )
        .await?;
    } else {
        let nat_check = masquerade_args("-C", range, &egress);
        if run_iptables("iptables", &nat_check).await.is_err() {
            let nat_add = masquerade_args("-A", range, &egress);
            run_iptables("iptables", &nat_add).await.map_err(|err| {
                format!("failed to add IPv4 NAT MASQUERADE for {range} via {egress}: {err}")
            })?;
            eprintln!("INFO: added NAT MASQUERADE for {range} via {egress}");
        }

        ensure_rule_top(
            "iptables",
            "FORWARD",
            &["-i", &cfg.wg_interface, "-o", &egress, "-j", "ACCEPT"],
        )
        .await?;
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
        .await?;
    }

    // Explicitly block client-to-client lateral forwarding on wg0 and install
    // trailing catch-all FORWARD DROP for wg0.
    install_wg_forward_isolation("iptables", &cfg.wg_interface).await?;
    if cfg.is_entry_mode() {
        install_entry_trunk_isolation("iptables").await?;
        install_entry_trunk_pq_guard("iptables", &cfg.wg_interface, cfg.pq_psk_port).await?;
    }

    // Fail closed with zero open window on restart/reconfiguration: insert an
    // INPUT DROP at position 1 before flushing old ACCEPT rules or rebuilding
    // FORWARD rules, then deduplicate extra trailing DROP rules after rebuild.
    run_iptables(
        "iptables",
        &["-I", "INPUT", "1", "-i", &cfg.wg_interface, "-j", "DROP"],
    )
    .await
    .map_err(|err| {
        format!(
            "failed to install IPv4 INPUT DROP guard on {}: {err}",
            cfg.wg_interface
        )
    })?;
    flush_iptables_rule(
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
        flush_iptables_rule(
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
        flush_iptables_rule(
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
        flush_iptables_rule(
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
        for port in &cfg.wg_allow_tcp_ports {
            let port_str = port.to_string();
            flush_iptables_rule(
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
                    &port_str,
                    "-j",
                    "ACCEPT",
                ],
            )
            .await;
        }
    }

    for cidr in BLOCKED_IPV4_CIDRS {
        flush_iptables_rule(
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
        run_iptables(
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
        .await
        .map_err(|err| format!("failed to install IPv4 FORWARD DROP for {cidr}: {err}"))?;
        flush_iptables_rule(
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
    // Keep client-to-client isolation rule above all other FORWARD rules.
    flush_iptables_rule(
        "iptables",
        &[
            "-D",
            "FORWARD",
            "-i",
            &cfg.wg_interface,
            "-o",
            &cfg.wg_interface,
            "-j",
            "DROP",
        ],
    )
    .await;
    run_iptables(
        "iptables",
        &[
            "-I",
            "FORWARD",
            "1",
            "-i",
            &cfg.wg_interface,
            "-o",
            &cfg.wg_interface,
            "-j",
            "DROP",
        ],
    )
    .await
    .map_err(|err| format!("failed to install IPv4 wg0->wg0 FORWARD DROP: {err}"))?;

    // Position 1 is already `-i <wg_interface> -j DROP`; remove any stale
    // duplicate DROP rules below position 1 without ever leaving INPUT open.
    dedup_input_drop_keep_top("iptables", &cfg.wg_interface).await;
    run_iptables(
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
    .await
    .map_err(|err| format!("failed to install IPv4 INPUT ESTABLISHED rule: {err}"))?;

    if !gw_ip.is_empty() {
        if should_open_pq_psk_firewall_port(cfg) {
            run_iptables(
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
            .await
            .map_err(|err| format!("failed to install IPv4 PQ PSK INPUT rule: {err}"))?;
        }
        for port in &cfg.wg_allow_tcp_ports {
            let port_str = port.to_string();
            run_iptables(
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
                    &port_str,
                    "-j",
                    "ACCEPT",
                ],
            )
            .await
            .map_err(|err| {
                format!(
                    "failed to install IPv4 WG allowlisted TCP port {port_str} INPUT rule: {err}"
                )
            })?;
        }
        if !cfg.is_entry_mode() {
            run_iptables(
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
            .await
            .map_err(|err| format!("failed to install IPv4 DNS UDP INPUT rule: {err}"))?;
            run_iptables(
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
            .await
            .map_err(|err| format!("failed to install IPv4 DNS TCP INPUT rule: {err}"))?;
        }
    }

    // --- IPv6 firewall & isolation (fail-closed when IPv6 is configured or ip6tables exists) ---
    let has_ip6tables = cmd_exists("ip6tables");
    if node_addr6.is_some() && !has_ip6tables {
        return Err(
            "ip6tables not found in PATH while IPv6 tunnel address is configured; refusing fail-open setup"
                .to_string(),
        );
    }

    if has_ip6tables {
        let egress6 = match cfg
            .egress_interface6
            .clone()
            .or_else(|| cfg.egress_interface.clone())
        {
            Some(e) => Some(e),
            None => detect_egress_interface(true).await,
        };
        let valid_egress6 =
            egress6.filter(|e| validate_interface_name(e).is_ok() && e != &cfg.wg_interface);
        if let Some(ref egress6) = valid_egress6 {
            if cfg.is_entry_mode() {
                flush_iptables_rule(
                    "ip6tables",
                    &[
                        "-D",
                        "FORWARD",
                        "-i",
                        &cfg.wg_interface,
                        "-o",
                        egress6,
                        "-j",
                        "ACCEPT",
                    ],
                )
                .await;
                ensure_rule_top(
                    "ip6tables",
                    "FORWARD",
                    &["-i", &cfg.wg_interface, "-o", egress6, "-j", "DROP"],
                )
                .await?;
            } else if let Some(v6_net) = v6_net {
                let nat_check = masquerade_args("-C", v6_net, egress6);
                if run_iptables("ip6tables", &nat_check).await.is_err() {
                    let nat_add = masquerade_args("-A", v6_net, egress6);
                    run_iptables("ip6tables", &nat_add).await.map_err(|err| {
                        format!(
                            "failed to add IPv6 NAT MASQUERADE for {v6_net} via {egress6}: {err}"
                        )
                    })?;
                    eprintln!("INFO: added IPv6 NAT MASQUERADE for {v6_net} via {egress6}");
                }
                ensure_rule_top(
                    "ip6tables",
                    "FORWARD",
                    &["-i", &cfg.wg_interface, "-o", egress6, "-j", "ACCEPT"],
                )
                .await?;
                ensure_rule_top(
                    "ip6tables",
                    "FORWARD",
                    &[
                        "-i",
                        egress6,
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
                .await?;
            }
        }

        // Always install IPv6 wg0->wg0 DROP and trailing catch-all -i wg0 -j DROP
        // unconditionally (even in entry mode when detect_egress_interface(true) is None).
        install_wg_forward_isolation("ip6tables", &cfg.wg_interface).await?;
        if cfg.is_entry_mode() {
            install_entry_trunk_isolation("ip6tables").await?;
            install_entry_trunk_pq_guard("ip6tables", &cfg.wg_interface, cfg.pq_psk_port).await?;
        }

        // Fail closed with zero open window on restart/reconfiguration: insert an
        // IPv6 INPUT DROP at position 1 before flushing old ACCEPT rules or
        // rebuilding FORWARD rules, then deduplicate trailing DROP copies.
        run_iptables(
            "ip6tables",
            &["-I", "INPUT", "1", "-i", &cfg.wg_interface, "-j", "DROP"],
        )
        .await
        .map_err(|err| {
            format!(
                "failed to install IPv6 INPUT DROP guard on {}: {err}",
                cfg.wg_interface
            )
        })?;
        flush_iptables_rule(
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
            flush_iptables_rule(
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
            for port in &cfg.wg_allow_tcp_ports {
                let port_str = port.to_string();
                flush_iptables_rule(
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
                        &port_str,
                        "-j",
                        "ACCEPT",
                    ],
                )
                .await;
            }
        }
        for cidr in BLOCKED_IPV6_CIDRS {
            flush_iptables_rule(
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
            run_iptables(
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
            .await
            .map_err(|err| format!("failed to install IPv6 FORWARD DROP for {cidr}: {err}"))?;
            flush_iptables_rule(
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
        flush_iptables_rule(
            "ip6tables",
            &[
                "-D",
                "FORWARD",
                "-i",
                &cfg.wg_interface,
                "-o",
                &cfg.wg_interface,
                "-j",
                "DROP",
            ],
        )
        .await;
        run_iptables(
            "ip6tables",
            &[
                "-I",
                "FORWARD",
                "1",
                "-i",
                &cfg.wg_interface,
                "-o",
                &cfg.wg_interface,
                "-j",
                "DROP",
            ],
        )
        .await
        .map_err(|err| format!("failed to install IPv6 wg0->wg0 FORWARD DROP: {err}"))?;
        // Position 1 is already `-i <wg_interface> -j DROP`; remove stale
        // duplicate DROP rules below position 1 without leaving INPUT open.
        dedup_input_drop_keep_top("ip6tables", &cfg.wg_interface).await;
        run_iptables(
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
        .await
        .map_err(|err| format!("failed to install IPv6 INPUT ESTABLISHED rule: {err}"))?;
        if let Some(gw6) = gw_ip6 {
            if should_open_pq_psk_firewall_port(cfg) {
                run_iptables(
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
                .await
                .map_err(|err| format!("failed to install IPv6 PQ PSK INPUT rule: {err}"))?;
            }
            for port in &cfg.wg_allow_tcp_ports {
                let port_str = port.to_string();
                run_iptables(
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
                        &port_str,
                        "-j",
                        "ACCEPT",
                    ],
                )
                .await
                .map_err(|err| {
                    format!(
                        "failed to install IPv6 WG allowlisted TCP port {port_str} INPUT rule: {err}"
                    )
                })?;
            }
        }
    }

    // Enable kernel forwarding ONLY after all DROP/isolation/NAT rules are in place.
    // Skip the sysctl write when already enabled via /etc/sysctl.d so systemd
    // ProtectKernelTunables=yes stays compatible with read-only /proc/sys.
    ensure_sysctl_enabled("/proc/sys/net/ipv4/ip_forward", "net.ipv4.ip_forward")
        .await
        .map_err(|err| format!("failed to enable net.ipv4.ip_forward: {err}"))?;
    if node_addr6.is_some() {
        ensure_sysctl_enabled(
            "/proc/sys/net/ipv6/conf/all/forwarding",
            "net.ipv6.conf.all.forwarding",
        )
        .await
        .map_err(|err| format!("failed to enable net.ipv6.conf.all.forwarding: {err}"))?;
    }

    Ok(())
}

fn sysctl_flag_enabled(proc_path: &str) -> bool {
    std::fs::read_to_string(proc_path)
        .map(|v| v.trim() == "1")
        .unwrap_or(false)
}

async fn ensure_sysctl_enabled(proc_path: &str, key: &str) -> Result<(), String> {
    if sysctl_flag_enabled(proc_path) {
        return Ok(());
    }
    let assignment = format!("{key}=1");
    run_cmd("sysctl", &["-q", "-w", &assignment]).await
}

fn build_wg_set_peer_args(
    wg_interface: &str,
    public_key: &str,
    allowed: &str,
    psk_path: Option<&str>,
) -> Vec<String> {
    vec![
        "set".to_string(),
        wg_interface.to_string(),
        "peer".to_string(),
        public_key.to_string(),
        "allowed-ips".to_string(),
        allowed.to_string(),
        "persistent-keepalive".to_string(),
        "25".to_string(),
        "preshared-key".to_string(),
        psk_path.unwrap_or("/dev/null").to_string(),
    ]
}

pub async fn apply_peers(
    wg_interface: &str,
    ipv4_range: &str,
    ipv6_range: Option<&str>,
    desired: &[DesiredPeer],
    explicit_remove: &[RemovePeer],
) {
    let mut desired_set: HashSet<String> = HashSet::with_capacity(desired.len());
    let mut seen_ips: HashSet<std::net::IpAddr> = HashSet::with_capacity(desired.len() * 2);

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
        if !valid_peer_allowed_ips_for_ranges(allowed, ipv4_range, ipv6_range) {
            eprintln!("WARN: skipping peer with invalid or out-of-range allowed_ips");
            continue;
        }
        let peer_ips = extract_peer_allowed_addrs(allowed);
        if peer_ips.iter().any(|ip| seen_ips.contains(ip)) {
            eprintln!("WARN: skipping peer with duplicate/overlapping allowed_ips in snapshot");
            continue;
        }
        if let Some(ref psk) = peer.preshared_key
            && !psk.is_empty()
            && !valid_wg_key(psk)
        {
            eprintln!("WARN: skipping peer with invalid preshared_key");
            continue;
        }

        for ip in peer_ips {
            seen_ips.insert(ip);
        }
        desired_set.insert(peer.public_key.clone());

        let mut psk_guard: Option<SecretFd> = None;
        let psk_path = if let Some(ref psk) = peer.preshared_key
            && !psk.is_empty()
        {
            let mut secret = Zeroizing::new(Vec::with_capacity(psk.len() + 1));
            secret.extend_from_slice(psk.as_bytes());
            secret.push(b'\n');
            match SecretFd::new("maid-wg-psk", &secret) {
                Ok(fd) => {
                    let path = fd.child_stdin_path();
                    psk_guard = Some(fd);
                    Some(path)
                }
                Err(e) => {
                    eprintln!("WARN: failed to prepare preshared key memfd: {e}");
                    continue;
                }
            }
        } else {
            None
        };

        let args =
            build_wg_set_peer_args(wg_interface, &peer.public_key, allowed, psk_path.as_deref());
        let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        let res = if let Some(ref fd) = psk_guard {
            run_cmd_with_secret_stdin("wg", &arg_refs, fd).await
        } else {
            run_cmd("wg", &arg_refs).await
        };
        drop(psk_guard);
        if let Err(e) = res {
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

pub fn should_open_pq_psk_firewall_port(cfg: &Config) -> bool {
    cfg.pq_psk_enabled && cfg.pq_psk_port > 0
}

#[derive(Clone, PartialEq, Eq)]
pub struct WgDumpPeer {
    pub public_key: String,
    pub preshared_key: Option<Zeroizing<String>>,
    pub endpoint: Option<String>,
    pub allowed_ips: String,
    pub latest_handshake: u64,
    pub bytes_received: u64,
    pub bytes_sent: u64,
    pub persistent_keepalive: Option<String>,
}

impl std::fmt::Debug for WgDumpPeer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WgDumpPeer")
            .field("public_key", &self.public_key)
            .field(
                "preshared_key",
                &self.preshared_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("endpoint", &self.endpoint)
            .field("allowed_ips", &self.allowed_ips)
            .field("latest_handshake", &self.latest_handshake)
            .field("bytes_received", &self.bytes_received)
            .field("bytes_sent", &self.bytes_sent)
            .field("persistent_keepalive", &self.persistent_keepalive)
            .finish()
    }
}

pub async fn read_wg_dump_full(wg_interface: &str) -> Vec<WgDumpPeer> {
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
    parse_wg_dump_full(&String::from_utf8_lossy(&out.stdout))
}

pub fn parse_wg_dump_full(dump: &str) -> Vec<WgDumpPeer> {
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
        let psk = match cols[1].trim() {
            "" | "(none)" => None,
            val if valid_wg_key(val) => Some(Zeroizing::new(val.to_string())),
            _ => None,
        };
        let endpoint = match cols[2].trim() {
            "" | "(none)" => None,
            val => Some(val.to_string()),
        };
        let allowed_ips = cols[3].trim().to_string();
        let latest_handshake = cols[4].parse::<u64>().unwrap_or(0);
        let persistent_keepalive = cols.get(7).and_then(|v| {
            let trimmed = v.trim();
            if trimmed.is_empty() || trimmed == "off" {
                None
            } else if trimmed.parse::<u16>().is_ok() {
                Some(trimmed.to_string())
            } else {
                None
            }
        });
        out.push(WgDumpPeer {
            public_key: cols[0].to_string(),
            preshared_key: psk,
            endpoint,
            allowed_ips,
            latest_handshake,
            bytes_received: rx,
            bytes_sent: tx,
            persistent_keepalive,
        });
    }
    out
}

pub fn select_idle_peers_to_scrub(
    peers: &[WgDumpPeer],
    now_unix: u64,
    idle_threshold_secs: u64,
) -> Vec<&WgDumpPeer> {
    peers
        .iter()
        .filter(|peer| {
            peer.endpoint.is_some()
                && valid_wg_key(&peer.public_key)
                && valid_peer_allowed_ips(&peer.allowed_ips)
                && now_unix.saturating_sub(peer.latest_handshake) > idle_threshold_secs
        })
        .collect()
}

fn build_wg_reapply_scrubbed_peer_args(
    wg_interface: &str,
    peer: &WgDumpPeer,
    psk_path: Option<&str>,
) -> Vec<String> {
    let keepalive = peer.persistent_keepalive.as_deref().unwrap_or("25");
    vec![
        "set".to_string(),
        wg_interface.to_string(),
        "peer".to_string(),
        peer.public_key.clone(),
        "allowed-ips".to_string(),
        peer.allowed_ips.clone(),
        "persistent-keepalive".to_string(),
        keepalive.to_string(),
        "preshared-key".to_string(),
        psk_path.unwrap_or("/dev/null").to_string(),
    ]
}

/// Scrubs kernel-cached WireGuard client endpoints (source IP:port) for peers
/// idle longer than `idle_threshold_secs` by removing and immediately
/// re-applying each idle peer without an `endpoint` argument.
pub async fn scrub_idle_peer_endpoints(
    wg_interface: &str,
    now_unix: u64,
    idle_threshold_secs: u64,
) -> usize {
    let peers = read_wg_dump_full(wg_interface).await;
    let idle = select_idle_peers_to_scrub(&peers, now_unix, idle_threshold_secs);
    let mut scrubbed = 0usize;

    for peer in idle {
        let mut psk_guard: Option<SecretFd> = None;
        let psk_path = if let Some(ref psk) = peer.preshared_key {
            let mut secret = Zeroizing::new(Vec::with_capacity(psk.len() + 1));
            secret.extend_from_slice(psk.as_bytes());
            secret.push(b'\n');
            match SecretFd::new("maid-wg-scrub-psk", &secret) {
                Ok(fd) => {
                    let path = fd.child_stdin_path();
                    psk_guard = Some(fd);
                    Some(path)
                }
                Err(err) => {
                    eprintln!("WARN: failed to prepare PSK memfd for idle endpoint scrub: {err}");
                    continue;
                }
            }
        } else {
            None
        };

        if let Err(err) = run_cmd(
            "wg",
            &["set", wg_interface, "peer", &peer.public_key, "remove"],
        )
        .await
        {
            eprintln!("WARN: failed to remove idle peer during endpoint scrub ({err})");
            drop(psk_guard);
            continue;
        }

        let args = build_wg_reapply_scrubbed_peer_args(wg_interface, peer, psk_path.as_deref());
        let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        let reapply_res = if let Some(ref fd) = psk_guard {
            run_cmd_with_secret_stdin("wg", &arg_refs, fd).await
        } else {
            run_cmd("wg", &arg_refs).await
        };
        drop(psk_guard);

        match reapply_res {
            Ok(()) => scrubbed += 1,
            Err(err) => {
                eprintln!("WARN: failed to re-apply peer after idle endpoint scrub ({err})");
            }
        }
    }

    scrubbed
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
    #[cfg(target_os = "linux")]
    len: usize,
    #[cfg(not(target_os = "linux"))]
    _phantom: (),
}

impl SecretFd {
    #[cfg(target_os = "linux")]
    fn new(name: &str, data: &[u8]) -> Result<Self, String> {
        use std::ffi::CString;
        let cname = CString::new(name).map_err(|_| "invalid memfd name".to_string())?;
        // SAFETY: Valid NUL-terminated string; MFD_CLOEXEC prevents leaking secret fds to
        // unrelated child processes. The specific `wg` child receives a dup2 on fd 0 only.
        let fd = unsafe { libc::memfd_create(cname.as_ptr(), libc::MFD_CLOEXEC) };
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
                zero_truncate_and_close_fd(fd, offset);
                return Err(format!(
                    "memfd write failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            offset += n as usize;
        }
        // SAFETY: Rewinding open memfd to start before child process reads it.
        if unsafe { libc::lseek(fd, 0, libc::SEEK_SET) } < 0 {
            zero_truncate_and_close_fd(fd, data.len());
            return Err(format!(
                "memfd lseek failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(Self {
            fd,
            len: data.len(),
        })
    }

    #[cfg(not(target_os = "linux"))]
    fn new(_name: &str, _data: &[u8]) -> Result<Self, String> {
        Err("WireGuard memfd secrets require Linux".to_string())
    }

    fn child_stdin_path(&self) -> String {
        "/proc/self/fd/0".to_string()
    }

    #[cfg(target_os = "linux")]
    fn try_clone_stdio(&self) -> Result<Stdio, String> {
        use std::os::fd::{FromRawFd, OwnedFd};
        // SAFETY: self.fd is open; F_DUPFD_CLOEXEC duplicates it safely with CLOEXEC set.
        let dup_fd = unsafe { libc::fcntl(self.fd, libc::F_DUPFD_CLOEXEC, 0) };
        if dup_fd < 0 {
            return Err(format!(
                "fcntl(F_DUPFD_CLOEXEC) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: dup_fd is a freshly duplicated fd owned exclusively by this OwnedFd.
        let owned = unsafe { OwnedFd::from_raw_fd(dup_fd) };
        Ok(Stdio::from(owned))
    }

    #[cfg(not(target_os = "linux"))]
    fn try_clone_stdio(&self) -> Result<Stdio, String> {
        Err("WireGuard memfd secrets require Linux".to_string())
    }
}

#[cfg(target_os = "linux")]
fn zero_truncate_and_close_fd(fd: std::os::fd::RawFd, len: usize) {
    // SAFETY: Overwrite shmem pages with zeros and truncate before closing.
    unsafe {
        if libc::lseek(fd, 0, libc::SEEK_SET) >= 0 && len > 0 {
            let zeros = [0u8; 256];
            let mut remaining = len;
            while remaining > 0 {
                let chunk = remaining.min(zeros.len());
                let written = libc::write(fd, zeros.as_ptr().cast::<libc::c_void>(), chunk);
                if written <= 0 {
                    break;
                }
                remaining = remaining.saturating_sub(written as usize);
            }
        }
        let _ = libc::ftruncate(fd, 0);
        let _ = libc::close(fd);
    }
}

impl Drop for SecretFd {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        zero_truncate_and_close_fd(self.fd, self.len);
    }
}

async fn run_cmd(program: &str, args: &[&str]) -> Result<(), String> {
    let status = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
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

async fn run_cmd_with_secret_stdin(
    program: &str,
    args: &[&str],
    secret: &SecretFd,
) -> Result<(), String> {
    let stdin = secret.try_clone_stdio()?;
    let status = Command::new(program)
        .args(args)
        .stdin(stdin)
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

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

pub fn cmd_exists(program: &str) -> bool {
    if program.is_empty() {
        return false;
    }
    if program.contains(std::path::MAIN_SEPARATOR) || program.contains('/') {
        return is_executable_file(Path::new(program));
    }
    let Some(path_var) = env::var_os("PATH") else {
        return false;
    };
    env::split_paths(&path_var).any(|dir| is_executable_file(&dir.join(program)))
}

fn with_iptables_wait<'a>(args: &[&'a str]) -> Vec<&'a str> {
    let mut full = Vec::with_capacity(args.len() + 2);
    full.push("-w");
    full.push(IPTABLES_WAIT_SECS);
    full.extend_from_slice(args);
    full
}

async fn run_iptables(bin: &str, args: &[&str]) -> Result<(), String> {
    let full = with_iptables_wait(args);
    run_cmd(bin, &full).await
}

async fn flush_iptables_rule(bin: &str, args: &[&str]) {
    while run_iptables(bin, args).await.is_ok() {}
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

async fn ensure_rule_top(bin: &str, chain: &str, spec: &[&str]) -> Result<(), String> {
    let mut check = Vec::with_capacity(2 + spec.len());
    check.push("-C");
    check.push(chain);
    check.extend_from_slice(spec);
    if run_iptables(bin, &check).await.is_err() {
        let mut insert = Vec::with_capacity(3 + spec.len());
        insert.push("-I");
        insert.push(chain);
        insert.push("1");
        insert.extend_from_slice(spec);
        run_iptables(bin, &insert)
            .await
            .map_err(|err| format!("failed to install {bin} {chain} rule: {err}"))?;
    }
    Ok(())
}

async fn ensure_rule_append(bin: &str, chain: &str, spec: &[&str]) -> Result<(), String> {
    let mut check = Vec::with_capacity(2 + spec.len());
    check.push("-C");
    check.push(chain);
    check.extend_from_slice(spec);
    if run_iptables(bin, &check).await.is_err() {
        let mut append = Vec::with_capacity(2 + spec.len());
        append.push("-A");
        append.push(chain);
        append.extend_from_slice(spec);
        run_iptables(bin, &append)
            .await
            .map_err(|err| format!("failed to install {bin} {chain} rule: {err}"))?;
    }
    Ok(())
}

/// Appends `spec` to the bottom of `chain` without leaving a fail-open window:
/// appends a new bottom copy first, then removes any earlier matching copy.
async fn ensure_rule_bottom(bin: &str, chain: &str, spec: &[&str]) -> Result<(), String> {
    let mut check = Vec::with_capacity(2 + spec.len());
    check.push("-C");
    check.push(chain);
    check.extend_from_slice(spec);
    let existed = run_iptables(bin, &check).await.is_ok();

    let mut append = Vec::with_capacity(2 + spec.len());
    append.push("-A");
    append.push(chain);
    append.extend_from_slice(spec);
    run_iptables(bin, &append)
        .await
        .map_err(|err| format!("failed to install {bin} {chain} rule: {err}"))?;

    if existed {
        let mut del = Vec::with_capacity(2 + spec.len());
        del.push("-D");
        del.push(chain);
        del.extend_from_slice(spec);
        let _ = run_iptables(bin, &del).await;
    }
    Ok(())
}

fn wg_forward_self_drop_spec(wg_iface: &str) -> [&str; 6] {
    ["-i", wg_iface, "-o", wg_iface, "-j", "DROP"]
}

fn wg_forward_catchall_drop_spec(wg_iface: &str) -> [&str; 4] {
    ["-i", wg_iface, "-j", "DROP"]
}

fn trunk_input_established_spec() -> [&'static str; 8] {
    [
        "-i",
        "wgt+",
        "-m",
        "conntrack",
        "--ctstate",
        "RELATED,ESTABLISHED",
        "-j",
        "ACCEPT",
    ]
}

fn trunk_input_drop_spec() -> [&'static str; 4] {
    ["-i", "wgt+", "-j", "DROP"]
}

fn trunk_forward_catchall_drop_spec() -> [&'static str; 4] {
    ["-i", "wgt+", "-j", "DROP"]
}

/// Installs explicit `-i wg0 -o wg0 -j DROP` (top) and trailing catch-all
/// `-i wg0 -j DROP` (bottom) in `FORWARD`.
async fn install_wg_forward_isolation(bin: &str, wg_iface: &str) -> Result<(), String> {
    let self_drop = wg_forward_self_drop_spec(wg_iface);
    let mut del_self = Vec::with_capacity(2 + self_drop.len());
    del_self.push("-D");
    del_self.push("FORWARD");
    del_self.extend_from_slice(&self_drop);
    flush_iptables_rule(bin, &del_self).await;

    let mut ins_self = Vec::with_capacity(3 + self_drop.len());
    ins_self.push("-I");
    ins_self.push("FORWARD");
    ins_self.push("1");
    ins_self.extend_from_slice(&self_drop);
    run_iptables(bin, &ins_self)
        .await
        .map_err(|err| format!("failed to install {bin} FORWARD self-isolation rule: {err}"))?;

    let catchall = wg_forward_catchall_drop_spec(wg_iface);
    ensure_rule_bottom(bin, "FORWARD", &catchall).await
}

/// Parses `iptables -S INPUT` / `ip6tables -S INPUT` output and returns the
/// 1-based rule indices of duplicate `-A INPUT -i <iface> -j DROP` entries
/// after the first occurrence, sorted descending so deleting by index never
/// shifts earlier indices or drops the topmost DROP guard.
fn parse_duplicate_input_drop_line_numbers(rules_output: &str, iface: &str) -> Vec<usize> {
    let mut rule_num = 0usize;
    let mut found_first = false;
    let mut duplicates = Vec::new();
    let expected = format!("-A INPUT -i {iface} -j DROP");
    for line in rules_output.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("-A INPUT ") {
            continue;
        }
        rule_num += 1;
        if trimmed == expected {
            if found_first {
                duplicates.push(rule_num);
            } else {
                found_first = true;
            }
        }
    }
    duplicates.reverse();
    duplicates
}

async fn dedup_input_drop_keep_top(bin: &str, iface: &str) {
    if let Ok(out) = Command::new(bin)
        .args(["-w", "5", "-S", "INPUT"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await
        && out.status.success()
    {
        let dups =
            parse_duplicate_input_drop_line_numbers(&String::from_utf8_lossy(&out.stdout), iface);
        for num in dups {
            let num_s = num.to_string();
            let _ = run_iptables(bin, &["-D", "INPUT", &num_s]).await;
        }
    }
}

fn extract_peer_allowed_addrs(allowed: &str) -> Vec<std::net::IpAddr> {
    let mut addrs = Vec::new();
    for item in allowed.split(',') {
        let trimmed = item.trim();
        if let Some((ip, _)) = parse_ipv4_cidr(trimmed) {
            addrs.push(std::net::IpAddr::V4(ip));
        } else if let Some((ip, _)) = parse_ipv6_cidr(trimmed) {
            addrs.push(std::net::IpAddr::V6(ip));
        }
    }
    addrs
}

/// Derives the exit trunk's IPv4 /24 gateway (`x.y.z.1/32`) from the entry
/// node's trunk local address (`x.y.z.w/32`) so entry nodes can block routed
/// clients from addressing the exit gateway directly over `wgt+`.
fn trunk_gateway_ipv4_cidr(local_ip: &str) -> Option<String> {
    let (ip, _) = parse_ipv4_cidr(local_ip.trim())?;
    let oct = ip.octets();
    Some(format!("{}.{}.{}.1/32", oct[0], oct[1], oct[2]))
}

/// Derives the exit trunk's IPv6 /64 gateway (`<64-bit-prefix>::1/128`) and
/// subnet (`<64-bit-prefix>::/64`) from the entry node's trunk local IPv6.
fn trunk_gateway_ipv6_subnet(local_ipv6: &str) -> Option<String> {
    let (ip, _) = parse_ipv6_cidr(local_ipv6.trim())?;
    let seg = ip.segments();
    let net = Ipv6Addr::new(seg[0], seg[1], seg[2], seg[3], 0, 0, 0, 0);
    Some(format!("{net}/64"))
}

fn trunk_pq_forward_drop_spec<'a>(wg_iface: &'a str, port_str: &'a str) -> Vec<&'a str> {
    vec![
        "-i", wg_iface, "-o", "wgt+", "-p", "tcp", "--dport", port_str, "-j", "DROP",
    ]
}

async fn install_entry_trunk_pq_guard(
    bin: &str,
    wg_iface: &str,
    pq_port: u16,
) -> Result<(), String> {
    let mut ports = vec![51_821u16];
    if pq_port != 51_821 {
        ports.push(pq_port);
    }
    for port in ports {
        let port_str = port.to_string();
        let spec = trunk_pq_forward_drop_spec(wg_iface, &port_str);
        let mut del = Vec::with_capacity(2 + spec.len());
        del.push("-D");
        del.push("FORWARD");
        del.extend_from_slice(&spec);
        flush_iptables_rule(bin, &del).await;

        let mut ins = Vec::with_capacity(3 + spec.len());
        ins.push("-I");
        ins.push("FORWARD");
        ins.push("1");
        ins.extend_from_slice(&spec);
        run_iptables(bin, &ins).await.map_err(|err| {
            format!("failed to install {bin} FORWARD PQ guard on wgt+ port {port_str}: {err}")
        })?;
    }
    Ok(())
}

/// Installs `INPUT` isolation on `wgt+` (`RELATED,ESTABLISHED` ACCEPT then DROP)
/// and trailing `FORWARD` catch-all `-i wgt+ -j DROP`, with zero fail-open window.
async fn install_entry_trunk_isolation(bin: &str) -> Result<(), String> {
    let in_drop = trunk_input_drop_spec();
    let in_estab = trunk_input_established_spec();

    // Insert DROP at position 1 first so INPUT on wgt+ never opens during rebuild.
    let mut ins_drop = Vec::with_capacity(3 + in_drop.len());
    ins_drop.push("-I");
    ins_drop.push("INPUT");
    ins_drop.push("1");
    ins_drop.extend_from_slice(&in_drop);
    run_iptables(bin, &ins_drop)
        .await
        .map_err(|err| format!("failed to install {bin} INPUT DROP on wgt+: {err}"))?;

    let mut del_estab = Vec::with_capacity(2 + in_estab.len());
    del_estab.push("-D");
    del_estab.push("INPUT");
    del_estab.extend_from_slice(&in_estab);
    flush_iptables_rule(bin, &del_estab).await;

    dedup_input_drop_keep_top(bin, "wgt+").await;

    let mut ins_estab = Vec::with_capacity(3 + in_estab.len());
    ins_estab.push("-I");
    ins_estab.push("INPUT");
    ins_estab.push("1");
    ins_estab.extend_from_slice(&in_estab);
    run_iptables(bin, &ins_estab)
        .await
        .map_err(|err| format!("failed to install {bin} INPUT ESTABLISHED on wgt+: {err}"))?;

    let fwd_drop = trunk_forward_catchall_drop_spec();
    ensure_rule_bottom(bin, "FORWARD", &fwd_drop).await
}

/// Parses `ip rule show` / `ip -6 rule show` output and returns stale per-peer
/// pref-1000 policy routing rules `(source_selector, table_id)` whose
/// `(canonical_ip, table_id)` pair is no longer in `desired_rules`.
fn parse_stale_trunk_peer_rules(
    rule_output: &str,
    desired_rules: &HashSet<(std::net::IpAddr, u32)>,
) -> Vec<(String, u32)> {
    let mut stale = Vec::new();
    let mut seen: HashSet<(std::net::IpAddr, u32)> = HashSet::new();
    for line in rule_output.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("1000:") {
            continue;
        }
        let mut from_token: Option<&str> = None;
        let mut lookup_table: Option<u32> = None;
        let mut tokens = trimmed.split_whitespace();
        while let Some(tok) = tokens.next() {
            if tok == "from" {
                from_token = tokens.next();
            } else if tok == "lookup"
                && let Some(tbl_str) = tokens.next()
                && let Ok(tbl) = tbl_str.parse::<u32>()
            {
                lookup_table = Some(tbl);
            }
        }
        let (Some(src), Some(tbl)) = (from_token, lookup_table) else {
            continue;
        };
        if !(1000..21_000).contains(&tbl) {
            continue;
        }
        let ip_part = src.split('/').next().unwrap_or(src);
        let Ok(ip) = ip_part.parse::<std::net::IpAddr>() else {
            continue;
        };
        if !desired_rules.contains(&(ip, tbl)) && seen.insert((ip, tbl)) {
            stale.push((src.to_string(), tbl));
        }
    }
    stale
}

/// Parses `ip rule show` / `ip -6 rule show` output and returns stale trunk
/// policy routing table IDs (pref 1000, table in `1000..21000`) that are not
/// present in `active_routing_tables`.
fn parse_stale_trunk_rule_tables(
    rule_output: &str,
    active_routing_tables: &HashSet<u32>,
) -> Vec<u32> {
    let mut stale = Vec::new();
    let mut seen = HashSet::new();
    for line in rule_output.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("1000:") {
            continue;
        }
        let mut tokens = trimmed.split_whitespace();
        while let Some(tok) = tokens.next() {
            if tok == "lookup"
                && let Some(tbl_str) = tokens.next()
                && let Ok(tbl) = tbl_str.parse::<u32>()
                && (1000..21_000).contains(&tbl)
                && !active_routing_tables.contains(&tbl)
                && seen.insert(tbl)
            {
                stale.push(tbl);
            }
        }
    }
    stale
}

fn trunk_prune_forward_delete_rules<'a>(
    wg_iface: &'a str,
    trunk_iface: &'a str,
) -> (Vec<&'a str>, Vec<&'a str>) {
    (
        vec![
            "-D",
            "FORWARD",
            "-i",
            wg_iface,
            "-o",
            trunk_iface,
            "-j",
            "ACCEPT",
        ],
        vec![
            "-D",
            "FORWARD",
            "-i",
            trunk_iface,
            "-o",
            wg_iface,
            "-m",
            "conntrack",
            "--ctstate",
            "RELATED,ESTABLISHED",
            "-j",
            "ACCEPT",
        ],
    )
}

pub fn trunk_iface_name(exit_server_id: u64) -> String {
    format!("wgt{exit_server_id}")
}

pub fn trunk_routing_table(exit_server_id: u64) -> u32 {
    1000 + (exit_server_id % 20_000) as u32
}

fn is_forbidden_trunk_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            a == 0
                || a == 10
                || (a == 100 && (64..=127).contains(&b))
                || a == 127
                || (a == 169 && b == 254)
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 0 && c == 0)
                || (a == 192 && b == 168)
                || (a == 198 && (b == 18 || b == 19))
                || a >= 224
        }
        std::net::IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() {
                return true;
            }
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_trunk_ip(std::net::IpAddr::V4(mapped));
            }
            let [a, b, c, d, e, f, _g, _h] = v6.segments();
            // ::ffff:0:0:0/96 (RFC 2765 SIIT IPv4-translated)
            if a == 0 && b == 0 && c == 0 && d == 0 && e == 0xffff && f == 0 {
                return true;
            }
            // ULA fc00::/7, link-local fe80::/10, site-local fec0::/10
            if (a & 0xfe00) == 0xfc00 || (a & 0xffc0) == 0xfe80 || (a & 0xffc0) == 0xfec0 {
                return true;
            }
            // 6to4 2002::/16, Teredo 2001::/32, documentation 2001:db8::/32
            if a == 0x2002 || (a == 0x2001 && (b == 0x0000 || b == 0x0db8)) {
                return true;
            }
            // Discard-only 100::/64 and NAT64 64:ff9b::/96, 64:ff9b:1::/48
            (a == 0x0100 && b == 0 && c == 0 && d == 0)
                || (a == 0x0064 && b == 0xff9b && (c == 0 || c == 1))
        }
    }
}

pub fn valid_trunk_endpoint(endpoint: &str) -> bool {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') || trimmed.contains(char::is_whitespace) {
        return false;
    }
    let Some((raw_host, port_str)) = trimmed.rsplit_once(':') else {
        return false;
    };
    if !port_str.parse::<u16>().is_ok_and(|p| p > 0) {
        return false;
    }
    let host = raw_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw_host)
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty()
        || host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".home.arpa")
        || host.ends_with(".lan")
        || host.ends_with(".localdomain")
    {
        return false;
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return !is_forbidden_trunk_ip(ip);
    }
    // Hostname characters only (no flags/control chars).
    host.len() <= 253
        && host.contains('.')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

pub fn valid_trunk_local_ipv4(cidr: &str) -> bool {
    let Some((ip_s, pfx_s)) = cidr.trim().split_once('/') else {
        return false;
    };
    let Ok(ip) = ip_s.parse::<Ipv4Addr>() else {
        return false;
    };
    let Ok(pfx) = pfx_s.parse::<u8>() else {
        return false;
    };
    if !(30..=32).contains(&pfx) {
        return false;
    }
    let o = ip.octets();
    // Allow strictly private / CGNAT point-to-point trunk ranges, excluding
    // 100.64.0.0/16 (Elektrine wg-mesh control plane) and 127.0.0.0/8.
    let is_rfc1918 =
        o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168);
    let is_non_mesh_cgnat = o[0] == 100 && (64..=127).contains(&o[1]) && o[1] != 64;
    is_rfc1918 || is_non_mesh_cgnat
}

pub fn valid_trunk_local_ipv6(cidr: &str) -> bool {
    let Some((ip_s, pfx_s)) = cidr.trim().split_once('/') else {
        return false;
    };
    let Ok(ip) = ip_s.parse::<Ipv6Addr>() else {
        return false;
    };
    let Ok(pfx) = pfx_s.parse::<u8>() else {
        return false;
    };
    let seg0 = ip.segments()[0];
    // Restrict IPv6 trunk addresses to ULA fc00::/7 point-to-point (/126../128).
    (126..=128).contains(&pfx) && (seg0 & 0xfe00) == 0xfc00
}

async fn resolve_safe_trunk_endpoint(endpoint: &str) -> Option<String> {
    if !valid_trunk_endpoint(endpoint) {
        return None;
    }
    let trimmed = endpoint.trim();
    let (raw_host, port_str) = trimmed.rsplit_once(':')?;
    let port: u16 = port_str.parse().ok()?;
    let host = raw_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw_host);
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        if is_forbidden_trunk_ip(ip) {
            return None;
        }
        return Some(std::net::SocketAddr::new(ip, port).to_string());
    }
    let addrs: Vec<std::net::SocketAddr> =
        tokio::net::lookup_host((host, port)).await.ok()?.collect();
    if addrs.is_empty() || addrs.iter().any(|a| is_forbidden_trunk_ip(a.ip())) {
        return None;
    }
    Some(addrs[0].to_string())
}

/// Reconciles WireGuard exit trunks (`wgt<exit_id>`) and per-client policy
/// routing (`ip rule from <client_ip>/32 lookup <table_id>`) on an Elektrine
/// Grid `maid_entry` co-op node.
pub async fn sync_entry_trunks(
    cfg: &Config,
    keys: &NodeKeys,
    client_range: &str,
    client_v6_net: Option<&str>,
    trunks: &[ExitTrunk],
    peers: &[DesiredPeer],
) {
    let mut active_tables: HashSet<u64> = HashSet::new();
    let priv_secret = keys.wg_private_line();

    for trunk in trunks {
        let iface = trunk_iface_name(trunk.exit_server_id);
        if validate_interface_name(&iface).is_err()
            || !valid_wg_key(&trunk.public_key)
            || !valid_trunk_local_ipv4(&trunk.local_ip)
            || !valid_trunk_endpoint(&trunk.endpoint)
        {
            eprintln!(
                "WARN: skipping invalid exit trunk for exit_server_id={}",
                trunk.exit_server_id
            );
            continue;
        }
        let Some(resolved_endpoint) = resolve_safe_trunk_endpoint(&trunk.endpoint).await else {
            eprintln!(
                "WARN: skipping exit trunk for exit_server_id={} (DNS/IP SSRF rejected)",
                trunk.exit_server_id
            );
            continue;
        };

        let _ = run_cmd("ip", &["link", "add", "dev", &iface, "type", "wireguard"]).await;
        let Ok(priv_fd) = SecretFd::new("maid-wg-trunk-priv", &priv_secret) else {
            eprintln!("WARN: failed to allocate secret fd for trunk {iface}");
            continue;
        };
        let wg_res = run_cmd_with_secret_stdin(
            "wg",
            &[
                "set",
                &iface,
                "private-key",
                &priv_fd.child_stdin_path(),
                "peer",
                &trunk.public_key,
                "endpoint",
                &resolved_endpoint,
                "allowed-ips",
                "0.0.0.0/0,::/0",
                "persistent-keepalive",
                "25",
            ],
            &priv_fd,
        )
        .await;
        drop(priv_fd);
        if let Err(err) = wg_res {
            eprintln!("WARN: failed to configure trunk {iface}: {err}");
            continue;
        }

        // Prune any stale peer public keys left on this trunk interface after
        // an exit node rotated its ephemeral WireGuard key.
        if let Ok(out) = Command::new("wg")
            .args(["show", &iface, "peers"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .await
            && out.status.success()
        {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let pk = line.trim();
                if !pk.is_empty() && pk != trunk.public_key && valid_wg_key(pk) {
                    let _ = run_cmd("wg", &["set", &iface, "peer", pk, "remove"]).await;
                }
            }
        }

        let _ = run_cmd(
            "ip",
            &[
                "address",
                "replace",
                &trunk.local_ip,
                "dev",
                &iface,
                "noprefixroute",
            ],
        )
        .await;
        let has_valid_v6 = match trunk.local_ipv6.as_deref() {
            Some(v6) if valid_trunk_local_ipv6(v6) => {
                let _ = run_cmd(
                    "ip",
                    &[
                        "-6",
                        "address",
                        "replace",
                        v6,
                        "dev",
                        &iface,
                        "noprefixroute",
                    ],
                )
                .await;
                true
            }
            _ => false,
        };
        if let Err(err) = run_cmd("ip", &["link", "set", "up", "dev", &iface]).await {
            eprintln!("WARN: failed to bring up trunk {iface}: {err}");
            continue;
        }

        let table = trunk_routing_table(trunk.exit_server_id).to_string();
        let _ = run_cmd(
            "ip",
            &[
                "route", "replace", "default", "dev", &iface, "table", &table,
            ],
        )
        .await;
        if has_valid_v6 {
            let _ = run_cmd(
                "ip",
                &[
                    "-6", "route", "replace", "default", "dev", &iface, "table", &table,
                ],
            )
            .await;
        }

        // Block routed clients on wg0 from reaching the exit trunk's gateway or
        // internal subnet over this trunk interface (defense in depth for
        // EphemeralPQ and exit host services).
        if let Some(gw4) = trunk_gateway_ipv4_cidr(&trunk.local_ip) {
            let spec = [
                "-i",
                &cfg.wg_interface,
                "-o",
                &iface,
                "-d",
                &gw4,
                "-j",
                "DROP",
            ];
            let mut del = Vec::with_capacity(2 + spec.len());
            del.push("-D");
            del.push("FORWARD");
            del.extend_from_slice(&spec);
            flush_iptables_rule("iptables", &del).await;
            let mut ins = Vec::with_capacity(3 + spec.len());
            ins.push("-I");
            ins.push("FORWARD");
            ins.push("1");
            ins.extend_from_slice(&spec);
            let _ = run_iptables("iptables", &ins).await;
        }

        let nat_check = masquerade_args("-C", client_range, &iface);
        if run_iptables("iptables", &nat_check).await.is_err() {
            let nat_add = masquerade_args("-A", client_range, &iface);
            let _ = run_iptables("iptables", &nat_add).await;
        }
        // Append trunk FORWARD rules *after* BLOCKED_IPV4_CIDRS / BLOCKED_IPV6_CIDRS
        // drops so trunked client traffic can never bypass RFC1918/metadata blocks.
        let _ = ensure_rule_append(
            "iptables",
            "FORWARD",
            &["-i", &cfg.wg_interface, "-o", &iface, "-j", "ACCEPT"],
        )
        .await;
        let _ = ensure_rule_append(
            "iptables",
            "FORWARD",
            &[
                "-i",
                &iface,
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

        if let Some(v6_net) = client_v6_net
            && has_valid_v6
            && cmd_exists("ip6tables")
        {
            if let Some(trunk_v6) = trunk.local_ipv6.as_deref()
                && let Some(gw6_subnet) = trunk_gateway_ipv6_subnet(trunk_v6)
            {
                let spec = [
                    "-i",
                    &cfg.wg_interface,
                    "-o",
                    &iface,
                    "-d",
                    &gw6_subnet,
                    "-j",
                    "DROP",
                ];
                let mut del = Vec::with_capacity(2 + spec.len());
                del.push("-D");
                del.push("FORWARD");
                del.extend_from_slice(&spec);
                flush_iptables_rule("ip6tables", &del).await;
                let mut ins = Vec::with_capacity(3 + spec.len());
                ins.push("-I");
                ins.push("FORWARD");
                ins.push("1");
                ins.extend_from_slice(&spec);
                let _ = run_iptables("ip6tables", &ins).await;
            }
            let nat6_check = masquerade_args("-C", v6_net, &iface);
            if run_iptables("ip6tables", &nat6_check).await.is_err() {
                let nat6_add = masquerade_args("-A", v6_net, &iface);
                let _ = run_iptables("ip6tables", &nat6_add).await;
            }
            let _ = ensure_rule_append(
                "ip6tables",
                "FORWARD",
                &["-i", &cfg.wg_interface, "-o", &iface, "-j", "ACCEPT"],
            )
            .await;
            let _ = ensure_rule_append(
                "ip6tables",
                "FORWARD",
                &[
                    "-i",
                    &iface,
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

        active_tables.insert(trunk.exit_server_id);
    }

    // Prune stale `wgt*` trunk interfaces, their policy routing rules/tables,
    // and their iptables/ip6tables rules when no longer present in `active_tables`.
    let active_routing_tables: HashSet<u32> = active_tables
        .iter()
        .map(|&id| trunk_routing_table(id))
        .collect();
    let has_ip6tables = cmd_exists("ip6tables");

    if let Ok(out) = Command::new("ip")
        .args(["-o", "link", "show"])
        .output()
        .await
        && out.status.success()
    {
        let link_out = String::from_utf8_lossy(&out.stdout);
        for line in link_out.lines() {
            let Some(raw_name) = line.split(':').nth(1) else {
                continue;
            };
            let name = raw_name.trim().split('@').next().unwrap_or("");
            if let Some(id_str) = name.strip_prefix("wgt")
                && let Ok(exit_id) = id_str.parse::<u64>()
                && !active_tables.contains(&exit_id)
            {
                let table = trunk_routing_table(exit_id).to_string();
                let _ = run_cmd("ip", &["link", "del", "dev", name]).await;
                while run_cmd("ip", &["rule", "del", "lookup", &table])
                    .await
                    .is_ok()
                {}
                while run_cmd("ip", &["-6", "rule", "del", "lookup", &table])
                    .await
                    .is_ok()
                {}
                let _ = run_cmd("ip", &["route", "flush", "table", &table]).await;
                let _ = run_cmd("ip", &["-6", "route", "flush", "table", &table]).await;

                let (fwd_out_del, fwd_in_del) =
                    trunk_prune_forward_delete_rules(&cfg.wg_interface, name);
                let nat_del = masquerade_args("-D", client_range, name);
                flush_iptables_rule("iptables", &nat_del).await;
                flush_iptables_rule("iptables", &fwd_out_del).await;
                flush_iptables_rule("iptables", &fwd_in_del).await;

                if has_ip6tables {
                    if let Some(v6_net) = client_v6_net {
                        let nat6_del = masquerade_args("-D", v6_net, name);
                        flush_iptables_rule("ip6tables", &nat6_del).await;
                    }
                    flush_iptables_rule("ip6tables", &fwd_out_del).await;
                    flush_iptables_rule("ip6tables", &fwd_in_del).await;
                }
            }
        }
    }

    // Build desired per-peer policy routing rules for active exit trunks so
    // stale rules for disconnected peers or peers switched to direct mode are
    // pruned even when their former exit trunk remains active for other peers.
    let mut desired_v4_rules: HashSet<(std::net::IpAddr, u32)> = HashSet::new();
    let mut desired_v6_rules: HashSet<(std::net::IpAddr, u32)> = HashSet::new();
    let mut to_install_v4: Vec<(String, String)> = Vec::new();
    let mut to_install_v6: Vec<(String, String)> = Vec::new();
    for peer in peers {
        let Some(exit_id) = peer.exit_server_id else {
            continue;
        };
        if !active_tables.contains(&exit_id) {
            continue;
        }
        let table_id = trunk_routing_table(exit_id);
        let table = table_id.to_string();
        if let Some(ref allowed) = peer.peer_allowed_ips {
            // Strictly enforce that every routed peer IP lies inside the configured
            // WireGuard client subnet(s) so the control plane can never inject a
            // policy route (`ip rule from <host_ip>/32`) hijacking host traffic.
            if !valid_peer_allowed_ips_for_ranges(allowed, client_range, client_v6_net) {
                eprintln!(
                    "WARN: refusing trunk policy route for out-of-range peer_allowed_ips={allowed}"
                );
                continue;
            }
            for item in allowed.split(',') {
                let trimmed = item.trim();
                if let Some((ip4, 32)) = parse_ipv4_cidr(trimmed) {
                    desired_v4_rules.insert((std::net::IpAddr::V4(ip4), table_id));
                    to_install_v4.push((trimmed.to_string(), table.clone()));
                } else if let Some((ip6, 128)) = parse_ipv6_cidr(trimmed) {
                    desired_v6_rules.insert((std::net::IpAddr::V6(ip6), table_id));
                    to_install_v6.push((trimmed.to_string(), table.clone()));
                }
            }
        }
    }

    // Sweep leftover pref-1000 policy routing rules: both inactive trunk tables
    // and individual peer rules whose (ip, table) pair is no longer active.
    for (family_flag, desired_rules) in [(None, &desired_v4_rules), (Some("-6"), &desired_v6_rules)]
    {
        let mut cmd = Command::new("ip");
        if let Some(flag) = family_flag {
            cmd.arg(flag);
        }
        if let Ok(out) = cmd.args(["rule", "show"]).output().await
            && out.status.success()
        {
            let rule_text = String::from_utf8_lossy(&out.stdout);
            let stale_tables = parse_stale_trunk_rule_tables(&rule_text, &active_routing_tables);
            for tbl in stale_tables {
                let tbl_s = tbl.to_string();
                if let Some(flag) = family_flag {
                    while run_cmd("ip", &[flag, "rule", "del", "lookup", &tbl_s])
                        .await
                        .is_ok()
                    {}
                    let _ = run_cmd("ip", &[flag, "route", "flush", "table", &tbl_s]).await;
                } else {
                    while run_cmd("ip", &["rule", "del", "lookup", &tbl_s])
                        .await
                        .is_ok()
                    {}
                    let _ = run_cmd("ip", &["route", "flush", "table", &tbl_s]).await;
                }
            }
            let stale_peer_rules = parse_stale_trunk_peer_rules(&rule_text, desired_rules);
            for (src, tbl) in stale_peer_rules {
                let tbl_s = tbl.to_string();
                if let Some(flag) = family_flag {
                    while run_cmd(
                        "ip",
                        &[
                            flag, "rule", "del", "from", &src, "lookup", &tbl_s, "pref", "1000",
                        ],
                    )
                    .await
                    .is_ok()
                    {}
                } else {
                    while run_cmd(
                        "ip",
                        &[
                            "rule", "del", "from", &src, "lookup", &tbl_s, "pref", "1000",
                        ],
                    )
                    .await
                    .is_ok()
                    {}
                }
            }
        }
    }

    // Re-anchor INPUT wgt+ isolation, wg0->wgt+ EphemeralPQ port DROP, and
    // trailing FORWARD catch-all DROP rules AFTER all active per-trunk ACCEPT rules.
    let _ = install_wg_forward_isolation("iptables", &cfg.wg_interface).await;
    let _ = install_entry_trunk_isolation("iptables").await;
    let _ = install_entry_trunk_pq_guard("iptables", &cfg.wg_interface, cfg.pq_psk_port).await;
    if has_ip6tables {
        let _ = install_wg_forward_isolation("ip6tables", &cfg.wg_interface).await;
        let _ = install_entry_trunk_isolation("ip6tables").await;
        let _ = install_entry_trunk_pq_guard("ip6tables", &cfg.wg_interface, cfg.pq_psk_port).await;
    }

    for (item, table) in to_install_v4 {
        let _ = run_cmd("ip", &["rule", "del", "from", &item]).await;
        let _ = run_cmd(
            "ip",
            &[
                "rule", "add", "from", &item, "lookup", &table, "pref", "1000",
            ],
        )
        .await;
    }
    for (item, table) in to_install_v6 {
        let _ = run_cmd("ip", &["-6", "rule", "del", "from", &item]).await;
        let _ = run_cmd(
            "ip",
            &[
                "-6", "rule", "add", "from", &item, "lookup", &table, "pref", "1000",
            ],
        )
        .await;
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
        assert!(!valid_ipv4_cidr("10.8.0.0/+24"));
        assert!(!valid_ipv4_cidr("999.0.0.0/24"));
        assert!(!valid_ipv4_cidr("10.8.0.0/7"));

        assert!(valid_ipv6_cidr("fd42:4d41:6964::1/64"));
        assert!(!valid_ipv6_cidr("fd42:4d41:6964::1/+64"));
        assert!(!valid_ipv6_cidr("-fd42::1/64"));
        assert!(!valid_ipv6_cidr("fd42::1/8"));

        assert!(valid_peer_allowed_ips("10.8.0.2/32,fd42::2/128"));
        // Non-/32 and non-/128 peer allowed_ips must be rejected (MED-27).
        assert!(!valid_peer_allowed_ips("10.8.0.0/24"));
        assert!(!valid_peer_allowed_ips("0.0.0.0/0"));
        assert!(!valid_peer_allowed_ips("fd42::/64"));
        assert!(!valid_peer_allowed_ips("10.8.0.2/+32"));
        assert!(!valid_peer_allowed_ips("-j DROP"));
        assert!(!valid_peer_allowed_ips(""));
    }

    #[test]
    fn peer_allowed_ips_for_ranges_enforces_subnet_and_forbids_reserved_hosts() {
        let v4 = "10.8.3.0/24";
        let v6 = Some("fd42:4d41:6964:803::/64");

        assert!(valid_peer_allowed_ips_for_ranges(
            "10.8.3.2/32,fd42:4d41:6964:803::2/128",
            v4,
            v6
        ));
        assert!(valid_peer_allowed_ips_for_ranges("10.8.3.254/32", v4, v6));

        // Network (.0), gateway (.1), and broadcast (.255) forbidden.
        assert!(!valid_peer_allowed_ips_for_ranges("10.8.3.0/32", v4, v6));
        assert!(!valid_peer_allowed_ips_for_ranges("10.8.3.1/32", v4, v6));
        assert!(!valid_peer_allowed_ips_for_ranges("10.8.3.255/32", v4, v6));
        // Out of tunnel subnet forbidden.
        assert!(!valid_peer_allowed_ips_for_ranges("10.8.4.2/32", v4, v6));
        // IPv6 network (::), gateway (::1), out-of-range, or when IPv6 is disabled forbidden.
        assert!(!valid_peer_allowed_ips_for_ranges(
            "fd42:4d41:6964:803::/128",
            v4,
            v6
        ));
        assert!(!valid_peer_allowed_ips_for_ranges(
            "fd42:4d41:6964:803::1/128",
            v4,
            v6
        ));
        assert!(!valid_peer_allowed_ips_for_ranges(
            "fd42:4d41:6964:999::2/128",
            v4,
            v6
        ));
        assert!(!valid_peer_allowed_ips_for_ranges(
            "fd42:4d41:6964:803::2/128",
            v4,
            None
        ));
    }

    #[test]
    fn derives_ipv4_and_ipv6_gateway_addresses() {
        assert_eq!(range_to_node_addr("10.8.3.0/24").unwrap(), "10.8.3.1/24");
        assert_eq!(
            range_to_ipv6_node_addr("10.8.3.0/24", None, "fd42:4d41:6964::/48").as_deref(),
            Some("fd42:4d41:6964:803::1/64")
        );
        assert_eq!(
            range_to_ipv6_node_and_net("10.8.3.0/24", None, "fd42:4d41:6964::/48"),
            Some((
                "fd42:4d41:6964:803::1/64".to_string(),
                "fd42:4d41:6964:803::/64".to_string()
            ))
        );
        // Non-canonical IPv6 host CIDR (without "::/") still derives exact gateway & network via bitmask.
        assert_eq!(
            range_to_ipv6_node_and_net(
                "10.8.3.0/24",
                Some("fd42:4d41:6964:cafe:0:0:0:5/64"),
                "fd42::/48"
            ),
            Some((
                "fd42:4d41:6964:cafe::1/64".to_string(),
                "fd42:4d41:6964:cafe::/64".to_string()
            ))
        );
    }

    #[test]
    fn iptables_wait_flag_is_always_prepended() {
        let args = with_iptables_wait(&["-I", "INPUT", "1", "-i", "wg0", "-j", "DROP"]);
        assert_eq!(
            args,
            vec!["-w", "5", "-I", "INPUT", "1", "-i", "wg0", "-j", "DROP"]
        );
    }

    #[test]
    fn pure_rust_cmd_exists_finds_standard_binary_and_rejects_missing() {
        assert!(cmd_exists("sh"));
        assert!(!cmd_exists("definitely-not-a-real-binary-xyz-999"));
        assert!(!cmd_exists(""));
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

    #[test]
    fn wg_set_peer_args_explicitly_clears_stale_psk_with_dev_null() {
        let pk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let cleared = build_wg_set_peer_args("wg0", pk, "10.8.0.2/32", None);
        assert_eq!(
            cleared,
            vec![
                "set",
                "wg0",
                "peer",
                pk,
                "allowed-ips",
                "10.8.0.2/32",
                "persistent-keepalive",
                "25",
                "preshared-key",
                "/dev/null",
            ]
        );

        let with_psk = build_wg_set_peer_args("wg0", pk, "10.8.0.2/32", Some("/proc/self/fd/0"));
        assert_eq!(
            with_psk,
            vec![
                "set",
                "wg0",
                "peer",
                pk,
                "allowed-ips",
                "10.8.0.2/32",
                "persistent-keepalive",
                "25",
                "preshared-key",
                "/proc/self/fd/0",
            ]
        );
    }

    #[test]
    fn entry_trunk_naming_and_table_mapping_are_valid_and_deterministic() {
        assert_eq!(trunk_iface_name(42), "wgt42");
        assert!(validate_interface_name(&trunk_iface_name(42)).is_ok());
        assert_eq!(trunk_routing_table(42), 1042);
        assert!(valid_trunk_endpoint("exit.elektrine.com:51820"));
        assert!(valid_trunk_endpoint("198.51.100.10:51820"));
        assert!(!valid_trunk_endpoint("-bad:51820"));
        assert!(!valid_trunk_endpoint("exit.elektrine.com"));
        assert!(!valid_trunk_endpoint("exit.elektrine.com:0"));
    }

    #[test]
    fn sysctl_flag_enabled_reads_preconfigured_flag_without_writing() {
        let dir = std::env::temp_dir().join(format!("maid-sysctl-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let enabled = dir.join("ip_forward_1");
        let disabled = dir.join("ip_forward_0");
        std::fs::write(&enabled, "1\n").unwrap();
        std::fs::write(&disabled, "0\n").unwrap();

        assert!(sysctl_flag_enabled(enabled.to_str().unwrap()));
        assert!(!sysctl_flag_enabled(disabled.to_str().unwrap()));
        assert!(!sysctl_flag_enabled(dir.join("missing").to_str().unwrap()));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn h12_firewall_isolation_specs_and_stale_trunk_rule_parsing() {
        assert_eq!(
            wg_forward_self_drop_spec("wg0"),
            ["-i", "wg0", "-o", "wg0", "-j", "DROP"]
        );
        assert_eq!(
            wg_forward_catchall_drop_spec("wg0"),
            ["-i", "wg0", "-j", "DROP"]
        );
        assert_eq!(
            trunk_input_established_spec(),
            [
                "-i",
                "wgt+",
                "-m",
                "conntrack",
                "--ctstate",
                "RELATED,ESTABLISHED",
                "-j",
                "ACCEPT"
            ]
        );
        assert_eq!(trunk_input_drop_spec(), ["-i", "wgt+", "-j", "DROP"]);
        assert_eq!(
            trunk_forward_catchall_drop_spec(),
            ["-i", "wgt+", "-j", "DROP"]
        );

        let (fwd_out_del, fwd_in_del) = trunk_prune_forward_delete_rules("wg0", "wgt42");
        assert_eq!(
            fwd_out_del,
            vec!["-D", "FORWARD", "-i", "wg0", "-o", "wgt42", "-j", "ACCEPT"]
        );
        assert_eq!(
            fwd_in_del,
            vec![
                "-D",
                "FORWARD",
                "-i",
                "wgt42",
                "-o",
                "wg0",
                "-m",
                "conntrack",
                "--ctstate",
                "RELATED,ESTABLISHED",
                "-j",
                "ACCEPT"
            ]
        );

        let rule_dump = "\
0:\tfrom all lookup local
1000:\tfrom 10.8.0.2 lookup 1042
1000:\tfrom 10.8.0.3 lookup 1099
1000:\tfrom 10.8.0.4 lookup 1099
2000:\tfrom 10.8.0.5 lookup 1088
32766:\tfrom all lookup main
";
        let mut active = HashSet::new();
        active.insert(1042u32);
        let stale = parse_stale_trunk_rule_tables(rule_dump, &active);
        assert_eq!(stale, vec![1099]);
    }

    #[test]
    fn duplicate_input_drop_dedup_keeps_top_rule_and_deletes_bottom_up() {
        let rules = "\
-P INPUT ACCEPT
-A INPUT -i wg0 -j DROP
-A INPUT -i eth0 -p tcp --dport 22 -j ACCEPT
-A INPUT -i wg0 -j DROP
-A INPUT -i wg0 -j DROP
";
        // Rule 1 is the fresh top DROP guard; rules 3 and 4 are stale duplicates.
        assert_eq!(
            parse_duplicate_input_drop_line_numbers(rules, "wg0"),
            vec![4, 3]
        );
        assert_eq!(
            parse_duplicate_input_drop_line_numbers(rules, "wgt+"),
            Vec::<usize>::new()
        );
    }

    #[test]
    fn trunk_pq_guard_and_gateway_derivation_and_stale_peer_rules() {
        assert_eq!(
            trunk_pq_forward_drop_spec("wg0", "51821"),
            vec![
                "-i", "wg0", "-o", "wgt+", "-p", "tcp", "--dport", "51821", "-j", "DROP"
            ]
        );
        assert_eq!(
            trunk_gateway_ipv4_cidr("10.8.77.240/32").as_deref(),
            Some("10.8.77.1/32")
        );
        assert_eq!(
            trunk_gateway_ipv6_subnet("2001:db8:cafe:1::f0/128").as_deref(),
            Some("2001:db8:cafe:1::/64")
        );

        let v4_dump = "\
0:\tfrom all lookup local
1000:\tfrom 10.8.0.2 lookup 1042
1000:\tfrom 10.8.0.3 lookup 1042
1000:\tfrom 10.8.0.4/32 lookup 1042
2000:\tfrom 10.8.0.9 lookup 1042
32766:\tfrom all lookup main
";
        let mut desired_v4: HashSet<(std::net::IpAddr, u32)> = HashSet::new();
        desired_v4.insert((std::net::IpAddr::V4(Ipv4Addr::new(10, 8, 0, 2)), 1042));
        let stale_v4 = parse_stale_trunk_peer_rules(v4_dump, &desired_v4);
        assert_eq!(
            stale_v4,
            vec![
                ("10.8.0.3".to_string(), 1042),
                ("10.8.0.4/32".to_string(), 1042),
            ]
        );

        let v6_dump = "\
1000:\tfrom fd42::2 lookup 1042
1000:\tfrom fd42::3/128 lookup 1042
";
        let mut desired_v6: HashSet<(std::net::IpAddr, u32)> = HashSet::new();
        desired_v6.insert((
            std::net::IpAddr::V6("fd42::2".parse::<Ipv6Addr>().unwrap()),
            1042,
        ));
        let stale_v6 = parse_stale_trunk_peer_rules(v6_dump, &desired_v6);
        assert_eq!(stale_v6, vec![("fd42::3/128".to_string(), 1042)]);
    }

    #[test]
    fn parse_wg_dump_full_and_select_idle_peers_to_scrub() {
        let psk = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA=";
        let dump = format!(
            "ifacepriv\tifacepub\t51820\toff\n\
             AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\t{psk}\t203.0.113.10:51820\t10.8.0.2/32\t1700000000\t100\t200\t25\n\
             BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\t(none)\t203.0.113.11:51820\t10.8.0.3/32\t1700000300\t50\t60\t25\n\
             DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDA=\t(none)\t(none)\t10.8.0.4/32\t1700000000\t10\t20\t25\n\
             EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEA=\t(none)\t[2001:db8::9]:51820\t10.8.0.5/32\t0\t0\t0\toff\n"
        );
        let parsed = parse_wg_dump_full(&dump);
        assert_eq!(parsed.len(), 4);
        assert_eq!(parsed[0].endpoint.as_deref(), Some("203.0.113.10:51820"));
        assert_eq!(
            parsed[0].preshared_key.as_deref().map(String::as_str),
            Some(psk)
        );
        let dbg = format!("{:?}", parsed[0]);
        assert!(!dbg.contains(psk));
        assert!(dbg.contains("[REDACTED]"));

        // At now = 1_700_000_350 with threshold 180:
        // - peer A (age 350s, has endpoint): SCRUB
        // - peer B (age 50s, active): KEEP
        // - peer D (age 350s, endpoint already None): SKIP
        // - peer E (hs 0, has endpoint): SCRUB
        let to_scrub = select_idle_peers_to_scrub(&parsed, 1_700_000_350, 180);
        let keys: Vec<&str> = to_scrub.iter().map(|p| p.public_key.as_str()).collect();
        assert_eq!(
            keys,
            vec![
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEA=",
            ]
        );

        let args = build_wg_reapply_scrubbed_peer_args("wg0", to_scrub[0], Some("/proc/self/fd/0"));
        assert!(!args.iter().any(|a| a == "endpoint"));
        assert_eq!(
            args,
            vec![
                "set",
                "wg0",
                "peer",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "allowed-ips",
                "10.8.0.2/32",
                "persistent-keepalive",
                "25",
                "preshared-key",
                "/proc/self/fd/0",
            ]
        );
    }

    #[test]
    fn pq_psk_firewall_port_stays_closed_unless_listener_enabled() {
        let mut cfg = Config {
            control_plane_url: "https://example.com".to_string(),
            fleet_registration_key: Zeroizing::new(String::new()),
            node_name: "n1".to_string(),
            node_location: "eu".to_string(),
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
            state_dir: std::path::PathBuf::from("/run/elektrine-maid"),
            wg_ipv6_supernet: "fd42:4d41:6964::/48".to_string(),
            pq_psk_port: 51821,
            pq_psk_enabled: false,
            max_users: 100,
            dns_filtering_relay: false,
            send_peer_dns_header: false,
            idle_scrub_threshold_secs: 180,
            wg_allow_tcp_ports: Vec::new(),
            node_mode: "exit".to_string(),
            env_file: std::path::PathBuf::from("/etc/elektrine-maid-agent.env"),
        };
        assert!(!should_open_pq_psk_firewall_port(&cfg));
        cfg.pq_psk_enabled = true;
        assert!(should_open_pq_psk_firewall_port(&cfg));
        cfg.pq_psk_port = 0;
        assert!(!should_open_pq_psk_firewall_port(&cfg));
    }

    #[test]
    fn l03_blocked_cidrs_and_trunk_ip_guard_cover_ipv6_transition_and_special_use_ranges() {
        for expected in [
            "192.0.0.0/24",
            "198.18.0.0/15",
            "240.0.0.0/4",
        ] {
            assert!(
                BLOCKED_IPV4_CIDRS.contains(&expected),
                "missing IPv4 CIDR {expected}"
            );
        }
        for expected in [
            "2002::/16",
            "2001::/32",
            "64:ff9b:1::/48",
            "::ffff:0:0:0/96",
            "fec0::/10",
        ] {
            assert!(
                BLOCKED_IPV6_CIDRS.contains(&expected),
                "missing IPv6 CIDR {expected}"
            );
        }
        for forbidden in [
            "[2002::1]:51820",
            "[2001::1]:51820",
            "[64:ff9b:1::1]:51820",
            "[::ffff:0:127.0.0.1]:51820",
            "[fec0::1]:51820",
            "192.0.0.1:51820",
            "198.18.0.1:51820",
            "240.0.0.1:51820",
        ] {
            assert!(
                !valid_trunk_endpoint(forbidden),
                "expected forbidden trunk endpoint: {forbidden}"
            );
        }
        assert!(valid_trunk_endpoint("[2606:4700:4700::1111]:51820"));
    }
}
