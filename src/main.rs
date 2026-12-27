use std::net::SocketAddr;
use std::process;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::Notify;

use maid_node::attestation::AttestationIdentity;
use maid_node::client::{ControlPlaneClient, PeersResponse, RegisterParams};
use maid_node::config::{Config, NodeCredentials};
use maid_node::dns_relay::{DnsRelayHandle, spawn_dns_relay, spawn_local_dns_relay};
use maid_node::hardening::{
    block_sev_snp_derived_key_ioctl, enforce_ram_only_host, harden_process_ram,
};
use maid_node::keys::NodeKeys;
use maid_node::wireguard::{
    apply_peers, count_active_and_load, detect_public_ip_from_route, ensure_interface,
    interface_up, range_to_ipv6_node_and_net, read_wg_dump, remove_peers,
    scrub_idle_peer_endpoints, sync_entry_trunks,
};

struct SyncState {
    last_attest_at: Option<Instant>,
    key_registered: bool,
    next_key_retry_at: Option<Instant>,
    key_retry_backoff_secs: u64,
    firewall_applied: bool,
}

fn main() {
    // Install RAM hardening and the irreversible seccomp SNP_GET_DERIVED_KEY filter
    // BEFORE Tokio spawns multi-threaded worker threads so every thread inherits it.
    let hardening = match harden_process_ram() {
        Ok(h) => h,
        Err(err) => {
            eprintln!("FATAL: {err}");
            process::exit(1);
        }
    };
    if let Err(err) = block_sev_snp_derived_key_ioctl() {
        if std::path::Path::new("/dev/sev-guest").exists() {
            eprintln!("FATAL: refusing startup on SEV-SNP host: {err}");
            process::exit(1);
        }
        eprintln!("WARN: {err}");
    }

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("FATAL: failed to build Tokio runtime: {err}");
            process::exit(1);
        }
    };

    if let Err(err) = runtime.block_on(run(hardening)) {
        eprintln!("FATAL: {err}");
        process::exit(1);
    }
}

async fn run(hardening: maid_node::hardening::RamHardeningReport) -> Result<(), String> {
    let mut cfg = Config::from_env()?;
    let client = ControlPlaneClient::new(&cfg.control_plane_url)?
        .with_send_peer_dns_header(cfg.send_peer_dns_header);

    let public_ip = match cfg.public_ip.clone() {
        Some(ip) => ip,
        None => match detect_public_ip_from_route().await {
            Some(ip) => {
                eprintln!("INFO: detected public IP {ip}");
                ip
            }
            None => client.detect_public_ip_echo().await?,
        },
    };

    if cfg.ram_only {
        enforce_ram_only_host(&cfg.state_dir, &hardening)?;
    }

    let keys = if cfg.ram_only {
        NodeKeys::ephemeral_in_memory()?
    } else {
        NodeKeys::load_or_generate_persistent(&cfg.wg_private_key_file())?
    };

    let identity = AttestationIdentity::capture(cfg.ram_only, &hardening, &keys)?;
    eprintln!(
        "INFO: initialized {} (ram_only={}, mlockall={}, rlimit_core_zero={})",
        cfg.node_name, cfg.ram_only, hardening.mlockall_active, hardening.rlimit_core_zero
    );

    let mut sync_state = SyncState {
        last_attest_at: None,
        key_registered: !cfg.ram_only,
        next_key_retry_at: None,
        key_retry_backoff_secs: 2,
        firewall_applied: !cfg.manage_interface,
    };

    let creds: NodeCredentials = match cfg.load_credentials()? {
        Some(existing) => {
            eprintln!(
                "INFO: using saved credentials (server_id={})",
                existing.server_id
            );
            if cfg.ram_only {
                let att = identity.build_signed_payload(&keys, &cfg.state_dir);
                match client
                    .register_key(&existing, keys.wg_public_b64(), &att)
                    .await
                {
                    Ok(()) => {
                        sync_state.key_registered = true;
                        sync_state.last_attest_at = Some(Instant::now());
                    }
                    Err(err) => {
                        eprintln!(
                            "WARN: {err}; will retry register-key before bringing up {}",
                            cfg.wg_interface
                        );
                        sync_state.key_registered = false;
                        sync_state.next_key_retry_at = Some(
                            Instant::now() + Duration::from_secs(sync_state.key_retry_backoff_secs),
                        );
                    }
                }
            }
            existing
        }
        None => {
            let attestation = cfg
                .ram_only
                .then(|| identity.build_signed_payload(&keys, &cfg.state_dir));
            let created = client
                .register(
                    &cfg,
                    RegisterParams {
                        public_ip: &public_ip,
                        wg_public_b64: keys.wg_public_b64(),
                        attestation,
                    },
                )
                .await?;
            cfg.save_credentials(&created)?;
            cfg.scrub_fleet_registration_key();
            if cfg.ram_only {
                sync_state.key_registered = true;
                sync_state.last_attest_at = Some(Instant::now());
            }
            created
        }
    };

    let wake_notify = Arc::new(Notify::new());
    let sse_handle = if cfg.enable_sse_push {
        Some(client.spawn_sse_watcher(
            creds.clone(),
            cfg.sse_stream_max_time_secs,
            Arc::clone(&wake_notify),
        ))
    } else {
        None
    };

    eprintln!(
        "INFO: agent online; reconciling every {}s (sse_push={}, ram_only={})",
        cfg.poll_interval_secs, cfg.enable_sse_push, cfg.ram_only
    );

    let mut dns_handle: Option<DnsRelayHandle> = None;
    let mut poll_ticker = tokio::time::interval(Duration::from_secs(cfg.poll_interval_secs));
    poll_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = poll_ticker.tick() => {
                reconcile_full(
                    &cfg,
                    &client,
                    &creds,
                    &keys,
                    &identity,
                    &mut sync_state,
                    &mut dns_handle,
                ).await;
            }
            _ = wake_notify.notified() => {
                reconcile_fast(&cfg, &client, &creds, &keys, &identity, &mut sync_state).await;
            }
            _ = shutdown_signal() => {
                eprintln!("INFO: shutting down");
                break;
            }
        }
    }

    if let Some(handle) = sse_handle {
        handle.abort();
    }
    if let Some(handle) = dns_handle {
        handle.abort();
    }
    Ok(())
}

async fn ensure_key_registered(
    cfg: &Config,
    client: &ControlPlaneClient,
    creds: &NodeCredentials,
    keys: &NodeKeys,
    identity: &AttestationIdentity,
    state: &mut SyncState,
) -> bool {
    if !cfg.ram_only || state.key_registered {
        return true;
    }
    if let Some(next_try) = state.next_key_retry_at
        && Instant::now() < next_try
    {
        return false;
    }
    let att = identity.build_signed_payload(keys, &cfg.state_dir);
    match client.register_key(creds, keys.wg_public_b64(), &att).await {
        Ok(()) => {
            eprintln!("INFO: ephemeral WireGuard boot key registered with origin");
            state.key_registered = true;
            state.next_key_retry_at = None;
            state.key_retry_backoff_secs = 2;
            state.last_attest_at = Some(Instant::now());
            true
        }
        Err(err) => {
            let delay = state.key_retry_backoff_secs;
            eprintln!("WARN: register-key retry failed ({err}); retrying in {delay}s");
            state.next_key_retry_at = Some(Instant::now() + Duration::from_secs(delay));
            state.key_retry_backoff_secs = (delay * 2).min(60);
            false
        }
    }
}

async fn reconcile_full(
    cfg: &Config,
    client: &ControlPlaneClient,
    creds: &NodeCredentials,
    keys: &NodeKeys,
    identity: &AttestationIdentity,
    state: &mut SyncState,
    dns_handle: &mut Option<DnsRelayHandle>,
) {
    if !ensure_key_registered(cfg, client, creds, keys, identity, state).await {
        return;
    }

    if interface_up(&cfg.wg_interface).await {
        let stats = read_wg_dump(&cfg.wg_interface).await;
        if !stats.is_empty() {
            match client.post_stats(creds, &stats).await {
                Ok(removals) => remove_peers(&cfg.wg_interface, &removals).await,
                Err(err) => eprintln!("WARN: stats push failed ({err})"),
            }
        }
    }

    let Some(resp) = sync_peers(cfg, client, creds, keys, state, "peer sync").await else {
        return;
    };

    if !cfg.is_entry_mode()
        && dns_handle.is_none()
        && let Some(ref srv) = resp.server
        && let Some(ref range) = srv.internal_ip_range
    {
        let relay_res = if cfg.dns_filtering_relay {
            spawn_dns_relay(range, &cfg.wg_interface, client.clone(), creds.clone())
        } else {
            let local_unbound = SocketAddr::from(([127, 0, 0, 1], 53));
            spawn_local_dns_relay(range, &cfg.wg_interface, local_unbound)
        };
        match relay_res {
            Ok(handle) => *dns_handle = Some(handle),
            Err(err) => eprintln!("WARN: failed to start DNS relay: {err}"),
        }
    }

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    if interface_up(&cfg.wg_interface).await {
        let scrubbed =
            scrub_idle_peer_endpoints(&cfg.wg_interface, now_unix, cfg.idle_scrub_threshold_secs)
                .await;
        if scrubbed > 0 {
            eprintln!(
                "INFO: scrubbed {scrubbed} idle peer endpoint(s) from {}",
                cfg.wg_interface
            );
        }
    }

    let peers = read_wg_dump(&cfg.wg_interface).await;
    let (active_users, load_score) =
        count_active_and_load(&peers, now_unix, cfg.active_window_secs, cfg.max_users);

    let need_attest = cfg.ram_only
        && state
            .last_attest_at
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(cfg.attest_interval_secs));
    let attestation = need_attest.then(|| identity.build_signed_payload(keys, &cfg.state_dir));
    let features = serde_json::json!({
        "dns_filtering_relay": cfg.advertises_dns_filtering_relay(),
        "peer_dns_header": cfg.send_peer_dns_header,
    });

    match client
        .post_heartbeat_with_features(creds, active_users, load_score, attestation, Some(features))
        .await
    {
        Ok(()) => {
            if need_attest {
                state.last_attest_at = Some(Instant::now());
            }
        }
        Err(err) => eprintln!("WARN: heartbeat failed ({err})"),
    }
}

async fn reconcile_fast(
    cfg: &Config,
    client: &ControlPlaneClient,
    creds: &NodeCredentials,
    keys: &NodeKeys,
    identity: &AttestationIdentity,
    state: &mut SyncState,
) {
    if !ensure_key_registered(cfg, client, creds, keys, identity, state).await {
        return;
    }
    let _ = sync_peers(cfg, client, creds, keys, state, "fast peer sync").await;
}

async fn sync_peers(
    cfg: &Config,
    client: &ControlPlaneClient,
    creds: &NodeCredentials,
    keys: &NodeKeys,
    state: &mut SyncState,
    label: &str,
) -> Option<PeersResponse> {
    let resp = match client.get_peers(creds).await {
        Ok(r) => r,
        Err(err) => {
            eprintln!("WARN: {label} failed ({err}); keeping current peers");
            return None;
        }
    };

    let Some(ref srv) = resp.server else {
        eprintln!("WARN: peer snapshot missing server network config; skipping apply");
        return None;
    };
    let Some(ref range) = srv.internal_ip_range else {
        eprintln!("WARN: peer snapshot missing internal_ip_range; skipping apply");
        return None;
    };

    if let Err(err) = ensure_interface(
        cfg,
        keys,
        range,
        srv.internal_ipv6_range.as_deref(),
        &mut state.firewall_applied,
    )
    .await
    {
        eprintln!("WARN: interface setup failed: {err}");
        return None;
    }

    if !interface_up(&cfg.wg_interface).await {
        eprintln!("WARN: {} not up; skipping apply", cfg.wg_interface);
        return None;
    }

    let active_v6_net = range_to_ipv6_node_and_net(
        range,
        srv.internal_ipv6_range.as_deref(),
        &cfg.wg_ipv6_supernet,
    )
    .map(|(_, net)| net);

    apply_peers(
        &cfg.wg_interface,
        range,
        active_v6_net.as_deref(),
        &resp.peers,
        &resp.remove_peers,
    )
    .await;

    // Never allow a remote control-plane response to flip a dedicated `maid_exit`
    // node into `entry` mode and divert client traffic into arbitrary `wgt*` tunnels.
    if cfg.is_entry_mode() {
        sync_entry_trunks(
            cfg,
            keys,
            range,
            active_v6_net.as_deref(),
            &resp.trunks,
            &resp.peers,
        )
        .await;
    }
    Some(resp)
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
