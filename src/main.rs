use std::process;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::Notify;

use maid_node::attestation::AttestationIdentity;
use maid_node::client::{ControlPlaneClient, PeersResponse, RegisterParams};
use maid_node::config::{Config, NodeCredentials};
use maid_node::dns_relay::{DnsRelayHandle, spawn_dns_relay};
use maid_node::hardening::{enforce_ram_only_host, harden_process_ram};
use maid_node::keys::NodeKeys;
use maid_node::wireguard::{
    apply_peers, count_active_and_load, detect_public_ip_from_route, ensure_interface,
    interface_up, read_wg_dump, remove_peers,
};

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("FATAL: {err}");
        process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let hardening = harden_process_ram()?;
    let mut cfg = Config::from_env()?;
    let client = ControlPlaneClient::new(&cfg.control_plane_url)?;

    let public_ip = match cfg.public_ip.clone() {
        Some(ip) => ip,
        None => match detect_public_ip_from_route().await {
            Some(ip) => {
                eprintln!("INFO: detected public IP {ip}");
                ip
            }
            None => client
                .detect_public_ip_echo()
                .await
                .ok_or_else(|| "could not autodetect PUBLIC_IP; set it explicitly".to_string())?,
        },
    };

    if cfg.ram_only {
        enforce_ram_only_host(&cfg.state_dir)?;
    }

    let keys = if cfg.ram_only {
        NodeKeys::ephemeral_in_memory()?
    } else {
        NodeKeys::load_or_generate_persistent(&cfg.wg_private_key_file())?
    };

    let identity = AttestationIdentity::capture(cfg.ram_only, keys.wg_public_b64());
    eprintln!(
        "INFO: initialized {} (ram_only={}, mlockall={}, rlimit_core_zero={})",
        cfg.node_name, cfg.ram_only, hardening.mlockall_active, hardening.rlimit_core_zero
    );

    let mut last_attest_at: Option<Instant> = None;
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
                    Ok(()) => last_attest_at = Some(Instant::now()),
                    Err(err) => eprintln!("WARN: {err}"),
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
                last_attest_at = Some(Instant::now());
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
                    &mut last_attest_at,
                    &mut dns_handle,
                ).await;
            }
            _ = wake_notify.notified() => {
                reconcile_fast(&cfg, &client, &creds, &keys).await;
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

async fn reconcile_full(
    cfg: &Config,
    client: &ControlPlaneClient,
    creds: &NodeCredentials,
    keys: &NodeKeys,
    identity: &AttestationIdentity,
    last_attest_at: &mut Option<Instant>,
    dns_handle: &mut Option<DnsRelayHandle>,
) {
    if interface_up(&cfg.wg_interface).await {
        let stats = read_wg_dump(&cfg.wg_interface).await;
        if !stats.is_empty() {
            match client.post_stats(creds, &stats).await {
                Ok(removals) => remove_peers(&cfg.wg_interface, &removals).await,
                Err(err) => eprintln!("WARN: stats push failed ({err})"),
            }
        }
    }

    let Some(resp) = sync_peers(cfg, client, creds, keys, "peer sync").await else {
        return;
    };

    if cfg.dns_filtering_relay
        && dns_handle.is_none()
        && let Some(ref srv) = resp.server
        && let Some(ref range) = srv.internal_ip_range
    {
        match spawn_dns_relay(range, &cfg.wg_interface, client.clone(), creds.clone()) {
            Ok(handle) => *dns_handle = Some(handle),
            Err(err) => eprintln!("WARN: failed to start DNS relay: {err}"),
        }
    }

    let peers = read_wg_dump(&cfg.wg_interface).await;
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (active_users, load_score) =
        count_active_and_load(&peers, now_unix, cfg.active_window_secs, cfg.max_users);

    let need_attest = cfg.ram_only
        && last_attest_at
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(cfg.attest_interval_secs));
    let attestation = need_attest.then(|| identity.build_signed_payload(keys, &cfg.state_dir));

    match client
        .post_heartbeat(creds, active_users, load_score, attestation)
        .await
    {
        Ok(()) => {
            if need_attest {
                *last_attest_at = Some(Instant::now());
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
) {
    let _ = sync_peers(cfg, client, creds, keys, "fast peer sync").await;
}

async fn sync_peers(
    cfg: &Config,
    client: &ControlPlaneClient,
    creds: &NodeCredentials,
    keys: &NodeKeys,
    label: &str,
) -> Option<PeersResponse> {
    let resp = match client.get_peers(creds).await {
        Ok(r) => r,
        Err(err) => {
            eprintln!("WARN: {label} failed ({err}); keeping current peers");
            return None;
        }
    };

    if let Some(ref srv) = resp.server
        && let Some(ref range) = srv.internal_ip_range
        && let Err(err) =
            ensure_interface(cfg, keys, range, srv.internal_ipv6_range.as_deref()).await
    {
        eprintln!("WARN: interface setup failed: {err}");
        return None;
    }

    if !interface_up(&cfg.wg_interface).await {
        eprintln!("WARN: {} not up; skipping apply", cfg.wg_interface);
        return None;
    }

    apply_peers(&cfg.wg_interface, &resp.peers, &resp.remove_peers).await;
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
