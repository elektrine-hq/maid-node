use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;

use crate::client::ControlPlaneClient;
use crate::config::NodeCredentials;

const MAX_DNS_UDP_LEN: usize = 4096;
const MIN_DNS_LEN: usize = 12;
const MAX_RATE_PEERS: usize = 4096;
const MAX_QUERIES_PER_SEC: u32 = 30;
const UDP_WORKERS: usize = 64;
const TCP_WORKERS: usize = 32;
const TCP_MAX_CONNS_PER_PEER: usize = 4;
const TCP_MAX_QUERIES_PER_CONN: usize = 64;
const TCP_READ_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct RelayPolicy {
    net_u32: u32,
    mask_u32: u32,
    epoch: Instant,
    rates: Arc<Mutex<RateLimiter>>,
}

#[derive(Debug, Default)]
struct RateLimiter {
    entries: HashMap<Ipv4Addr, (u64, u32)>,
    order: VecDeque<Ipv4Addr>,
}

impl RelayPolicy {
    pub fn from_ipv4_cidr(cidr: &str) -> Result<(Self, Ipv4Addr), String> {
        let (ip_str, prefix_str) = cidr
            .split_once('/')
            .ok_or_else(|| format!("DNS relay requires IPv4 /24 CIDR, got {cidr}"))?;
        let ip: Ipv4Addr = ip_str
            .parse()
            .map_err(|_| format!("invalid IPv4 address in {cidr}"))?;
        let prefix: u8 = prefix_str
            .parse()
            .map_err(|_| format!("invalid IPv4 prefix in {cidr}"))?;
        if prefix != 24 {
            return Err("Relay requires the node's WireGuard IPv4 /24".to_string());
        }
        let mask = u32::MAX << (32 - prefix);
        let net = u32::from(ip) & mask;
        if u32::from(ip) != net {
            return Err(format!("IPv4 /24 network has host bits set: {cidr}"));
        }
        let gateway = Ipv4Addr::from(net + 1);
        Ok((
            Self {
                net_u32: net,
                mask_u32: mask,
                epoch: Instant::now(),
                rates: Arc::new(Mutex::new(RateLimiter::default())),
            },
            gateway,
        ))
    }

    pub fn permitted(&self, peer: IpAddr) -> bool {
        let IpAddr::V4(v4) = peer else {
            return false;
        };
        self.permitted_at(v4, self.epoch.elapsed().as_secs())
    }

    pub fn permitted_at(&self, peer: Ipv4Addr, now_sec: u64) -> bool {
        if (u32::from(peer) & self.mask_u32) != self.net_u32 {
            return false;
        }
        let Ok(mut guard) = self.rates.lock() else {
            return false;
        };
        let count = match guard.entries.get(&peer).copied() {
            Some((bucket, prev)) if bucket == now_sec => prev.saturating_add(1),
            Some(_) => 1,
            None => {
                while guard.entries.len() >= MAX_RATE_PEERS {
                    if let Some(oldest) = guard.order.pop_front() {
                        guard.entries.remove(&oldest);
                    } else {
                        break;
                    }
                }
                guard.order.push_back(peer);
                1
            }
        };
        guard.entries.insert(peer, (now_sec, count));
        count <= MAX_QUERIES_PER_SEC
    }
}

pub fn extract_question(packet: &[u8]) -> &[u8] {
    if packet.len() < MIN_DNS_LEN || packet[4..6] != [0, 1] {
        return &[];
    }
    let mut index = MIN_DNS_LEN;
    while index < packet.len() {
        let size = packet[index] as usize;
        if size > 63 {
            return &[];
        }
        index += 1;
        if size == 0 {
            return if index + 4 <= packet.len() {
                &packet[MIN_DNS_LEN..index + 4]
            } else {
                &[]
            };
        }
        index += size;
    }
    &[]
}

pub fn build_servfail(packet: &[u8]) -> Vec<u8> {
    if packet.len() < MIN_DNS_LEN {
        return Vec::new();
    }
    let q = extract_question(packet);
    let qdcount = if q.is_empty() { [0u8, 0] } else { [0u8, 1] };
    let mut out = Vec::with_capacity(MIN_DNS_LEN + q.len());
    out.extend_from_slice(&packet[..2]);
    out.push(0x80 | (packet[2] & 1));
    out.push(0x82);
    out.extend_from_slice(&qdcount);
    out.extend_from_slice(&[0u8; 6]);
    out.extend_from_slice(q);
    out
}

pub fn truncate_udp_response(response: &[u8]) -> Vec<u8> {
    if response.len() <= 512 {
        return response.to_vec();
    }
    let mut out = Vec::with_capacity(12);
    out.extend_from_slice(&response[..2]);
    out.push(response[2] | 0x02);
    out.push(response[3]);
    out.extend_from_slice(&[0u8; 8]);
    out
}

pub fn valid_dns_response(query: &[u8], answer: &[u8]) -> bool {
    query.len() >= MIN_DNS_LEN
        && answer.len() >= MIN_DNS_LEN
        && answer.len() <= u16::MAX as usize
        && answer[..2] == query[..2]
}

#[derive(Default)]
struct TcpPeerTracker {
    counts: Mutex<HashMap<IpAddr, usize>>,
}

impl TcpPeerTracker {
    fn acquire(&self, peer: IpAddr) -> bool {
        let Ok(mut guard) = self.counts.lock() else {
            return false;
        };
        let cur = guard.get(&peer).copied().unwrap_or(0);
        if cur >= TCP_MAX_CONNS_PER_PEER {
            return false;
        }
        guard.insert(peer, cur + 1);
        true
    }

    fn release(&self, peer: IpAddr) {
        if let Ok(mut guard) = self.counts.lock() {
            match guard.get(&peer).copied().unwrap_or(0) {
                0 | 1 => {
                    guard.remove(&peer);
                }
                cur => {
                    guard.insert(peer, cur - 1);
                }
            }
        }
    }
}

pub struct DnsRelayHandle {
    udp_task: tokio::task::JoinHandle<()>,
    tcp_task: tokio::task::JoinHandle<()>,
}

impl DnsRelayHandle {
    pub fn abort(&self) {
        self.udp_task.abort();
        self.tcp_task.abort();
    }
}

pub fn spawn_dns_relay(
    cidr: &str,
    wg_interface: &str,
    client: ControlPlaneClient,
    creds: NodeCredentials,
) -> Result<DnsRelayHandle, String> {
    let (policy, gateway) = RelayPolicy::from_ipv4_cidr(cidr)?;
    let bind_addr = SocketAddr::V4(SocketAddrV4::new(gateway, 53));

    let udp_sock = bind_udp_device(bind_addr, wg_interface)?;
    let tcp_listener = bind_tcp_device(bind_addr, wg_interface)?;

    let udp_sem = Arc::new(Semaphore::new(UDP_WORKERS));
    let tcp_sem = Arc::new(Semaphore::new(TCP_WORKERS));
    let tcp_peers = Arc::new(TcpPeerTracker::default());
    let policy = Arc::new(policy);

    let udp_sock = Arc::new(udp_sock);
    let client_u = client.clone();
    let creds_u = creds.clone();
    let policy_u = Arc::clone(&policy);
    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; MAX_DNS_UDP_LEN + 1];
        loop {
            let Ok((len, peer_addr)) = udp_sock.recv_from(&mut buf).await else {
                continue;
            };
            if !(MIN_DNS_LEN..=MAX_DNS_UDP_LEN).contains(&len) {
                continue;
            }
            if !policy_u.permitted(peer_addr.ip()) {
                continue;
            }
            let Ok(permit) = udp_sem.clone().try_acquire_owned() else {
                continue;
            };
            let packet = buf[..len].to_vec();
            let sock = Arc::clone(&udp_sock);
            let client = client_u.clone();
            let creds = creds_u.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let answer = forward_or_servfail(&client, &creds, &packet, peer_addr.ip()).await;
                if !answer.is_empty() {
                    let wire = truncate_udp_response(&answer);
                    let _ = sock.send_to(&wire, peer_addr).await;
                }
            });
        }
    });

    let tcp_task = tokio::spawn(async move {
        loop {
            let Ok((stream, peer_addr)) = tcp_listener.accept().await else {
                continue;
            };
            if !tcp_peers.acquire(peer_addr.ip()) {
                drop(stream);
                continue;
            }
            let Ok(permit) = tcp_sem.clone().try_acquire_owned() else {
                tcp_peers.release(peer_addr.ip());
                drop(stream);
                continue;
            };
            let client = client.clone();
            let creds = creds.clone();
            let policy = Arc::clone(&policy);
            let tracker = Arc::clone(&tcp_peers);
            tokio::spawn(async move {
                let _permit = permit;
                handle_tcp_client(stream, peer_addr.ip(), &policy, &client, &creds).await;
                tracker.release(peer_addr.ip());
            });
        }
    });

    eprintln!(
        "INFO: started WireGuard-only DNS filtering relay on {}:53 (iface={})",
        gateway, wg_interface
    );

    Ok(DnsRelayHandle { udp_task, tcp_task })
}

async fn handle_tcp_client(
    mut stream: TcpStream,
    peer_ip: IpAddr,
    policy: &RelayPolicy,
    client: &ControlPlaneClient,
    creds: &NodeCredentials,
) {
    for _ in 0..TCP_MAX_QUERIES_PER_CONN {
        let mut len_buf = [0u8; 2];
        if tokio::time::timeout(TCP_READ_TIMEOUT, stream.read_exact(&mut len_buf))
            .await
            .is_err()
        {
            return;
        }
        let size = u16::from_be_bytes(len_buf) as usize;
        if !(MIN_DNS_LEN..=MAX_DNS_UDP_LEN).contains(&size) || !policy.permitted(peer_ip) {
            return;
        }
        let mut packet = vec![0u8; size];
        if tokio::time::timeout(TCP_READ_TIMEOUT, stream.read_exact(&mut packet))
            .await
            .is_err()
        {
            return;
        }
        let answer = forward_or_servfail(client, creds, &packet, peer_ip).await;
        if answer.is_empty() || answer.len() > u16::MAX as usize {
            return;
        }
        let len_prefix = (answer.len() as u16).to_be_bytes();
        if stream.write_all(&len_prefix).await.is_err() || stream.write_all(&answer).await.is_err()
        {
            return;
        }
    }
}

async fn forward_or_servfail(
    client: &ControlPlaneClient,
    creds: &NodeCredentials,
    packet: &[u8],
    peer_ip: IpAddr,
) -> Vec<u8> {
    if let Some(answer) = client.post_dns_query(creds, packet, peer_ip).await
        && valid_dns_response(packet, &answer)
    {
        return answer;
    }
    build_servfail(packet)
}

#[cfg(target_os = "linux")]
fn bind_to_device(fd: std::os::fd::RawFd, wg_interface: &str) -> Result<(), String> {
    use std::ffi::CString;
    let cname = CString::new(wg_interface)
        .map_err(|_| format!("invalid interface name: {wg_interface}"))?;
    let bytes = cname.as_bytes_with_nul();
    // SAFETY: `fd` is an open socket descriptor and `bytes` is a NUL-terminated C string.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            bytes.as_ptr().cast::<libc::c_void>(),
            bytes.len() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(format!(
            "SO_BINDTODEVICE({wg_interface}) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn bind_to_device(_fd: std::os::fd::RawFd, _wg_interface: &str) -> Result<(), String> {
    Ok(())
}

fn bind_udp_device(addr: SocketAddr, wg_interface: &str) -> Result<UdpSocket, String> {
    let std_sock = std::net::UdpSocket::bind(addr)
        .map_err(|e| format!("failed to bind DNS UDP {addr}: {e}"))?;
    std_sock
        .set_nonblocking(true)
        .map_err(|e| format!("failed to set UDP nonblocking: {e}"))?;
    #[cfg(unix)]
    bind_to_device(std::os::fd::AsRawFd::as_raw_fd(&std_sock), wg_interface)?;
    #[cfg(not(unix))]
    let _ = wg_interface;
    UdpSocket::from_std(std_sock).map_err(|e| format!("tokio UdpSocket conversion failed: {e}"))
}

fn bind_tcp_device(addr: SocketAddr, wg_interface: &str) -> Result<TcpListener, String> {
    let sock = tokio::net::TcpSocket::new_v4()
        .map_err(|e| format!("failed to create DNS TCP socket: {e}"))?;
    sock.set_reuseaddr(true)
        .map_err(|e| format!("failed to set TCP reuseaddr: {e}"))?;
    #[cfg(unix)]
    bind_to_device(std::os::fd::AsRawFd::as_raw_fd(&sock), wg_interface)?;
    #[cfg(not(unix))]
    let _ = wg_interface;
    sock.bind(addr)
        .map_err(|e| format!("failed to bind DNS TCP {addr}: {e}"))?;
    sock.listen(64)
        .map_err(|e| format!("failed to listen DNS TCP {addr}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_permits_only_tunnel_subnet_and_rate_limits() {
        let (policy, gw) = RelayPolicy::from_ipv4_cidr("10.8.0.0/24").unwrap();
        assert_eq!(gw, Ipv4Addr::new(10, 8, 0, 1));
        assert!(!policy.permitted(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));
        assert!(policy.permitted_at(Ipv4Addr::new(10, 8, 0, 2), 100));
        for _ in 0..(MAX_QUERIES_PER_SEC - 1) {
            assert!(policy.permitted_at(Ipv4Addr::new(10, 8, 0, 2), 100));
        }
        assert!(!policy.permitted_at(Ipv4Addr::new(10, 8, 0, 2), 100));
        assert!(policy.permitted_at(Ipv4Addr::new(10, 8, 0, 2), 101));
    }

    #[test]
    fn servfail_retains_id_rd_and_question() {
        let question = b"\x07example\x03com\x00\x00\x01\x00\x01";
        let mut pkt = vec![0x00, 0x2A, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        pkt.extend_from_slice(question);

        let sf = build_servfail(&pkt);
        assert_eq!(&sf[0..4], &[0x00, 0x2A, 0x81, 0x82]);
        assert_eq!(&sf[4..6], &[0x00, 0x01]);
        assert_eq!(&sf[12..], question);
        assert!(build_servfail(b"short").is_empty());
    }

    #[test]
    fn truncate_udp_sets_tc_bit_above_512_bytes() {
        let small = vec![0u8; 64];
        assert_eq!(truncate_udp_response(&small).len(), 64);

        let mut big = vec![0u8; 600];
        big[0] = 0x12;
        big[1] = 0x34;
        big[2] = 0x81;
        big[3] = 0x80;
        let wire = truncate_udp_response(&big);
        assert_eq!(wire.len(), 12);
        assert_eq!(&wire[0..4], &[0x12, 0x34, 0x83, 0x80]);
    }
}
