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
const TCP_WORKERS: usize = 128;
const TCP_MAX_CONNS_PER_PEER: usize = 4;
const TCP_MAX_QUERIES_PER_CONN: usize = 64;
const TCP_READ_TIMEOUT: Duration = Duration::from_secs(5);
const TCP_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const TCP_CONN_LIFETIME: Duration = Duration::from_secs(15);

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
        let peer_u32 = u32::from(peer);
        if (peer_u32 & self.mask_u32) != self.net_u32 {
            return false;
        }
        let host = peer_u32 & !self.mask_u32;
        let broadcast_host = !self.mask_u32;
        if host == 0 || host == 1 || host == broadcast_host {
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

pub fn valid_dns_query(packet: &[u8]) -> bool {
    if !(MIN_DNS_LEN..=MAX_DNS_UDP_LEN).contains(&packet.len()) {
        return false;
    }
    // QR bit (MSB of flags byte 2) must be 0 (query, not response).
    if (packet[2] & 0x80) != 0 {
        return false;
    }
    // QDCOUNT must be exactly 1 and the question section must parse cleanly.
    if packet[4..6] != [0, 1] {
        return false;
    }
    !extract_question(packet).is_empty()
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

fn questions_match_ignore_ascii_case(q1: &[u8], q2: &[u8]) -> bool {
    if q1.len() != q2.len() || q1.len() < 5 {
        return false;
    }
    let name_len = q1.len() - 4;
    // QTYPE and QCLASS (final 4 bytes) must match exactly.
    if q1[name_len..] != q2[name_len..] {
        return false;
    }
    let mut i = 0;
    while i < name_len {
        let label_len = q1[i] as usize;
        if q2[i] as usize != label_len || label_len > 63 {
            return false;
        }
        i += 1;
        if label_len == 0 {
            return i == name_len;
        }
        if i + label_len > name_len {
            return false;
        }
        if !q1[i..i + label_len].eq_ignore_ascii_case(&q2[i..i + label_len]) {
            return false;
        }
        i += label_len;
    }
    false
}

pub fn valid_dns_response(query: &[u8], answer: &[u8]) -> bool {
    if query.len() < MIN_DNS_LEN
        || answer.len() < MIN_DNS_LEN
        || answer.len() > u16::MAX as usize
        || answer[..2] != query[..2]
    {
        return false;
    }
    // QR bit (MSB of flags byte 2) must be 1 (actual response, not reflected query).
    if (answer[2] & 0x80) == 0 {
        return false;
    }
    let ans_qdcount = u16::from_be_bytes([answer[4], answer[5]]);
    let q_question = extract_question(query);
    match ans_qdcount {
        1 => {
            let a_question = extract_question(answer);
            if a_question.is_empty() {
                return false;
            }
            q_question.is_empty() || questions_match_ignore_ascii_case(q_question, a_question)
        }
        // Allow QDCOUNT == 0 only for error responses (e.g. FORMERR/SERVFAIL/REFUSED).
        0 => (answer[3] & 0x0F) != 0,
        _ => false,
    }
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

#[derive(Clone)]
pub enum DnsRelayUpstream {
    /// Forward DNS queries over HTTPS to the Elektrine control plane for per-user filtering.
    ControlPlane {
        client: ControlPlaneClient,
        creds: NodeCredentials,
    },
    /// Forward DNS queries directly to a local validating resolver (e.g. Unbound on 127.0.0.1:53).
    LocalUnbound(SocketAddr),
}

pub fn spawn_dns_relay(
    cidr: &str,
    wg_interface: &str,
    client: ControlPlaneClient,
    creds: NodeCredentials,
) -> Result<DnsRelayHandle, String> {
    spawn_dns_relay_with_upstream(
        cidr,
        wg_interface,
        DnsRelayUpstream::ControlPlane { client, creds },
    )
}

pub fn spawn_local_dns_relay(
    cidr: &str,
    wg_interface: &str,
    upstream: SocketAddr,
) -> Result<DnsRelayHandle, String> {
    spawn_dns_relay_with_upstream(cidr, wg_interface, DnsRelayUpstream::LocalUnbound(upstream))
}

pub fn spawn_dns_relay_with_upstream(
    cidr: &str,
    wg_interface: &str,
    upstream: DnsRelayUpstream,
) -> Result<DnsRelayHandle, String> {
    let (policy, gateway) = RelayPolicy::from_ipv4_cidr(cidr)?;
    let bind_addr = SocketAddr::V4(SocketAddrV4::new(gateway, 53));

    let udp_sock = bind_udp_device(bind_addr, wg_interface)?;
    let tcp_listener = bind_tcp_device(bind_addr, wg_interface)?;

    let udp_sem = Arc::new(Semaphore::new(UDP_WORKERS));
    let tcp_sem = Arc::new(Semaphore::new(TCP_WORKERS));
    let tcp_peers = Arc::new(TcpPeerTracker::default());
    let policy = Arc::new(policy);

    let mode_label = match &upstream {
        DnsRelayUpstream::ControlPlane { .. } => "filtering relay (control plane)".to_string(),
        DnsRelayUpstream::LocalUnbound(addr) => format!("local validating relay ({addr})"),
    };

    let udp_sock = Arc::new(udp_sock);
    let upstream_u = upstream.clone();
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
            if !valid_dns_query(&buf[..len]) {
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
            let upstream = upstream_u.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let answer = forward_or_servfail(&upstream, &packet, peer_addr.ip()).await;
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
            if !policy.permitted(peer_addr.ip()) {
                drop(stream);
                continue;
            }
            if !tcp_peers.acquire(peer_addr.ip()) {
                drop(stream);
                continue;
            }
            let Ok(permit) = tcp_sem.clone().try_acquire_owned() else {
                tcp_peers.release(peer_addr.ip());
                drop(stream);
                continue;
            };
            let upstream = upstream.clone();
            let policy = Arc::clone(&policy);
            let tracker = Arc::clone(&tcp_peers);
            tokio::spawn(async move {
                let _permit = permit;
                handle_tcp_client(stream, peer_addr.ip(), &policy, &upstream).await;
                tracker.release(peer_addr.ip());
            });
        }
    });

    eprintln!(
        "INFO: started WireGuard-only DNS {} on {}:53 (iface={})",
        mode_label, gateway, wg_interface
    );

    Ok(DnsRelayHandle { udp_task, tcp_task })
}

async fn read_tcp_dns_frame(
    stream: &mut TcpStream,
    deadline: tokio::time::Instant,
) -> Option<Vec<u8>> {
    let rem = deadline.checked_duration_since(tokio::time::Instant::now())?;
    let mut len_buf = [0u8; 2];
    if !matches!(
        tokio::time::timeout(rem.min(TCP_READ_TIMEOUT), stream.read_exact(&mut len_buf)).await,
        Ok(Ok(_))
    ) {
        return None;
    }
    let size = u16::from_be_bytes(len_buf) as usize;
    if !(MIN_DNS_LEN..=MAX_DNS_UDP_LEN).contains(&size) {
        return None;
    }
    let rem = deadline.checked_duration_since(tokio::time::Instant::now())?;
    let mut packet = vec![0u8; size];
    if !matches!(
        tokio::time::timeout(rem.min(TCP_READ_TIMEOUT), stream.read_exact(&mut packet)).await,
        Ok(Ok(_))
    ) {
        return None;
    }
    if !valid_dns_query(&packet) {
        return None;
    }
    Some(packet)
}

async fn write_tcp_dns_frame(
    stream: &mut TcpStream,
    answer: &[u8],
    deadline: tokio::time::Instant,
) -> bool {
    if answer.is_empty() || answer.len() > u16::MAX as usize {
        return false;
    }
    let len_prefix = (answer.len() as u16).to_be_bytes();
    let Some(rem) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
        return false;
    };
    if !matches!(
        tokio::time::timeout(rem.min(TCP_WRITE_TIMEOUT), stream.write_all(&len_prefix)).await,
        Ok(Ok(()))
    ) {
        return false;
    }
    let Some(rem) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
        return false;
    };
    matches!(
        tokio::time::timeout(rem.min(TCP_WRITE_TIMEOUT), stream.write_all(answer)).await,
        Ok(Ok(()))
    )
}

async fn handle_tcp_client(
    mut stream: TcpStream,
    peer_ip: IpAddr,
    policy: &RelayPolicy,
    upstream: &DnsRelayUpstream,
) {
    let deadline = tokio::time::Instant::now() + TCP_CONN_LIFETIME;
    for _ in 0..TCP_MAX_QUERIES_PER_CONN {
        let Some(packet) = read_tcp_dns_frame(&mut stream, deadline).await else {
            return;
        };
        if !policy.permitted(peer_ip) {
            return;
        }
        let answer = forward_or_servfail(upstream, &packet, peer_ip).await;
        if !write_tcp_dns_frame(&mut stream, &answer, deadline).await {
            return;
        }
    }
}

async fn forward_via_local_unbound(upstream: SocketAddr, packet: &[u8]) -> Option<Vec<u8>> {
    const LOCAL_DNS_TIMEOUT: Duration = Duration::from_secs(3);
    let bind_ip: SocketAddr = if upstream.is_ipv6() {
        SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([127, 0, 0, 1], 0))
    };

    if let Ok(sock) = UdpSocket::bind(bind_ip).await
        && sock.connect(upstream).await.is_ok()
        && matches!(
            tokio::time::timeout(LOCAL_DNS_TIMEOUT, sock.send(packet)).await,
            Ok(Ok(_))
        )
    {
        let mut buf = vec![0u8; MAX_DNS_UDP_LEN];
        if let Ok(Ok(len)) = tokio::time::timeout(LOCAL_DNS_TIMEOUT, sock.recv(&mut buf)).await {
            buf.truncate(len);
            // Retry over TCP if TC=1 (truncated UDP response).
            let truncated = buf.len() >= MIN_DNS_LEN && (buf[2] & 0x02) != 0;
            if !truncated && valid_dns_response(packet, &buf) {
                return Some(buf);
            }
        }
    }

    // TCP fallback (handles TC=1 and large DNSSEC/HTTPS replies cleanly).
    let mut stream = tokio::time::timeout(LOCAL_DNS_TIMEOUT, TcpStream::connect(upstream))
        .await
        .ok()?
        .ok()?;
    let deadline = tokio::time::Instant::now() + LOCAL_DNS_TIMEOUT;
    if !write_tcp_dns_frame(&mut stream, packet, deadline).await {
        return None;
    }
    let mut len_buf = [0u8; 2];
    tokio::time::timeout(LOCAL_DNS_TIMEOUT, stream.read_exact(&mut len_buf))
        .await
        .ok()?
        .ok()?;
    let resp_len = u16::from_be_bytes(len_buf) as usize;
    if !(MIN_DNS_LEN..=u16::MAX as usize).contains(&resp_len) {
        return None;
    }
    let mut resp = vec![0u8; resp_len];
    tokio::time::timeout(LOCAL_DNS_TIMEOUT, stream.read_exact(&mut resp))
        .await
        .ok()?
        .ok()?;
    if valid_dns_response(packet, &resp) {
        Some(resp)
    } else {
        None
    }
}

async fn forward_or_servfail(
    upstream: &DnsRelayUpstream,
    packet: &[u8],
    peer_ip: IpAddr,
) -> Vec<u8> {
    let answer = match upstream {
        DnsRelayUpstream::ControlPlane { client, creds } => {
            client.post_dns_query(creds, packet, peer_ip).await
        }
        DnsRelayUpstream::LocalUnbound(addr) => forward_via_local_unbound(*addr, packet).await,
    };
    if let Some(answer) = answer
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
fn bind_to_device(_fd: std::os::fd::RawFd, wg_interface: &str) -> Result<(), String> {
    Err(format!(
        "SO_BINDTODEVICE({wg_interface}) is only supported on Linux; refusing to bind DNS relay without interface isolation"
    ))
}

#[cfg(target_os = "linux")]
fn bind_udp_device(addr: SocketAddr, wg_interface: &str) -> Result<UdpSocket, String> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let SocketAddr::V4(v4) = addr else {
        return Err("DNS relay UDP socket requires IPv4 address".to_string());
    };
    // SAFETY: Creating an IPv4 nonblocking close-on-exec UDP socket.
    let raw_fd = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if raw_fd < 0 {
        return Err(format!(
            "failed to create DNS UDP socket: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: raw_fd is a freshly created socket owned exclusively here.
    let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    // Bind to WireGuard device BEFORE bind() so there is no window receiving non-tunnel packets.
    bind_to_device(owned_fd.as_raw_fd(), wg_interface)?;

    let sockaddr = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: v4.port().to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(v4.ip().octets()),
        },
        sin_zero: [0; 8],
    };
    // SAFETY: owned_fd is a valid AF_INET socket and sockaddr is properly initialized.
    let rc = unsafe {
        libc::bind(
            owned_fd.as_raw_fd(),
            (&raw const sockaddr).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(format!(
            "failed to bind DNS UDP {addr}: {}",
            std::io::Error::last_os_error()
        ));
    }

    let std_sock = std::net::UdpSocket::from(owned_fd);
    UdpSocket::from_std(std_sock).map_err(|e| format!("tokio UdpSocket conversion failed: {e}"))
}

#[cfg(not(target_os = "linux"))]
fn bind_udp_device(_addr: SocketAddr, wg_interface: &str) -> Result<UdpSocket, String> {
    bind_to_device(-1, wg_interface)?;
    unreachable!()
}

fn bind_tcp_device(addr: SocketAddr, wg_interface: &str) -> Result<TcpListener, String> {
    let sock = tokio::net::TcpSocket::new_v4()
        .map_err(|e| format!("failed to create DNS TCP socket: {e}"))?;
    sock.set_reuseaddr(true)
        .map_err(|e| format!("failed to set TCP reuseaddr: {e}"))?;
    #[cfg(unix)]
    bind_to_device(std::os::fd::AsRawFd::as_raw_fd(&sock), wg_interface)?;
    #[cfg(not(unix))]
    return Err(format!(
        "SO_BINDTODEVICE({wg_interface}) is only supported on Linux"
    ));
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
        // Network (.0), gateway (.1), and broadcast (.255) are excluded.
        assert!(!policy.permitted_at(Ipv4Addr::new(10, 8, 0, 0), 100));
        assert!(!policy.permitted_at(Ipv4Addr::new(10, 8, 0, 1), 100));
        assert!(!policy.permitted_at(Ipv4Addr::new(10, 8, 0, 255), 100));
        assert!(policy.permitted_at(Ipv4Addr::new(10, 8, 0, 2), 100));
        for _ in 0..(MAX_QUERIES_PER_SEC - 1) {
            assert!(policy.permitted_at(Ipv4Addr::new(10, 8, 0, 2), 100));
        }
        assert!(!policy.permitted_at(Ipv4Addr::new(10, 8, 0, 2), 100));
        assert!(policy.permitted_at(Ipv4Addr::new(10, 8, 0, 2), 101));
    }

    #[test]
    fn valid_dns_query_enforces_qr_zero_and_single_question() {
        let question = b"\x07example\x03com\x00\x00\x01\x00\x01";
        let mut query = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(question);
        assert!(valid_dns_query(&query));

        // QR == 1 (response) must be rejected.
        let mut resp = query.clone();
        resp[2] |= 0x80;
        assert!(!valid_dns_query(&resp));

        // QDCOUNT == 0 or QDCOUNT == 2 must be rejected.
        let mut qd0 = query.clone();
        qd0[5] = 0;
        assert!(!valid_dns_query(&qd0));
        let mut qd2 = query.clone();
        qd2[5] = 2;
        assert!(!valid_dns_query(&qd2));

        // Header-only with QDCOUNT == 1 but missing question section is rejected.
        assert!(!valid_dns_query(&query[..12]));
    }

    #[tokio::test]
    async fn tcp_dns_frame_reader_rejects_unexpected_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let client_task = tokio::spawn(async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            // Advertise 4096-byte DNS packet and close immediately (HIGH-19 reproducer).
            s.write_all(&[0x10, 0x00]).await.unwrap();
            drop(s);
        });

        let (mut server_stream, _) = listener.accept().await.unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let frame = read_tcp_dns_frame(&mut server_stream, deadline).await;
        assert!(frame.is_none(), "truncated TCP frame must return None");
        client_task.await.unwrap();
    }

    #[tokio::test]
    async fn tcp_dns_frame_writer_respects_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_task = tokio::spawn(async move {
            let _s = TcpStream::connect(addr).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        let (mut server_stream, _) = listener.accept().await.unwrap();
        let expired = tokio::time::Instant::now()
            .checked_sub(Duration::from_millis(1))
            .unwrap_or_else(tokio::time::Instant::now);
        assert!(!write_tcp_dns_frame(&mut server_stream, &[0u8; 32], expired).await);
        client_task.await.unwrap();
    }

    #[test]
    #[cfg(not(target_os = "linux"))]
    fn bind_to_device_fails_closed_on_non_linux() {
        assert!(bind_to_device(-1, "wg0").is_err());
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

    #[tokio::test]
    async fn forward_via_local_unbound_retries_tcp_on_tc_bit() {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let tcp = TcpListener::bind(addr).await.unwrap();

        let question = b"\x07example\x03com\x00\x00\x01\x00\x01";
        let mut query = vec![0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(question);

        // UDP responds with TC=1; TCP responds with full non-truncated answer.
        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, peer) = udp.recv_from(&mut buf).await.unwrap();
            let mut tc_resp = buf[..len].to_vec();
            tc_resp[2] = 0x83; // QR=1, TC=1, RD=1
            tc_resp[3] = 0x80;
            udp.send_to(&tc_resp, peer).await.unwrap();
        });

        let expected_tcp = {
            let mut resp = query.clone();
            resp[2] = 0x81; // QR=1, TC=0, RD=1
            resp[3] = 0xA0; // RA=1, AD=1
            resp
        };
        let expected_clone = expected_tcp.clone();
        let tcp_task = tokio::spawn(async move {
            let (mut stream, _) = tcp.accept().await.unwrap();
            let mut len_buf = [0u8; 2];
            stream.read_exact(&mut len_buf).await.unwrap();
            let qlen = u16::from_be_bytes(len_buf) as usize;
            let mut qbuf = vec![0u8; qlen];
            stream.read_exact(&mut qbuf).await.unwrap();
            let rlen = (expected_clone.len() as u16).to_be_bytes();
            stream.write_all(&rlen).await.unwrap();
            stream.write_all(&expected_clone).await.unwrap();
        });

        let got = forward_via_local_unbound(addr, &query)
            .await
            .expect("TCP fallback should succeed");
        assert_eq!(got, expected_tcp);
        udp_task.await.unwrap();
        tcp_task.await.unwrap();
    }

    #[test]
    fn valid_dns_response_enforces_qr_and_matching_question() {
        let q_lower = b"\x07example\x03com\x00\x00\x01\x00\x01";
        let q_upper = b"\x07EXAMPLE\x03COM\x00\x00\x01\x00\x01";
        let q_other = b"\x05other\x03com\x00\x00\x01\x00\x01";

        let mut query = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(q_lower);

        // Valid response with QR=1 and case-insensitive matching question passes.
        let mut ok_resp = vec![0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        ok_resp.extend_from_slice(q_upper);
        assert!(valid_dns_response(&query, &ok_resp));

        // QR=0 (reflected query) must be rejected.
        let mut reflected = ok_resp.clone();
        reflected[2] &= !0x80;
        assert!(!valid_dns_response(&query, &reflected));

        // Mismatched question section must be rejected.
        let mut wrong_q = vec![0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        wrong_q.extend_from_slice(q_other);
        assert!(!valid_dns_response(&query, &wrong_q));

        // QDCOUNT=0 with NOERROR must be rejected, but FORMERR (rcode 1) is allowed.
        let qd0_noerror = vec![0x12, 0x34, 0x81, 0x80, 0x00, 0x00, 0, 0, 0, 0, 0, 0];
        assert!(!valid_dns_response(&query, &qd0_noerror));
        let qd0_formerr = vec![0x12, 0x34, 0x81, 0x81, 0x00, 0x00, 0, 0, 0, 0, 0, 0];
        assert!(valid_dns_response(&query, &qd0_formerr));
    }
}
