use ipnet::Ipv4Net;
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::models::{PortCheckResult, Target, UdpPortResult, UdpState};

const BANNER_PORTS_LIMIT: usize = 12;
const UDP_COMMON_PORTS: &[u16] = &[
    53, 67, 68, 69, 123, 137, 138, 161, 162, 500, 514, 520, 5353, 1900, 4500,
];
const UDP_SCAN_CONCURRENCY: usize = 128;
pub(crate) const UDP_SCAN_TIMEOUT_MS: u64 = 450;

pub(crate) fn normalized_port_spec(port_spec: &str) -> String {
    parse_ports(port_spec)
        .map(|ports| {
            ports
                .into_iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_else(|_| port_spec.trim().to_string())
}

pub(crate) async fn execute_scan(
    target: Target,
    ports: Vec<u16>,
    timeout_ms: u64,
    port_concurrency: usize,
    host_concurrency: usize,
    max_hosts: u64,
) -> Result<Vec<(IpAddr, Vec<u16>)>, String> {
    let hosts = hosts_for_target(target, max_hosts)?;
    if hosts.is_empty() {
        return Err("No hosts generated from target.".to_string());
    }

    let timeout_duration = Duration::from_millis(timeout_ms);
    Ok(scan_hosts(
        hosts,
        Arc::new(ports),
        timeout_duration,
        port_concurrency,
        host_concurrency,
    )
    .await)
}

pub(crate) fn hosts_for_target(target: Target, max_hosts: u64) -> Result<Vec<IpAddr>, String> {
    match target {
        Target::Single(ip) => Ok(vec![ip]),
        Target::Network(network) => {
            let estimated = estimate_network_hosts(&network);
            if estimated > max_hosts {
                return Err(format!(
                    "Network {network} has about {estimated} hosts, above limit {max_hosts}."
                ));
            }

            Ok(network.hosts().map(IpAddr::V4).collect())
        }
    }
}

pub(crate) fn estimate_target_hosts(target: &Target) -> u64 {
    match target {
        Target::Single(_) => 1,
        Target::Network(network) => estimate_network_hosts(network),
    }
}

pub(crate) fn estimate_network_hosts(network: &Ipv4Net) -> u64 {
    let host_bits = 32_u32 - u32::from(network.prefix_len());

    if host_bits == 0 {
        1
    } else if host_bits == 1 {
        2
    } else {
        (1_u64 << host_bits) - 2
    }
}

pub(crate) fn parse_target(input: &str) -> Result<Target, String> {
    if input.contains('/') {
        let network: Ipv4Net = input.parse().map_err(|_| {
            format!("'{input}' is not a valid IPv4 CIDR, expected format like 192.168.1.0/24")
        })?;
        Ok(Target::Network(network))
    } else {
        let ip: IpAddr = input
            .parse()
            .map_err(|_| format!("'{input}' is not a valid IP address"))?;
        Ok(Target::Single(ip))
    }
}

pub(crate) fn parse_ports(spec: &str) -> Result<Vec<u16>, String> {
    let mut ports = BTreeSet::new();

    for segment in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Some((start_str, end_str)) = segment.split_once('-') {
            let start: u16 = parse_single_port(start_str)?;
            let end: u16 = parse_single_port(end_str)?;
            if start > end {
                return Err(format!("invalid range '{segment}': start must be <= end"));
            }
            for p in start..=end {
                ports.insert(p);
            }
        } else {
            ports.insert(parse_single_port(segment)?);
        }
    }

    if ports.is_empty() {
        return Err("no ports provided".to_string());
    }

    Ok(ports.into_iter().collect())
}

fn parse_single_port(raw: &str) -> Result<u16, String> {
    let port: u16 = raw
        .parse()
        .map_err(|_| format!("'{raw}' is not a valid port number"))?;
    if port == 0 {
        return Err("port 0 is not supported; use 1-65535".to_string());
    }
    Ok(port)
}

async fn scan_port(ip: IpAddr, port: u16, timeout_duration: Duration) -> bool {
    matches!(
        timeout(timeout_duration, TcpStream::connect((ip, port))).await,
        Ok(Ok(_))
    )
}

async fn scan_host(
    ip: IpAddr,
    ports: Arc<Vec<u16>>,
    timeout_duration: Duration,
    port_concurrency: usize,
) -> Vec<u16> {
    let limiter = Arc::new(Semaphore::new(port_concurrency.max(1)));
    let mut tasks = JoinSet::new();

    for &port in ports.iter() {
        let limiter = Arc::clone(&limiter);
        tasks.spawn(async move {
            let _permit = limiter.acquire_owned().await.ok()?;
            if scan_port(ip, port, timeout_duration).await {
                Some(port)
            } else {
                None
            }
        });
    }

    let mut open_ports = Vec::new();
    while let Some(joined) = tasks.join_next().await {
        if let Ok(Some(port)) = joined {
            open_ports.push(port);
        }
    }

    open_ports.sort_unstable();
    open_ports
}

async fn scan_hosts(
    hosts: Vec<IpAddr>,
    ports: Arc<Vec<u16>>,
    timeout_duration: Duration,
    port_concurrency: usize,
    host_concurrency: usize,
) -> Vec<(IpAddr, Vec<u16>)> {
    let host_limiter = Arc::new(Semaphore::new(host_concurrency.max(1)));
    let mut tasks = JoinSet::new();

    for ip in hosts {
        let host_limiter = Arc::clone(&host_limiter);
        let ports = Arc::clone(&ports);
        tasks.spawn(async move {
            let _permit = host_limiter.acquire_owned().await.ok()?;
            let open_ports = scan_host(ip, ports, timeout_duration, port_concurrency).await;
            Some((ip, open_ports))
        });
    }

    let mut results = Vec::new();
    while let Some(joined) = tasks.join_next().await {
        if let Ok(Some(result)) = joined {
            results.push(result);
        }
    }

    results.sort_by_key(|(ip, _)| match ip {
        IpAddr::V4(addr) => (4_u8, u32::from(*addr) as u128),
        IpAddr::V6(addr) => (6_u8, u128::from_be_bytes(addr.octets())),
    });
    results
}

pub(crate) async fn test_ports(
    ip: IpAddr,
    ports: Vec<u16>,
    timeout_duration: Duration,
    retries: u8,
    concurrency: usize,
) -> Vec<PortCheckResult> {
    let limiter = Arc::new(Semaphore::new(concurrency.max(1)));
    let mut tasks = JoinSet::new();

    for port in ports {
        let limiter = Arc::clone(&limiter);
        tasks.spawn(async move {
            let _permit = limiter.acquire_owned().await.ok()?;
            Some(test_port(ip, port, timeout_duration, retries).await)
        });
    }

    let mut results = Vec::new();
    while let Some(joined) = tasks.join_next().await {
        if let Ok(Some(result)) = joined {
            results.push(result);
        }
    }

    results.sort_by_key(|r| r.port);
    results
}

async fn test_port(
    ip: IpAddr,
    port: u16,
    timeout_duration: Duration,
    retries: u8,
) -> PortCheckResult {
    let mut best_latency = Duration::from_millis(timeout_duration.as_millis() as u64);

    for _ in 0..retries {
        let attempt_started = Instant::now();
        let open = scan_port(ip, port, timeout_duration).await;
        let latency = attempt_started.elapsed();
        if latency < best_latency {
            best_latency = latency;
        }

        if open {
            let banner = grab_banner(ip, port, timeout_duration).await;
            return PortCheckResult {
                port,
                open: true,
                latency: best_latency,
                banner,
            };
        }
    }

    PortCheckResult {
        port,
        open: false,
        latency: best_latency,
        banner: None,
    }
}

pub(crate) async fn scan_udp_common_ports(
    ip: IpAddr,
    timeout_duration: Duration,
) -> Vec<UdpPortResult> {
    let limiter = Arc::new(Semaphore::new(UDP_SCAN_CONCURRENCY.max(1)));
    let mut tasks = JoinSet::new();

    for &port in UDP_COMMON_PORTS {
        let limiter = Arc::clone(&limiter);
        tasks.spawn(async move {
            let _permit = limiter.acquire_owned().await.ok()?;
            Some(scan_udp_port(ip, port, timeout_duration).await)
        });
    }

    let mut results = Vec::new();
    while let Some(joined) = tasks.join_next().await {
        if let Ok(Some(result)) = joined {
            results.push(result);
        }
    }

    results.sort_by_key(|result| result.port);
    results
}

async fn scan_udp_port(ip: IpAddr, port: u16, timeout_duration: Duration) -> UdpPortResult {
    let IpAddr::V4(_) = ip else {
        return UdpPortResult {
            port,
            state: UdpState::Error,
        };
    };

    let socket = match UdpSocket::bind("0.0.0.0:0").await {
        Ok(socket) => socket,
        Err(_) => {
            return UdpPortResult {
                port,
                state: UdpState::Error,
            };
        }
    };

    if socket.connect((ip, port)).await.is_err() {
        return UdpPortResult {
            port,
            state: UdpState::Error,
        };
    }

    let payload = udp_probe_payload(port);
    if socket.send(&payload).await.is_err() {
        return UdpPortResult {
            port,
            state: UdpState::Error,
        };
    }

    let mut buf = [0_u8; 2048];
    let state = match timeout(timeout_duration, socket.recv(&mut buf)).await {
        Ok(Ok(size)) if size > 0 => UdpState::Responsive,
        Ok(Ok(_)) | Ok(Err(_)) | Err(_) => UdpState::NoResponse,
    };

    UdpPortResult { port, state }
}

fn udp_probe_payload(port: u16) -> Vec<u8> {
    match port {
        53 => vec![
            0x12, 0x34, // transaction id
            0x01, 0x00, // flags: recursion desired
            0x00, 0x01, // questions
            0x00, 0x00, // answer rr
            0x00, 0x00, // authority rr
            0x00, 0x00, // additional rr
            0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00,
            0x00, 0x01, // qtype A
            0x00, 0x01, // qclass IN
        ],
        123 => {
            let mut packet = vec![0_u8; 48];
            packet[0] = 0x1b;
            packet
        }
        1900 => b"M-SEARCH * HTTP/1.1\r\nHOST:239.255.255.250:1900\r\nMAN:\"ssdp:discover\"\r\nMX:1\r\nST:ssdp:all\r\n\r\n".to_vec(),
        5353 => vec![
            0x00, 0x00, // transaction id
            0x00, 0x00, // flags
            0x00, 0x01, // qdcount
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // an/au/ar counts
            0x09, b'_', b's', b'e', b'r', b'v', b'i', b'c', b'e', b's', 0x07, b'_', b'd',
            b'n', b's', b'-', b's', b'd', 0x04, b'_', b'u', b'd', b'p', 0x05, b'l', b'o', b'c',
            b'a', b'l', 0x00, 0x00, 0x0c, // PTR
            0x00, 0x01, // class IN
        ],
        _ => vec![0_u8],
    }
}

pub(crate) async fn collect_banners(
    ip: IpAddr,
    open_ports: &[u16],
    timeout_ms: u64,
) -> Vec<(u16, String)> {
    let timeout_duration = Duration::from_millis(timeout_ms);
    let mut banners = Vec::new();

    for &port in open_ports.iter().take(BANNER_PORTS_LIMIT) {
        if let Some(banner) = grab_banner(ip, port, timeout_duration).await {
            banners.push((port, banner));
        }
    }

    banners
}

async fn grab_banner(ip: IpAddr, port: u16, timeout_duration: Duration) -> Option<String> {
    let mut stream = match timeout(timeout_duration, TcpStream::connect((ip, port))).await {
        Ok(Ok(stream)) => stream,
        _ => return None,
    };

    if is_http_like_port(port) {
        let _ = timeout(
            timeout_duration,
            stream.write_all(b"HEAD / HTTP/1.0\r\nHost: scanner\r\n\r\n"),
        )
        .await;
    }

    let mut buf = [0_u8; 256];
    let bytes_read = match timeout(timeout_duration, stream.read(&mut buf)).await {
        Ok(Ok(size)) if size > 0 => size,
        _ => return None,
    };

    sanitize_banner(&String::from_utf8_lossy(&buf[..bytes_read]))
}

fn sanitize_banner(raw: &str) -> Option<String> {
    let line = raw.lines().next()?.trim();
    if line.is_empty() {
        return None;
    }

    let cleaned = line
        .chars()
        .filter(|c| !c.is_control() || *c == '\t')
        .collect::<String>();

    let clipped = cleaned.chars().take(120).collect::<String>();
    if clipped.is_empty() {
        None
    } else {
        Some(clipped)
    }
}

fn is_http_like_port(port: u16) -> bool {
    matches!(port, 80 | 3000 | 5000 | 8000 | 8080 | 8081 | 8888)
}

#[cfg(test)]
mod tests {
    use super::{estimate_network_hosts, parse_ports, parse_target};
    use crate::models::Target;
    use ipnet::Ipv4Net;

    #[test]
    fn parse_ports_supports_lists_and_ranges() {
        let ports = parse_ports("22,80,443,1000-1002").expect("ports should parse");
        assert_eq!(ports, vec![22, 80, 443, 1000, 1001, 1002]);
    }

    #[test]
    fn parse_ports_rejects_zero() {
        let err = parse_ports("0").expect_err("port 0 must fail");
        assert!(err.contains("port 0"));
    }

    #[test]
    fn parse_target_handles_single_and_cidr() {
        let one = parse_target("192.168.1.20").expect("ip should parse");
        let net = parse_target("192.168.1.0/24").expect("cidr should parse");

        assert!(matches!(one, Target::Single(_)));
        assert!(matches!(net, Target::Network(_)));
    }

    #[test]
    fn estimate_network_hosts_matches_common_ranges() {
        let net_24: Ipv4Net = "192.168.1.0/24".parse().expect("/24 should parse");
        let net_32: Ipv4Net = "192.168.1.5/32".parse().expect("/32 should parse");

        assert_eq!(estimate_network_hosts(&net_24), 254);
        assert_eq!(estimate_network_hosts(&net_32), 1);
    }
}
