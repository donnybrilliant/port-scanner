use if_addrs::{get_if_addrs, IfAddr};
use ipnet::Ipv4Net;
use local_ip_address::local_ip;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::process::Command as TokioCommand;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::models::{DiscoveredDevice, DiscoveryMode, Target, UpnpDevice};
use crate::scanner::{execute_scan, hosts_for_target, parse_ports};

const STRICT_INVENTORY_PING_TIMEOUT_MS: u64 = 900;
const STRICT_INVENTORY_CONCURRENCY: usize = 96;

pub(crate) fn default_home_cidr() -> String {
    match local_ip() {
        Ok(IpAddr::V4(ip)) if is_private_or_link_local(ip) => {
            if let Some(cidr) = cidr_for_local_ip(ip) {
                return cidr;
            }
            let octets = ip.octets();
            format!("{}.{}.{}.0/24", octets[0], octets[1], octets[2])
        }
        Ok(IpAddr::V4(ip)) => {
            if let Some(cidr) = cidr_for_local_ip(ip) {
                return cidr;
            }
            let octets = ip.octets();
            format!("{}.{}.{}.0/24", octets[0], octets[1], octets[2])
        }
        _ => "192.168.1.0/24".to_string(),
    }
}

fn cidr_for_local_ip(ip: Ipv4Addr) -> Option<String> {
    let interfaces = get_if_addrs().ok()?;
    for iface in interfaces {
        if let IfAddr::V4(v4) = iface.addr {
            if v4.ip == ip {
                let network = Ipv4Net::with_netmask(v4.ip, v4.netmask).ok()?;
                return Some(network.to_string());
            }
        }
    }

    None
}

fn is_private_or_link_local(ip: Ipv4Addr) -> bool {
    ip.is_private() || ip.is_link_local()
}

pub(crate) async fn discover_devices(
    network: Ipv4Net,
    mode: DiscoveryMode,
    discovery_port_spec: &str,
    pass1_timeout_ms: u64,
    pass2_timeout_ms: u64,
    max_hosts: u64,
) -> Result<Vec<DiscoveredDevice>, String> {
    let discovery_ports = parse_ports(discovery_port_spec)?;
    let pass1_results = execute_scan(
        Target::Network(network),
        discovery_ports.clone(),
        pass1_timeout_ms,
        64,
        64,
        max_hosts,
    )
    .await?;
    let pass2_results = execute_scan(
        Target::Network(network),
        discovery_ports,
        pass2_timeout_ms,
        32,
        32,
        max_hosts,
    )
    .await?;

    let merged = merge_scan_results(pass1_results, pass2_results);

    match mode {
        DiscoveryMode::Fast => Ok(merged
            .into_iter()
            .filter_map(|(ip, open_ports)| {
                if open_ports.is_empty() {
                    None
                } else {
                    Some(DiscoveredDevice {
                        ip,
                        open_ports,
                        inventory_seen: false,
                    })
                }
            })
            .collect()),
        DiscoveryMode::StrictInventory => {
            let hosts = hosts_for_target(Target::Network(network), max_hosts)?;
            let host_set: BTreeSet<IpAddr> = hosts.iter().copied().collect();
            let inventory_hosts = strict_inventory_hosts(&hosts).await;

            let mut merged_map: BTreeMap<IpAddr, Vec<u16>> = merged.into_iter().collect();
            let mut discovered = Vec::new();

            for ip in hosts {
                let open_ports = merged_map.remove(&ip).unwrap_or_default();
                let inventory_seen = inventory_hosts.contains(&ip);
                if inventory_seen || !open_ports.is_empty() {
                    discovered.push(DiscoveredDevice {
                        ip,
                        open_ports,
                        inventory_seen,
                    });
                }
            }

            for (ip, open_ports) in merged_map {
                if !host_set.contains(&ip) && !open_ports.is_empty() {
                    discovered.push(DiscoveredDevice {
                        ip,
                        open_ports,
                        inventory_seen: false, // not in predicted range; inventory was only run for hosts
                    });
                }
            }

            Ok(discovered)
        }
    }
}

fn merge_scan_results(
    primary: Vec<(IpAddr, Vec<u16>)>,
    secondary: Vec<(IpAddr, Vec<u16>)>,
) -> Vec<(IpAddr, Vec<u16>)> {
    let mut merged: BTreeMap<IpAddr, BTreeSet<u16>> = BTreeMap::new();

    for (ip, ports) in primary.into_iter().chain(secondary.into_iter()) {
        let entry = merged.entry(ip).or_default();
        for port in ports {
            entry.insert(port);
        }
    }

    merged
        .into_iter()
        .map(|(ip, ports)| (ip, ports.into_iter().collect()))
        .collect()
}

async fn strict_inventory_hosts(hosts: &[IpAddr]) -> BTreeSet<IpAddr> {
    let host_set: BTreeSet<IpAddr> = hosts.iter().copied().collect();
    let limiter = Semaphore::new(STRICT_INVENTORY_CONCURRENCY.max(1));
    let limiter = std::sync::Arc::new(limiter);
    let mut tasks = JoinSet::new();

    for &ip in hosts {
        let limiter = std::sync::Arc::clone(&limiter);
        tasks.spawn(async move {
            let _permit = limiter.acquire_owned().await.ok()?;
            if ping_host_once(ip, STRICT_INVENTORY_PING_TIMEOUT_MS).await {
                Some(ip)
            } else {
                None
            }
        });
    }

    let mut alive = BTreeSet::new();
    while let Some(joined) = tasks.join_next().await {
        if let Ok(Some(ip)) = joined {
            alive.insert(ip);
        }
    }

    let arp_ips = read_arp_table_ips().await;
    for ip in arp_ips {
        if host_set.contains(&ip) {
            alive.insert(ip);
        }
    }

    alive
}

async fn ping_host_once(ip: IpAddr, timeout_ms: u64) -> bool {
    let IpAddr::V4(v4) = ip else {
        return false;
    };

    let mut cmd = TokioCommand::new("ping");
    #[cfg(target_os = "macos")]
    {
        cmd.arg("-c")
            .arg("1")
            .arg("-W")
            .arg(timeout_ms.to_string())
            .arg(v4.to_string());
    }
    #[cfg(target_os = "linux")]
    {
        let wait_secs = timeout_ms.div_ceil(1000).max(1);
        cmd.arg("-c")
            .arg("1")
            .arg("-W")
            .arg(wait_secs.to_string())
            .arg(v4.to_string());
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        cmd.arg("-c").arg("1").arg(v4.to_string());
    }

    match timeout(Duration::from_millis(timeout_ms + 800), cmd.output()).await {
        Ok(Ok(output)) if output.status.success() => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            let combined = format!("{stdout}\n{stderr}");
            ping_output_confirms_target(&combined, v4)
        }
        _ => false,
    }
}

fn ping_output_confirms_target(raw: &str, target: Ipv4Addr) -> bool {
    let lower = raw.to_ascii_lowercase();
    let ip = target.to_string();
    lower.contains(&format!("bytes from {ip}"))
        || lower.contains(&format!("from {ip}:"))
        || lower.contains(&format!("reply from {ip}"))
}

async fn read_arp_table_ips() -> BTreeSet<IpAddr> {
    let output = timeout(
        Duration::from_secs(2),
        TokioCommand::new("arp").arg("-an").output(),
    )
    .await;

    let text = match output {
        Ok(Ok(out)) if out.status.success() => String::from_utf8_lossy(&out.stdout).into_owned(),
        _ => return BTreeSet::new(),
    };

    parse_arp_ips(&text)
}

fn parse_arp_ips(raw: &str) -> BTreeSet<IpAddr> {
    let mut ips = BTreeSet::new();

    for line in raw.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("incomplete")
            || lower.contains("failed")
            || lower.contains("no entry")
            || lower.contains("unreachable")
        {
            continue;
        }

        let likely_resolved = lower.contains(" at ") || lower.contains(" lladdr ");
        if !likely_resolved {
            continue;
        }

        if let Some(ip) = extract_ip_from_arp_line(line) {
            ips.insert(ip);
        }
    }

    ips
}

fn extract_ip_from_arp_line(line: &str) -> Option<IpAddr> {
    for token in line.split_whitespace() {
        let cleaned = token.trim_matches(|c: char| matches!(c, '(' | ')' | ',' | '[' | ']'));
        if let Ok(ip) = cleaned.parse::<IpAddr>() {
            return Some(ip);
        }
    }
    None
}

pub(crate) async fn detect_default_gateway() -> Option<Ipv4Addr> {
    if let Some(ip) = detect_gateway_with_route().await {
        return Some(ip);
    }
    detect_gateway_with_ip_route().await
}

async fn detect_gateway_with_route() -> Option<Ipv4Addr> {
    let output = TokioCommand::new("route")
        .arg("-n")
        .arg("get")
        .arg("default")
        .output()
        .await
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_gateway_from_route_output(&String::from_utf8_lossy(&output.stdout))
}

async fn detect_gateway_with_ip_route() -> Option<Ipv4Addr> {
    let output = TokioCommand::new("ip")
        .arg("route")
        .arg("show")
        .arg("default")
        .output()
        .await
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_gateway_from_ip_route_output(&String::from_utf8_lossy(&output.stdout))
}

pub(crate) fn parse_gateway_from_route_output(raw: &str) -> Option<Ipv4Addr> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("gateway:") {
            if let Ok(ip) = rest.trim().parse::<Ipv4Addr>() {
                return Some(ip);
            }
        }
    }
    None
}

pub(crate) fn parse_gateway_from_ip_route_output(raw: &str) -> Option<Ipv4Addr> {
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        while let Some(token) = parts.next() {
            if token == "via" {
                if let Some(candidate) = parts.next() {
                    if let Ok(ip) = candidate.parse::<Ipv4Addr>() {
                        return Some(ip);
                    }
                }
            }
        }
    }
    None
}

pub(crate) async fn discover_upnp_devices(
    wait_duration: Duration,
    gateway: Option<Ipv4Addr>,
) -> Vec<UpnpDevice> {
    let socket = match UdpSocket::bind("0.0.0.0:0").await {
        Ok(socket) => socket,
        Err(_) => return Vec::new(),
    };

    let requests = [
        "M-SEARCH * HTTP/1.1\r\nHOST:239.255.255.250:1900\r\nMAN:\"ssdp:discover\"\r\nMX:2\r\nST:urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n",
        "M-SEARCH * HTTP/1.1\r\nHOST:239.255.255.250:1900\r\nMAN:\"ssdp:discover\"\r\nMX:2\r\nST:urn:schemas-upnp-org:device:InternetGatewayDevice:2\r\n\r\n",
        "M-SEARCH * HTTP/1.1\r\nHOST:239.255.255.250:1900\r\nMAN:\"ssdp:discover\"\r\nMX:2\r\nST:urn:schemas-upnp-org:service:WANIPConnection:1\r\n\r\n",
    ];

    for request in requests {
        let _ = socket
            .send_to(request.as_bytes(), "239.255.255.250:1900")
            .await;
    }

    let deadline = Instant::now() + wait_duration;
    let mut discovered = Vec::new();

    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let remaining = deadline.saturating_duration_since(now);
        if remaining.is_zero() {
            break;
        }

        let mut buf = [0_u8; 2048];
        let response = timeout(remaining, socket.recv_from(&mut buf)).await;
        let Ok(Ok((size, _source))) = response else {
            break;
        };

        let raw = String::from_utf8_lossy(&buf[..size]);
        if let Some(device) = parse_upnp_response(&raw) {
            discovered.push(device);
        }
    }

    let deduped = dedupe_upnp_devices(discovered);
    filter_upnp_devices(deduped, gateway)
}

fn parse_upnp_response(raw: &str) -> Option<UpnpDevice> {
    let mut location = None;
    let mut server = None;
    let mut st = None;

    for line in raw.lines() {
        if let Some((name, value)) = line.split_once(':') {
            let key = name.trim().to_ascii_lowercase();
            let value = value.trim().to_string();
            match key.as_str() {
                "location" => location = Some(value),
                "server" => server = Some(value),
                "st" => st = Some(value),
                _ => {}
            }
        }
    }

    if location.is_some() || server.is_some() || st.is_some() {
        Some(UpnpDevice {
            location,
            server,
            st,
        })
    } else {
        None
    }
}

fn dedupe_upnp_devices(devices: Vec<UpnpDevice>) -> Vec<UpnpDevice> {
    let mut seen = BTreeSet::new();
    let mut deduped = Vec::new();

    for device in devices {
        let key = format!(
            "{}|{}|{}",
            device.location.as_deref().unwrap_or_default(),
            device.server.as_deref().unwrap_or_default(),
            device.st.as_deref().unwrap_or_default()
        );
        if seen.insert(key) {
            deduped.push(device);
        }
    }

    deduped
}

fn filter_upnp_devices(devices: Vec<UpnpDevice>, gateway: Option<Ipv4Addr>) -> Vec<UpnpDevice> {
    let Some(gateway) = gateway else {
        return devices;
    };

    devices
        .into_iter()
        .filter(|device| {
            let st_indicates_igd = device
                .st
                .as_deref()
                .map(|st| {
                    let lower = st.to_ascii_lowercase();
                    lower.contains("internetgatewaydevice")
                        || lower.contains("wanipconnection")
                        || lower.contains("wanpppconnection")
                })
                .unwrap_or(false);

            let location_matches_gateway = device
                .location
                .as_deref()
                .and_then(parse_ipv4_from_location)
                .map(|ip| ip == gateway)
                .unwrap_or(false);

            st_indicates_igd || location_matches_gateway
        })
        .collect()
}

pub(crate) fn parse_ipv4_from_location(location: &str) -> Option<Ipv4Addr> {
    let after_scheme = location.split_once("://")?.1;
    let authority = after_scheme.split('/').next()?;
    let host = authority.split('@').next_back()?;
    let ip_str = host.split(':').next().unwrap_or(host);
    ip_str.parse::<Ipv4Addr>().ok()
}

#[cfg(test)]
mod tests {
    use super::{
        parse_arp_ips, parse_gateway_from_ip_route_output, parse_gateway_from_route_output,
        parse_ipv4_from_location, ping_output_confirms_target,
    };
    use std::net::Ipv4Addr;

    #[test]
    fn parse_gateway_from_route_output_works() {
        let raw = "   route to: default\n   gateway: 192.168.1.1\ninterface: en0\n";
        assert_eq!(
            parse_gateway_from_route_output(raw).map(|ip| ip.to_string()),
            Some("192.168.1.1".to_string())
        );
    }

    #[test]
    fn parse_gateway_from_ip_route_output_works() {
        let raw = "default via 10.0.0.1 dev wlan0 proto dhcp metric 600\n";
        assert_eq!(
            parse_gateway_from_ip_route_output(raw).map(|ip| ip.to_string()),
            Some("10.0.0.1".to_string())
        );
    }

    #[test]
    fn parse_ipv4_from_location_works() {
        let loc = "http://192.168.1.1:1900/desc.xml";
        assert_eq!(
            parse_ipv4_from_location(loc).map(|ip| ip.to_string()),
            Some("192.168.1.1".to_string())
        );
    }

    #[test]
    fn parse_arp_ips_ignores_incomplete_entries() {
        let raw = "\
? (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]
? (192.168.1.42) at (incomplete) on en0 ifscope [ethernet]
";
        let parsed = parse_arp_ips(raw);
        assert!(parsed.iter().any(|ip| ip.to_string() == "192.168.1.1"));
        assert!(!parsed.iter().any(|ip| ip.to_string() == "192.168.1.42"));
    }

    #[test]
    fn ping_output_confirms_target_reply_only() {
        let target: Ipv4Addr = "192.168.1.42".parse().expect("ip parse");
        let good = "64 bytes from 192.168.1.42: icmp_seq=0 ttl=64 time=0.599 ms";
        let bad = "From 192.168.1.1 icmp_seq=1 Destination Host Unreachable";
        assert!(ping_output_confirms_target(good, target));
        assert!(!ping_output_confirms_target(bad, target));
    }
}
