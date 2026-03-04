use regex::Regex;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use crate::models::{CveHint, Finding, PortCheckResult, ServiceFingerprint, Severity, UpnpDevice};

pub(crate) fn fingerprint_services(banners: &[(u16, String)]) -> Vec<ServiceFingerprint> {
    let patterns = vec![
        (
            "OpenSSH",
            Regex::new(r"(?i)openssh[_/\s-]*([0-9][0-9a-z\.\-p]*)").expect("regex"),
        ),
        (
            "OpenSSL",
            Regex::new(r"(?i)openssl[/\s-]*([0-9][0-9a-z\.\-]*)").expect("regex"),
        ),
        (
            "Apache",
            Regex::new(r"(?i)apache/?([0-9][0-9\.]+)").expect("regex"),
        ),
        (
            "nginx",
            Regex::new(r"(?i)nginx/?([0-9][0-9\.]+)").expect("regex"),
        ),
        (
            "Microsoft-IIS",
            Regex::new(r"(?i)microsoft-iis/?([0-9][0-9\.]+)").expect("regex"),
        ),
        (
            "vsftpd",
            Regex::new(r"(?i)vsftpd\s*([0-9][0-9\.]+)").expect("regex"),
        ),
        (
            "Exim",
            Regex::new(r"(?i)exim\s*([0-9][0-9\.]+)").expect("regex"),
        ),
        ("Postfix", Regex::new(r"(?i)postfix").expect("regex")),
        (
            "Samba",
            Regex::new(r"(?i)samba\s*([0-9][0-9\.]+)").expect("regex"),
        ),
        ("Redis", Regex::new(r"(?i)redis").expect("regex")),
        ("MySQL", Regex::new(r"(?i)mysql").expect("regex")),
    ];

    let mut seen = BTreeSet::new();
    let mut fingerprints = Vec::new();

    for (port, banner) in banners {
        let banner_clean = banner.trim().to_string();
        for (product, pattern) in &patterns {
            if let Some(captures) = pattern.captures(&banner_clean) {
                let version = captures.get(1).map(|m| m.as_str().to_string());
                let key = format!(
                    "{}:{}:{}",
                    port,
                    product.to_ascii_lowercase(),
                    version.clone().unwrap_or_default()
                );
                if seen.insert(key) {
                    fingerprints.push(ServiceFingerprint {
                        port: *port,
                        product: (*product).to_string(),
                        version,
                        banner: banner_clean.clone(),
                    });
                }
            }
        }
    }

    fingerprints.sort_by(|a, b| a.port.cmp(&b.port).then_with(|| a.product.cmp(&b.product)));
    fingerprints
}

pub(crate) fn lookup_cve_hints(fingerprints: &[ServiceFingerprint]) -> Vec<CveHint> {
    let mut seen = BTreeSet::new();
    let mut hints = Vec::new();

    for fp in fingerprints {
        let product = fp.product.to_ascii_lowercase();
        let version = fp.version.as_deref().unwrap_or("");
        let evidence = format!("port {} banner '{}'", fp.port, fp.banner);

        if product == "vsftpd" && version_eq(version, "2.3.4") {
            let key = format!("{}:{}", fp.port, "CVE-2011-2523");
            if seen.insert(key) {
                hints.push(CveHint {
                    severity: Severity::Critical,
                    cve: "CVE-2011-2523".to_string(),
                    summary: "vsftpd 2.3.4 backdoor vulnerability.".to_string(),
                    remediation: "Upgrade vsftpd immediately or disable the service.".to_string(),
                    evidence: evidence.clone(),
                });
            }
        }

        if product == "apache" && version_eq(version, "2.4.49") {
            let key = format!("{}:{}", fp.port, "CVE-2021-41773");
            if seen.insert(key) {
                hints.push(CveHint {
                    severity: Severity::High,
                    cve: "CVE-2021-41773".to_string(),
                    summary: "Apache path traversal / RCE risk in 2.4.49.".to_string(),
                    remediation: "Upgrade Apache to a patched version (2.4.51+).".to_string(),
                    evidence: evidence.clone(),
                });
            }
        }

        if product == "apache" && version_eq(version, "2.4.50") {
            let key = format!("{}:{}", fp.port, "CVE-2021-42013");
            if seen.insert(key) {
                hints.push(CveHint {
                    severity: Severity::High,
                    cve: "CVE-2021-42013".to_string(),
                    summary: "Apache 2.4.50 path traversal / possible RCE.".to_string(),
                    remediation: "Upgrade Apache to a patched version (2.4.51+).".to_string(),
                    evidence: evidence.clone(),
                });
            }
        }

        if product == "openssl" && version_lt(version, "1.0.2") {
            let key = format!("{}:{}", fp.port, "CVE-2014-0160");
            if seen.insert(key) {
                hints.push(CveHint {
                    severity: Severity::High,
                    cve: "CVE-2014-0160".to_string(),
                    summary: "OpenSSL version appears in Heartbleed-affected range.".to_string(),
                    remediation:
                        "Upgrade OpenSSL and rotate certificates/keys if exposure is confirmed."
                            .to_string(),
                    evidence: evidence.clone(),
                });
            }
        }

        if product == "samba" && version_lt(version, "4.6.4") {
            let key = format!("{}:{}", fp.port, "CVE-2017-7494");
            if seen.insert(key) {
                hints.push(CveHint {
                    severity: Severity::High,
                    cve: "CVE-2017-7494".to_string(),
                    summary: "Samba RCE (EternalRed) may affect old versions.".to_string(),
                    remediation: "Upgrade Samba and restrict SMB to trusted network segments."
                        .to_string(),
                    evidence: evidence.clone(),
                });
            }
        }

        if product == "exim" && version_lt(version, "4.92") {
            let key = format!("{}:{}", fp.port, "CVE-2019-10149");
            if seen.insert(key) {
                hints.push(CveHint {
                    severity: Severity::High,
                    cve: "CVE-2019-10149".to_string(),
                    summary: "Exim RCE vulnerability in older versions.".to_string(),
                    remediation: "Upgrade Exim to a patched version.".to_string(),
                    evidence: evidence.clone(),
                });
            }
        }
    }

    hints.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.cve.cmp(&b.cve)));
    hints
}

fn version_eq(actual: &str, expected: &str) -> bool {
    compare_versions(actual, expected).is_some_and(|cmp| cmp == Ordering::Equal)
}

fn version_lt(actual: &str, upper_bound: &str) -> bool {
    compare_versions(actual, upper_bound).is_some_and(|cmp| cmp == Ordering::Less)
}

pub(crate) fn compare_versions(actual: &str, target: &str) -> Option<Ordering> {
    let a = parse_version_parts(actual)?;
    let b = parse_version_parts(target)?;
    let max_len = a.len().max(b.len());

    for idx in 0..max_len {
        let av = *a.get(idx).unwrap_or(&0);
        let bv = *b.get(idx).unwrap_or(&0);
        match av.cmp(&bv) {
            Ordering::Equal => continue,
            other => return Some(other),
        }
    }

    Some(Ordering::Equal)
}

fn parse_version_parts(raw: &str) -> Option<Vec<u32>> {
    let mut parts = Vec::new();
    let mut current = String::new();

    for ch in raw.chars() {
        if ch.is_ascii_digit() {
            current.push(ch);
        } else if !current.is_empty() {
            if let Ok(value) = current.parse::<u32>() {
                parts.push(value);
            }
            current.clear();
        }
    }

    if !current.is_empty() {
        if let Ok(value) = current.parse::<u32>() {
            parts.push(value);
        }
    }

    if parts.is_empty() {
        None
    } else {
        Some(parts)
    }
}

pub(crate) fn print_security_scorecard(
    open_tcp_ports: &[u16],
    udp_responsive_ports: &[u16],
    findings: &[Finding],
    cve_hints: &[CveHint],
) {
    let mut score = 100_i32;

    let tcp_surface_penalty = (open_tcp_ports.len() as i32 / 2).min(20);
    let udp_surface_penalty = (udp_responsive_ports.len() as i32 * 2).min(12);
    score -= tcp_surface_penalty + udp_surface_penalty;

    for finding in findings {
        score -= finding.severity.weight();
    }
    for hint in cve_hints {
        score -= hint.severity.weight();
    }

    score = score.clamp(0, 100);
    let grade = score_grade(score);

    println!("\nSecurity scorecard:");
    println!("  Score: {score}/100 ({grade})");
    println!(
        "  Inputs: {} open TCP, {} responsive UDP, {} findings, {} CVE hints",
        open_tcp_ports.len(),
        udp_responsive_ports.len(),
        findings.len(),
        cve_hints.len()
    );

    let mut remediation_map: BTreeMap<String, Severity> = BTreeMap::new();
    for finding in findings {
        remediation_map
            .entry(finding.remediation.clone())
            .and_modify(|sev| {
                if finding.severity > *sev {
                    *sev = finding.severity;
                }
            })
            .or_insert(finding.severity);
    }
    for hint in cve_hints {
        remediation_map
            .entry(hint.remediation.clone())
            .and_modify(|sev| {
                if hint.severity > *sev {
                    *sev = hint.severity;
                }
            })
            .or_insert(hint.severity);
    }

    if !udp_responsive_ports.is_empty() {
        remediation_map
            .entry(
                "Restrict or disable unused UDP services and validate firewall rules.".to_string(),
            )
            .or_insert(Severity::Medium);
    }
    if open_tcp_ports.len() > 10 {
        remediation_map
            .entry("Reduce attack surface by closing unnecessary exposed TCP services.".to_string())
            .or_insert(Severity::Medium);
    }

    let mut prioritized = remediation_map.into_iter().collect::<Vec<_>>();
    prioritized.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    if prioritized.is_empty() {
        println!("  Prioritized fixes: none (keep patching and rescan regularly).");
        return;
    }

    println!("  Prioritized fixes:");
    for (idx, (fix, severity)) in prioritized.iter().take(6).enumerate() {
        println!("    {}. [{}] {}", idx + 1, severity, fix);
    }
}

fn score_grade(score: i32) -> &'static str {
    match score {
        90..=100 => "A",
        75..=89 => "B",
        60..=74 => "C",
        40..=59 => "D",
        _ => "F",
    }
}

pub(crate) fn evaluate_wan_findings(
    port_results: &[PortCheckResult],
    upnp_devices: &[UpnpDevice],
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let is_open = |port: u16| {
        port_results
            .iter()
            .any(|result| result.port == port && result.open)
    };

    if !upnp_devices.is_empty() {
        findings.push(Finding {
            severity: Severity::High,
            title: "UPnP/IGD is discoverable on the local network.".to_string(),
            remediation:
                "Disable UPnP on the router unless you explicitly need automatic port forwarding."
                    .to_string(),
        });
    }

    if is_open(23) {
        findings.push(Finding {
            severity: Severity::Critical,
            title: "Router Telnet service is open (port 23).".to_string(),
            remediation: "Disable Telnet and use HTTPS-only admin access.".to_string(),
        });
    }

    if is_open(7547) {
        findings.push(Finding {
            severity: Severity::High,
            title: "TR-069/CWMP port is open (7547).".to_string(),
            remediation:
                "Disable remote ISP management if not required, or restrict access tightly."
                    .to_string(),
        });
    }

    if is_open(80) || is_open(8080) {
        findings.push(Finding {
            severity: Severity::Medium,
            title: "HTTP router admin endpoint is reachable (80/8080).".to_string(),
            remediation: "Disable HTTP admin and enforce HTTPS-only management.".to_string(),
        });
    }

    if is_open(443) || is_open(8443) {
        findings.push(Finding {
            severity: Severity::Low,
            title: "HTTPS admin endpoint is reachable (443/8443).".to_string(),
            remediation:
                "Ensure strong admin password/MFA and restrict admin UI to trusted LAN devices."
                    .to_string(),
        });
    }

    if is_open(22) {
        findings.push(Finding {
            severity: Severity::Medium,
            title: "SSH management endpoint is reachable (22).".to_string(),
            remediation:
                "Disable SSH if unused, or enforce keys-only auth and source restrictions."
                    .to_string(),
        });
    }

    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.title.cmp(&b.title))
    });
    findings
}

pub(crate) fn evaluate_findings(open_ports: &[u16]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let has = |port: u16| open_ports.binary_search(&port).is_ok();

    if has(23) {
        findings.push(Finding {
            severity: Severity::Critical,
            title: "Telnet is open (port 23).".to_string(),
            remediation: "Disable Telnet and use SSH with key-based auth.".to_string(),
        });
    }

    if has(21) {
        findings.push(Finding {
            severity: Severity::High,
            title: "FTP is open (port 21).".to_string(),
            remediation: "Disable plain FTP or switch to SFTP/FTPS.".to_string(),
        });
    }

    if has(445) {
        findings.push(Finding {
            severity: Severity::High,
            title: "SMB is open (port 445).".to_string(),
            remediation: "Restrict SMB to trusted devices and disable SMBv1.".to_string(),
        });
    }

    if has(3389) {
        findings.push(Finding {
            severity: Severity::High,
            title: "Remote Desktop is open (port 3389).".to_string(),
            remediation: "Limit RDP to VPN/trusted hosts and enforce MFA/strong passwords."
                .to_string(),
        });
    }

    if has(5900) {
        findings.push(Finding {
            severity: Severity::High,
            title: "VNC is open (port 5900).".to_string(),
            remediation: "Disable if unused, or tunnel via VPN and require strong auth."
                .to_string(),
        });
    }

    if has(6379) {
        findings.push(Finding {
            severity: Severity::Critical,
            title: "Redis is open (port 6379).".to_string(),
            remediation: "Bind Redis to localhost/internal subnet and require authentication."
                .to_string(),
        });
    }

    if has(27017) {
        findings.push(Finding {
            severity: Severity::Critical,
            title: "MongoDB is open (port 27017).".to_string(),
            remediation: "Enable auth, restrict bind IPs, and firewall this service.".to_string(),
        });
    }

    if has(9200) {
        findings.push(Finding {
            severity: Severity::Critical,
            title: "Elasticsearch API is open (port 9200).".to_string(),
            remediation: "Require authentication and lock access to trusted sources only."
                .to_string(),
        });
    }

    if has(11211) {
        findings.push(Finding {
            severity: Severity::Critical,
            title: "Memcached is open (port 11211).".to_string(),
            remediation: "Bind to localhost/private interfaces and firewall external access."
                .to_string(),
        });
    }

    if has(80) && !has(443) {
        findings.push(Finding {
            severity: Severity::Low,
            title: "HTTP is open without HTTPS.".to_string(),
            remediation: "Enable TLS/HTTPS for admin and web interfaces.".to_string(),
        });
    }

    if open_ports.len() >= 20 {
        findings.push(Finding {
            severity: Severity::Medium,
            title: format!("Large attack surface: {} open ports.", open_ports.len()),
            remediation:
                "Close unused ports and restrict services with host/router firewall rules."
                    .to_string(),
        });
    }

    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.title.cmp(&b.title))
    });

    findings
}

pub(crate) fn service_name(port: u16) -> Option<&'static str> {
    match port {
        20 | 21 => Some("FTP"),
        22 => Some("SSH"),
        23 => Some("Telnet"),
        25 => Some("SMTP"),
        53 => Some("DNS"),
        80 => Some("HTTP"),
        110 => Some("POP3"),
        111 => Some("RPC"),
        123 => Some("NTP"),
        135 => Some("MS RPC"),
        139 => Some("NetBIOS"),
        143 => Some("IMAP"),
        443 => Some("HTTPS"),
        445 => Some("SMB"),
        465 => Some("SMTPS"),
        548 => Some("AFP"),
        587 => Some("Submission"),
        631 => Some("IPP"),
        993 => Some("IMAPS"),
        995 => Some("POP3S"),
        1433 => Some("MSSQL"),
        1521 => Some("Oracle"),
        1723 => Some("PPTP"),
        1883 => Some("MQTT"),
        2375 => Some("Docker API"),
        3306 => Some("MySQL"),
        3389 => Some("RDP"),
        5432 => Some("PostgreSQL"),
        5900 => Some("VNC"),
        6379 => Some("Redis"),
        8000 => Some("HTTP alt"),
        8080 => Some("HTTP proxy/alt"),
        8081 => Some("HTTP alt"),
        8443 => Some("HTTPS alt"),
        8888 => Some("HTTP alt"),
        9000 => Some("Dev service"),
        9200 => Some("Elasticsearch"),
        27017 => Some("MongoDB"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{compare_versions, evaluate_findings, fingerprint_services, lookup_cve_hints};

    #[test]
    fn evaluate_findings_flags_telnet() {
        let findings = evaluate_findings(&[22, 23, 80]);
        assert!(findings.iter().any(|f| f.title.contains("Telnet")));
    }

    #[test]
    fn compare_versions_handles_semver_like_values() {
        assert_eq!(
            compare_versions("1.2.3", "1.2.4"),
            Some(std::cmp::Ordering::Less)
        );
        assert_eq!(
            compare_versions("2.4.50", "2.4.49"),
            Some(std::cmp::Ordering::Greater)
        );
        assert_eq!(
            compare_versions("1.0.2k", "1.0.2"),
            Some(std::cmp::Ordering::Equal)
        );
    }

    #[test]
    fn fingerprint_and_cve_lookup_work_for_apache() {
        let banners = vec![(80_u16, "Server: Apache/2.4.49 (Unix)".to_string())];
        let fingerprints = fingerprint_services(&banners);
        assert!(fingerprints
            .iter()
            .any(|fp| fp.product.eq_ignore_ascii_case("apache")));
        let hints = lookup_cve_hints(&fingerprints);
        assert!(hints.iter().any(|hint| hint.cve == "CVE-2021-41773"));
    }
}
