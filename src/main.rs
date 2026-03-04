mod history;
mod inventory;
mod models;
mod scanner;
mod security;
mod tui;

use clap::{Args as ClapArgs, Parser, Subcommand};
use dialoguer::{theme::ColorfulTheme, Input, Select};
use std::net::{IpAddr, Ipv4Addr};
use std::process;
use std::time::{Duration, Instant};

use crate::history::report_history_for_results;
use crate::models::{DiscoveredDevice, DiscoveryMode, Target, UdpState};
use crate::security::{
    evaluate_findings, evaluate_wan_findings, fingerprint_services, lookup_cve_hints,
    print_security_scorecard, service_name,
};

pub(crate) const DISCOVERY_PORTS: &str = "22,53,80,139,443,445,548,631,3389,8000,8080,8443";
pub(crate) const QUICK_PORTS: &str =
    "1-1024,1433,1521,1723,1883,2375,3306,3389,5432,5900,6379,8080,8443,9000,9200,27017";
pub(crate) const STANDARD_PORTS: &str = "1-10000";
pub(crate) const THOROUGH_PORTS: &str = "1-65535";
pub(crate) const MAX_INTERACTIVE_HOSTS: u64 = 4096;
pub(crate) const MAX_DIRECT_HOSTS: u64 = 65536;
pub(crate) const DISCOVERY_TIMEOUT_PASS1_MS: u64 = 200;
pub(crate) const DISCOVERY_TIMEOUT_PASS2_MS: u64 = 450;
pub(crate) const PORT_TEST_DEFAULT_RETRIES: u8 = 2;
pub(crate) const PORT_TEST_CONCURRENCY: usize = 256;

#[derive(Debug, Parser)]
#[command(
    author,
    version,
    about = "Simple interactive TCP port scanner for home network checks"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Start the full-screen terminal UI
    Tui,
    /// One-shot scan of a target IP or IPv4 CIDR
    Scan(ScanArgs),
    /// Test specific ports on one IP with open/closed output
    TestPorts(PortTestArgs),
    /// Optional WAN exposure check (UPnP + router-facing risk pass)
    WanCheck(WanCheckArgs),
    /// Start the simple guided scanner UX
    Interactive,
}

#[derive(Debug, Clone, ClapArgs)]
struct ScanArgs {
    /// IP address (example: 192.168.1.12) or CIDR (example: 192.168.1.0/24)
    target: String,

    /// Port list and/or ranges (example: 22,80,443,8000-8100)
    #[arg(short, long, default_value = "1-1024")]
    ports: String,

    /// Connection timeout per port in milliseconds
    #[arg(short = 't', long, default_value_t = 300)]
    timeout_ms: u64,

    /// Max concurrent port probes per host
    #[arg(long, default_value_t = 512)]
    port_concurrency: usize,

    /// Max hosts scanned at the same time (CIDR scans)
    #[arg(long, default_value_t = 16)]
    host_concurrency: usize,

    /// Also print hosts with no open ports
    #[arg(long)]
    show_closed_hosts: bool,

    /// Also run UDP common-port probe (53,123,161,1900,5353,...) per host
    #[arg(long)]
    udp_common: bool,
}

#[derive(Debug, Clone, ClapArgs)]
struct PortTestArgs {
    /// IP address to test (example: 192.168.1.12)
    target: String,

    /// Port list and/or ranges (example: 22,80,443,8000-8100)
    #[arg(short, long, default_value = "22,80,443")]
    ports: String,

    /// Connection timeout per port in milliseconds
    #[arg(short = 't', long, default_value_t = 300)]
    timeout_ms: u64,

    /// Attempts per port before reporting closed/filtered
    #[arg(short = 'r', long, default_value_t = PORT_TEST_DEFAULT_RETRIES)]
    retries: u8,
}

#[derive(Debug, Clone, ClapArgs)]
struct WanCheckArgs {
    /// Gateway IP (auto-detected if omitted)
    #[arg(long)]
    gateway: Option<Ipv4Addr>,

    /// Connection timeout per probe in milliseconds
    #[arg(short = 't', long, default_value_t = 400)]
    timeout_ms: u64,
}

#[derive(Debug, Copy, Clone)]
enum DeepProfile {
    Quick,
    Standard,
    Thorough,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    let result = match cli.command {
        Some(Command::Tui) => tui::run_tui().await,
        Some(Command::Scan(args)) => run_scan_command(args).await,
        Some(Command::TestPorts(args)) => run_port_test_command(args).await,
        Some(Command::WanCheck(args)) => run_wan_check_command(args).await,
        Some(Command::Interactive) => run_interactive().await,
        None => tui::run_tui().await,
    };

    if let Err(err) = result {
        eprintln!("{err}");
        process::exit(1);
    }
}

async fn run_interactive() -> Result<(), String> {
    let theme = ColorfulTheme::default();

    println!("Home Network Security Scanner");
    println!("Start with 'Scan All', then deep-scan each discovered device.\n");

    loop {
        let items = [
            "Scan All (auto-detect home network)",
            "Scan specific IP/CIDR",
            "Test specific port(s) on one host",
            "WAN exposure check (UPnP/router-facing risk pass)",
            "Exit",
        ];

        let choice = Select::with_theme(&theme)
            .with_prompt("Choose an action")
            .items(items)
            .default(0)
            .interact()
            .map_err(|e| format!("Menu error: {e}"))?;

        match choice {
            0 => scan_all_flow(&theme).await?,
            1 => scan_custom_flow(&theme).await?,
            2 => port_test_prompt_flow(&theme, None).await?,
            3 => wan_check_prompt_flow(&theme).await?,
            _ => break,
        }
    }

    Ok(())
}

async fn scan_custom_flow(theme: &ColorfulTheme) -> Result<(), String> {
    let target: String = Input::with_theme(theme)
        .with_prompt("Target IP or CIDR")
        .interact_text()
        .map_err(|e| format!("Input error: {e}"))?;

    let ports: String = Input::with_theme(theme)
        .with_prompt("Ports")
        .default("1-1024".to_string())
        .interact_text()
        .map_err(|e| format!("Input error: {e}"))?;

    let timeout_ms: u64 = Input::with_theme(theme)
        .with_prompt("Timeout (ms)")
        .default(300)
        .interact_text()
        .map_err(|e| format!("Input error: {e}"))?;

    let args = ScanArgs {
        target,
        ports,
        timeout_ms,
        port_concurrency: 512,
        host_concurrency: 16,
        show_closed_hosts: false,
        udp_common: false,
    };

    run_scan_command(args).await
}

async fn scan_all_flow(theme: &ColorfulTheme) -> Result<(), String> {
    let mut cidr: String = Input::with_theme(theme)
        .with_prompt("Home network CIDR")
        .default(inventory::default_home_cidr())
        .interact_text()
        .map_err(|e| format!("Input error: {e}"))?;

    loop {
        let network =
            match scanner::parse_target(&cidr).map_err(|err| format!("Invalid target: {err}"))? {
                Target::Network(network) => network,
                Target::Single(_) => {
                    println!("Scan All expects CIDR notation (example: 192.168.1.0/24).\n");
                    cidr = Input::with_theme(theme)
                        .with_prompt("Home network CIDR")
                        .default(inventory::default_home_cidr())
                        .interact_text()
                        .map_err(|e| format!("Input error: {e}"))?;
                    continue;
                }
            };

        let estimated_hosts = scanner::estimate_network_hosts(&network);
        if estimated_hosts > MAX_INTERACTIVE_HOSTS {
            println!(
                "Network {network} has about {estimated_hosts} hosts.\nInteractive mode is capped at {MAX_INTERACTIVE_HOSTS} hosts for speed."
            );

            let items = ["Enter smaller CIDR", "Back to main menu"];
            let choice = Select::with_theme(theme)
                .with_prompt("Choose an action")
                .items(items)
                .default(0)
                .interact()
                .map_err(|e| format!("Menu error: {e}"))?;

            if choice == 0 {
                cidr = Input::with_theme(theme)
                    .with_prompt("Home network CIDR")
                    .default(cidr.clone())
                    .interact_text()
                    .map_err(|e| format!("Input error: {e}"))?;
                continue;
            }

            return Ok(());
        }

        let mode = prompt_discovery_mode(theme, DiscoveryMode::StrictInventory)?;

        println!("\nDiscovering devices on {network}...");
        let started = Instant::now();
        let discovered = inventory::discover_devices(
            network,
            mode,
            DISCOVERY_PORTS,
            DISCOVERY_TIMEOUT_PASS1_MS,
            DISCOVERY_TIMEOUT_PASS2_MS,
            MAX_INTERACTIVE_HOSTS,
        )
        .await?;

        println!(
            "Discovery complete in {:.2?}. {} device(s) found.\n",
            started.elapsed(),
            discovered.len()
        );

        let history_rows: Vec<(IpAddr, Vec<u16>)> = discovered
            .iter()
            .map(|device| (device.ip, device.open_ports.clone()))
            .collect();
        report_history_for_results(
            &format!("discovery:{}:{}", network, discovery_mode_key(mode)),
            &history_rows,
            "Discovery diff vs previous run",
        );

        if discovered.is_empty() {
            let items = ["Rescan", "Change CIDR", "Back to main menu"];
            let choice = Select::with_theme(theme)
                .with_prompt("No responsive devices found on common ports")
                .items(items)
                .default(0)
                .interact()
                .map_err(|e| format!("Menu error: {e}"))?;

            match choice {
                0 => continue,
                1 => {
                    cidr = Input::with_theme(theme)
                        .with_prompt("Home network CIDR")
                        .default(cidr.clone())
                        .interact_text()
                        .map_err(|e| format!("Input error: {e}"))?;
                    continue;
                }
                _ => return Ok(()),
            }
        }

        loop {
            let mut items: Vec<String> = discovered.iter().map(format_device_row).collect();
            items.push("Rescan network".to_string());
            items.push("Change CIDR".to_string());
            items.push("Change discovery mode".to_string());
            items.push("Back to main menu".to_string());

            let selection = Select::with_theme(theme)
                .with_prompt("Select a device to deep scan")
                .items(&items)
                .default(0)
                .interact()
                .map_err(|e| format!("Menu error: {e}"))?;

            if selection < discovered.len() {
                deep_scan_flow(theme, discovered[selection].ip).await?;
                continue;
            }

            if selection == discovered.len() {
                break;
            }

            if selection == discovered.len() + 1 {
                cidr = Input::with_theme(theme)
                    .with_prompt("Home network CIDR")
                    .default(cidr.clone())
                    .interact_text()
                    .map_err(|e| format!("Input error: {e}"))?;
                break;
            }

            if selection == discovered.len() + 2 {
                break;
            }

            return Ok(());
        }
    }
}

fn prompt_discovery_mode(
    theme: &ColorfulTheme,
    default_mode: DiscoveryMode,
) -> Result<DiscoveryMode, String> {
    let items = [
        "Fast discovery (hosts with open common ports only)",
        "Strict inventory mode (ping/ARP + open ports)",
    ];
    let default = match default_mode {
        DiscoveryMode::Fast => 0,
        DiscoveryMode::StrictInventory => 1,
    };

    let choice = Select::with_theme(theme)
        .with_prompt("Discovery mode")
        .items(items)
        .default(default)
        .interact()
        .map_err(|e| format!("Menu error: {e}"))?;

    Ok(match choice {
        0 => DiscoveryMode::Fast,
        _ => DiscoveryMode::StrictInventory,
    })
}

fn discovery_mode_key(mode: DiscoveryMode) -> &'static str {
    match mode {
        DiscoveryMode::Fast => "fast",
        DiscoveryMode::StrictInventory => "strict-inventory",
    }
}

fn format_device_row(device: &DiscoveredDevice) -> String {
    if device.open_ports.is_empty() {
        return format!(
            "{} | reachable by inventory, no common TCP ports open",
            device.ip
        );
    }

    let preview = device
        .open_ports
        .iter()
        .take(6)
        .map(|port| {
            if let Some(service) = service_name(*port) {
                format!("{port} ({service})")
            } else {
                port.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(", ");

    let remaining = device.open_ports.len().saturating_sub(6);
    let tag = if device.inventory_seen {
        "inventory+ports"
    } else {
        "ports"
    };
    if remaining > 0 {
        format!(
            "{} | [{}] {} open common ports: {} (+{} more)",
            device.ip,
            tag,
            device.open_ports.len(),
            preview,
            remaining
        )
    } else {
        format!(
            "{} | [{}] {} open common ports: {}",
            device.ip,
            tag,
            device.open_ports.len(),
            preview
        )
    }
}

async fn deep_scan_flow(theme: &ColorfulTheme, ip: IpAddr) -> Result<(), String> {
    loop {
        let items = [
            "Quick deep scan (common risky services)",
            "Standard deep scan (ports 1-10000)",
            "Thorough deep scan (full TCP 1-65535)",
            "Test specific ports (open/closed)",
            "Back",
        ];

        let selection = Select::with_theme(theme)
            .with_prompt(format!("Deep scan options for {ip}"))
            .items(items)
            .default(0)
            .interact()
            .map_err(|e| format!("Menu error: {e}"))?;

        let profile = match selection {
            0 => Some(DeepProfile::Quick),
            1 => Some(DeepProfile::Standard),
            2 => Some(DeepProfile::Thorough),
            3 => {
                port_test_prompt_flow(theme, Some(ip)).await?;
                continue;
            }
            _ => return Ok(()),
        };

        let Some(profile) = profile else {
            return Ok(());
        };

        run_deep_scan(ip, profile).await?;

        let after_items = ["Run another profile", "Back to device list"];
        let after = Select::with_theme(theme)
            .with_prompt("Next step")
            .items(after_items)
            .default(1)
            .interact()
            .map_err(|e| format!("Menu error: {e}"))?;

        if after == 1 {
            return Ok(());
        }
    }
}

async fn run_deep_scan(ip: IpAddr, profile: DeepProfile) -> Result<(), String> {
    let (name, port_spec, timeout_ms, port_concurrency, udp_common) = match profile {
        DeepProfile::Quick => ("Quick deep scan", QUICK_PORTS, 250_u64, 512_usize, true),
        DeepProfile::Standard => (
            "Standard deep scan",
            STANDARD_PORTS,
            300_u64,
            768_usize,
            true,
        ),
        DeepProfile::Thorough => (
            "Thorough deep scan",
            THOROUGH_PORTS,
            300_u64,
            1024_usize,
            true,
        ),
    };

    let ports = scanner::parse_ports(port_spec).expect("valid static profile port list");

    println!("\n{name} running on {ip} ...");
    let started = Instant::now();

    let results = scanner::execute_scan(
        Target::Single(ip),
        ports,
        timeout_ms,
        port_concurrency,
        1,
        1,
    )
    .await?;

    let open_ports = results
        .into_iter()
        .next()
        .map(|(_, ports)| ports)
        .unwrap_or_default();
    let history_rows = vec![(ip, open_ports.clone())];

    println!(
        "Completed in {:.2?}. {} open TCP port(s) found.",
        started.elapsed(),
        open_ports.len()
    );

    println!("\nOpen ports:");
    if open_ports.is_empty() {
        println!("  - none");
    } else {
        for port in &open_ports {
            match service_name(*port) {
                Some(service) => println!("  - {port} ({service})"),
                None => println!("  - {port}"),
            }
        }
    }

    let findings = evaluate_findings(&open_ports);
    if findings.is_empty() {
        println!(
            "\nSecurity findings: no obvious high-risk services detected from port data alone."
        );
    } else {
        println!("\nSecurity findings:");
        for finding in &findings {
            println!("  [{}] {}", finding.severity, finding.title);
            println!("      Fix: {}", finding.remediation);
        }
    }

    let mut fingerprints = Vec::new();
    let mut cve_hints = Vec::new();
    let banners = scanner::collect_banners(ip, &open_ports, timeout_ms).await;
    if !banners.is_empty() {
        println!("\nService banners (best effort):");
        for (port, banner) in &banners {
            println!("  - {port}: {banner}");
        }
        fingerprints = fingerprint_services(&banners);
        cve_hints = lookup_cve_hints(&fingerprints);
    }

    if !fingerprints.is_empty() {
        println!("\nService version detection:");
        for fp in &fingerprints {
            match &fp.version {
                Some(version) => println!(
                    "  - port {}: {} {} (from banner: {})",
                    fp.port, fp.product, version, fp.banner
                ),
                None => println!(
                    "  - port {}: {} (from banner: {})",
                    fp.port, fp.product, fp.banner
                ),
            }
        }
    }

    if !cve_hints.is_empty() {
        println!("\nPotential CVE matches (banner/version heuristics):");
        for hint in &cve_hints {
            println!("  [{}] {} - {}", hint.severity, hint.cve, hint.summary);
            println!("      Evidence: {}", hint.evidence);
            println!("      Fix: {}", hint.remediation);
        }
    } else {
        println!("\nPotential CVE matches: none detected from banner heuristics.");
    }

    let mut udp_responsive_ports = Vec::new();
    if udp_common {
        let udp_results = scanner::scan_udp_common_ports(
            ip,
            Duration::from_millis(timeout_ms.max(scanner::UDP_SCAN_TIMEOUT_MS)),
        )
        .await;
        udp_responsive_ports = udp_results
            .iter()
            .filter(|result| matches!(result.state, UdpState::Responsive))
            .map(|result| result.port)
            .collect();

        println!("\nUDP common-port probe:");
        if udp_results.is_empty() {
            println!("  - no UDP results");
        } else {
            for result in &udp_results {
                let service = service_name(result.port).unwrap_or("unknown");
                println!("  - {:>5} ({:<12}) {}", result.port, service, result.state);
            }
        }
    }

    print_security_scorecard(&open_ports, &udp_responsive_ports, &findings, &cve_hints);

    println!(
        "\nNext checks: patch firmware/software, disable unused services, enforce strong passwords/MFA, and run scans regularly.\n"
    );

    report_history_for_results(
        &format!("deep-scan:{ip}:{port_spec}"),
        &history_rows,
        "Deep scan diff vs previous run",
    );

    Ok(())
}

async fn run_port_test_command(args: PortTestArgs) -> Result<(), String> {
    let ip: IpAddr = args
        .target
        .parse()
        .map_err(|_| format!("Invalid target IP: '{}'", args.target))?;
    run_port_test(ip, &args.ports, args.timeout_ms, args.retries).await
}

async fn port_test_prompt_flow(
    theme: &ColorfulTheme,
    default_ip: Option<IpAddr>,
) -> Result<(), String> {
    let target_default = default_ip.map(|ip| ip.to_string()).unwrap_or_default();
    let mut target_prompt = Input::<String>::with_theme(theme);
    target_prompt = target_prompt.with_prompt("Target IP");
    if !target_default.is_empty() {
        target_prompt = target_prompt.default(target_default);
    }
    let target = target_prompt
        .interact_text()
        .map_err(|e| format!("Input error: {e}"))?;

    let ports: String = Input::with_theme(theme)
        .with_prompt("Ports to test")
        .default("22,80,443".to_string())
        .interact_text()
        .map_err(|e| format!("Input error: {e}"))?;

    let timeout_ms: u64 = Input::with_theme(theme)
        .with_prompt("Timeout (ms)")
        .default(350)
        .interact_text()
        .map_err(|e| format!("Input error: {e}"))?;

    let retries: u8 = Input::with_theme(theme)
        .with_prompt("Retries per port")
        .default(PORT_TEST_DEFAULT_RETRIES)
        .interact_text()
        .map_err(|e| format!("Input error: {e}"))?;

    let ip: IpAddr = target
        .parse()
        .map_err(|_| format!("Invalid target IP: '{target}'"))?;
    run_port_test(ip, &ports, timeout_ms, retries).await
}

async fn run_port_test(
    ip: IpAddr,
    port_spec: &str,
    timeout_ms: u64,
    retries: u8,
) -> Result<(), String> {
    let ports =
        scanner::parse_ports(port_spec).map_err(|err| format!("Invalid --ports value: {err}"))?;
    let retries = retries.max(1);
    let timeout_duration = Duration::from_millis(timeout_ms);
    let started = Instant::now();

    println!(
        "Testing {} port(s) on {} (timeout={}ms, retries={})",
        ports.len(),
        ip,
        timeout_ms,
        retries
    );

    let results =
        scanner::test_ports(ip, ports, timeout_duration, retries, PORT_TEST_CONCURRENCY).await;
    let mut open_count = 0_usize;

    println!("\nPort test results:");
    for result in &results {
        let status = if result.open {
            "OPEN"
        } else {
            "CLOSED/FILTERED"
        };
        let latency_ms = result.latency.as_secs_f64() * 1000.0;
        match &result.banner {
            Some(banner) => println!(
                "  - {:>5} {:<14} {:>7.1} ms | {}",
                result.port, status, latency_ms, banner
            ),
            None => println!(
                "  - {:>5} {:<14} {:>7.1} ms",
                result.port, status, latency_ms
            ),
        }
        if result.open {
            open_count += 1;
        }
    }

    println!(
        "\nDone in {:.2?}. Open: {}. Closed/filtered: {}.\n",
        started.elapsed(),
        open_count,
        results.len().saturating_sub(open_count)
    );

    let open_ports = results
        .iter()
        .filter(|result| result.open)
        .map(|result| result.port)
        .collect::<Vec<_>>();
    let findings = evaluate_findings(&open_ports);
    let banner_pairs = results
        .iter()
        .filter_map(|result| {
            result
                .banner
                .as_ref()
                .map(|banner| (result.port, banner.clone()))
        })
        .collect::<Vec<_>>();
    let fingerprints = fingerprint_services(&banner_pairs);
    let cve_hints = lookup_cve_hints(&fingerprints);
    let udp_results = scanner::scan_udp_common_ports(
        ip,
        Duration::from_millis(timeout_ms.max(scanner::UDP_SCAN_TIMEOUT_MS)),
    )
    .await;
    let udp_responsive_ports = udp_results
        .iter()
        .filter(|result| matches!(result.state, UdpState::Responsive))
        .map(|result| result.port)
        .collect::<Vec<_>>();

    if !fingerprints.is_empty() {
        println!("Service version detection:");
        for fp in &fingerprints {
            match &fp.version {
                Some(version) => println!("  - port {}: {} {}", fp.port, fp.product, version),
                None => println!("  - port {}: {}", fp.port, fp.product),
            }
        }
    }
    if !cve_hints.is_empty() {
        println!("Potential CVE matches:");
        for hint in &cve_hints {
            println!("  [{}] {} - {}", hint.severity, hint.cve, hint.summary);
        }
    }
    print_security_scorecard(&open_ports, &udp_responsive_ports, &findings, &cve_hints);

    let history_rows = vec![(
        ip,
        results.iter().filter(|r| r.open).map(|r| r.port).collect(),
    )];
    report_history_for_results(
        &format!(
            "port-test:{ip}:{}",
            scanner::normalized_port_spec(port_spec)
        ),
        &history_rows,
        "Port test diff vs previous run",
    );

    Ok(())
}

async fn wan_check_prompt_flow(theme: &ColorfulTheme) -> Result<(), String> {
    let detected_gateway = inventory::detect_default_gateway().await;

    let mut gateway_prompt = Input::<String>::with_theme(theme);
    gateway_prompt = gateway_prompt.with_prompt("Gateway IP (blank = auto-detect)");
    if let Some(gateway) = detected_gateway {
        gateway_prompt = gateway_prompt.default(gateway.to_string());
    }
    let gateway_raw = gateway_prompt
        .interact_text()
        .map_err(|e| format!("Input error: {e}"))?;

    let timeout_ms: u64 = Input::with_theme(theme)
        .with_prompt("Probe timeout (ms)")
        .default(400)
        .interact_text()
        .map_err(|e| format!("Input error: {e}"))?;

    let gateway = if gateway_raw.trim().is_empty() {
        None
    } else {
        Some(
            gateway_raw
                .trim()
                .parse::<Ipv4Addr>()
                .map_err(|_| format!("Invalid gateway IP: '{}'", gateway_raw.trim()))?,
        )
    };

    run_wan_check_command(WanCheckArgs {
        gateway,
        timeout_ms,
    })
    .await
}

async fn run_wan_check_command(args: WanCheckArgs) -> Result<(), String> {
    let gateway = match args.gateway {
        Some(gateway) => gateway,
        None => inventory::detect_default_gateway().await.ok_or_else(|| {
            "Could not auto-detect default gateway. Re-run with --gateway <IP>.".to_string()
        })?,
    };

    let gateway_ip = IpAddr::V4(gateway);
    let timeout_duration = Duration::from_millis(args.timeout_ms);
    let management_ports = vec![22, 23, 53, 80, 443, 7547, 8080, 8443];

    println!("WAN exposure check");
    println!("Gateway: {gateway}");
    println!("Testing router-facing management ports and UPnP behavior...\n");

    let started = Instant::now();
    let port_results = scanner::test_ports(
        gateway_ip,
        management_ports.clone(),
        timeout_duration,
        2,
        64,
    )
    .await;
    let upnp_devices =
        inventory::discover_upnp_devices(Duration::from_secs(3), Some(gateway)).await;

    println!("Gateway management port status:");
    for result in &port_results {
        let status = if result.open {
            "OPEN"
        } else {
            "closed/filtered"
        };
        match service_name(result.port) {
            Some(service) => println!("  - {:>5} ({:<12}) {}", result.port, service, status),
            None => println!("  - {:>5} {}", result.port, status),
        }
    }

    if upnp_devices.is_empty() {
        println!("\nUPnP discovery: no IGD/UPnP response detected.");
    } else {
        println!(
            "\nUPnP discovery: {} device response(s) detected (router may allow port mappings).",
            upnp_devices.len()
        );
        for device in upnp_devices.iter().take(3) {
            let location = device.location.as_deref().unwrap_or("unknown-location");
            let server = device.server.as_deref().unwrap_or("unknown-server");
            let st = device.st.as_deref().unwrap_or("unknown-st");
            println!("  - ST={st} | SERVER={server} | LOCATION={location}");
        }
    }

    let findings = evaluate_wan_findings(&port_results, &upnp_devices);
    if findings.is_empty() {
        println!("\nWAN risk findings: no obvious router-facing risks detected from this pass.");
    } else {
        println!("\nWAN risk findings:");
        for finding in &findings {
            println!("  [{}] {}", finding.severity, finding.title);
            println!("      Fix: {}", finding.remediation);
        }
    }

    let open_ports: Vec<u16> = port_results
        .iter()
        .filter(|result| result.open)
        .map(|result| result.port)
        .collect();
    let history_rows = vec![(gateway_ip, open_ports)];
    report_history_for_results(
        &format!("wan-check:{gateway}"),
        &history_rows,
        "WAN check diff vs previous run",
    );

    print_security_scorecard(&history_rows[0].1, &[], &findings, &[]);

    println!("\nDone in {:.2?}.\n", started.elapsed());
    Ok(())
}

async fn run_scan_command(args: ScanArgs) -> Result<(), String> {
    let ports =
        scanner::parse_ports(&args.ports).map_err(|err| format!("Invalid --ports value: {err}"))?;
    let target =
        scanner::parse_target(&args.target).map_err(|err| format!("Invalid target: {err}"))?;

    let host_count = scanner::estimate_target_hosts(&target);
    if host_count > MAX_DIRECT_HOSTS {
        return Err(format!(
            "Target expands to about {host_count} hosts, which is above the direct scan limit ({MAX_DIRECT_HOSTS}). Use a smaller CIDR."
        ));
    }

    println!(
        "Scanning {} host(s), {} TCP port(s) each, timeout={}ms{}",
        host_count,
        ports.len(),
        args.timeout_ms,
        if args.udp_common {
            ", udp_common=on"
        } else {
            ""
        }
    );

    let started = Instant::now();
    let results = scanner::execute_scan(
        target,
        ports,
        args.timeout_ms,
        args.port_concurrency,
        args.host_concurrency,
        MAX_DIRECT_HOSTS,
    )
    .await?;

    let (hosts_with_open_ports, total_open_ports) =
        print_scan_results(&results, args.show_closed_hosts);

    println!(
        "\nDone in {:.2?}. Hosts with open ports: {}. Total open ports found: {}.",
        started.elapsed(),
        hosts_with_open_ports,
        total_open_ports
    );

    report_history_for_results(
        &format!(
            "scan:{}:{}",
            args.target,
            scanner::normalized_port_spec(&args.ports)
        ),
        &results,
        "One-shot scan diff vs previous run",
    );

    if args.udp_common {
        println!("\nUDP common-port probe results:");
        let mut udp_responsive_total = 0_usize;
        for (ip, _tcp_ports) in &results {
            let udp_results = scanner::scan_udp_common_ports(
                *ip,
                Duration::from_millis(args.timeout_ms.max(scanner::UDP_SCAN_TIMEOUT_MS)),
            )
            .await;
            let responsive = udp_results
                .iter()
                .filter(|result| matches!(result.state, UdpState::Responsive))
                .map(|result| result.port)
                .collect::<Vec<_>>();
            if responsive.is_empty() {
                if args.show_closed_hosts {
                    println!("{ip}: no responsive UDP common ports");
                }
                continue;
            }

            udp_responsive_total += responsive.len();
            let rendered = responsive
                .iter()
                .map(|port| port.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            println!("{ip}: UDP responsive [{rendered}]");
        }
        println!("UDP responsive ports found: {udp_responsive_total}");
    }

    Ok(())
}

fn print_scan_results(results: &[(IpAddr, Vec<u16>)], show_closed_hosts: bool) -> (usize, usize) {
    let mut hosts_with_open_ports = 0_usize;
    let mut total_open_ports = 0_usize;

    for (ip, open_ports) in results {
        if open_ports.is_empty() {
            if show_closed_hosts {
                println!("{ip}: no open ports found");
            }
            continue;
        }

        hosts_with_open_ports += 1;
        total_open_ports += open_ports.len();

        let rendered = open_ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        println!("{ip}: OPEN [{rendered}]");
    }

    (hosts_with_open_ports, total_open_ports)
}
