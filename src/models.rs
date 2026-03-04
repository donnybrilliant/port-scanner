use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

#[derive(Debug)]
pub(crate) enum Target {
    Single(IpAddr),
    Network(Ipv4Net),
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum DiscoveryMode {
    Fast,
    StrictInventory,
}

#[derive(Debug, Clone)]
pub(crate) struct DiscoveredDevice {
    pub(crate) ip: IpAddr,
    pub(crate) open_ports: Vec<u16>,
    pub(crate) inventory_seen: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct PortCheckResult {
    pub(crate) port: u16,
    pub(crate) open: bool,
    pub(crate) latency: Duration,
    pub(crate) banner: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) enum UdpState {
    Responsive,
    NoResponse,
    Error,
}

impl fmt::Display for UdpState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Responsive => write!(f, "RESPONSIVE"),
            Self::NoResponse => write!(f, "NO-RESPONSE"),
            Self::Error => write!(f, "ERROR"),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct UdpPortResult {
    pub(crate) port: u16,
    pub(crate) state: UdpState,
}

#[derive(Debug, Copy, Clone, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Low => write!(f, "LOW"),
            Self::Medium => write!(f, "MEDIUM"),
            Self::High => write!(f, "HIGH"),
            Self::Critical => write!(f, "CRITICAL"),
        }
    }
}

impl Severity {
    pub(crate) fn weight(self) -> i32 {
        match self {
            Self::Critical => 25,
            Self::High => 15,
            Self::Medium => 8,
            Self::Low => 3,
        }
    }
}

#[derive(Debug)]
pub(crate) struct Finding {
    pub(crate) severity: Severity,
    pub(crate) title: String,
    pub(crate) remediation: String,
}

#[derive(Debug, Clone)]
pub(crate) struct ServiceFingerprint {
    pub(crate) port: u16,
    pub(crate) product: String,
    pub(crate) version: Option<String>,
    pub(crate) banner: String,
}

#[derive(Debug, Clone)]
pub(crate) struct CveHint {
    pub(crate) severity: Severity,
    pub(crate) cve: String,
    pub(crate) summary: String,
    pub(crate) remediation: String,
    pub(crate) evidence: String,
}

#[derive(Debug, Clone)]
pub(crate) struct UpnpDevice {
    pub(crate) location: Option<String>,
    pub(crate) server: Option<String>,
    pub(crate) st: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub(crate) struct HostSnapshot {
    pub(crate) ip: String,
    pub(crate) open_ports: Vec<u16>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub(crate) struct ScanSnapshot {
    pub(crate) scope: String,
    pub(crate) timestamp_unix: u64,
    pub(crate) hosts: Vec<HostSnapshot>,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub(crate) struct HistoryStore {
    pub(crate) snapshots: Vec<ScanSnapshot>,
}

#[derive(Debug, Clone)]
pub(crate) struct PortDelta {
    pub(crate) ip: String,
    pub(crate) port: u16,
}

#[derive(Debug, Clone)]
pub(crate) struct HistoryDiff {
    pub(crate) previous_timestamp_unix: u64,
    pub(crate) newly_opened: Vec<PortDelta>,
    pub(crate) newly_closed: Vec<PortDelta>,
}
