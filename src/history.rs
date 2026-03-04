use crate::models::{HistoryDiff, HistoryStore, HostSnapshot, PortDelta, ScanSnapshot};
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

const HISTORY_MAX_SNAPSHOTS: usize = 300;

fn history_path() -> PathBuf {
    if let Ok(path) = env::var("RUST_PORT_SCANNER_HISTORY") {
        return PathBuf::from(path);
    }
    PathBuf::from(".rust-port-scanner/history.json")
}

pub(crate) fn report_history_for_results(scope: &str, results: &[(IpAddr, Vec<u16>)], label: &str) {
    match record_history_snapshot(scope, results) {
        Ok(None) => {
            println!("{}: baseline saved (no previous snapshot).\n", label);
        }
        Ok(Some(diff)) => print_history_diff(label, &diff),
        Err(err) => {
            println!("{}: unavailable ({err}).\n", label);
        }
    }
}

pub(crate) fn record_history_for_results(
    scope: &str,
    results: &[(IpAddr, Vec<u16>)],
) -> Result<Option<HistoryDiff>, String> {
    record_history_snapshot(scope, results)
}

fn print_history_diff(label: &str, diff: &HistoryDiff) {
    println!(
        "{label}: compared with previous snapshot at unix={} ",
        diff.previous_timestamp_unix
    );
    if diff.newly_opened.is_empty() && diff.newly_closed.is_empty() {
        println!("  No port changes since previous snapshot.\n");
        return;
    }

    if diff.newly_opened.is_empty() {
        println!("  Newly opened ports: none");
    } else {
        println!("  Newly opened ports:");
        for delta in diff.newly_opened.iter().take(30) {
            println!("    + {}:{}", delta.ip, delta.port);
        }
        if diff.newly_opened.len() > 30 {
            println!("    + ... {} more", diff.newly_opened.len() - 30);
        }
    }

    if diff.newly_closed.is_empty() {
        println!("  Newly closed ports: none\n");
    } else {
        println!("  Newly closed ports:");
        for delta in diff.newly_closed.iter().take(30) {
            println!("    - {}:{}", delta.ip, delta.port);
        }
        if diff.newly_closed.len() > 30 {
            println!("    - ... {} more", diff.newly_closed.len() - 30);
        }
        println!();
    }
}

fn record_history_snapshot(
    scope: &str,
    results: &[(IpAddr, Vec<u16>)],
) -> Result<Option<HistoryDiff>, String> {
    let path = history_path();
    let mut store = load_history_store(&path)?;
    let current = build_snapshot(scope, results);
    let previous = store
        .snapshots
        .iter()
        .rev()
        .find(|snapshot| snapshot.scope == scope)
        .cloned();

    let diff = previous
        .as_ref()
        .map(|prev| compute_history_diff(prev, &current));

    store.snapshots.push(current);
    if store.snapshots.len() > HISTORY_MAX_SNAPSHOTS {
        let remove = store.snapshots.len() - HISTORY_MAX_SNAPSHOTS;
        store.snapshots.drain(0..remove);
    }

    save_history_store(&path, &store)?;
    Ok(diff)
}

fn load_history_store(path: &Path) -> Result<HistoryStore, String> {
    if !path.exists() {
        return Ok(HistoryStore::default());
    }

    let raw = fs::read_to_string(path)
        .map_err(|e| format!("cannot read history file {}: {e}", path.display()))?;
    if raw.trim().is_empty() {
        return Ok(HistoryStore::default());
    }

    serde_json::from_str(&raw)
        .map_err(|e| format!("cannot parse history file {}: {e}", path.display()))
}

fn save_history_store(path: &Path, store: &HistoryStore) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create history directory {}: {e}", parent.display()))?;
    }

    let serialized = serde_json::to_string_pretty(store)
        .map_err(|e| format!("cannot serialize history store: {e}"))?;
    fs::write(path, serialized)
        .map_err(|e| format!("cannot write history file {}: {e}", path.display()))
}

fn build_snapshot(scope: &str, results: &[(IpAddr, Vec<u16>)]) -> ScanSnapshot {
    let mut hosts = Vec::new();

    for (ip, ports) in results {
        let mut unique_ports: Vec<u16> = ports
            .iter()
            .copied()
            .filter(|port| *port > 0)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        unique_ports.sort_unstable();

        if !unique_ports.is_empty() {
            hosts.push(HostSnapshot {
                ip: ip.to_string(),
                open_ports: unique_ports,
            });
        }
    }

    hosts.sort_by(|a, b| a.ip.cmp(&b.ip));

    let timestamp_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_else(|_| Duration::from_secs(0))
        .as_secs();

    ScanSnapshot {
        scope: scope.to_string(),
        timestamp_unix,
        hosts,
    }
}

pub(crate) fn compute_history_diff(previous: &ScanSnapshot, current: &ScanSnapshot) -> HistoryDiff {
    let previous_ports = flatten_snapshot_ports(previous);
    let current_ports = flatten_snapshot_ports(current);

    let newly_opened = current_ports
        .difference(&previous_ports)
        .map(|(ip, port)| PortDelta {
            ip: ip.clone(),
            port: *port,
        })
        .collect::<Vec<_>>();

    let newly_closed = previous_ports
        .difference(&current_ports)
        .map(|(ip, port)| PortDelta {
            ip: ip.clone(),
            port: *port,
        })
        .collect::<Vec<_>>();

    HistoryDiff {
        previous_timestamp_unix: previous.timestamp_unix,
        newly_opened,
        newly_closed,
    }
}

fn flatten_snapshot_ports(snapshot: &ScanSnapshot) -> BTreeSet<(String, u16)> {
    let mut set = BTreeSet::new();
    for host in &snapshot.hosts {
        for &port in &host.open_ports {
            set.insert((host.ip.clone(), port));
        }
    }
    set
}

#[cfg(test)]
mod tests {
    use super::compute_history_diff;
    use crate::models::{HostSnapshot, ScanSnapshot};

    #[test]
    fn compute_history_diff_detects_new_ports() {
        let prev = ScanSnapshot {
            scope: "scope".to_string(),
            timestamp_unix: 1000,
            hosts: vec![HostSnapshot {
                ip: "192.168.1.10".to_string(),
                open_ports: vec![22, 80],
            }],
        };
        let curr = ScanSnapshot {
            scope: "scope".to_string(),
            timestamp_unix: 2000,
            hosts: vec![HostSnapshot {
                ip: "192.168.1.10".to_string(),
                open_ports: vec![22, 443],
            }],
        };

        let diff = compute_history_diff(&prev, &curr);
        assert!(diff
            .newly_opened
            .iter()
            .any(|delta| delta.ip == "192.168.1.10" && delta.port == 443));
        assert!(diff
            .newly_closed
            .iter()
            .any(|delta| delta.ip == "192.168.1.10" && delta.port == 80));
    }
}
