# rust-port-scanner

Simple Rust TCP scanner with a full-screen TUI and guided UX for home-network checks.

## Quick start

```bash
cargo run --release
```

This starts the full-screen TUI by default.

You can also launch it explicitly:

```bash
cargo run --release -- tui
```

### TUI navigation

- `Main Menu` uses `Up`/`Down` (`j`/`k`) + `Enter`
- Menu actions:
  - `Scan All (home network)`
  - `Scan specific IP/CIDR`
  - `WAN exposure check`
  - `Settings`
  - `Exit`
- After `Scan All`, you get `Device List`:
  - select host with `Up`/`Down`
  - `Enter` opens `Host Actions` for that IP
  - `r` rescans current CIDR
  - `b` returns to main menu
- `Host Actions`:
  - Quick / Standard / Thorough deep scan
  - Test specific ports
  - Back
- `Settings`:
  - toggle discovery mode (`Fast` / `Strict inventory`)
  - toggle showing inventory-only hosts
  - edit home CIDR
- Global:
  - `q` quit
  - `x` clear activity log

By default, the host list hides inventory-only entries (hosts with no open common TCP ports) so you don’t get flooded with every `.1-.254` address. You can enable those in `Settings`.

### Classic interactive menu (dialog)

```bash
cargo run --release -- interactive
```

Classic mode:

1. `Scan All` (auto-detects your home CIDR from your active interface netmask)
2. Shows discovered devices in a selectable list
3. Lets you pick `Fast` or `Strict inventory` discovery mode
4. Lets you run `Quick`, `Standard`, `Thorough`, or explicit `Test specific ports` per device
5. Supports `WAN exposure check` (UPnP/router-facing risk pass)
6. Detects service versions from banners, reports potential CVE matches, and prints per-device security scorecards
7. Saves historical snapshots and reports newly opened/closed ports vs previous run

## One-shot mode (non-interactive CLI)

```bash
cargo run --release -- scan <TARGET> [OPTIONS]
cargo run --release -- test-ports <IP> --ports 22,80,443
cargo run --release -- wan-check
```

Examples:

```bash
cargo run --release -- scan 192.168.1.10 --ports 22,80,443
cargo run --release -- scan 192.168.1.0/24 --ports 1-1024 --show-closed-hosts
```

## Deep scan profiles

- `Quick`: common risky ports and popular services
- `Standard`: TCP ports `1-10000`
- `Thorough`: full TCP `1-65535`
- All deep profiles also run a UDP common-port probe and produce a scorecard

## UDP scan mode

- One-shot `scan` can include UDP probing with `--udp-common`.
- UDP mode probes common risky ports (`53,123,161,1900,5353,...`) and reports responsive UDP services.
- UDP non-response is not always closed; many services are silent unless sent protocol-specific traffic.

## Service Version + CVE hints

- Banner parsing tries to identify service products/versions (OpenSSH, Apache, OpenSSL, nginx, vsftpd, Samba, Exim, etc.).
- The tool outputs potential CVE matches from local heuristic rules (for example old/bad known versions).
- Treat CVE output as a triage hint and verify exact package/build versions before remediation decisions.

## Security scorecard

- Each deep scan, `test-ports`, and `wan-check` outputs a numeric score (`0-100`) and grade (`A-F`).
- Score combines attack-surface size, finding severity, UDP exposure, and potential CVE hints.
- The report also prints prioritized, severity-ranked remediation steps.

## Discovery behavior

- `Scan All` uses a two-pass discovery scan on common ports to reduce misses from short-lived latency/ARP warm-up.
- `Fast`: only shows devices with open common TCP ports.
- `Strict inventory`: combines ping + ARP inventory and includes reachable hosts even if they expose no common TCP ports.

## Historical diff reports

- Every `scan`, `deep scan`, `test-ports`, discovery pass, and `wan-check` saves a snapshot.
- After each run, the tool reports newly opened and newly closed ports since the previous snapshot for that same scope.
- Default history file: `.rust-port-scanner/history.json` (relative to your current directory).
- Override path with `RUST_PORT_SCANNER_HISTORY=/path/to/history.json`.

## WAN exposure check

- `wan-check` tests common router management ports on your default gateway.
- It also performs UPnP SSDP discovery to detect IGD/UPnP exposure.
- Output includes router-facing risk findings and hardening recommendations.

## CLI options (one-shot `scan`)

- `--ports <SPEC>`: ports and ranges (`1-1024,3306,8080-8090`)
- `--timeout-ms <N>`: per-port timeout in milliseconds (default `300`)
- `--port-concurrency <N>`: max concurrent ports per host (default `512`)
- `--host-concurrency <N>`: max concurrent hosts for CIDR scans (default `16`)
- `--show-closed-hosts`: print hosts with no open ports
- `--udp-common`: also probe common UDP ports per host

## CLI options (`test-ports`)

- `test-ports <IP>`: one host to verify
- `--ports <SPEC>`: ports/ranges to check
- `--timeout-ms <N>`: timeout per probe
- `--retries <N>`: attempts per port before marking closed/filtered

## CLI options (`wan-check`)

- `--gateway <IP>`: set gateway manually (otherwise auto-detect)
- `--timeout-ms <N>`: timeout per probe

## Scope and limitations

- This is a TCP connect scanner.
- It identifies exposed listening services but cannot prove a network is "safe in every way".
- Use it as one layer in a security workflow: patching, router hardening, strong credentials, MFA, and periodic rescans.

## Legal and safety

Only scan systems and networks you own or have explicit permission to test.
