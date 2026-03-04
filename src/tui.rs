use crossterm::event::{self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEvent};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::prelude::*;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;

use crate::history;
use crate::models::{DiscoveredDevice, DiscoveryMode, HistoryDiff, Target, UdpState};
use crate::security::{
    evaluate_findings, evaluate_wan_findings, fingerprint_services, lookup_cve_hints,
};
use crate::{inventory, scanner};
use crate::{
    DISCOVERY_PORTS, DISCOVERY_TIMEOUT_PASS1_MS, DISCOVERY_TIMEOUT_PASS2_MS, MAX_DIRECT_HOSTS,
    MAX_INTERACTIVE_HOSTS, PORT_TEST_CONCURRENCY, PORT_TEST_DEFAULT_RETRIES, QUICK_PORTS,
    STANDARD_PORTS, THOROUGH_PORTS,
};

const SPINNER: [&str; 4] = ["-", "\\", "|", "/"];
const BORDER_COLOR: Color = Color::Rgb(56, 189, 248);
const TITLE_COLOR: Color = Color::Rgb(125, 211, 252);
const HIGHLIGHT_BG: Color = Color::Rgb(14, 165, 233);
const HIGHLIGHT_FG: Color = Color::Rgb(15, 23, 42);
const FOOTER_BG: Color = Color::Rgb(30, 41, 59);
const HEADER_TITLE_BG: Color = Color::Rgb(30, 64, 175);
const HEADER_META_BG: Color = Color::Rgb(15, 23, 42);
const TEXT_PRIMARY: Color = Color::Rgb(226, 232, 240);
const TEXT_MUTED: Color = Color::Rgb(148, 163, 184);
const SUCCESS_COLOR: Color = Color::Rgb(74, 222, 128);
const WARNING_COLOR: Color = Color::Rgb(251, 191, 36);
const DANGER_COLOR: Color = Color::Rgb(248, 113, 113);

#[derive(Debug, Clone, Copy)]
enum DeepScanProfile {
    Quick,
    Standard,
    Thorough,
}

impl DeepScanProfile {
    fn config(self) -> (&'static str, &'static str, u64, usize, bool) {
        match self {
            Self::Quick => ("Quick deep scan", QUICK_PORTS, 250, 512, true),
            Self::Standard => ("Standard deep scan", STANDARD_PORTS, 300, 768, true),
            Self::Thorough => ("Thorough deep scan", THOROUGH_PORTS, 300, 1024, true),
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum UiView {
    MainMenu,
    DeviceList,
    HostActions,
    Settings,
}

#[derive(Debug, Clone)]
enum PromptKind {
    Cidr,
    CustomTarget,
    CustomPorts { target: String },
    PortTestPorts { ip: IpAddr },
}

#[derive(Debug, Clone)]
struct PromptState {
    title: String,
    kind: PromptKind,
    value: String,
}

#[derive(Debug)]
enum TaskOutcome {
    Success {
        title: String,
        lines: Vec<String>,
        devices: Option<Vec<DiscoveredDevice>>,
    },
    Error(String),
}

struct AppState {
    cidr: String,
    discovery_mode: DiscoveryMode,
    devices: Vec<DiscoveredDevice>,
    discovery_cache: Vec<DiscoveredDevice>,
    selected: usize,
    main_menu_selected: usize,
    host_action_selected: usize,
    settings_selected: usize,
    show_inventory_only: bool,
    view: UiView,
    logs: Vec<String>,
    status: String,
    spinner: usize,
    prompt: Option<PromptState>,
    task: Option<JoinHandle<TaskOutcome>>,
    should_quit: bool,
}

impl AppState {
    fn new() -> Self {
        Self {
            cidr: inventory::default_home_cidr(),
            discovery_mode: DiscoveryMode::StrictInventory,
            devices: Vec::new(),
            discovery_cache: Vec::new(),
            selected: 0,
            main_menu_selected: 0,
            host_action_selected: 0,
            settings_selected: 0,
            show_inventory_only: false,
            view: UiView::MainMenu,
            logs: vec![
                "🛡️ Welcome to Rust Port Scanner TUI.".to_string(),
                "⌨️ Use arrow keys + Enter on the menu. Press 'q' to quit.".to_string(),
            ],
            status: "Idle".to_string(),
            spinner: 0,
            prompt: None,
            task: None,
            should_quit: false,
        }
    }

    fn push_line(&mut self, line: impl Into<String>) {
        self.logs.push(line.into());
        if self.logs.len() > 2000 {
            let remove = self.logs.len() - 2000;
            self.logs.drain(0..remove);
        }
    }

    fn replace_logs(&mut self, lines: Vec<String>) {
        self.logs = lines;
        if self.logs.len() > 2000 {
            let remove = self.logs.len() - 2000;
            self.logs.drain(0..remove);
        }
    }

    fn set_devices(&mut self, devices: Vec<DiscoveredDevice>) -> usize {
        self.discovery_cache = devices;
        self.apply_device_filter()
    }

    fn apply_device_filter(&mut self) -> usize {
        let total = self.discovery_cache.len();
        self.devices = if self.show_inventory_only {
            self.discovery_cache.clone()
        } else {
            self.discovery_cache
                .iter()
                .filter(|d| !d.open_ports.is_empty())
                .cloned()
                .collect::<Vec<_>>()
        };
        if self.devices.is_empty() {
            self.selected = 0;
        } else if self.selected >= self.devices.len() {
            self.selected = self.devices.len() - 1;
        }
        total.saturating_sub(self.devices.len())
    }

    fn selected_ip(&self) -> Option<IpAddr> {
        self.devices.get(self.selected).map(|d| d.ip)
    }

    fn main_menu_items() -> [&'static str; 5] {
        [
            "🌐 Scan All (home network)",
            "🎯 Scan specific IP/CIDR",
            "🛰️ WAN exposure check",
            "⚙️ Settings",
            "🚪 Exit",
        ]
    }

    fn host_action_items(ip: IpAddr) -> [String; 5] {
        [
            format!("⚡ Quick deep scan ({ip})"),
            format!("🧪 Standard deep scan ({ip})"),
            format!("🔍 Thorough deep scan ({ip})"),
            format!("🔌 Test specific ports ({ip})"),
            "⬅️ Back".to_string(),
        ]
    }

    fn settings_items(&self) -> [String; 4] {
        [
            format!(
                "🧭 Discovery mode: {}",
                discovery_mode_label(self.discovery_mode)
            ),
            format!(
                "📋 Show inventory-only hosts: {}",
                if self.show_inventory_only {
                    "ON"
                } else {
                    "OFF"
                }
            ),
            format!("🏠 Home CIDR: {}", self.cidr),
            "⬅️ Back".to_string(),
        ]
    }
}

fn begin_task<F>(app: &mut AppState, status: String, future: F)
where
    F: Future<Output = TaskOutcome> + Send + 'static,
{
    app.status = status;
    app.replace_logs(vec!["⏳ Running...".to_string()]);
    app.task = Some(tokio::spawn(future));
}

pub(crate) async fn run_tui() -> Result<(), String> {
    enable_raw_mode().map_err(|e| format!("Failed to enable raw mode: {e}"))?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)
        .map_err(|e| format!("Failed to enter alternate screen: {e}"))?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)
        .map_err(|e| format!("Failed to initialize terminal backend: {e}"))?;

    let mut app = AppState::new();
    let result = run_event_loop(&mut terminal, &mut app).await;

    disable_raw_mode().map_err(|e| format!("Failed to disable raw mode: {e}"))?;
    execute!(
        terminal.backend_mut(),
        LeaveAlternateScreen,
        DisableMouseCapture
    )
    .map_err(|e| format!("Failed to restore terminal: {e}"))?;
    terminal
        .show_cursor()
        .map_err(|e| format!("Failed to show cursor: {e}"))?;

    result
}

async fn run_event_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut AppState,
) -> Result<(), String> {
    loop {
        poll_background_task(app).await;

        terminal
            .draw(|frame| render(frame, app))
            .map_err(|e| format!("TUI draw failed: {e}"))?;

        if app.should_quit {
            return Ok(());
        }

        if event::poll(Duration::from_millis(120)).map_err(|e| format!("Event poll failed: {e}"))? {
            let ev = event::read().map_err(|e| format!("Event read failed: {e}"))?;
            if let Event::Key(key) = ev {
                handle_key_event(app, key);
            }
        }
    }
}

async fn poll_background_task(app: &mut AppState) {
    if app.task.as_ref().is_some_and(|task| !task.is_finished()) {
        app.spinner = (app.spinner + 1) % SPINNER.len();
        return;
    }

    let Some(task) = app.task.take() else {
        return;
    };

    match task.await {
        Ok(TaskOutcome::Success {
            title,
            mut lines,
            devices,
        }) => {
            app.status = title.clone();
            let mut render_lines = vec![format!("== ✅ {title} ==")];
            if let Some(devices) = devices {
                let hidden = app.set_devices(devices);
                if hidden > 0 && !app.show_inventory_only {
                    render_lines.push(format!(
                        "🧹 Filtered {hidden} inventory-only host(s). Toggle in Settings to show all."
                    ));
                }
                app.view = UiView::DeviceList;
            }
            render_lines.append(&mut lines);
            app.replace_logs(render_lines);
        }
        Ok(TaskOutcome::Error(err)) => {
            app.status = "❌ Error".to_string();
            app.replace_logs(vec![format!("❌ ERROR: {err}")]);
        }
        Err(join_err) => {
            app.status = "💥 Task failure".to_string();
            app.replace_logs(vec![format!(
                "💥 ERROR: background task failed: {join_err}"
            )]);
        }
    }
}

fn handle_key_event(app: &mut AppState, key: KeyEvent) {
    if let Some(prompt) = app.prompt.clone() {
        handle_prompt_key(app, key, prompt);
        return;
    }

    if app.task.is_some() {
        if matches!(key.code, KeyCode::Char('q') | KeyCode::Char('Q')) {
            app.should_quit = true;
        }
        return;
    }

    if matches!(key.code, KeyCode::Char('q') | KeyCode::Char('Q')) {
        app.should_quit = true;
        return;
    }

    match app.view {
        UiView::MainMenu => handle_main_menu_key(app, key),
        UiView::DeviceList => handle_device_list_key(app, key),
        UiView::HostActions => handle_host_actions_key(app, key),
        UiView::Settings => handle_settings_key(app, key),
    }
}

fn handle_main_menu_key(app: &mut AppState, key: KeyEvent) {
    let menu_len = AppState::main_menu_items().len();
    match key.code {
        KeyCode::Down | KeyCode::Char('j') => {
            app.main_menu_selected = (app.main_menu_selected + 1) % menu_len;
        }
        KeyCode::Up | KeyCode::Char('k') => {
            app.main_menu_selected = app
                .main_menu_selected
                .checked_sub(1)
                .unwrap_or(menu_len - 1);
        }
        KeyCode::Enter => match app.main_menu_selected {
            0 => {
                let cidr = app.cidr.clone();
                let mode = app.discovery_mode;
                begin_task(
                    app,
                    format!("🌐 Running discovery on {cidr}..."),
                    async move { task_scan_all(cidr, mode).await },
                );
            }
            1 => {
                app.prompt = Some(PromptState {
                    title: "🎯 Custom target (IP or CIDR)".to_string(),
                    kind: PromptKind::CustomTarget,
                    value: app.cidr.clone(),
                });
            }
            2 => {
                begin_task(
                    app,
                    "🛰️ Running WAN exposure check...".to_string(),
                    async move { task_wan_check(None).await },
                );
            }
            3 => {
                app.view = UiView::Settings;
            }
            _ => app.should_quit = true,
        },
        KeyCode::Char('x') | KeyCode::Char('X') => {
            app.logs.clear();
            app.status = "🧹 Logs cleared".to_string();
        }
        _ => {}
    }
}

fn handle_device_list_key(app: &mut AppState, key: KeyEvent) {
    match key.code {
        KeyCode::Down | KeyCode::Char('j') => {
            if !app.devices.is_empty() {
                app.selected = (app.selected + 1) % app.devices.len();
            }
        }
        KeyCode::Up | KeyCode::Char('k') => {
            if !app.devices.is_empty() {
                app.selected = app
                    .selected
                    .checked_sub(1)
                    .unwrap_or_else(|| app.devices.len() - 1);
            }
        }
        KeyCode::Enter => {
            if app.selected_ip().is_some() {
                app.host_action_selected = 0;
                app.view = UiView::HostActions;
            } else {
                app.push_line("No discovered host selected. Run scan first.");
            }
        }
        KeyCode::Char('b') | KeyCode::Esc => {
            app.view = UiView::MainMenu;
        }
        KeyCode::Char('r') | KeyCode::Char('R') => {
            let cidr = app.cidr.clone();
            let mode = app.discovery_mode;
            begin_task(
                app,
                format!("🔄 Running discovery on {cidr}..."),
                async move { task_scan_all(cidr, mode).await },
            );
        }
        _ => {}
    }
}

fn handle_host_actions_key(app: &mut AppState, key: KeyEvent) {
    let items_len = 5usize;
    match key.code {
        KeyCode::Down | KeyCode::Char('j') => {
            app.host_action_selected = (app.host_action_selected + 1) % items_len;
        }
        KeyCode::Up | KeyCode::Char('k') => {
            app.host_action_selected = app
                .host_action_selected
                .checked_sub(1)
                .unwrap_or(items_len - 1);
        }
        KeyCode::Char('b') | KeyCode::Esc => {
            app.view = UiView::DeviceList;
        }
        KeyCode::Enter => {
            let Some(ip) = app.selected_ip() else {
                app.push_line("No host selected.");
                app.view = UiView::DeviceList;
                return;
            };

            match app.host_action_selected {
                0 => {
                    begin_task(app, format!("⚡ Quick deep scan on {ip}..."), async move {
                        task_deep_scan(ip, DeepScanProfile::Quick).await
                    });
                }
                1 => {
                    begin_task(
                        app,
                        format!("🧪 Standard deep scan on {ip}..."),
                        async move { task_deep_scan(ip, DeepScanProfile::Standard).await },
                    );
                }
                2 => {
                    begin_task(
                        app,
                        format!("🔍 Thorough deep scan on {ip}..."),
                        async move { task_deep_scan(ip, DeepScanProfile::Thorough).await },
                    );
                }
                3 => {
                    app.prompt = Some(PromptState {
                        title: format!("🔌 Ports to test on {ip}"),
                        kind: PromptKind::PortTestPorts { ip },
                        value: "22,80,443".to_string(),
                    });
                }
                _ => {
                    app.view = UiView::DeviceList;
                }
            }
        }
        _ => {}
    }
}

fn handle_settings_key(app: &mut AppState, key: KeyEvent) {
    let items_len = 4usize;
    match key.code {
        KeyCode::Down | KeyCode::Char('j') => {
            app.settings_selected = (app.settings_selected + 1) % items_len;
        }
        KeyCode::Up | KeyCode::Char('k') => {
            app.settings_selected = app
                .settings_selected
                .checked_sub(1)
                .unwrap_or(items_len - 1);
        }
        KeyCode::Char('b') | KeyCode::Esc => {
            app.view = UiView::MainMenu;
        }
        KeyCode::Enter => match app.settings_selected {
            0 => {
                app.discovery_mode = match app.discovery_mode {
                    DiscoveryMode::Fast => DiscoveryMode::StrictInventory,
                    DiscoveryMode::StrictInventory => DiscoveryMode::Fast,
                };
                app.status = format!(
                    "🧭 Discovery mode: {}",
                    discovery_mode_label(app.discovery_mode)
                );
            }
            1 => {
                app.show_inventory_only = !app.show_inventory_only;
                let hidden = app.apply_device_filter();
                app.status = if app.show_inventory_only {
                    "📋 Showing inventory-only hosts".to_string()
                } else {
                    format!("📋 Hiding inventory-only hosts ({hidden} hidden)")
                };
            }
            2 => {
                app.prompt = Some(PromptState {
                    title: "🏠 Home network CIDR".to_string(),
                    kind: PromptKind::Cidr,
                    value: app.cidr.clone(),
                });
            }
            _ => {
                app.view = UiView::MainMenu;
            }
        },
        _ => {}
    }
}

fn handle_prompt_key(app: &mut AppState, key: KeyEvent, prompt: PromptState) {
    let mut prompt = prompt;
    match key.code {
        KeyCode::Esc => {
            app.prompt = None;
            app.status = "❎ Input cancelled".to_string();
        }
        KeyCode::Backspace => {
            prompt.value.pop();
            app.prompt = Some(prompt);
        }
        KeyCode::Enter => {
            app.prompt = None;
            submit_prompt(app, prompt);
        }
        KeyCode::Char(c) => {
            prompt.value.push(c);
            app.prompt = Some(prompt);
        }
        _ => {
            app.prompt = Some(prompt);
        }
    }
}

fn submit_prompt(app: &mut AppState, prompt: PromptState) {
    let value = prompt.value.trim().to_string();

    match prompt.kind {
        PromptKind::Cidr => {
            let parsed = scanner::parse_target(&value);
            match parsed {
                Ok(Target::Network(_)) => {
                    app.cidr = value;
                    app.status = format!("✅ CIDR set to {}", app.cidr);
                }
                Ok(Target::Single(_)) => {
                    app.push_line("⚠️ CIDR expected (example: 192.168.1.0/24).");
                    app.status = "❌ Invalid CIDR".to_string();
                }
                Err(err) => {
                    app.push_line(format!("❌ Invalid CIDR: {err}"));
                    app.status = "❌ Invalid CIDR".to_string();
                }
            }
        }
        PromptKind::CustomTarget => {
            if value.is_empty() {
                app.status = "❎ Custom scan cancelled".to_string();
                return;
            }
            app.prompt = Some(PromptState {
                title: format!("🔢 Ports for {value}"),
                kind: PromptKind::CustomPorts { target: value },
                value: "1-1024".to_string(),
            });
        }
        PromptKind::CustomPorts { target } => {
            let ports = if value.is_empty() {
                "1-1024".to_string()
            } else {
                value
            };
            begin_task(
                app,
                format!("🎯 Running custom scan on {target}..."),
                async move { task_custom_scan(target, ports).await },
            );
        }
        PromptKind::PortTestPorts { ip } => {
            let ports = if value.is_empty() {
                "22,80,443".to_string()
            } else {
                value
            };
            begin_task(app, format!("🔌 Testing ports on {ip}..."), async move {
                task_port_test(ip, ports).await
            });
        }
    }
}

fn render(frame: &mut Frame, app: &AppState) {
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(2),
        ])
        .split(frame.area());

    render_header(frame, root[0], app);
    render_body(frame, root[1], app);
    render_footer(frame, root[2], app);

    if let Some(prompt) = &app.prompt {
        render_prompt(frame, prompt);
    }
}

fn render_header(frame: &mut Frame, area: Rect, app: &AppState) {
    let spinner = if app.task.is_some() {
        SPINNER[app.spinner]
    } else {
        " "
    };
    let view_label = match app.view {
        UiView::MainMenu => "🧭 Main Menu",
        UiView::DeviceList => "🖧 Devices",
        UiView::HostActions => "🛠 Host Actions",
        UiView::Settings => "⚙️ Settings",
    };
    let title = format!(" 🛡️ Rust Port Scanner TUI {spinner} ");
    let mode_label = discovery_mode_label(app.discovery_mode);
    let status_style = status_style(&app.status, app.task.is_some());
    let mode_style = if app.discovery_mode == DiscoveryMode::StrictInventory {
        Style::default()
            .fg(Color::Rgb(17, 24, 39))
            .bg(WARNING_COLOR)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default()
            .fg(Color::Rgb(17, 24, 39))
            .bg(SUCCESS_COLOR)
            .add_modifier(Modifier::BOLD)
    };

    let header_line = Line::from(vec![
        Span::styled(
            title,
            Style::default()
                .fg(TEXT_PRIMARY)
                .bg(HEADER_TITLE_BG)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(" View: {view_label} "),
            Style::default()
                .fg(TITLE_COLOR)
                .bg(HEADER_META_BG)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(" Status: {} ", app.status),
            status_style.add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(" CIDR: {} ", app.cidr),
            Style::default().fg(SUCCESS_COLOR).bg(HEADER_META_BG),
        ),
        Span::styled(format!(" Mode: 🧭 {mode_label} "), mode_style),
    ]);

    let header = Paragraph::new(header_line).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(BORDER_COLOR)),
    );
    frame.render_widget(header, area);
}

fn render_body(frame: &mut Frame, area: Rect, app: &AppState) {
    let body = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
        .split(area);

    match app.view {
        UiView::MainMenu => render_main_menu(frame, body[0], app),
        UiView::DeviceList => render_devices(frame, body[0], app),
        UiView::HostActions => render_host_actions(frame, body[0], app),
        UiView::Settings => render_settings(frame, body[0], app),
    }
    render_logs(frame, body[1], app);
}

fn render_main_menu(frame: &mut Frame, area: Rect, app: &AppState) {
    let items = AppState::main_menu_items()
        .iter()
        .map(|label| ListItem::new(*label))
        .collect::<Vec<_>>();
    let mut state = ListState::default();
    state.select(Some(app.main_menu_selected));
    let list = List::new(items)
        .block(
            Block::default()
                .title(Line::from(Span::styled(
                    "🧭 Main Menu",
                    Style::default()
                        .fg(TITLE_COLOR)
                        .add_modifier(Modifier::BOLD),
                )))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(BORDER_COLOR)),
        )
        .highlight_style(
            Style::default()
                .fg(HIGHLIGHT_FG)
                .bg(HIGHLIGHT_BG)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("> ");
    frame.render_stateful_widget(list, area, &mut state);
}

fn render_devices(frame: &mut Frame, area: Rect, app: &AppState) {
    if app.devices.is_empty() {
        let empty = Paragraph::new(
            "No discovered devices yet.\n\nUse Main Menu -> Scan All.\nYou can scan custom targets from Main Menu too.",
        )
        .block(
            Block::default()
                .title(Line::from(Span::styled(
                    "🖧 Devices",
                    Style::default()
                        .fg(TITLE_COLOR)
                        .add_modifier(Modifier::BOLD),
                )))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(BORDER_COLOR)),
        )
        .style(Style::default().fg(TEXT_MUTED))
        .wrap(Wrap { trim: true });
        frame.render_widget(empty, area);
        return;
    }

    let items = app
        .devices
        .iter()
        .map(|d| {
            let tag = if d.inventory_seen { "INV+TCP" } else { "TCP" };
            let tag_style = if d.inventory_seen {
                Style::default()
                    .fg(WARNING_COLOR)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
                    .fg(SUCCESS_COLOR)
                    .add_modifier(Modifier::BOLD)
            };
            let count_style = if d.open_ports.is_empty() {
                Style::default().fg(TEXT_MUTED)
            } else if d.open_ports.len() >= 3 {
                Style::default()
                    .fg(DANGER_COLOR)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(SUCCESS_COLOR)
            };
            let preview = d
                .open_ports
                .iter()
                .take(3)
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(",");
            let preview = if preview.is_empty() {
                "-".to_string()
            } else {
                preview
            };
            ListItem::new(Line::from(vec![
                Span::styled(format!("{:>15}", d.ip), Style::default().fg(TITLE_COLOR)),
                Span::raw("  ["),
                Span::styled(tag, tag_style),
                Span::raw("]  open:"),
                Span::styled(format!("{:<3}", d.open_ports.len()), count_style),
                Span::raw("  "),
                Span::styled(preview, Style::default().fg(TEXT_PRIMARY)),
            ]))
        })
        .collect::<Vec<_>>();

    let mut list_state = ListState::default();
    list_state.select(Some(app.selected));

    let list = List::new(items)
        .block(
            Block::default()
                .title(Line::from(Span::styled(
                    if app.show_inventory_only {
                        "🧾 Discovered Hosts (all)"
                    } else {
                        "🧾 Discovered Hosts (open ports)"
                    },
                    Style::default()
                        .fg(TITLE_COLOR)
                        .add_modifier(Modifier::BOLD),
                )))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(BORDER_COLOR)),
        )
        .highlight_style(
            Style::default()
                .fg(HIGHLIGHT_FG)
                .bg(HIGHLIGHT_BG)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("> ");

    frame.render_stateful_widget(list, area, &mut list_state);
}

fn render_host_actions(frame: &mut Frame, area: Rect, app: &AppState) {
    let Some(ip) = app.selected_ip() else {
        let p = Paragraph::new("No selected host.\nGo back to Devices.")
            .block(
                Block::default()
                    .title(Line::from(Span::styled(
                        "🛠 Host Actions",
                        Style::default()
                            .fg(TITLE_COLOR)
                            .add_modifier(Modifier::BOLD),
                    )))
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(BORDER_COLOR)),
            )
            .wrap(Wrap { trim: true });
        frame.render_widget(p, area);
        return;
    };

    let items = AppState::host_action_items(ip)
        .into_iter()
        .map(ListItem::new)
        .collect::<Vec<_>>();
    let mut state = ListState::default();
    state.select(Some(app.host_action_selected));
    let list = List::new(items)
        .block(
            Block::default()
                .title(Line::from(Span::styled(
                    format!("🛠 Host Actions: {ip}"),
                    Style::default()
                        .fg(TITLE_COLOR)
                        .add_modifier(Modifier::BOLD),
                )))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(BORDER_COLOR)),
        )
        .highlight_style(
            Style::default()
                .fg(HIGHLIGHT_FG)
                .bg(HIGHLIGHT_BG)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("> ");
    frame.render_stateful_widget(list, area, &mut state);
}

fn render_settings(frame: &mut Frame, area: Rect, app: &AppState) {
    let items = app
        .settings_items()
        .into_iter()
        .map(ListItem::new)
        .collect::<Vec<_>>();
    let mut state = ListState::default();
    state.select(Some(app.settings_selected));
    let list = List::new(items)
        .block(
            Block::default()
                .title(Line::from(Span::styled(
                    "⚙️ Settings",
                    Style::default()
                        .fg(TITLE_COLOR)
                        .add_modifier(Modifier::BOLD),
                )))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(BORDER_COLOR)),
        )
        .highlight_style(
            Style::default()
                .fg(HIGHLIGHT_FG)
                .bg(HIGHLIGHT_BG)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("> ");
    frame.render_stateful_widget(list, area, &mut state);
}

fn render_logs(frame: &mut Frame, area: Rect, app: &AppState) {
    let max_lines = area.height.saturating_sub(2) as usize;
    let start = app.logs.len().saturating_sub(max_lines);
    let lines = if app.logs.is_empty() {
        vec![Line::styled(
            "🪵 No activity yet.",
            Style::default().fg(TEXT_MUTED),
        )]
    } else {
        app.logs[start..]
            .iter()
            .map(|line| styled_log_line(line))
            .collect::<Vec<_>>()
    };

    let logs = Paragraph::new(lines)
        .block(
            Block::default()
                .title(Line::from(Span::styled(
                    "📜 Activity",
                    Style::default()
                        .fg(TITLE_COLOR)
                        .add_modifier(Modifier::BOLD),
                )))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(BORDER_COLOR)),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(logs, area);
}

fn render_footer(frame: &mut Frame, area: Rect, app: &AppState) {
    let text = if app.prompt.is_some() {
        "⌨️ Prompt: Enter=confirm  Esc=cancel  Backspace=delete"
    } else if app.task.is_some() {
        "⏳ Task running... wait for completion. Press q to quit."
    } else if app.view == UiView::MainMenu {
        "🧭 Menu: Up/Down + Enter. x=clear logs, q=quit."
    } else if app.view == UiView::DeviceList {
        "🖧 Devices: Up/Down select host, Enter=host actions, r=rescan, b=main menu, q=quit."
    } else if app.view == UiView::HostActions {
        "🛠 Host actions: Up/Down + Enter, b/Esc=back, q=quit."
    } else if app.view == UiView::Settings {
        "⚙️ Settings: Up/Down + Enter to toggle/edit, b/Esc=back, q=quit."
    } else {
        "q=quit"
    };

    let footer = Paragraph::new(text)
        .style(
            Style::default()
                .fg(TEXT_PRIMARY)
                .bg(FOOTER_BG)
                .add_modifier(Modifier::BOLD),
        )
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(BORDER_COLOR)),
        );
    frame.render_widget(footer, area);
}

fn render_prompt(frame: &mut Frame, prompt: &PromptState) {
    let area = centered_rect(72, 24, frame.area());
    frame.render_widget(Clear, area);

    let block = Block::default()
        .title(Line::from(Span::styled(
            format!("📝 {}", prompt.title),
            Style::default()
                .fg(TITLE_COLOR)
                .add_modifier(Modifier::BOLD),
        )))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(BORDER_COLOR));
    frame.render_widget(block, area);

    let input_area = Rect {
        x: area.x + 1,
        y: area.y + 1,
        width: area.width.saturating_sub(2),
        height: area.height.saturating_sub(2),
    };
    let input = Paragraph::new(format!("{}_", prompt.value))
        .style(Style::default().fg(TEXT_PRIMARY))
        .wrap(Wrap { trim: true });
    frame.render_widget(input, input_area);
}

fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(area);

    let horizontal = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vertical[1]);

    horizontal[1]
}

fn discovery_mode_key(mode: DiscoveryMode) -> &'static str {
    match mode {
        DiscoveryMode::Fast => "fast",
        DiscoveryMode::StrictInventory => "strict-inventory",
    }
}

fn discovery_mode_label(mode: DiscoveryMode) -> &'static str {
    match mode {
        DiscoveryMode::Fast => "Fast",
        DiscoveryMode::StrictInventory => "Strict Inventory",
    }
}

fn status_style(status: &str, task_running: bool) -> Style {
    if task_running {
        return Style::default()
            .fg(Color::Rgb(17, 24, 39))
            .bg(Color::Rgb(253, 224, 71))
            .add_modifier(Modifier::BOLD);
    }

    let lower = status.to_ascii_lowercase();
    if lower.contains("error") || lower.contains("failure") {
        Style::default()
            .fg(Color::Rgb(255, 255, 255))
            .bg(Color::Rgb(239, 68, 68))
            .add_modifier(Modifier::BOLD)
    } else if lower.contains("scan") || lower.contains("check") {
        Style::default()
            .fg(Color::Rgb(17, 24, 39))
            .bg(Color::Rgb(74, 222, 128))
            .add_modifier(Modifier::BOLD)
    } else if lower.contains("settings") || lower.contains("mode") {
        Style::default()
            .fg(Color::Rgb(17, 24, 39))
            .bg(Color::Rgb(125, 211, 252))
    } else if lower.contains("idle") {
        Style::default()
            .fg(Color::Rgb(226, 232, 240))
            .bg(Color::Rgb(51, 65, 85))
    } else {
        Style::default()
            .fg(Color::Rgb(15, 23, 42))
            .bg(Color::Rgb(34, 211, 238))
    }
}

fn styled_log_line(line: &str) -> Line<'static> {
    let lower = line.to_ascii_lowercase();
    let style = if line.starts_with("== ") {
        Style::default()
            .fg(Color::Rgb(103, 232, 249))
            .add_modifier(Modifier::BOLD | Modifier::UNDERLINED)
    } else if lower.contains("error") {
        Style::default()
            .fg(Color::Rgb(252, 165, 165))
            .add_modifier(Modifier::BOLD)
    } else if lower.contains("[critical]") {
        Style::default()
            .fg(Color::Rgb(248, 113, 113))
            .add_modifier(Modifier::BOLD)
    } else if lower.contains("[high]") {
        Style::default()
            .fg(Color::Rgb(251, 146, 60))
            .add_modifier(Modifier::BOLD)
    } else if lower.contains("[medium]") {
        Style::default()
            .fg(Color::Rgb(250, 204, 21))
            .add_modifier(Modifier::BOLD)
    } else if lower.contains("[low]") {
        Style::default().fg(Color::Rgb(125, 211, 252))
    } else if lower.contains("newly opened")
        || line.trim_start().starts_with('+')
        || line.trim_start().starts_with("OPEN")
    {
        Style::default().fg(Color::Rgb(74, 222, 128))
    } else if lower.contains("newly closed")
        || line.trim_start().starts_with('-')
        || lower.contains("closed/filtered")
    {
        Style::default().fg(Color::Rgb(251, 113, 133))
    } else if lower.contains("diff vs previous run")
        || lower.contains("compared with previous snapshot")
        || lower.contains("history")
    {
        Style::default().fg(Color::Rgb(147, 197, 253))
    } else if lower.contains("no ") || lower.contains("none") {
        Style::default().fg(TEXT_MUTED)
    } else {
        Style::default().fg(TEXT_PRIMARY)
    };

    Line::from(Span::styled(line.to_string(), style))
}

fn append_history_lines(lines: &mut Vec<String>, label: &str, diff: Option<HistoryDiff>) {
    match diff {
        None => lines.push(format!("{label}: baseline saved (no previous snapshot).")),
        Some(diff) => {
            lines.push(format!(
                "{label}: compared with previous snapshot at unix={}",
                diff.previous_timestamp_unix
            ));
            if diff.newly_opened.is_empty() && diff.newly_closed.is_empty() {
                lines.push("  ✅ No port changes since previous snapshot.".to_string());
                return;
            }
            if diff.newly_opened.is_empty() {
                lines.push("  Newly opened ports: none".to_string());
            } else {
                lines.push("  Newly opened ports:".to_string());
                for delta in diff.newly_opened.iter().take(20) {
                    lines.push(format!("    + {}:{}", delta.ip, delta.port));
                }
                if diff.newly_opened.len() > 20 {
                    lines.push(format!(
                        "    + ... {} more",
                        diff.newly_opened.len().saturating_sub(20)
                    ));
                }
            }
            if diff.newly_closed.is_empty() {
                lines.push("  Newly closed ports: none".to_string());
            } else {
                lines.push("  Newly closed ports:".to_string());
                for delta in diff.newly_closed.iter().take(20) {
                    lines.push(format!("    - {}:{}", delta.ip, delta.port));
                }
                if diff.newly_closed.len() > 20 {
                    lines.push(format!(
                        "    - ... {} more",
                        diff.newly_closed.len().saturating_sub(20)
                    ));
                }
            }
        }
    }
}

async fn task_scan_all(cidr: String, mode: DiscoveryMode) -> TaskOutcome {
    let network = match scanner::parse_target(&cidr) {
        Ok(Target::Network(network)) => network,
        Ok(Target::Single(_)) => {
            return TaskOutcome::Error(format!(
                "Scan All expects CIDR notation, got single IP: {cidr}"
            ));
        }
        Err(err) => return TaskOutcome::Error(format!("Invalid CIDR: {err}")),
    };

    let estimated_hosts = scanner::estimate_network_hosts(&network);
    if estimated_hosts > MAX_INTERACTIVE_HOSTS {
        return TaskOutcome::Error(format!(
            "Network {network} has about {estimated_hosts} hosts, above interactive limit {MAX_INTERACTIVE_HOSTS}."
        ));
    }

    let started = Instant::now();
    let discovered = match inventory::discover_devices(
        network,
        mode,
        DISCOVERY_PORTS,
        DISCOVERY_TIMEOUT_PASS1_MS,
        DISCOVERY_TIMEOUT_PASS2_MS,
        MAX_INTERACTIVE_HOSTS,
    )
    .await
    {
        Ok(d) => d,
        Err(err) => return TaskOutcome::Error(err),
    };

    let mut lines = Vec::new();
    lines.push(format!(
        "✅ Discovery complete in {:.2?}. {} device(s) found.",
        started.elapsed(),
        discovered.len()
    ));

    for device in discovered.iter().take(20) {
        if device.open_ports.is_empty() {
            lines.push(format!(
                "{} | inventory=true | no common open TCP ports",
                device.ip
            ));
        } else {
            lines.push(format!(
                "{} | open common TCP ports: {}",
                device.ip,
                device
                    .open_ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            ));
        }
    }
    if discovered.len() > 20 {
        lines.push(format!("... {} more device(s)", discovered.len() - 20));
    }

    let history_rows = discovered
        .iter()
        .map(|device| (device.ip, device.open_ports.clone()))
        .collect::<Vec<_>>();
    match history::record_history_for_results(
        &format!("tui-discovery:{}:{}", network, discovery_mode_key(mode)),
        &history_rows,
    ) {
        Ok(diff) => append_history_lines(&mut lines, "📈 Discovery diff vs previous run", diff),
        Err(err) => lines.push(format!("⚠️ Discovery history unavailable ({err}).")),
    }

    TaskOutcome::Success {
        title: format!("Discovery on {network}"),
        lines,
        devices: Some(discovered),
    }
}

async fn task_deep_scan(ip: IpAddr, profile: DeepScanProfile) -> TaskOutcome {
    let (label, port_spec, timeout_ms, port_concurrency, udp_common) = profile.config();
    let ports = match scanner::parse_ports(port_spec) {
        Ok(ports) => ports,
        Err(err) => return TaskOutcome::Error(format!("Invalid profile ports: {err}")),
    };

    let started = Instant::now();
    let results = match scanner::execute_scan(
        Target::Single(ip),
        ports,
        timeout_ms,
        port_concurrency,
        1,
        1,
    )
    .await
    {
        Ok(results) => results,
        Err(err) => return TaskOutcome::Error(err),
    };
    let open_ports = results
        .into_iter()
        .next()
        .map(|(_, ports)| ports)
        .unwrap_or_default();

    let mut lines = Vec::new();
    lines.push(format!(
        "{label} completed in {:.2?}. Open TCP: {}",
        started.elapsed(),
        open_ports.len()
    ));

    if open_ports.is_empty() {
        lines.push("Open ports: none".to_string());
    } else {
        lines.push(format!(
            "Open ports: {}",
            open_ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    let findings = evaluate_findings(&open_ports);
    if findings.is_empty() {
        lines.push("✅ Security findings: none from TCP port data.".to_string());
    } else {
        lines.push("⚠️ Security findings:".to_string());
        for finding in findings.iter().take(10) {
            lines.push(format!("  [{}] {}", finding.severity, finding.title));
            lines.push(format!("      Fix: {}", finding.remediation));
        }
    }

    let banners = scanner::collect_banners(ip, &open_ports, timeout_ms).await;
    if !banners.is_empty() {
        lines.push("🧾 Service banners:".to_string());
        for (port, banner) in &banners {
            lines.push(format!("  - {port}: {banner}"));
        }
    }

    let fingerprints = fingerprint_services(&banners);
    let cve_hints = lookup_cve_hints(&fingerprints);
    if !cve_hints.is_empty() {
        lines.push("🚨 Potential CVE hints:".to_string());
        for hint in cve_hints.iter().take(10) {
            lines.push(format!(
                "  [{}] {} - {}",
                hint.severity, hint.cve, hint.summary
            ));
        }
    }

    if udp_common {
        let udp_results = scanner::scan_udp_common_ports(
            ip,
            Duration::from_millis(timeout_ms.max(scanner::UDP_SCAN_TIMEOUT_MS)),
        )
        .await;
        let responsive = udp_results
            .iter()
            .filter(|r| matches!(r.state, UdpState::Responsive))
            .map(|r| r.port)
            .collect::<Vec<_>>();

        if responsive.is_empty() {
            lines.push("🧪 UDP common probe: no responsive ports.".to_string());
        } else {
            lines.push(format!(
                "🧪 UDP responsive: {}",
                responsive
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }

    let history_rows = vec![(ip, open_ports)];
    match history::record_history_for_results(
        &format!("tui-deep-scan:{ip}:{port_spec}"),
        &history_rows,
    ) {
        Ok(diff) => append_history_lines(&mut lines, "📈 Deep scan diff vs previous run", diff),
        Err(err) => lines.push(format!("⚠️ Deep scan history unavailable ({err}).")),
    }

    TaskOutcome::Success {
        title: format!("{label} on {ip}"),
        lines,
        devices: None,
    }
}

async fn task_custom_scan(target_raw: String, port_spec: String) -> TaskOutcome {
    let ports = match scanner::parse_ports(&port_spec) {
        Ok(ports) => ports,
        Err(err) => return TaskOutcome::Error(format!("Invalid ports: {err}")),
    };

    let target = match scanner::parse_target(&target_raw) {
        Ok(target) => target,
        Err(err) => return TaskOutcome::Error(format!("Invalid target: {err}")),
    };

    let host_count = scanner::estimate_target_hosts(&target);
    if host_count > MAX_DIRECT_HOSTS {
        return TaskOutcome::Error(format!(
            "Target expands to about {host_count} hosts (limit {MAX_DIRECT_HOSTS})."
        ));
    }

    let started = Instant::now();
    let results = match scanner::execute_scan(target, ports, 300, 512, 16, MAX_DIRECT_HOSTS).await {
        Ok(r) => r,
        Err(err) => return TaskOutcome::Error(err),
    };

    let mut lines = Vec::new();
    let mut hosts_with_open = 0usize;
    let mut total_open = 0usize;

    for (ip, open_ports) in results.iter().take(40) {
        if open_ports.is_empty() {
            continue;
        }
        hosts_with_open += 1;
        total_open += open_ports.len();
        lines.push(format!(
            "{ip}: OPEN [{}]",
            open_ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(",")
        ));
    }
    if results.len() > 40 {
        lines.push(format!("... {} more host entries", results.len() - 40));
    }

    lines.insert(
        0,
        format!(
            "✅ Custom scan finished in {:.2?}. hosts with open ports: {hosts_with_open}, total open ports: {total_open}",
            started.elapsed()
        ),
    );

    match history::record_history_for_results(
        &format!(
            "tui-scan:{}:{}",
            target_raw,
            scanner::normalized_port_spec(&port_spec)
        ),
        &results,
    ) {
        Ok(diff) => append_history_lines(&mut lines, "📈 One-shot scan diff vs previous run", diff),
        Err(err) => lines.push(format!("⚠️ Custom scan history unavailable ({err}).")),
    }

    let devices = results
        .iter()
        .filter(|(_, open_ports)| !open_ports.is_empty())
        .map(|(ip, open_ports)| DiscoveredDevice {
            ip: *ip,
            open_ports: open_ports.clone(),
            inventory_seen: false,
        })
        .collect::<Vec<_>>();

    TaskOutcome::Success {
        title: format!("Custom scan {}", target_raw),
        lines,
        devices: Some(devices),
    }
}

async fn task_port_test(ip: IpAddr, port_spec: String) -> TaskOutcome {
    let ports = match scanner::parse_ports(&port_spec) {
        Ok(ports) => ports,
        Err(err) => return TaskOutcome::Error(format!("Invalid ports: {err}")),
    };

    let timeout_ms = 350_u64;
    let retries = PORT_TEST_DEFAULT_RETRIES.max(1);
    let timeout_duration = Duration::from_millis(timeout_ms);
    let started = Instant::now();

    let results =
        scanner::test_ports(ip, ports, timeout_duration, retries, PORT_TEST_CONCURRENCY).await;

    let mut lines = Vec::new();
    let mut open_count = 0usize;
    for result in &results {
        if result.open {
            open_count += 1;
        }
        let state = if result.open {
            "OPEN"
        } else {
            "CLOSED/FILTERED"
        };
        let latency = result.latency.as_secs_f64() * 1000.0;
        lines.push(format!(
            "  {:>5} {:<14} {:>7.1} ms",
            result.port, state, latency
        ));
    }
    lines.insert(
        0,
        format!(
            "🔌 Port test on {ip} done in {:.2?}. open={}, closed/filtered={}",
            started.elapsed(),
            open_count,
            results.len().saturating_sub(open_count)
        ),
    );

    let open_ports = results
        .iter()
        .filter(|result| result.open)
        .map(|result| result.port)
        .collect::<Vec<_>>();
    let findings = evaluate_findings(&open_ports);
    if !findings.is_empty() {
        lines.push("⚠️ Security findings:".to_string());
        for finding in findings.iter().take(8) {
            lines.push(format!("  [{}] {}", finding.severity, finding.title));
        }
    }

    let history_rows = vec![(ip, open_ports)];
    match history::record_history_for_results(
        &format!(
            "tui-port-test:{ip}:{}",
            scanner::normalized_port_spec(&port_spec)
        ),
        &history_rows,
    ) {
        Ok(diff) => append_history_lines(&mut lines, "📈 Port test diff vs previous run", diff),
        Err(err) => lines.push(format!("⚠️ Port test history unavailable ({err}).")),
    }

    TaskOutcome::Success {
        title: format!("Port test on {ip}"),
        lines,
        devices: None,
    }
}

async fn task_wan_check(gateway_override: Option<Ipv4Addr>) -> TaskOutcome {
    let gateway = match gateway_override {
        Some(gateway) => gateway,
        None => match inventory::detect_default_gateway().await {
            Some(gateway) => gateway,
            None => {
                return TaskOutcome::Error(
                    "Could not auto-detect gateway. Press 'g' to provide one manually.".to_string(),
                );
            }
        },
    };

    let gateway_ip = IpAddr::V4(gateway);
    let timeout_duration = Duration::from_millis(400);
    let management_ports = vec![22, 23, 53, 80, 443, 7547, 8080, 8443];

    let started = Instant::now();
    let port_results =
        scanner::test_ports(gateway_ip, management_ports, timeout_duration, 2, 64).await;
    let upnp_devices =
        inventory::discover_upnp_devices(Duration::from_secs(3), Some(gateway)).await;

    let mut lines = Vec::new();
    lines.push(format!(
        "🛰️ WAN exposure check on {gateway} done in {:.2?}",
        started.elapsed()
    ));
    lines.push("🛜 Gateway management port status:".to_string());
    for result in &port_results {
        let state = if result.open {
            "OPEN"
        } else {
            "closed/filtered"
        };
        lines.push(format!("  - {:>5} {state}", result.port));
    }
    lines.push(format!("📡 UPnP responses: {}", upnp_devices.len()));

    let findings = evaluate_wan_findings(&port_results, &upnp_devices);
    if findings.is_empty() {
        lines.push("✅ WAN findings: none from this pass.".to_string());
    } else {
        lines.push("⚠️ WAN findings:".to_string());
        for finding in findings.iter().take(10) {
            lines.push(format!("  [{}] {}", finding.severity, finding.title));
        }
    }

    let open_ports = port_results
        .iter()
        .filter(|result| result.open)
        .map(|result| result.port)
        .collect::<Vec<_>>();
    let history_rows = vec![(gateway_ip, open_ports)];
    match history::record_history_for_results(&format!("tui-wan-check:{gateway}"), &history_rows) {
        Ok(diff) => append_history_lines(&mut lines, "📈 WAN check diff vs previous run", diff),
        Err(err) => lines.push(format!("⚠️ WAN check history unavailable ({err}).")),
    }

    TaskOutcome::Success {
        title: format!("WAN check on {gateway}"),
        lines,
        devices: None,
    }
}
