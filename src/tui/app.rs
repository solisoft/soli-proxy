use ratatui::{
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Paragraph},
    Frame,
};

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::circuit_breaker::CircuitBreakerInfo;
use crate::config::ConfigManager;
use crate::metrics::{AppMetricsJson, MetricsSnapshot};

use super::anim::Anim;
use super::errors::{ErrorEntry, ErrorLog};
use super::events::{EventFeed, EventKind};
use super::screens::apps::AppSort;
use super::theme;
use super::{route_form::RouteForm, screens, TuiContext};

/// The daemon's circuit-breaker table, sorted by target URL.
pub type CircuitList = Vec<(String, CircuitBreakerInfo)>;

/// Per-app stats combining traffic (from admin API) and system (from /proc).
#[derive(Clone, Default)]
pub struct AppStats {
    pub requests: u64,
    pub bytes_received: u64,
    pub bytes_sent: u64,
    pub avg_response_time_ms: f64,
    pub errors: u64,
    pub cpu_percent: Option<f64>,
    pub memory_bytes: Option<u64>,
    /// The Soli version the process runs, and since when (from /proc).
    pub runtime: crate::tui::runtime::AppRuntime,
    /// Put to sleep by the daemon's idle reaper: stopped, and started again
    /// by the next request. Only the daemon knows; this process sees a
    /// stopped app either way.
    pub asleep: bool,
    /// Requests per second over the last sample interval.
    pub rps: f64,
    /// Errors (5xx and failed requests) per second over the same interval.
    pub eps: f64,
    /// Unix milliseconds of the app's last request, as the daemon saw it;
    /// `None` if it has had none since the daemon started.
    pub last_request_ms: Option<u64>,
    /// Distinct clients in the last five minutes, open WebSockets and the
    /// clients they belong to, requests still being answered (the daemon's).
    pub visitors: u64,
    pub websockets: u64,
    pub websocket_visitors: u64,
    pub open_requests: u64,
}

/// Rolling history for sparkline charts.
pub struct AppHistory {
    pub cpu: VecDeque<u64>,
    pub mem: VecDeque<u64>,
    /// Requests per second, one sample a second.
    pub rps: VecDeque<f64>,
}

/// The daemon's `/api/v1/status`: its version and uptime, not the TUI's.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct DaemonInfo {
    pub version: String,
    pub uptime_secs: u64,
}

/// What the daemon has closed for maintenance (`/api/v1/maintenance`).
#[derive(Debug, Clone, Default, PartialEq, serde::Deserialize)]
pub struct MaintenanceInfo {
    #[serde(default)]
    pub global: Option<WindowInfo>,
    #[serde(default)]
    pub apps: HashMap<String, WindowInfo>,
    /// Apps closed by their `maintenance.flag` file.
    #[serde(default)]
    pub flagged: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, serde::Deserialize)]
pub struct WindowInfo {
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub since: Option<String>,
    #[serde(default)]
    pub until: Option<String>,
}

/// Why an app is closed.
#[derive(Debug, Clone, PartialEq)]
pub enum Closed {
    /// The whole proxy is.
    Proxy(WindowInfo),
    /// Through the admin API (`M`, `soli-proxy maintenance`).
    App(WindowInfo),
    /// By its `maintenance.flag` file.
    Flag,
}

impl Closed {
    pub fn window(&self) -> Option<&WindowInfo> {
        match self {
            Closed::Proxy(w) | Closed::App(w) => Some(w),
            Closed::Flag => None,
        }
    }
}

impl MaintenanceInfo {
    pub fn closed(&self, app: &str) -> Option<Closed> {
        if let Some(w) = &self.global {
            return Some(Closed::Proxy(w.clone()));
        }
        if let Some(w) = self.apps.get(app) {
            return Some(Closed::App(w.clone()));
        }
        self.flagged
            .iter()
            .any(|f| f == app)
            .then_some(Closed::Flag)
    }
}

/// `until` (RFC 3339) as local wall-clock time: `14:30`, or `Tue 14:30`
/// when it is not today.
pub fn fmt_until(until: &str) -> String {
    match until.parse::<jiff::Timestamp>() {
        Ok(t) => {
            let local = t.to_zoned_datetime(jiff::tz::TimeZone::system());
            if local.date() == jiff::ZonedDateTime::now().date() {
                local.strftime("%H:%M").to_string()
            } else {
                local.strftime("%a %H:%M").to_string()
            }
        }
        Err(_) => until.to_string(),
    }
}

/// Weight of the newest sample in the smoothed traffic that orders apps:
/// about a ten-second memory, so rows do not swap places every second.
const RANK_WEIGHT: f64 = 0.1;

const HISTORY_LEN: usize = 60; // 60 samples × 1s = 1 minute

/// How often the background poller re-reads the daemon's admin API.
const DAEMON_POLL_INTERVAL: Duration = Duration::from_secs(1);
/// The same, when authenticating with a password: each poll makes three
/// requests and each one is a bcrypt verification on the daemon. Set
/// `[admin] api_key` for one-second refreshes.
const DAEMON_POLL_INTERVAL_BASIC: Duration = Duration::from_secs(5);

/// State of the daemon's admin API. "Not reachable" and "not enabled" are
/// different things: a proxy running with `admin.enabled = false` is perfectly
/// healthy, it just has no metrics endpoint to offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DaemonStatus {
    /// No poll has completed yet.
    #[default]
    Connecting,
    Ok,
    /// Admin API is enabled but did not answer.
    Unreachable,
    /// The admin API answered 401: the TUI's credentials were refused.
    Unauthorized,
    /// `admin.enabled = false` — nothing to connect to, nothing wrong.
    Disabled,
}

impl DaemonStatus {
    /// Short footer badge.
    pub fn badge(self) -> &'static str {
        match self {
            DaemonStatus::Connecting => " daemon … ",
            DaemonStatus::Ok => " daemon ● ",
            DaemonStatus::Unreachable => " daemon ✕ ",
            DaemonStatus::Unauthorized => " daemon ! ",
            DaemonStatus::Disabled => " daemon ○ ",
        }
    }

    pub fn color(self) -> Color {
        match self {
            DaemonStatus::Connecting => theme::MUTED,
            DaemonStatus::Ok => theme::SUCCESS,
            DaemonStatus::Unreachable | DaemonStatus::Unauthorized => theme::DANGER,
            DaemonStatus::Disabled => theme::MUTED,
        }
    }

    /// Why the metric panes are empty, when they are.
    pub fn explain(self) -> &'static str {
        match self {
            DaemonStatus::Connecting => "connecting",
            DaemonStatus::Ok => "",
            DaemonStatus::Unreachable => "daemon unreachable",
            DaemonStatus::Unauthorized => "admin api refused credentials",
            DaemonStatus::Disabled => "admin api off",
        }
    }

    pub fn is_ok(self) -> bool {
        self == DaemonStatus::Ok
    }
}

/// A ban, as `/api/v1/bots` lists it.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct BanRow {
    pub ip: String,
    pub since: String,
    pub reason: String,
}

/// One completed poll of the admin API.
#[derive(Default)]
struct DaemonSample {
    apps: HashMap<String, AppMetricsJson>,
    global: Option<MetricsSnapshot>,
    info: Option<DaemonInfo>,
    maintenance: Option<MaintenanceInfo>,
    /// The bans `[bots]` has in force (`/api/v1/bots`).
    bans: Option<Vec<BanRow>>,
    /// The trap paths added at run time, and whether `[bots] traps` is on.
    traps: Option<(Vec<String>, bool)>,
    /// Circuit-breaker state per target; `None` when the daemon could not be
    /// asked (shown as "unavailable", never as an empty list).
    circuits: Option<CircuitList>,
    status: DaemonStatus,
    /// Incremented per completed poll so the UI can tell a fresh sample from a
    /// repeat read of the same one.
    seq: u64,
}

/// Handle to the background poller. The fetch used to run inline on the render
/// thread via `block_on`, which froze the UI for the whole request timeout on
/// every tick — worst exactly when the daemon was down and you most wanted to
/// look around. Now the UI only ever reads the last completed sample.
struct DaemonFeed {
    latest: Arc<Mutex<DaemonSample>>,
    wake: Arc<tokio::sync::Notify>,
    /// Deploy stages, sleeps and wake-ups from the daemon's event stream.
    events: Arc<Mutex<EventFeed>>,
}

impl DaemonFeed {
    fn spawn(
        runtime: &tokio::runtime::Runtime,
        config_manager: Arc<ConfigManager>,
        creds: super::AdminCredentials,
    ) -> Self {
        let latest = Arc::new(Mutex::new(DaemonSample::default()));
        let wake = Arc::new(tokio::sync::Notify::new());
        let events = Arc::new(Mutex::new(EventFeed::default()));
        super::events::spawn_listener(
            runtime,
            config_manager.clone(),
            creds.clone(),
            events.clone(),
        );
        let cell = latest.clone();
        let signal = wake.clone();
        let interval = if creds.is_basic_only() {
            DAEMON_POLL_INTERVAL_BASIC
        } else {
            DAEMON_POLL_INTERVAL
        };

        runtime.spawn(async move {
            // Off the render thread, so the timeout can be generous, and the
            // client (with its connection pool) is built once rather than per tick.
            let client = match reqwest::Client::builder()
                .timeout(Duration::from_millis(1500))
                .build()
            {
                Ok(client) => client,
                Err(_) => {
                    if let Ok(mut slot) = cell.lock() {
                        slot.status = DaemonStatus::Unreachable;
                        slot.seq = slot.seq.wrapping_add(1);
                    }
                    return;
                }
            };

            loop {
                let sample = poll_daemon(&client, &config_manager, &creds).await;
                if let Ok(mut slot) = cell.lock() {
                    let seq = slot.seq.wrapping_add(1);
                    *slot = DaemonSample { seq, ..sample };
                }
                tokio::select! {
                    _ = tokio::time::sleep(interval) => {}
                    _ = signal.notified() => {}
                }
            }
        });

        Self {
            latest,
            wake,
            events,
        }
    }

    /// Ask the poller to fetch again now instead of waiting out its interval.
    fn request_refresh(&self) {
        self.wake.notify_one();
    }
}

/// Fetch per-app and global traffic metrics from the daemon's admin API.
/// Best effort: an unreachable daemon yields an `Unreachable` sample rather
/// than an error, so the UI keeps running with whatever it last knew.
async fn poll_daemon(
    client: &reqwest::Client,
    config_manager: &ConfigManager,
    creds: &super::AdminCredentials,
) -> DaemonSample {
    let cfg = config_manager.get_config();
    if !cfg.admin.enabled.unwrap_or(true) {
        return DaemonSample {
            status: DaemonStatus::Disabled,
            ..Default::default()
        };
    }

    // Convert "0.0.0.0:9090" to "127.0.0.1:9090" for local connections
    let admin_addr = cfg
        .admin
        .bind
        .replace("0.0.0.0:", "127.0.0.1:")
        .replace("[::]:", "127.0.0.1:");
    let apps_url = format!("http://{}/api/v1/app-metrics", admin_addr);
    let status_url = format!("http://{}/api/v1/status", admin_addr);
    let maintenance_url = format!("http://{}/api/v1/maintenance", admin_addr);
    let bots_url = format!("http://{}/api/v1/bots", admin_addr);
    let global_url = format!("http://{}/api/v1/metrics", admin_addr);
    let circuits_url = format!("http://{}/api/v1/circuit-breaker", admin_addr);

    // Admin API wraps JSON responses in {"ok": true, "data": ...}
    #[derive(serde::Deserialize)]
    struct Envelope<T> {
        data: T,
    }
    #[derive(serde::Deserialize)]
    struct RemoteCircuit {
        state: String,
        consecutive_failures: u32,
        consecutive_successes: u32,
        /// Absent from daemons without active health checks.
        #[serde(default)]
        health: Option<String>,
    }

    let unauthorized = std::sync::atomic::AtomicBool::new(false);
    // A response the caller may read: 2xx only. A 401 is remembered so the
    // footer can say "credentials refused" rather than "unreachable".
    let fetch = |url: &str| {
        let req = creds.apply(client.get(url));
        let unauthorized = &unauthorized;
        async move {
            let resp = req.send().await.ok()?;
            if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
                unauthorized.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            resp.error_for_status().ok()
        }
    };

    #[derive(serde::Deserialize)]
    struct BotsData {
        bans: Vec<BanRow>,
        #[serde(default)]
        custom_traps: Vec<String>,
        #[serde(default)]
        policy: BotsPolicy,
    }
    #[derive(serde::Deserialize, Default)]
    struct BotsPolicy {
        #[serde(default)]
        traps: bool,
    }

    let (apps, global, circuits, info, maintenance, bots) = tokio::join!(
        async {
            let resp = fetch(&apps_url).await?;
            resp.json::<Envelope<HashMap<String, AppMetricsJson>>>()
                .await
                .ok()
                .map(|e| e.data)
        },
        async {
            let text = fetch(&global_url).await?.text().await.ok()?;
            Some(parse_prometheus_snapshot(&text))
        },
        async {
            let resp = fetch(&circuits_url).await?;
            let data = resp
                .json::<Envelope<HashMap<String, RemoteCircuit>>>()
                .await
                .ok()?
                .data;
            let mut list: CircuitList = data
                .into_iter()
                .map(|(url, c)| {
                    (
                        url,
                        CircuitBreakerInfo {
                            state: c.state,
                            consecutive_failures: c.consecutive_failures,
                            consecutive_successes: c.consecutive_successes,
                            health: c.health,
                        },
                    )
                })
                .collect();
            // HashMap order would reshuffle the rows on every poll.
            list.sort_by(|a, b| a.0.cmp(&b.0));
            Some(list)
        },
        async {
            let resp = fetch(&status_url).await?;
            resp.json::<Envelope<DaemonInfo>>()
                .await
                .ok()
                .map(|e| e.data)
        },
        async {
            let resp = fetch(&maintenance_url).await?;
            resp.json::<Envelope<MaintenanceInfo>>()
                .await
                .ok()
                .map(|e| e.data)
        },
        async {
            // Absent from daemons before 1.4: no journal entries, no error.
            let resp = fetch(&bots_url).await?;
            resp.json::<Envelope<BotsData>>().await.ok().map(|e| e.data)
        }
    );

    let status = if apps.is_some() || global.is_some() || circuits.is_some() {
        DaemonStatus::Ok
    } else if unauthorized.load(std::sync::atomic::Ordering::Relaxed) {
        DaemonStatus::Unauthorized
    } else {
        DaemonStatus::Unreachable
    };

    DaemonSample {
        apps: apps.unwrap_or_default(),
        global,
        info,
        maintenance,
        traps: bots
            .as_ref()
            .map(|b| (b.custom_traps.clone(), b.policy.traps)),
        bans: bots.map(|b| b.bans),
        circuits,
        status,
        seq: 0,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum Screen {
    #[default]
    Dashboard,
    Routes,
    Apps,
    Circuits,
    Errors,
    Config,
    Help,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Modal {
    None,
    RouteForm,
    DeleteConfirm(usize),
    AppActionMenu(String, usize),      // app_name, selected action index
    AppActionProgress(String, String), // app_name, action description
    AppActionResult(String),           // result message
    LogViewer(String, String),
    ErrorDetail(usize), // index into TuiApp::errors
    /// Closing an app for maintenance: what was typed so far.
    Maintenance(MaintenanceForm),
    /// Adding a trap path from the errors screen: the pattern being edited.
    Trap(String),
}

/// The `M` form: how long the app stays closed and what visitors are told.
#[derive(Debug, Clone, PartialEq)]
pub struct MaintenanceForm {
    pub app: String,
    /// 0 the duration, 1 the message.
    pub field: usize,
    pub duration: String,
    pub message: String,
}

const APP_ACTIONS: &[&str] = &[
    "Deploy",
    "Restart",
    "Stop",
    "Sleep",
    "Rollback",
    "View Logs",
];

/// How long a transient status flash stays on screen.
const TOAST_TTL: Duration = Duration::from_secs(2);

/// Largest scroll offset that still fills the viewport: the top of the last
/// page, not the index of the last row. Every screen renders its rows as
/// `.skip(scroll_offset).take(visible)`, so an offset of `len - 1` would leave
/// exactly one row on screen.
fn max_offset(len: usize, visible: usize) -> usize {
    len.saturating_sub(visible.max(1))
}

pub struct TuiApp {
    ctx: TuiContext,
    current_screen: Screen,
    modal: Modal,
    search_query: String,
    search_active: bool,
    scroll_offset: usize,
    selected_index: usize,
    help_show: bool,
    route_form: Option<RouteForm>,
    pub app_stats: HashMap<String, AppStats>,
    pub app_history: HashMap<String, AppHistory>,
    /// Reads each app process's Soli version and start time.
    runtime_probe: crate::tui::runtime::RuntimeProbe,
    /// Global traffic snapshot fetched from the daemon's admin API.
    /// The TUI runs in its own process, so the local metrics registry is empty.
    remote_snapshot: Option<MetricsSnapshot>,
    /// Circuit-breaker state from the daemon; `None` = unavailable.
    circuits: Option<CircuitList>,
    /// Tick counter driving the periodic full PID re-probe.
    ticks: u64,
    pending_action: Option<tokio::task::JoinHandle<Result<String, String>>>,
    filtered_apps_count: usize,
    log_viewer_page: usize,
    log_viewer_max_offset: usize,
    log_auto_follow: bool,
    /// Request failures parsed from proxy.log, oldest-first.
    errors: Vec<ErrorEntry>,
    /// Transient "copied to clipboard" flash for the error detail modal.
    error_copied: bool,
    toast: Option<(String, Instant)>,
    /// Background poller for the daemon's admin API.
    daemon: DaemonFeed,
    daemon_status: DaemonStatus,
    /// `seq` of the last sample folded into `rps_history`, so a tick that
    /// re-reads an unchanged sample does not fabricate a rate of zero.
    last_daemon_seq: u64,
    rps_history: VecDeque<u64>,
    last_requests_total: u64,
    last_metrics_at: Option<Instant>,
    frame_ticks: u64,
    /// Cached `proxy.conf` text and line count for the Config screen, so it is
    /// not re-read from disk on every frame.
    config_text: String,
    config_line_count: usize,
    shell: theme::Shell,
    last_body: Rect,
    visible_height: usize,
    /// Motion: packets, spinners, gliding numbers, fades.
    anim: Anim,
    last_draw: Instant,
    /// Request and error totals per app at the previous sample, for rates.
    prev_app_totals: HashMap<String, (u64, u64)>,
    last_app_sample_at: Option<Instant>,
    /// Smoothed requests per second per app: the traffic order.
    rank: HashMap<String, f64>,
    app_sort: AppSort,
    /// The app under the cursor on the apps screen, kept by name so the
    /// cursor follows it when the traffic order changes.
    selected_app: Option<String>,
    daemon_info: Option<(DaemonInfo, Instant)>,
    /// When each error row (by key) was first seen, for the arrival fade.
    error_seen: HashMap<String, Instant>,
    errors_loaded: bool,
    /// Resident memory of every app process (both slots while one deploys),
    /// and how many apps that covers; `None` when no process could be read.
    apps_memory: Option<(u64, usize)>,
    system_memory: Option<crate::metrics::SystemMemory>,
    errors_filter: screens::errors::ErrorsFilter,
    /// Follows the daemon's log for the errors screen.
    error_log: Option<ErrorLog>,
    /// What the daemon has closed for maintenance; `None` until known.
    maintenance: Option<MaintenanceInfo>,
    /// The bans already journaled (client and start); `None` until the
    /// first sample, whose bans are not news.
    known_bans: Option<std::collections::HashSet<(String, String)>>,
    /// Trap paths added at run time, and whether `[bots] traps` is on (from
    /// the daemon); `None` until known.
    traps: Option<(Vec<String>, bool)>,
}

impl TuiApp {
    pub fn new(ctx: TuiContext) -> Self {
        let daemon = DaemonFeed::spawn(
            &ctx.runtime,
            ctx.config_manager.clone(),
            ctx.admin_credentials(),
        );
        let mut app = Self {
            ctx,
            current_screen: Screen::Dashboard,
            modal: Modal::None,
            search_query: String::new(),
            search_active: false,
            scroll_offset: 0,
            selected_index: 0,
            help_show: false,
            route_form: None,
            app_stats: HashMap::new(),
            app_history: HashMap::new(),
            runtime_probe: crate::tui::runtime::RuntimeProbe::default(),
            remote_snapshot: None,
            circuits: None,
            ticks: 0,
            pending_action: None,
            filtered_apps_count: 0,
            log_viewer_page: 1,
            log_viewer_max_offset: 0,
            log_auto_follow: true,
            errors: Vec::new(),
            error_copied: false,
            toast: None,
            daemon,
            daemon_status: DaemonStatus::Connecting,
            last_daemon_seq: 0,
            rps_history: VecDeque::with_capacity(HISTORY_LEN),
            last_requests_total: 0,
            last_metrics_at: None,
            frame_ticks: 0,
            config_text: String::new(),
            config_line_count: 0,
            shell: theme::Shell::default(),
            last_body: Rect::default(),
            visible_height: 20,
            anim: Anim::from_env(),
            last_draw: Instant::now(),
            prev_app_totals: HashMap::new(),
            last_app_sample_at: None,
            rank: HashMap::new(),
            app_sort: AppSort::default(),
            selected_app: None,
            daemon_info: None,
            error_seen: HashMap::new(),
            errors_loaded: false,
            apps_memory: None,
            system_memory: None,
            errors_filter: screens::errors::ErrorsFilter::default(),
            error_log: None,
            maintenance: None,
            known_bans: None,
            traps: None,
        };
        app.collect_stats();
        app
    }

    fn show_toast(&mut self, msg: impl Into<String>) {
        self.toast = Some((msg.into(), Instant::now()));
    }

    /// Collect all per-app stats: traffic from the background daemon poller +
    /// system stats from /proc. Never blocks on the network.
    fn collect_stats(&mut self) {
        let (traffic, global, circuits, status, seq, info) = self.read_daemon_sample();
        self.daemon_status = status;
        self.circuits = circuits;

        // Only fold a sample into the rate history once. Re-reading the same
        // sample would show a delta of zero over a growing interval.
        let fresh = seq != self.last_daemon_seq;
        self.last_daemon_seq = seq;
        if fresh {
            self.daemon_info = info.map(|i| (i, Instant::now()));
            let next = self
                .daemon
                .latest
                .lock()
                .ok()
                .and_then(|s| s.maintenance.clone());
            if let Some(next) = next {
                self.note_maintenance_changes(&next);
                self.maintenance = Some(next);
            }
            if let Some(traps) = self.daemon.latest.lock().ok().and_then(|s| s.traps.clone()) {
                self.traps = Some(traps);
            }
            let bans = self.daemon.latest.lock().ok().and_then(|s| s.bans.clone());
            if let Some(bans) = bans {
                self.note_new_bans(&bans);
            }
        }
        // Per-app rates, from the change in each app's totals since the
        // previous fresh sample.
        let sample_secs = if fresh {
            let now = Instant::now();
            let secs = self
                .last_app_sample_at
                .map(|at| now.duration_since(at).as_secs_f64());
            self.last_app_sample_at = if traffic.is_empty() { None } else { Some(now) };
            secs
        } else {
            None
        };
        if fresh {
            if let Some(ref snap) = global {
                let now = Instant::now();
                if let Some(prev_at) = self.last_metrics_at {
                    let elapsed = now.duration_since(prev_at).as_secs_f64();
                    let rps = theme::rps_from_delta(
                        self.last_requests_total,
                        snap.requests_total,
                        elapsed,
                    );
                    if self.rps_history.len() >= HISTORY_LEN {
                        self.rps_history.pop_front();
                    }
                    self.rps_history.push_back(rps);
                }
                self.last_requests_total = snap.requests_total;
                self.last_metrics_at = Some(now);
            } else {
                // Daemon went away: drop the stale anchor so the first sample
                // after it returns is not averaged across the whole outage.
                self.last_metrics_at = None;
            }
        }
        self.remote_snapshot = global;

        // Re-probe PIDs for apps that lost theirs, then collect /proc stats
        if let Some(ref mgr) = self.ctx.app_manager {
            mgr.refresh_pids();
        }

        let apps = self
            .ctx
            .app_manager
            .as_ref()
            .map(|m| m.list_apps_sync())
            .unwrap_or_default();

        let (mut mem_total, mut mem_apps) = (0u64, 0usize);
        for app in &apps {
            let inst = if app.current_slot == "blue" {
                &app.blue
            } else {
                &app.green
            };
            let other = if app.current_slot == "blue" {
                &app.green
            } else {
                &app.blue
            };

            let name = &app.config.name;

            // Start with traffic data from the daemon (if available)
            let previous = self.app_stats.get(name);
            let (prev_rps, prev_eps) = previous.map_or((0.0, 0.0), |s| (s.rps, s.eps));
            let mut stats = traffic
                .get(name)
                .map(|m| AppStats {
                    requests: m.requests,
                    bytes_received: m.bytes_received,
                    bytes_sent: m.bytes_sent,
                    avg_response_time_ms: m.avg_response_time_ms,
                    errors: m.errors,
                    cpu_percent: None,
                    memory_bytes: None,
                    runtime: Default::default(),
                    asleep: m.asleep,
                    rps: prev_rps,
                    eps: prev_eps,
                    last_request_ms: m.last_request_ms,
                    visitors: m.visitors,
                    websockets: m.websockets,
                    websocket_visitors: m.websocket_visitors,
                    open_requests: m.open_requests,
                })
                .unwrap_or_default();
            if fresh {
                let (rps, eps) = match (sample_secs, self.prev_app_totals.get(name)) {
                    (Some(secs), Some(&(req0, err0))) if secs > 0.0 => (
                        stats.requests.saturating_sub(req0) as f64 / secs,
                        stats.errors.saturating_sub(err0) as f64 / secs,
                    ),
                    _ => (0.0, 0.0),
                };
                stats.rps = rps;
                stats.eps = eps;
                self.prev_app_totals
                    .insert(name.clone(), (stats.requests, stats.errors));
                let r = self.rank.entry(name.clone()).or_insert(rps);
                *r = *r * (1.0 - RANK_WEIGHT) + rps * RANK_WEIGHT;
            }

            // Read system metrics from /proc
            if let Some(pid) = inst.pid {
                if let Some(proc_stats) = self.ctx.metrics.get_process_stats(pid) {
                    stats.cpu_percent = proc_stats.cpu_percent;
                    stats.memory_bytes = proc_stats.memory_rss_bytes;
                }
                stats.runtime = self.runtime_probe.probe(pid);
            }
            // What the app costs the host: its live process, plus the other
            // slot's while a deploy runs both.
            let mut app_mem = stats.memory_bytes.unwrap_or(0);
            if let Some(pid) = other.pid.filter(|p| Some(*p) != inst.pid) {
                if let Some(ps) = self.ctx.metrics.get_process_stats(pid) {
                    app_mem += ps.memory_rss_bytes.unwrap_or(0);
                }
            }
            if app_mem > 0 {
                mem_total += app_mem;
                mem_apps += 1;
            }

            // Update history
            let history = self
                .app_history
                .entry(name.clone())
                .or_insert_with(|| AppHistory {
                    cpu: VecDeque::with_capacity(HISTORY_LEN),
                    mem: VecDeque::with_capacity(HISTORY_LEN),
                    rps: VecDeque::with_capacity(HISTORY_LEN),
                });
            if fresh {
                if history.rps.len() >= HISTORY_LEN {
                    history.rps.pop_front();
                }
                history.rps.push_back(stats.rps);
            }

            let cpu_val = stats.cpu_percent.map(|c| (c * 10.0) as u64).unwrap_or(0);
            let mem_val = stats.memory_bytes.unwrap_or(0);

            if history.cpu.len() >= HISTORY_LEN {
                history.cpu.pop_front();
            }
            history.cpu.push_back(cpu_val);

            if history.mem.len() >= HISTORY_LEN {
                history.mem.pop_front();
            }
            history.mem.push_back(mem_val);

            self.app_stats.insert(name.clone(), stats);
        }

        self.apps_memory = (mem_apps > 0).then_some((mem_total, mem_apps));
        self.system_memory = crate::metrics::system_memory();

        // Parse individual request failures from proxy.log for the Errors screen.
        // The file the daemon writes: `[logging] output = "file:…"`, else the
        // `-d` default `${SOLI_LOG_DIR:-.}/proxy.log`.
        let log_path =
            crate::logging::log_file_path(&self.ctx.config_manager.get_config().logging, true)
                .unwrap_or_else(crate::logging::default_daemon_log_path);
        if self.error_log.as_ref().map(ErrorLog::path) != Some(log_path.as_path()) {
            self.error_log = Some(ErrorLog::new(log_path));
        }
        let log = self.error_log.as_mut().expect("set just above");
        log.refresh();
        let errors = log.newest_first();
        let now = Instant::now();
        let mut arrived = Vec::new();
        for e in &errors {
            let key = e.key();
            if !self.error_seen.contains_key(&key) {
                // What is already in the log when the TUI starts is not news.
                let at = if self.errors_loaded {
                    arrived.push(e.clone());
                    now
                } else {
                    now - Duration::from_secs(60)
                };
                self.error_seen.insert(key, at);
            }
        }
        if self.error_seen.len() > 2000 {
            let keep: std::collections::HashSet<String> =
                errors.iter().map(ErrorEntry::key).collect();
            self.error_seen.retain(|k, _| keep.contains(k));
        }
        if let Ok(mut feed) = self.daemon.events.lock() {
            // 404s are listed on the errors screen, not announced: a scanner
            // would bury everything else.
            for e in arrived.iter().rev().filter(|e| e.is_server_error()) {
                let app = e.host.clone().unwrap_or_else(|| "?".into());
                let text = format!("{} {}", e.status_label(), e.path.as_deref().unwrap_or(""));
                feed.push(now, &app, text, EventKind::Error);
            }
            feed.prune(now);
        }
        self.errors_loaded = true;
        self.errors = errors;

        // Cached for the Config screen, which used to re-read the file on every
        // frame and had no way to know how far it could scroll.
        self.config_text = std::fs::read_to_string(self.ctx.config_manager.config_path())
            .unwrap_or_else(|e| format!("Failed to read config file: {e}"));
        self.config_line_count = self.config_text.lines().count();

        self.clamp_scroll();
    }

    /// Copy the newest sample produced by the background poller. Lock
    /// contention is a few microseconds and there is no I/O on this path, so
    /// this is safe to call from the render thread.
    #[allow(clippy::type_complexity)]
    fn read_daemon_sample(
        &self,
    ) -> (
        HashMap<String, AppMetricsJson>,
        Option<MetricsSnapshot>,
        Option<CircuitList>,
        DaemonStatus,
        u64,
        Option<DaemonInfo>,
    ) {
        match self.daemon.latest.lock() {
            Ok(slot) => (
                slot.apps.clone(),
                slot.global,
                slot.circuits.clone(),
                slot.status,
                slot.seq,
                slot.info.clone(),
            ),
            // Poisoned only if the poller panicked mid-write; report it rather
            // than propagating the panic into the render loop.
            Err(_) => (
                HashMap::new(),
                None,
                None,
                DaemonStatus::Unreachable,
                self.last_daemon_seq,
                None,
            ),
        }
    }

    /// Called on each tick (auto-refresh).
    pub fn on_tick(&mut self) {
        self.ticks += 1;
        if let Some(ref mgr) = self.ctx.app_manager {
            // Reload app state from disk to see deploys that happened via API
            mgr.load_app_state();
            // `refresh_pids` (in collect_stats) only validates that /proc/<pid>
            // still exists, which a recycled PID passes. Periodically re-probe
            // every port so displayed PIDs are re-verified against the actual
            // listener.
            if self.ticks.is_multiple_of(15) {
                mgr.probe_running_apps();
            }
        }
        self.collect_stats();
        self.check_pending_action();
    }

    /// Per-loop housekeeping. Returns true when the frame needs repainting, so
    /// an idle TUI does not redraw for an identical image.
    pub fn on_frame(&mut self) -> bool {
        self.frame_ticks += 1;
        let mut dirty = false;
        if let Some((_, at)) = self.toast {
            if at.elapsed() >= TOAST_TTL {
                self.toast = None;
                dirty = true;
            }
        }
        // Something on screen moves: next frame once the interval is up.
        let moving =
            self.anim.wants_frame() && self.last_draw.elapsed() >= super::anim::FRAME_INTERVAL;
        // The footer spinner animates only while an action is in flight.
        dirty || moving || self.pending_action.is_some()
    }

    /// How long the loop may wait for input: a frame while something moves,
    /// longer otherwise.
    pub fn poll_timeout(&self) -> Duration {
        if self.anim.wants_frame() {
            super::anim::FRAME_INTERVAL
        } else {
            Duration::from_millis(100)
        }
    }

    /// The apps as the apps screen lists them: filtered by the search, in
    /// the chosen order.
    fn ordered_apps(&self) -> Vec<crate::app::AppInfo> {
        let all = self
            .ctx
            .app_manager
            .as_ref()
            .map(|m| m.list_apps_sync())
            .unwrap_or_default();
        let mut apps: Vec<_> = if self.search_query.is_empty() {
            all
        } else {
            let q = self.search_query.to_lowercase();
            all.into_iter()
                .filter(|a| {
                    a.config.name.to_lowercase().contains(&q)
                        || a.config.domain.to_lowercase().contains(&q)
                })
                .collect()
        };
        screens::apps::sort_apps(&mut apps, self.app_sort, &self.app_stats, &self.rank);
        apps
    }

    /// Journal the windows that opened or closed since the last sample.
    fn note_maintenance_changes(&mut self, next: &MaintenanceInfo) {
        let Some(prev) = &self.maintenance else {
            return; // first sample: what is closed already is not news
        };
        let now = Instant::now();
        let describe = |w: Option<&WindowInfo>| {
            let mut text = "maintenance on".to_string();
            if let Some(u) = w.and_then(|w| w.until.as_deref()) {
                text.push_str(&format!(" → {}", fmt_until(u)));
            }
            text
        };
        let mut events: Vec<(String, String)> = Vec::new();
        match (&prev.global, &next.global) {
            (None, Some(w)) => events.push(("whole proxy".into(), describe(Some(w)))),
            (Some(_), None) => events.push(("whole proxy".into(), "maintenance off".into())),
            _ => {}
        }
        let closed = |m: &MaintenanceInfo| -> HashMap<String, Option<WindowInfo>> {
            m.apps
                .iter()
                .map(|(k, w)| (k.clone(), Some(w.clone())))
                .chain(m.flagged.iter().map(|f| (f.clone(), None)))
                .collect()
        };
        let (before, after) = (closed(prev), closed(next));
        for (app, w) in &after {
            if !before.contains_key(app) {
                events.push((app.clone(), describe(w.as_ref())));
            }
        }
        for app in before.keys() {
            if !after.contains_key(app) {
                events.push((app.clone(), "maintenance off".into()));
            }
        }
        if let Ok(mut feed) = self.daemon.events.lock() {
            for (app, text) in events {
                feed.push(now, &app, text, EventKind::Maintenance);
            }
        }
    }

    /// Journal the bans that appeared since the last sample.
    fn note_new_bans(&mut self, bans: &[BanRow]) {
        let current: std::collections::HashSet<(String, String)> = bans
            .iter()
            .map(|b| (b.ip.clone(), b.since.clone()))
            .collect();
        if let Some(known) = &self.known_bans {
            let now = Instant::now();
            if let Ok(mut feed) = self.daemon.events.lock() {
                for b in bans
                    .iter()
                    .filter(|b| !known.contains(&(b.ip.clone(), b.since.clone())))
                {
                    feed.push(now, &b.ip, format!("banned · {}", b.reason), EventKind::Ban);
                }
            }
        }
        self.known_bans = Some(current);
    }

    /// The error rows the errors screen shows, under its filter.
    fn shown_errors(&self) -> Vec<&ErrorEntry> {
        self.errors
            .iter()
            .filter(|e| self.errors_filter.matches(e))
            .collect()
    }

    /// The app under the cursor on the apps screen.
    fn selected_app_name(&self) -> Option<String> {
        self.ordered_apps()
            .get(self.selected_index)
            .map(|a| a.config.name.clone())
    }

    pub fn has_pending_action(&self) -> bool {
        self.pending_action.is_some()
    }

    pub fn check_pending_action(&mut self) {
        let finished = self
            .pending_action
            .as_ref()
            .is_some_and(|h| h.is_finished());
        if !finished {
            return;
        }
        let handle = self.pending_action.take().unwrap();
        match self.ctx.runtime.block_on(handle) {
            Ok(Ok(msg)) => {
                if let Some(ref mgr) = self.ctx.app_manager {
                    mgr.probe_running_apps();
                }
                self.daemon.request_refresh();
                self.modal = Modal::None;
                self.show_toast(msg);
            }
            Ok(Err(e)) => {
                self.modal = Modal::AppActionResult(format!("Error: {}", e));
            }
            Err(e) => {
                self.modal = Modal::AppActionResult(format!("Error: {}", e));
            }
        }
    }

    pub fn render(&mut self, f: &mut Frame) {
        let now = Instant::now();
        self.anim.begin(now);
        self.last_draw = now;
        let size = f.area();
        let shell = theme::shell(size);
        let rest = shell.rest;
        let has_toast = self.toast.is_some();
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Min(0),
                Constraint::Length(if has_toast { 1 } else { 0 }),
                Constraint::Length(1),
            ])
            .split(rest);

        self.shell = shell;
        self.last_body = chunks[0];
        // Panel rows minus the title chip and the column header.
        self.visible_height = (chunks[0].height.saturating_sub(2) as usize).max(1);
        // The terminal may have been resized since the last input event.
        self.clamp_scroll();

        let nav_idx = match self.current_screen {
            Screen::Dashboard => 0,
            Screen::Routes => 1,
            Screen::Apps => 2,
            Screen::Circuits => 3,
            Screen::Errors => 4,
            Screen::Config => 5,
            Screen::Help => 0,
        };
        theme::render_nav(f, shell, nav_idx, env!("CARGO_PKG_VERSION"));
        self.render_main(f, chunks[0]);
        if has_toast {
            if let Some((ref msg, _)) = self.toast {
                theme::render_toast(f, chunks[1], msg);
            }
        }
        self.render_footer(f, chunks[2]);

        if self.help_show {
            self.render_help(f, chunks[0]);
        }

        match &self.modal {
            Modal::RouteForm => self.render_route_form_modal(f),
            Modal::DeleteConfirm(idx) => self.render_delete_confirm(f, *idx),
            Modal::AppActionMenu(app_name, selected) => {
                self.render_app_action_menu(f, app_name, *selected)
            }
            Modal::AppActionProgress(app_name, action) => {
                self.render_app_action_progress(f, app_name, action)
            }
            Modal::AppActionResult(msg) => self.render_app_action_result(f, msg),
            Modal::LogViewer(app_name, slot) => {
                let app_name = app_name.clone();
                let slot = slot.clone();
                self.render_log_viewer(f, &app_name, &slot);
            }
            Modal::ErrorDetail(idx) => self.render_error_detail(f, *idx),
            Modal::Maintenance(form) => render_maintenance_form(f, form),
            Modal::Trap(pattern) => render_trap_form(f, pattern, self.traps.as_ref()),
            Modal::None => {}
        }
    }

    pub fn handle_key(&mut self, key: crossterm::event::KeyEvent) -> bool {
        if key.kind != crossterm::event::KeyEventKind::Press {
            return false;
        }

        if self.help_show {
            self.help_show = false;
            return false;
        }

        match &self.modal {
            Modal::None => self.handle_normal_key(key),
            Modal::RouteForm => self.handle_route_form_key(key),
            Modal::DeleteConfirm(_) => self.handle_delete_modal_key(key),
            Modal::AppActionMenu(_, _) => self.handle_app_action_menu_key(key),
            Modal::AppActionProgress(_, _) => self.handle_app_action_progress_key(key),
            Modal::AppActionResult(_) => self.handle_app_action_result_key(key),
            Modal::LogViewer(_, _) => self.handle_log_viewer_key(key),
            Modal::ErrorDetail(_) => self.handle_error_detail_key(key),
            Modal::Maintenance(_) => self.handle_maintenance_key(key),
            Modal::Trap(_) => self.handle_trap_key(key),
        }
    }

    fn handle_normal_key(&mut self, key: crossterm::event::KeyEvent) -> bool {
        use crossterm::event::KeyCode;

        if self.search_active {
            match key.code {
                KeyCode::Esc => {
                    self.search_active = false;
                    self.search_query.clear();
                }
                KeyCode::Enter => {
                    self.search_active = false;
                }
                KeyCode::Char(c) => {
                    self.search_query.push(c);
                }
                KeyCode::Backspace => {
                    self.search_query.pop();
                }
                _ => {}
            }
            return false;
        }

        match key.code {
            KeyCode::Char('q') => return true,
            KeyCode::Char('?') => {
                self.help_show = true;
            }
            KeyCode::Char('r') => {
                self.refresh_data();
            }
            KeyCode::Char('1') => self.jump_screen(Screen::Dashboard),
            KeyCode::Char('2') => self.jump_screen(Screen::Routes),
            KeyCode::Char('3') => self.jump_screen(Screen::Apps),
            KeyCode::Char('4') => self.jump_screen(Screen::Circuits),
            KeyCode::Char('5') => self.jump_screen(Screen::Errors),
            KeyCode::Char('6') => self.jump_screen(Screen::Config),
            KeyCode::PageDown => {
                let page = self.get_visible_height().max(1) as i32;
                self.move_selection(page);
            }
            KeyCode::PageUp => {
                let page = self.get_visible_height().max(1) as i32;
                self.move_selection(-page);
            }
            KeyCode::Char('/') => {
                self.search_active = true;
            }
            KeyCode::Esc => {
                self.selected_index = 0;
                self.scroll_offset = 0;
            }
            KeyCode::Char('g') => {
                self.scroll_offset = 0;
                self.selected_index = 0;
            }
            KeyCode::Char('G') => {
                self.scroll_to_bottom();
            }
            KeyCode::Char('j') | KeyCode::Down => {
                self.move_selection(1);
            }
            KeyCode::Char('k') | KeyCode::Up => {
                self.move_selection(-1);
            }
            KeyCode::Tab => {
                self.cycle_screen(1);
            }
            KeyCode::BackTab => {
                self.cycle_screen(-1);
            }
            KeyCode::Enter => {
                self.handle_enter();
            }
            KeyCode::Char('T') if self.current_screen == Screen::Errors => {
                let path = self
                    .shown_errors()
                    .get(self.selected_index)
                    .and_then(|e| e.path.clone());
                match path {
                    Some(path) => self.modal = Modal::Trap(path),
                    None => self.show_toast("no request selected"),
                }
            }
            KeyCode::Char('f') if self.current_screen == Screen::Errors => {
                self.errors_filter = self.errors_filter.next();
                self.selected_index = 0;
                self.scroll_offset = 0;
                self.show_toast(format!("errors: {}", self.errors_filter.label()));
            }
            KeyCode::Char('m') => {
                self.anim.toggle();
                let state = if self.anim.enabled() { "on" } else { "off" };
                self.show_toast(format!("motion {state}"));
            }
            KeyCode::Char('s') if self.current_screen == Screen::Apps => {
                self.app_sort = self.app_sort.next();
                // Keep the same app under the cursor in the new order.
                self.show_toast(format!("sorted by {}", self.app_sort.label()));
            }
            KeyCode::Char('M') if self.current_screen == Screen::Apps => {
                if let Some(name) = self.selected_app_name() {
                    self.toggle_maintenance(name);
                }
            }
            KeyCode::Char(c @ ('D' | 'R' | 'L' | 'Z')) if self.current_screen == Screen::Apps => {
                if let Some(name) = self.selected_app_name() {
                    let action = match c {
                        'D' => "Deploy",
                        'R' => "Restart",
                        'Z' => "Sleep",
                        _ => "View Logs",
                    };
                    if let Some(idx) = APP_ACTIONS.iter().position(|a| *a == action) {
                        self.execute_app_action(&name, idx);
                    }
                }
            }
            KeyCode::Char('a') if self.current_screen == Screen::Routes => {
                self.route_form = Some(RouteForm::new_empty());
                self.modal = Modal::RouteForm;
            }
            KeyCode::Char('d') if self.current_screen == Screen::Routes => {
                if let Some(rule_idx) = self.resolve_route_index() {
                    self.modal = Modal::DeleteConfirm(rule_idx);
                }
            }
            KeyCode::Char('e') if self.current_screen == Screen::Routes => {
                if let Some(rule_idx) = self.resolve_route_index() {
                    let rules = &self.ctx.config_manager.get_config().rules;
                    if rule_idx < rules.len() {
                        self.route_form = Some(RouteForm::from_rule(&rules[rule_idx], rule_idx));
                        self.modal = Modal::RouteForm;
                    }
                }
            }
            _ => {}
        }
        false
    }

    fn handle_route_form_key(&mut self, key: crossterm::event::KeyEvent) -> bool {
        use crossterm::event::KeyCode;

        let form = match self.route_form.as_mut() {
            Some(f) => f,
            None => {
                self.modal = Modal::None;
                return false;
            }
        };

        form.error = None;

        // Auth field has its own key handling
        if form.is_auth_input_mode() {
            match key.code {
                KeyCode::Esc => form.auth_cancel_add(),
                KeyCode::Tab | KeyCode::Enter => {
                    if form.auth_mode == super::route_form::AuthMode::AddUsername {
                        form.auth_advance_to_password();
                    } else {
                        // AddPassword: Enter confirms
                        form.auth_confirm_add();
                    }
                }
                KeyCode::BackTab if form.auth_mode == super::route_form::AuthMode::AddPassword => {
                    form.auth_mode = super::route_form::AuthMode::AddUsername;
                    form.cursor_pos = form.auth_new_username.len();
                }
                KeyCode::Char(c) => form.insert_char(c),
                KeyCode::Backspace => form.delete_char(),
                KeyCode::Left => form.move_cursor_left(),
                KeyCode::Right => form.move_cursor_right(),
                _ => {}
            }
            return false;
        }

        if form.is_auth_list_mode() {
            match key.code {
                KeyCode::Esc => {
                    self.route_form = None;
                    self.modal = Modal::None;
                }
                KeyCode::Tab => form.next_field(),
                KeyCode::BackTab => form.prev_field(),
                KeyCode::Char('a') => form.auth_start_add(),
                KeyCode::Char('d') => form.auth_remove_selected(),
                KeyCode::Char('j') | KeyCode::Down => form.auth_move_selection(1),
                KeyCode::Char('k') | KeyCode::Up => form.auth_move_selection(-1),
                KeyCode::Enter => self.save_route_form(),
                _ => {}
            }
            return false;
        }

        // Normal field handling (text fields, select fields)
        match key.code {
            KeyCode::Esc => {
                self.route_form = None;
                self.modal = Modal::None;
            }
            KeyCode::Tab => form.next_field(),
            KeyCode::BackTab => form.prev_field(),
            KeyCode::Left => {
                if form.is_select_field() {
                    form.cycle_select(-1);
                } else {
                    form.move_cursor_left();
                }
            }
            KeyCode::Right => {
                if form.is_select_field() {
                    form.cycle_select(1);
                } else {
                    form.move_cursor_right();
                }
            }
            KeyCode::Char(c) if !form.is_select_field() => {
                form.insert_char(c);
            }
            KeyCode::Backspace if !form.is_select_field() => {
                form.delete_char();
            }
            KeyCode::Enter => self.save_route_form(),
            _ => {}
        }
        false
    }

    fn save_route_form(&mut self) {
        let form = match self.route_form.as_ref() {
            Some(f) => f,
            None => return,
        };

        match form.build_rule() {
            Ok(rule) => {
                let result = if let Some(idx) = form.edit_index {
                    self.ctx.config_manager.update_route(idx, rule)
                } else {
                    self.ctx.config_manager.add_route(rule)
                };
                match result {
                    Ok(()) => {
                        self.route_form = None;
                        self.modal = Modal::None;
                    }
                    Err(e) => {
                        if let Some(f) = self.route_form.as_mut() {
                            f.error = Some(format!("Save failed: {}", e));
                        }
                    }
                }
            }
            Err(e) => {
                if let Some(f) = self.route_form.as_mut() {
                    f.error = Some(e.to_string());
                }
            }
        }
    }

    fn handle_delete_modal_key(&mut self, key: crossterm::event::KeyEvent) -> bool {
        use crossterm::event::KeyCode;
        match key.code {
            KeyCode::Esc | KeyCode::Char('n') => {
                self.modal = Modal::None;
            }
            KeyCode::Char('y') | KeyCode::Enter => {
                if let Modal::DeleteConfirm(idx) = self.modal {
                    if let Err(e) = self.ctx.config_manager.remove_route(idx) {
                        tracing::error!("Failed to delete route: {}", e);
                    }
                }
                self.modal = Modal::None;
            }
            _ => {}
        }
        false
    }

    fn handle_app_action_menu_key(&mut self, key: crossterm::event::KeyEvent) -> bool {
        use crossterm::event::KeyCode;
        match key.code {
            KeyCode::Esc => {
                self.modal = Modal::None;
            }
            KeyCode::Char('j') | KeyCode::Down => {
                if let Modal::AppActionMenu(name, sel) = &self.modal {
                    let new_sel = (*sel + 1).min(APP_ACTIONS.len() - 1);
                    self.modal = Modal::AppActionMenu(name.clone(), new_sel);
                }
            }
            KeyCode::Char('k') | KeyCode::Up => {
                if let Modal::AppActionMenu(name, sel) = &self.modal {
                    let new_sel = sel.saturating_sub(1);
                    self.modal = Modal::AppActionMenu(name.clone(), new_sel);
                }
            }
            KeyCode::Enter => {
                if let Modal::AppActionMenu(name, sel) = self.modal.clone() {
                    self.execute_app_action(&name, sel);
                }
            }
            _ => {}
        }
        false
    }

    fn handle_app_action_result_key(&mut self, key: crossterm::event::KeyEvent) -> bool {
        use crossterm::event::KeyCode;
        match key.code {
            KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') => {
                self.modal = Modal::None;
            }
            _ => {}
        }
        false
    }

    fn execute_app_action(&mut self, app_name: &str, action_idx: usize) {
        let action = APP_ACTIONS[action_idx];

        // View Logs: read-only, stays local
        if action == "View Logs" {
            if let Some(ref mgr) = self.ctx.app_manager {
                let apps = mgr.list_apps_sync();
                if let Some(app) = apps.iter().find(|a| a.config.name == app_name) {
                    self.scroll_offset = 0;
                    self.log_auto_follow = true;
                    self.modal =
                        Modal::LogViewer(app.config.name.clone(), app.current_slot.clone());
                    return;
                }
            }
            self.modal = Modal::None;
            return;
        }

        let name = app_name.to_string();
        let action_desc = format!("{}ing {}", action.trim_end_matches('y'), name);

        // Call proxy's admin API to perform the action
        // The proxy's AppManager handles process lifecycle properly
        let cfg = self.ctx.config_manager.get_config();
        if cfg.admin.enabled != Some(true) {
            self.modal = Modal::AppActionResult("Admin API not enabled".to_string());
            return;
        }

        // Convert "0.0.0.0:9016" to "127.0.0.1:9016" for local connections
        let admin_addr = cfg
            .admin
            .bind
            .replace("0.0.0.0:", "127.0.0.1:")
            .replace("[::]:", "127.0.0.1:");
        let endpoint = match action {
            "Deploy" => "deploy",
            "Restart" => "restart",
            "Stop" => "stop",
            "Sleep" => "sleep",
            "Rollback" => "rollback",
            _ => return,
        };
        let url = format!("http://{}/api/v1/apps/{}/{}", admin_addr, name, endpoint);
        let creds = self.ctx.admin_credentials();

        let handle = self.ctx.runtime.spawn(async move {
            let client = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(120))
                .build()
                .map_err(|e| e.to_string())?;
            // Adds X-Requested-With (the admin CSRF gate) and the credentials.
            let req = creds.apply(client.post(&url));
            let resp = req.send().await.map_err(|e| e.to_string())?;
            if resp.status().is_success() {
                Ok(format!("{} completed for {}", action, name))
            } else {
                let body = resp.text().await.unwrap_or_default();
                Err(format!("Failed: {}", body))
            }
        });

        self.pending_action = Some(handle);
        self.modal = Modal::AppActionProgress(app_name.to_string(), action_desc);
    }

    /// `M` on an app: reopen it when the API closed it, else ask how long
    /// and why before closing it.
    fn toggle_maintenance(&mut self, app: String) {
        match self.maintenance.as_ref().and_then(|m| m.closed(&app)) {
            Some(Closed::App(_)) => self.admin_put(
                format!("/api/v1/apps/{app}/maintenance"),
                serde_json::json!({ "enabled": false }),
                format!("{app} reopened"),
            ),
            Some(Closed::Flag) => self.show_toast(format!(
                "{app} is closed by its maintenance.flag: remove the file to reopen it"
            )),
            Some(Closed::Proxy(_)) => {
                self.show_toast("the whole proxy is closed: soli-proxy maintenance off all")
            }
            None => {
                self.modal = Modal::Maintenance(MaintenanceForm {
                    app,
                    field: 0,
                    duration: "30m".into(),
                    message: String::new(),
                })
            }
        }
    }

    fn handle_maintenance_key(&mut self, key: crossterm::event::KeyEvent) -> bool {
        use crossterm::event::KeyCode;
        let Modal::Maintenance(form) = &mut self.modal else {
            return false;
        };
        let typed = if form.field == 0 {
            &mut form.duration
        } else {
            &mut form.message
        };
        match key.code {
            KeyCode::Esc => self.modal = Modal::None,
            KeyCode::Tab | KeyCode::BackTab | KeyCode::Up | KeyCode::Down => {
                form.field = 1 - form.field
            }
            KeyCode::Backspace => {
                typed.pop();
            }
            KeyCode::Char(c) if typed.chars().count() < 200 => typed.push(c),
            KeyCode::Enter => {
                let form = form.clone();
                let mut body = serde_json::json!({ "enabled": true });
                let duration = form.duration.trim();
                let mut how_long = "until reopened".to_string();
                if !duration.is_empty() {
                    match crate::response::maintenance::parse_duration(duration) {
                        Ok(secs) => {
                            body["for_secs"] = serde_json::json!(secs);
                            how_long = format!("for {duration}");
                        }
                        Err(e) => {
                            self.show_toast(e.to_string());
                            return false;
                        }
                    }
                }
                if !form.message.trim().is_empty() {
                    body["message"] = serde_json::json!(form.message.trim());
                }
                self.modal = Modal::None;
                self.admin_put(
                    format!("/api/v1/apps/{}/maintenance", form.app),
                    body,
                    format!("{} closed for maintenance {how_long}", form.app),
                );
            }
            _ => {}
        }
        false
    }

    fn handle_trap_key(&mut self, key: crossterm::event::KeyEvent) -> bool {
        use crossterm::event::KeyCode;
        let Modal::Trap(pattern) = &mut self.modal else {
            return false;
        };
        match key.code {
            KeyCode::Esc => self.modal = Modal::None,
            KeyCode::Backspace => {
                pattern.pop();
            }
            KeyCode::Char(c) if pattern.chars().count() < 200 => pattern.push(c),
            KeyCode::Enter => {
                let pattern = pattern.trim().to_string();
                self.modal = Modal::None;
                if pattern.is_empty() {
                    return false;
                }
                self.admin_send(
                    reqwest::Method::POST,
                    "/api/v1/bots/traps".into(),
                    serde_json::json!({ "pattern": pattern }),
                    format!("trap added: {pattern}"),
                );
            }
            _ => {}
        }
        false
    }

    /// `PUT` `body` to the daemon's admin API at `path`; `done` is the toast
    /// shown once it answers.
    fn admin_put(&mut self, path: String, body: serde_json::Value, done: String) {
        self.admin_send(reqwest::Method::PUT, path, body, done);
    }

    /// `body` to the daemon's admin API with `method` at `path`.
    fn admin_send(
        &mut self,
        method: reqwest::Method,
        path: String,
        body: serde_json::Value,
        done: String,
    ) {
        let cfg = self.ctx.config_manager.get_config();
        if cfg.admin.enabled != Some(true) {
            self.show_toast("Admin API not enabled");
            return;
        }
        let admin_addr = cfg
            .admin
            .bind
            .replace("0.0.0.0:", "127.0.0.1:")
            .replace("[::]:", "127.0.0.1:");
        let url = format!("http://{admin_addr}{path}");
        let creds = self.ctx.admin_credentials();
        let handle = self.ctx.runtime.spawn(async move {
            let client = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(10))
                .build()
                .map_err(|e| e.to_string())?;
            let resp = creds
                .apply(client.request(method, &url))
                .json(&body)
                .send()
                .await
                .map_err(|e| e.to_string())?;
            if resp.status().is_success() {
                Ok(done)
            } else {
                let text = resp.text().await.unwrap_or_default();
                Err(format!("Failed: {text}"))
            }
        });
        self.pending_action = Some(handle);
    }

    fn handle_app_action_progress_key(&mut self, key: crossterm::event::KeyEvent) -> bool {
        use crossterm::event::KeyCode;
        if key.code == KeyCode::Esc {
            // Dismiss the progress modal but let the action continue in background
            self.modal = Modal::None;
        }
        false
    }

    fn render_app_action_progress(&self, f: &mut Frame, app_name: &str, action: &str) {
        let area = f.area();
        let w = 50u16.min(area.width.saturating_sub(4));
        let h = 6u16.min(area.height.saturating_sub(4));
        let x = (area.width.saturating_sub(w)) / 2;
        let y = (area.height.saturating_sub(h)) / 2;
        let modal_area = Rect::new(x, y, w, h);

        f.render_widget(Clear, modal_area);

        let block = Block::default()
            .title(format!(" {} ", action))
            .borders(Borders::ALL)
            .style(Style::default().fg(Color::Yellow));

        let text = Paragraph::new(format!("\n{}...\n\nPress Esc to dismiss", app_name))
            .block(block)
            .alignment(Alignment::Center);

        f.render_widget(text, modal_area);
    }

    fn handle_log_viewer_key(&mut self, key: crossterm::event::KeyEvent) -> bool {
        use crossterm::event::KeyCode;
        let page = self.log_viewer_page.max(1);
        let max = self.log_viewer_max_offset;
        match key.code {
            KeyCode::Esc => {
                self.log_auto_follow = true;
                self.modal = Modal::None;
            }
            KeyCode::Char('k') | KeyCode::Up | KeyCode::PageUp => {
                self.log_auto_follow = false;
                if key.code == KeyCode::PageUp {
                    self.scroll_offset = self.scroll_offset.saturating_sub(page);
                } else {
                    self.scroll_offset = self.scroll_offset.saturating_sub(1);
                }
            }
            KeyCode::Char('j') | KeyCode::Down | KeyCode::PageDown | KeyCode::Char(' ') => {
                self.log_auto_follow = false;
                if key.code == KeyCode::PageDown || key.code == KeyCode::Char(' ') {
                    self.scroll_offset = (self.scroll_offset + page).min(max);
                } else {
                    self.scroll_offset = (self.scroll_offset + 1).min(max);
                }
            }
            KeyCode::Char('g') | KeyCode::Home => {
                self.scroll_offset = max;
                self.log_auto_follow = false;
            }
            KeyCode::Char('G') | KeyCode::End => {
                self.scroll_offset = 0;
                self.log_auto_follow = true;
            }
            _ => {}
        }
        false
    }

    fn handle_error_detail_key(&mut self, key: crossterm::event::KeyEvent) -> bool {
        use crossterm::event::KeyCode;
        let Modal::ErrorDetail(idx) = self.modal else {
            return false;
        };
        let last = self.shown_errors().len().saturating_sub(1);
        match key.code {
            KeyCode::Esc => {
                self.modal = Modal::None;
            }
            KeyCode::Char('j') | KeyCode::Down | KeyCode::Char('n') => {
                let new_idx = (idx + 1).min(last);
                self.selected_index = new_idx;
                self.error_copied = false;
                self.modal = Modal::ErrorDetail(new_idx);
            }
            KeyCode::Char('k') | KeyCode::Up | KeyCode::Char('p') => {
                let new_idx = idx.saturating_sub(1);
                self.selected_index = new_idx;
                self.error_copied = false;
                self.modal = Modal::ErrorDetail(new_idx);
            }
            KeyCode::Char('y') | KeyCode::Char('c') => {
                if let Some(entry) = self.shown_errors().get(idx) {
                    copy_to_clipboard_osc52(&entry.detail_block());
                    self.error_copied = true;
                }
            }
            _ => {}
        }
        false
    }

    fn render_error_detail(&self, f: &mut Frame, idx: usize) {
        let shown = self.shown_errors();
        let Some(entry) = shown.get(idx) else {
            return;
        };

        let area = f.area();
        let w = area.width.saturating_sub(10).min(90);
        let h = area.height.saturating_sub(6).min(16);
        let x = (area.width.saturating_sub(w)) / 2;
        let y = (area.height.saturating_sub(h)) / 2;
        let modal_area = Rect::new(x, y, w, h);

        f.render_widget(Clear, modal_area);

        let copied = if self.error_copied { " [copied]" } else { "" };
        let block = Block::default()
            .title(format!(
                " Error {}/{}{} [j/k:nav  y:copy  Esc:close] ",
                idx + 1,
                shown.len(),
                copied
            ))
            .borders(Borders::ALL)
            .style(Style::default().fg(Color::Red));

        let paragraph = Paragraph::new(entry.detail_block()).block(block);
        f.render_widget(paragraph, modal_area);
    }

    fn cycle_screen(&mut self, dir: i32) {
        self.current_screen = match self.current_screen {
            Screen::Dashboard => {
                if dir > 0 {
                    Screen::Routes
                } else {
                    Screen::Config
                }
            }
            Screen::Routes => {
                if dir > 0 {
                    Screen::Apps
                } else {
                    Screen::Dashboard
                }
            }
            Screen::Apps => {
                if dir > 0 {
                    Screen::Circuits
                } else {
                    Screen::Routes
                }
            }
            Screen::Circuits => {
                if dir > 0 {
                    Screen::Errors
                } else {
                    Screen::Apps
                }
            }
            Screen::Errors => {
                if dir > 0 {
                    Screen::Config
                } else {
                    Screen::Circuits
                }
            }
            Screen::Config => {
                if dir > 0 {
                    Screen::Dashboard
                } else {
                    Screen::Errors
                }
            }
            Screen::Help => Screen::Dashboard,
        };
        self.selected_index = 0;
        self.scroll_offset = 0;
        self.selected_app = None;
    }

    fn move_selection(&mut self, dir: i32) {
        if self.scrolls_text() {
            self.scroll_text(dir);
            return;
        }
        let max = self.get_max_selection();
        if max == 0 {
            return;
        }
        let max_idx = (max as i32) - 1;
        let new_idx = ((self.selected_index as i32) + dir).clamp(0, max_idx);
        self.select(new_idx as usize);
        let visible = self.get_visible_height() as i32;
        let scroll_threshold = (self.scroll_offset as i32) + visible - 2;
        if self.selected_index as i32 >= scroll_threshold {
            self.scroll_offset = ((self.selected_index as i32) + 2 - visible).max(0) as usize;
        }
        if self.selected_index < self.scroll_offset {
            self.scroll_offset = self.selected_index;
        }
    }

    /// Put the cursor on row `idx`; on the apps screen, remember which app
    /// that is so the cursor follows it through re-sorting.
    fn select(&mut self, idx: usize) {
        self.selected_index = idx;
        if self.current_screen == Screen::Apps {
            self.selected_app = self.selected_app_name();
        }
    }

    fn get_max_selection(&self) -> usize {
        match self.current_screen {
            Screen::Dashboard => 0,
            // The filtered count, not the full one: with a search active the
            // screen renders fewer rows than the config holds, and a cursor
            // past the end scrolls the list into empty space.
            Screen::Routes => {
                let rules = self.ctx.config_manager.get_config().rules.clone();
                screens::routes::filter_indices(&rules, &self.search_query).len()
            }
            Screen::Apps => self.filtered_apps_count,
            Screen::Circuits => self.circuits.as_ref().map_or(0, Vec::len),
            Screen::Errors => self.shown_errors().len(),
            Screen::Config => 0,
            Screen::Help => 0,
        }
    }

    fn get_visible_height(&self) -> usize {
        self.visible_height.max(1)
    }

    /// Screens that scroll a block of text rather than moving a row cursor.
    /// They have no selectable rows, so `get_max_selection` is 0 for them and
    /// the cursor-based path would refuse to move at all.
    fn scrolls_text(&self) -> bool {
        matches!(self.current_screen, Screen::Config)
    }

    fn text_line_count(&self) -> usize {
        match self.current_screen {
            Screen::Config => self.config_line_count,
            _ => 0,
        }
    }

    fn max_text_offset(&self) -> usize {
        max_offset(self.text_line_count(), self.get_visible_height())
    }

    fn scroll_text(&mut self, dir: i32) {
        let max_offset = self.max_text_offset() as i64;
        let next = (self.scroll_offset as i64 + dir as i64).clamp(0, max_offset);
        self.scroll_offset = next as usize;
    }

    /// Keep the viewport in range after the underlying content changes — a
    /// search filter shrinking the list, errors rotating out of proxy.log, the
    /// config file being edited, or the terminal being resized.
    fn clamp_scroll(&mut self) {
        if self.scrolls_text() {
            self.scroll_offset = self.scroll_offset.min(self.max_text_offset());
            return;
        }
        let len = self.get_max_selection();
        if len == 0 {
            self.selected_index = 0;
            self.scroll_offset = 0;
            return;
        }
        self.selected_index = self.selected_index.min(len - 1);
        self.scroll_offset = self
            .scroll_offset
            .min(max_offset(len, self.get_visible_height()));
        if self.selected_index < self.scroll_offset {
            self.scroll_offset = self.selected_index;
        }
    }

    fn jump_screen(&mut self, screen: Screen) {
        self.current_screen = screen;
        self.selected_index = 0;
        self.scroll_offset = 0;
        self.selected_app = None;
    }

    /// Returns true when the event changed something worth repainting.
    pub fn handle_mouse(&mut self, mouse: crossterm::event::MouseEvent) -> bool {
        use crossterm::event::MouseEventKind;
        if self.help_show || self.modal != Modal::None {
            return false;
        }
        match mouse.kind {
            MouseEventKind::Down(_) => {
                if let Some(idx) = theme::nav_hit(self.shell, mouse.column, mouse.row) {
                    let screen = match idx {
                        0 => Screen::Dashboard,
                        1 => Screen::Routes,
                        2 => Screen::Apps,
                        3 => Screen::Circuits,
                        4 => Screen::Errors,
                        5 => Screen::Config,
                        _ => return false,
                    };
                    self.jump_screen(screen);
                    return true;
                }
                // Row 0 of the panel is the title chip and row 1 the column
                // header; data rows start at +2 (the errors table sits under
                // the per-app panel). Clamping instead of offsetting would
                // make a click on the header select the first row.
                let header_rows = match self.current_screen {
                    Screen::Errors => screens::errors::table_top() + 1,
                    _ => 2,
                };
                let first_row = self.last_body.y.saturating_add(header_rows);
                let past_end = first_row.saturating_add(self.get_visible_height() as u16);
                if mouse.row >= first_row && mouse.row < past_end {
                    let rel = (mouse.row - first_row) as usize;
                    let idx = self.scroll_offset + rel;
                    if idx < self.get_max_selection() && idx != self.selected_index {
                        self.select(idx);
                        return true;
                    }
                }
                false
            }
            MouseEventKind::ScrollDown => {
                self.move_selection(1);
                true
            }
            MouseEventKind::ScrollUp => {
                self.move_selection(-1);
                true
            }
            _ => false,
        }
    }

    fn scroll_to_bottom(&mut self) {
        if self.scrolls_text() {
            self.scroll_offset = self.max_text_offset();
            return;
        }
        let max = self.get_max_selection();
        if max > 0 {
            self.selected_index = max - 1;
            self.scroll_offset = max_offset(max, self.get_visible_height());
        }
    }

    fn handle_enter(&mut self) {
        if self.current_screen == Screen::Errors {
            if self.selected_index < self.shown_errors().len() {
                self.error_copied = false;
                self.modal = Modal::ErrorDetail(self.selected_index);
            }
            return;
        }
        if let Screen::Apps = self.current_screen {
            if let Some(app_name) = self.selected_app_name() {
                self.modal = Modal::AppActionMenu(app_name, 0);
            }
        }
    }

    /// Map the current selected_index to the actual rule index in config,
    /// accounting for search filtering.
    /// Map the on-screen cursor back to an index into `config.rules`.
    /// Uses the same predicate the Routes screen renders with, so `e`/`d`
    /// always act on the row the user is looking at.
    fn resolve_route_index(&self) -> Option<usize> {
        let rules = self.ctx.config_manager.get_config().rules.clone();
        screens::routes::filter_indices(&rules, &self.search_query)
            .get(self.selected_index)
            .copied()
    }

    fn refresh_data(&mut self) {
        // Kick the poller; its next sample lands on a later tick. The local
        // (/proc, log, config) half refreshes synchronously right here.
        self.daemon.request_refresh();
        self.collect_stats();
        self.show_toast("refreshed");
    }

    fn render_main(&mut self, f: &mut Frame, area: Rect) {
        let now = self.anim.now();
        let (deploys, waking, journal, connected) = match self.daemon.events.lock() {
            Ok(feed) => (
                feed.deploys(now),
                feed.waking(now),
                feed.journal.iter().cloned().collect::<Vec<_>>(),
                feed.connected,
            ),
            Err(_) => (HashMap::new(), Vec::new(), Vec::new(), false),
        };
        match self.current_screen {
            Screen::Dashboard => {
                let apps = self
                    .ctx
                    .app_manager
                    .as_ref()
                    .map(|m| m.list_apps_sync())
                    .unwrap_or_default();
                let daemon =
                    self.daemon_info
                        .as_ref()
                        .map(|(info, at)| screens::dashboard::DaemonView {
                            version: info.version.clone(),
                            uptime: Duration::from_secs(info.uptime_secs) + at.elapsed(),
                        });
                screens::dashboard::render(
                    f,
                    area,
                    &self.ctx,
                    &screens::dashboard::DashboardView {
                        remote_snap: self.remote_snapshot.as_ref(),
                        circuits: self.circuits.as_deref(),
                        status: self.daemon_status,
                        rps_history: &self.rps_history,
                        apps: &apps,
                        app_stats: &self.app_stats,
                        rank: &self.rank,
                        deploys: &deploys,
                        waking: &waking,
                        journal: &journal,
                        stream_connected: connected,
                        daemon,
                        memory: screens::dashboard::MemoryView {
                            apps: self.apps_memory,
                            system: self.system_memory,
                        },
                        maintenance: self.maintenance.as_ref(),
                    },
                    &mut self.anim,
                )
            }
            Screen::Routes => screens::routes::render(
                f,
                area,
                &self.ctx,
                self.selected_index,
                self.scroll_offset,
                &self.search_query,
            ),
            Screen::Apps => {
                let apps = self.ordered_apps();
                // Follow the selected app when the order changes under it.
                if let Some(name) = &self.selected_app {
                    if let Some(i) = apps.iter().position(|a| &a.config.name == name) {
                        self.selected_index = i;
                    }
                }
                if self.selected_index >= apps.len() && !apps.is_empty() {
                    self.selected_index = apps.len() - 1;
                }
                self.selected_app = apps.get(self.selected_index).map(|a| a.config.name.clone());
                self.filtered_apps_count = apps.len();
                let list_h = if area.height > screens::apps::DETAIL_HEIGHT + 5 {
                    area.height - screens::apps::DETAIL_HEIGHT
                } else {
                    area.height
                };
                self.visible_height = (list_h.saturating_sub(2) as usize).max(1);
                let visible = self.visible_height;
                if self.selected_index < self.scroll_offset {
                    self.scroll_offset = self.selected_index;
                } else if self.selected_index >= self.scroll_offset + visible {
                    self.scroll_offset = self.selected_index + 1 - visible;
                }
                let total = self
                    .ctx
                    .app_manager
                    .as_ref()
                    .map(|m| m.list_apps_sync().len())
                    .unwrap_or(0);
                screens::apps::render(
                    f,
                    area,
                    &screens::apps::AppsView {
                        apps: &apps,
                        total,
                        selected_index: self.selected_index,
                        scroll_offset: self.scroll_offset,
                        search_query: &self.search_query,
                        sort: self.app_sort,
                        app_stats: &self.app_stats,
                        app_history: &self.app_history,
                        deploys: &deploys,
                        waking: &waking,
                        memory_total: self.apps_memory.map(|(b, _)| b),
                        maintenance: self.maintenance.as_ref(),
                    },
                    &mut self.anim,
                )
            }
            Screen::Circuits => screens::circuits::render(
                f,
                area,
                self.circuits.as_deref(),
                self.daemon_status,
                self.selected_index,
                self.scroll_offset,
            ),
            Screen::Errors => {
                self.visible_height =
                    (area.height.saturating_sub(screens::errors::table_top() + 1) as usize).max(1);
                let mut erroring: Vec<(String, f64)> = self
                    .app_stats
                    .iter()
                    .filter(|(_, s)| s.eps > 0.0)
                    .map(|(n, s)| (n.clone(), s.eps))
                    .collect();
                // Routes of proxy.conf have no per-app counters: count their
                // failures of the last minute in the log, by host.
                let cutoff = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(60);
                let mut by_host: HashMap<String, f64> = HashMap::new();
                for e in &self.errors {
                    let recent = e
                        .timestamp
                        .parse::<jiff::Timestamp>()
                        .is_ok_and(|t| t >= cutoff);
                    if !recent {
                        // Newest first: the rest is older still.
                        break;
                    }
                    if !e.is_server_error() {
                        continue;
                    }
                    if let Some(host) = &e.host {
                        *by_host.entry(host.clone()).or_default() += 1.0 / 60.0;
                    }
                }
                for (host, eps) in by_host {
                    if !erroring.iter().any(|(n, _)| *n == host) {
                        erroring.push((host, eps));
                    }
                }
                erroring.sort_by(|a, b| {
                    b.1.partial_cmp(&a.1)
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then_with(|| a.0.cmp(&b.0))
                });
                // Borrow the error list alone: `self.anim` is lent mutably below.
                let filter = self.errors_filter;
                let shown: Vec<&ErrorEntry> =
                    self.errors.iter().filter(|e| filter.matches(e)).collect();
                let all: Vec<&ErrorEntry> = self.errors.iter().collect();
                let not_found = screens::errors::top_not_found(&all, 4);
                let not_found_total = all.iter().filter(|e| e.status == Some(404)).count();
                screens::errors::render(
                    f,
                    area,
                    &screens::errors::ErrorsView {
                        entries: &shown,
                        filter: self.errors_filter,
                        not_found: &not_found,
                        not_found_total,
                        selected_index: self.selected_index,
                        scroll_offset: self.scroll_offset,
                        seen: &self.error_seen,
                        erroring: &erroring,
                        total_5xx: self.remote_snapshot.as_ref().map(|s| s.status_5xx),
                    },
                    &mut self.anim,
                )
            }
            Screen::Config => screens::config_viewer::render(
                f,
                area,
                &self.config_text,
                self.scroll_offset,
                self.config_line_count,
            ),
            Screen::Help => {}
        }
    }

    fn render_footer(&self, f: &mut Frame, area: Rect) {
        if self.search_active {
            let paragraph = Paragraph::new(format!(" / {}_  Esc:cancel", self.search_query))
                .style(Style::default().fg(theme::WARN));
            f.render_widget(paragraph, area);
            return;
        }

        let keys = match self.modal {
            Modal::None => match self.current_screen {
                Screen::Routes => "1-6 screens  j/k  a add  e edit  d delete  /  ?  q",
                Screen::Apps => {
                    "1-6  j/k  Enter actions  D deploy  R restart  L logs  M maintenance  Z sleep  s sort  /  ?  q"
                }
                Screen::Errors => "1-6 screens  j/k  Enter detail  f 5xx/404  y copy  T trap  ?  q",
                Screen::Circuits => "1-6 screens  j/k  r  ?  q",
                Screen::Config => "1-6 screens  j/k  r  ?  q",
                _ => "1-6 screens  Tab cycle  m motion  r  ?  q",
            },
            Modal::RouteForm => "Tab fields  Enter save  Esc cancel",
            Modal::DeleteConfirm(_) => "y confirm  n/Esc cancel",
            Modal::AppActionMenu(_, _) => "j/k  Enter  Esc",
            Modal::AppActionProgress(_, _) => "Esc dismiss (action continues)",
            Modal::AppActionResult(_) => "Esc/Enter close",
            Modal::LogViewer(_, _) => "j/k scroll  G follow  Esc close",
            Modal::ErrorDetail(_) => "j/k  y copy  Esc",
            Modal::Maintenance(_) => "Enter close the app  Tab next field  Esc cancel",
            Modal::Trap(_) => "Enter add the trap  Esc cancel",
        };

        let daemon = Span::styled(
            self.daemon_status.badge(),
            Style::default().fg(self.daemon_status.color()),
        );
        let spinner = if self.pending_action.is_some() {
            Span::styled(
                format!(" {} ", theme::spinner_frame(self.frame_ticks)),
                Style::default().fg(theme::WARN),
            )
        } else {
            Span::raw("")
        };

        let motion = if self.anim.enabled() {
            Span::raw("")
        } else {
            Span::styled(" motion off ", Style::default().fg(theme::MUTED))
        };
        let left = Line::from(vec![Span::styled(
            format!(" {keys} "),
            Style::default().fg(theme::MUTED),
        )]);
        f.render_widget(Paragraph::new(left).alignment(Alignment::Left), area);
        let right = Line::from(vec![spinner, motion, daemon]);
        f.render_widget(Paragraph::new(right).alignment(Alignment::Right), area);
    }

    fn render_help(&self, f: &mut Frame, area: Rect) {
        let modal = theme::centered_modal(area, 66, 24);
        f.render_widget(Clear, modal);
        // No line continuation on the first line: `\` + newline would also
        // eat the indentation of the line after it.
        let help_text = "
  1-6            Jump to screen     Tab / S-Tab  Cycle
  j/k  PgUp/Dn   Move               g / G        First / last
  /              Search             r            Refresh now
  Enter          Select / open      Esc          Back
  m              Motion on / off (NO_MOTION=1 starts with it off)
  Mouse          Click nav, click rows, wheel scrolls
  q              Quit

  Apps    s sort (traffic, name, memory, errors)
          D deploy · R restart · L logs · Z sleep · Enter all actions
          M maintenance: close for a while, or reopen
  Routes  a add · e edit · d delete
  Errors  f all / 5xx / 404 · Enter detail · y copy (OSC 52)
          T trap the path: whoever asks for it again is banned

  Any key closes this overlay";
        let block = theme::list_block("help");
        f.render_widget(
            Paragraph::new(help_text)
                .block(block)
                .style(Style::default().fg(theme::FG)),
            modal,
        );
    }

    fn render_route_form_modal(&self, f: &mut Frame) {
        let form = match self.route_form.as_ref() {
            Some(f) => f,
            None => return,
        };

        let area = f.area();
        // Dynamic height: base 20 + extra lines for auth entries
        let extra_auth = form.auth_render_height();
        let modal_height = (24 + extra_auth).min(area.height.saturating_sub(2));
        let modal_width = (area.width).clamp(40, 76);
        let x = (area.width.saturating_sub(modal_width)) / 2;
        let y = (area.height.saturating_sub(modal_height)) / 2;
        let modal_area = Rect::new(x, y, modal_width, modal_height);

        f.render_widget(Clear, modal_area);

        let title = if form.edit_index.is_some() {
            " Edit Route "
        } else {
            " Add Route "
        };

        let block = Block::default()
            .title(title)
            .borders(Borders::ALL)
            .style(Style::default().fg(Color::Cyan));

        f.render_widget(block, modal_area);

        let inner = Rect::new(
            modal_area.x + 2,
            modal_area.y + 1,
            modal_area.width.saturating_sub(4),
            modal_area.height.saturating_sub(2),
        );

        let field_count = 7;
        let mut y_offset = 0u16;

        for i in 0..field_count {
            if y_offset + 2 > inner.height {
                break;
            }

            let is_active = i == form.active_field;

            let label = form.field_label(i);
            let hint = form.field_hint(i);

            // Label line
            let label_style = if is_active {
                Style::default().fg(Color::Yellow).bold()
            } else {
                Style::default().fg(Color::DarkGray)
            };

            let label_area = Rect::new(inner.x, inner.y + y_offset, inner.width, 1);
            let label_text = format!("{}: {}", label, hint);
            f.render_widget(Paragraph::new(label_text).style(label_style), label_area);
            y_offset += 1;

            // Auth field: special rendering
            if i == 3 {
                y_offset = self.render_auth_field(f, form, inner, y_offset, is_active);
            } else {
                // Normal value line
                let value = form.field_value(i);
                let value_area = Rect::new(
                    inner.x + 2,
                    inner.y + y_offset,
                    inner.width.saturating_sub(2),
                    1,
                );

                let is_text = !form.is_select_field() || i == 3;
                let display_value = if is_active && is_text {
                    with_cursor(&value, form.cursor_pos)
                } else if value.is_empty() && is_text {
                    "(empty)".to_string()
                } else {
                    value
                };

                let value_style = if is_active {
                    Style::default().fg(Color::White).bg(Color::DarkGray)
                } else {
                    Style::default().fg(Color::White)
                };

                f.render_widget(Paragraph::new(display_value).style(value_style), value_area);
                y_offset += 1;
            }

            // spacing
            if y_offset < inner.height {
                y_offset += 1;
            }
        }

        // Error message
        if let Some(ref err) = form.error {
            if y_offset < inner.height {
                let err_area = Rect::new(inner.x, inner.y + y_offset, inner.width, 1);
                f.render_widget(
                    Paragraph::new(err.as_str()).style(Style::default().fg(Color::Red).bold()),
                    err_area,
                );
            }
        }

        // Footer hint
        let footer_y = modal_area.y + modal_area.height - 2;
        if footer_y > modal_area.y {
            let hint_area = Rect::new(
                modal_area.x + 2,
                footer_y,
                modal_area.width.saturating_sub(4),
                1,
            );
            f.render_widget(
                Paragraph::new("Tab:next | Shift+Tab:prev | Enter:save | Esc:cancel")
                    .style(Style::default().fg(Color::DarkGray)),
                hint_area,
            );
        }
    }

    /// Render the Auth field with user list and add-credential inputs.
    /// Returns the updated y_offset after rendering.
    fn render_auth_field(
        &self,
        f: &mut Frame,
        form: &RouteForm,
        inner: Rect,
        mut y_offset: u16,
        is_active: bool,
    ) -> u16 {
        use super::route_form::AuthMode;

        let indent = inner.x + 2;
        let w = inner.width.saturating_sub(2);

        // Show existing users
        if form.auth_list.is_empty() && form.auth_mode == AuthMode::List {
            let area = Rect::new(indent, inner.y + y_offset, w, 1);
            let style = if is_active {
                Style::default().fg(Color::DarkGray).bg(Color::DarkGray)
            } else {
                Style::default().fg(Color::DarkGray)
            };
            f.render_widget(Paragraph::new("(no credentials)").style(style), area);
            y_offset += 1;
        } else {
            for (idx, entry) in form.auth_list.iter().enumerate() {
                if inner.y + y_offset >= inner.y + inner.height {
                    break;
                }
                let area = Rect::new(indent, inner.y + y_offset, w, 1);
                let is_selected =
                    is_active && form.auth_mode == AuthMode::List && idx == form.auth_selected;

                let prefix = if is_selected { "> " } else { "  " };
                let text = format!("{}{}", prefix, entry.username);

                let style = if is_selected {
                    Style::default().fg(Color::White).bg(Color::Blue)
                } else if is_active {
                    Style::default().fg(Color::Yellow)
                } else {
                    Style::default().fg(Color::White)
                };

                f.render_widget(Paragraph::new(text).style(style), area);
                y_offset += 1;
            }
        }

        // Add-credential sub-form
        match form.auth_mode {
            AuthMode::AddUsername => {
                if inner.y + y_offset < inner.y + inner.height {
                    let area = Rect::new(indent, inner.y + y_offset, w, 1);
                    let display = format!(
                        "  Username: {}",
                        with_cursor(&form.auth_new_username, form.cursor_pos)
                    );
                    f.render_widget(
                        Paragraph::new(display)
                            .style(Style::default().fg(Color::White).bg(Color::DarkGray)),
                        area,
                    );
                    y_offset += 1;
                }
            }
            AuthMode::AddPassword => {
                // Show username (confirmed)
                if inner.y + y_offset < inner.y + inner.height {
                    let area = Rect::new(indent, inner.y + y_offset, w, 1);
                    let text = format!("  Username: {}", form.auth_new_username);
                    f.render_widget(
                        Paragraph::new(text).style(Style::default().fg(Color::Green)),
                        area,
                    );
                    y_offset += 1;
                }
                // Password input (masked)
                if inner.y + y_offset < inner.y + inner.height {
                    let area = Rect::new(indent, inner.y + y_offset, w, 1);
                    let masked: String = "\u{2022}".repeat(form.auth_new_password.len());
                    let display = format!("  Password: {}", with_cursor(&masked, form.cursor_pos));
                    f.render_widget(
                        Paragraph::new(display)
                            .style(Style::default().fg(Color::White).bg(Color::DarkGray)),
                        area,
                    );
                    y_offset += 1;
                }
            }
            AuthMode::List => {}
        }

        y_offset
    }

    fn render_delete_confirm(&self, f: &mut Frame, idx: usize) {
        let rules = &self.ctx.config_manager.get_config().rules;
        if idx >= rules.len() {
            return;
        }

        let rule = &rules[idx];
        let matcher_str = format!("{:?}", rule.matcher);

        let area = f.area();
        let w = 54u16.min(area.width.saturating_sub(4));
        let h = 8u16.min(area.height.saturating_sub(4));
        let x = (area.width.saturating_sub(w)) / 2;
        let y = (area.height.saturating_sub(h)) / 2;
        let modal_area = Rect::new(x, y, w, h);

        f.render_widget(Clear, modal_area);

        let block = Block::default()
            .title(" Confirm Delete ")
            .borders(Borders::ALL)
            .style(Style::default().fg(Color::Red));

        let text = Paragraph::new(format!(
            "\nDelete route #{} ?\n\nMatcher: {}\n\n(y)es / (n)o",
            idx + 1,
            matcher_str
        ))
        .block(block)
        .alignment(Alignment::Center);

        f.render_widget(text, modal_area);
    }

    fn render_app_action_menu(&self, f: &mut Frame, app_name: &str, selected: usize) {
        let area = f.area();
        let h = (APP_ACTIONS.len() as u16 + 4).min(area.height.saturating_sub(4));
        let w = 40u16.min(area.width.saturating_sub(4));
        let x = (area.width.saturating_sub(w)) / 2;
        let y = (area.height.saturating_sub(h)) / 2;
        let modal_area = Rect::new(x, y, w, h);

        f.render_widget(Clear, modal_area);

        let block = Block::default()
            .title(format!(" {} ", app_name))
            .borders(Borders::ALL)
            .style(Style::default().fg(Color::Cyan));
        f.render_widget(block, modal_area);

        let inner = Rect::new(
            modal_area.x + 3,
            modal_area.y + 1,
            modal_area.width.saturating_sub(6),
            modal_area.height.saturating_sub(2),
        );

        for (i, action) in APP_ACTIONS.iter().enumerate() {
            if i as u16 >= inner.height {
                break;
            }
            let is_sel = i == selected;
            let prefix = if is_sel { "> " } else { "  " };
            let style = if is_sel {
                Style::default().fg(Color::White).bg(Color::Blue).bold()
            } else {
                Style::default().fg(Color::White)
            };
            let row_area = Rect::new(inner.x, inner.y + i as u16, inner.width, 1);
            f.render_widget(
                Paragraph::new(format!("{}{}", prefix, action)).style(style),
                row_area,
            );
        }

        let hint_y = modal_area.y + modal_area.height - 2;
        if hint_y > modal_area.y + 1 {
            let hint_area = Rect::new(
                modal_area.x + 2,
                hint_y,
                modal_area.width.saturating_sub(4),
                1,
            );
            f.render_widget(
                Paragraph::new("j/k:move  Enter:confirm  Esc:cancel")
                    .style(Style::default().fg(Color::DarkGray)),
                hint_area,
            );
        }
    }

    fn render_app_action_result(&self, f: &mut Frame, msg: &str) {
        let area = f.area();
        let w = 50u16.min(area.width.saturating_sub(4));
        let h = 6u16.min(area.height.saturating_sub(4));
        let x = (area.width.saturating_sub(w)) / 2;
        let y = (area.height.saturating_sub(h)) / 2;
        let modal_area = Rect::new(x, y, w, h);

        f.render_widget(Clear, modal_area);

        let is_error = msg.starts_with("Error:");
        let border_color = if is_error { Color::Red } else { Color::Green };

        let block = Block::default()
            .title(" Result ")
            .borders(Borders::ALL)
            .style(Style::default().fg(border_color));

        let text = Paragraph::new(format!("\n{}\n\nPress Esc to close", msg))
            .block(block)
            .alignment(Alignment::Center);

        f.render_widget(text, modal_area);
    }

    fn render_log_viewer(&mut self, f: &mut Frame, app_name: &str, slot: &str) {
        let log_path = format!("./run/logs/{}/{}.log", app_name, slot);
        let log_content = tail_file(&log_path, 256 * 1024);

        let lines: Vec<&str> = log_content.lines().collect();
        let total_lines = lines.len();

        let area = f.area();
        let w = area.width.saturating_sub(6);
        let h = area.height.saturating_sub(6);
        let x = (area.width.saturating_sub(w)) / 2;
        let y = (area.height.saturating_sub(h)) / 2;
        let modal_area = Rect::new(x, y, w, h);

        f.render_widget(Clear, modal_area);

        let visible_height = h.saturating_sub(2) as usize;
        let max_offset = total_lines.saturating_sub(visible_height);
        self.log_viewer_page = visible_height.max(1);
        self.log_viewer_max_offset = max_offset;

        if self.log_auto_follow {
            self.scroll_offset = 0;
        } else if self.scroll_offset > max_offset {
            self.scroll_offset = max_offset;
        }

        let start = total_lines.saturating_sub(self.scroll_offset + visible_height);
        let end = total_lines.saturating_sub(self.scroll_offset);
        let start = start.min(total_lines);
        let end = end.min(total_lines);
        let visible_lines: Vec<String> = lines[start..end].iter().map(|s| s.to_string()).collect();
        let display_text = visible_lines.join("\n");

        let follow_label = if self.log_auto_follow {
            "[FOLLOW]".to_string()
        } else {
            "[PAUSED - G to resume]".to_string()
        };
        let block = Block::default()
            .title(format!(
                " Logs: {} ({}) {} {}/{} [j/k PgUp/PgDn g/G, Esc:close] ",
                app_name,
                slot,
                follow_label,
                start + 1,
                total_lines
            ))
            .borders(Borders::ALL)
            .style(Style::default().fg(Color::Cyan));

        let paragraph = Paragraph::new(colorize_log(&display_text)).block(block);

        f.render_widget(paragraph, modal_area);
    }
}

/// Last `max_bytes` of a log file, as text.
///
/// Reads bytes rather than a `String`: seeking to a byte offset can land
/// mid-codepoint, and a single non-UTF-8 byte anywhere in the file would make
/// `read_to_string` fail — leaving the viewer blank with no explanation.
fn tail_file(path: &str, max_bytes: u64) -> String {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) => return format!("Cannot read {path}: {e}"),
    };
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let truncated = len > max_bytes;
    if truncated {
        let _ = file.seek(SeekFrom::Start(len - max_bytes));
    }
    let mut bytes = Vec::new();
    if let Err(e) = file.read_to_end(&mut bytes) {
        return format!("Cannot read {path}: {e}");
    }
    let mut text = String::from_utf8_lossy(&bytes).into_owned();
    if truncated {
        // Drop the partial first line left by the seek.
        match text.find('\n') {
            Some(i) => text.replace_range(..=i, ""),
            None => text.clear(),
        }
    }
    text
}

fn colorize_log(text: &str) -> ratatui::text::Text<'static> {
    use ratatui::text::{Line, Span, Text};
    let lines: Vec<Line> = text
        .lines()
        .map(|line| {
            let lower = line.to_ascii_lowercase();
            let style = if lower.contains("error") || lower.contains("fatal") {
                Style::default().fg(theme::DANGER)
            } else if lower.contains("warn") {
                Style::default().fg(theme::WARN)
            } else {
                Style::default().fg(theme::FG)
            };
            Line::from(Span::styled(line.to_string(), style))
        })
        .collect();
    Text::from(lines)
}

/// Copy `text` to the terminal clipboard via the OSC52 escape sequence. Works
/// locally and over SSH without any display server or extra dependency. Note:
/// tmux requires `set -g set-clipboard on` to forward the sequence.
fn copy_to_clipboard_osc52(text: &str) {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use std::io::Write;
    let payload = STANDARD.encode(text.as_bytes());
    let mut out = std::io::stdout();
    // ratatui owns the alternate screen, but the escape still reaches the
    // emulator. Flush so it isn't left in the buffer until the next redraw.
    let _ = write!(out, "\x1b]52;c;{}\x07", payload);
    let _ = out.flush();
}

/// Parse the daemon's Prometheus text exposition into a `MetricsSnapshot`.
fn parse_prometheus_snapshot(text: &str) -> MetricsSnapshot {
    let mut snap = MetricsSnapshot {
        requests_total: 0,
        requests_in_flight: 0,
        bytes_received: 0,
        bytes_sent: 0,
        errors_total: 0,
        tls_connections: 0,
        avg_response_time_ms: 0.0,
        status_2xx: 0,
        status_3xx: 0,
        status_4xx: 0,
        status_5xx: 0,
    };

    for line in text.lines() {
        if line.starts_with('#') {
            continue;
        }
        let Some((name, value)) = line.rsplit_once(' ') else {
            continue;
        };
        let Ok(value) = value.parse::<f64>() else {
            continue;
        };

        match name {
            "proxy_requests_total" => snap.requests_total = value as u64,
            "proxy_requests_in_flight" => snap.requests_in_flight = value as usize,
            "proxy_bytes_received" => snap.bytes_received = value as u64,
            "proxy_bytes_sent" => snap.bytes_sent = value as u64,
            "proxy_response_time_seconds" => snap.avg_response_time_ms = value * 1000.0,
            "proxy_tls_connections_total" => snap.tls_connections = value as u64,
            "proxy_errors_total" => snap.errors_total = value as u64,
            _ => {
                // proxy_response_status_codes_total{code="200"} 432
                if let Some(code) = name
                    .strip_prefix("proxy_response_status_codes_total{code=\"")
                    .and_then(|s| s.strip_suffix("\"}"))
                {
                    match code.chars().next() {
                        Some('2') => snap.status_2xx += value as u64,
                        Some('3') => snap.status_3xx += value as u64,
                        Some('4') => snap.status_4xx += value as u64,
                        Some('5') => snap.status_5xx += value as u64,
                        _ => {}
                    }
                }
            }
        }
    }

    snap
}

fn with_cursor(text: &str, cursor_pos: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    let pos = cursor_pos.min(chars.len());
    let mut display = String::new();
    for (i, ch) in chars.iter().enumerate() {
        if i == pos {
            display.push('|');
        }
        display.push(*ch);
    }
    if pos >= chars.len() {
        display.push('|');
    }
    display
}

fn render_trap_form(f: &mut Frame, pattern: &str, traps: Option<&(Vec<String>, bool)>) {
    let area = theme::centered_modal(f.area(), 76, 14);
    f.render_widget(Clear, area);
    f.render_widget(theme::list_block("trap path"), area);
    let inner = theme::body(area);
    let muted = Style::default().fg(theme::MUTED);
    let mut lines = vec![
        Line::from(""),
        Line::from(vec![
            Span::styled("path  ", muted),
            Span::styled(
                format!(" {:<56}", format!("{pattern}▏")),
                Style::default().fg(theme::FG).bg(theme::SELECT_BG),
            ),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "A client asking for it is banned from every site (ban_secs).",
            muted,
        )),
        Line::from(Span::styled(
            "/exact · /prefix* · *suffix · *fragment*   e.g. /wp-x/*  *.php  */.env*",
            muted,
        )),
    ];
    match traps {
        Some((_, false)) => lines.push(Line::from(Span::styled(
            "[bots] traps is off: it applies only on sites with [bots] traps = true",
            Style::default().fg(theme::WARN),
        ))),
        None => lines.push(Line::from(Span::styled(
            "the daemon's [bots] state is not known yet",
            muted,
        ))),
        _ => {}
    }
    if let Some((custom, _)) = traps.filter(|(c, _)| !c.is_empty()) {
        lines.push(Line::from(""));
        let shown: Vec<&str> = custom.iter().rev().take(4).map(String::as_str).collect();
        lines.push(Line::from(Span::styled(
            format!(
                "added before ({}): {}{}",
                custom.len(),
                shown.join("  "),
                if custom.len() > 4 { "  …" } else { "" }
            ),
            muted,
        )));
        lines.push(Line::from(Span::styled(
            "soli-proxy bots untrap <path> removes one",
            muted,
        )));
    }
    f.render_widget(Paragraph::new(lines), inner);
}

fn render_maintenance_form(f: &mut Frame, form: &MaintenanceForm) {
    let area = theme::centered_modal(f.area(), 76, 11);
    f.render_widget(Clear, area);
    f.render_widget(
        theme::list_block(&format!("maintenance · {}", form.app)),
        area,
    );
    let inner = theme::body(area);
    let muted = Style::default().fg(theme::MUTED);
    let label = |t: &str| Span::styled(format!("{t:<12}"), muted);
    let input = |text: &str, active: bool| {
        let (shown, style) = if active {
            (
                format!("{text}▏"),
                Style::default().fg(theme::FG).bg(theme::SELECT_BG),
            )
        } else {
            (text.to_string(), Style::default().fg(theme::FG))
        };
        Span::styled(format!(" {shown:<36}"), style)
    };
    let lines = vec![
        Line::from(""),
        Line::from(vec![
            label("closed for"),
            input(&form.duration, form.field == 0),
            Span::styled("  30m · 2h · 1h30m", muted),
        ]),
        Line::from(vec![
            label(""),
            Span::styled(" empty: until you reopen it", muted),
        ]),
        Line::from(vec![
            label("message"),
            input(&form.message, form.field == 1),
            Span::styled("  optional", muted),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "Visitors get a 503 and the maintenance page, the app's own",
            muted,
        )),
        Line::from(Span::styled(
            "public/maintenance.html if it has one. M again reopens it.",
            muted,
        )),
    ];
    f.render_widget(Paragraph::new(lines), inner);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_prometheus_snapshot_extracts_all_fields() {
        let text = "\
# HELP proxy_requests_total Total number of HTTP requests
# TYPE proxy_requests_total counter
proxy_requests_total 446
proxy_requests_in_flight 34
proxy_bytes_received 1024
proxy_bytes_sent 2048
proxy_response_time_seconds 0.012381441365470853
proxy_tls_connections_total 1345
proxy_errors_total 34
proxy_response_status_codes_total{code=\"200\"} 432
proxy_response_status_codes_total{code=\"301\"} 5
proxy_response_status_codes_total{code=\"421\"} 2
proxy_response_status_codes_total{code=\"500\"} 6
proxy_response_status_codes_total{code=\"502\"} 6
";
        let snap = parse_prometheus_snapshot(text);
        assert_eq!(snap.requests_total, 446);
        assert_eq!(snap.requests_in_flight, 34);
        assert_eq!(snap.bytes_received, 1024);
        assert_eq!(snap.bytes_sent, 2048);
        assert!((snap.avg_response_time_ms - 12.381441365470853).abs() < 1e-9);
        assert_eq!(snap.tls_connections, 1345);
        assert_eq!(snap.errors_total, 34);
        assert_eq!(snap.status_2xx, 432);
        assert_eq!(snap.status_3xx, 5);
        assert_eq!(snap.status_4xx, 2);
        assert_eq!(snap.status_5xx, 12);
    }

    #[test]
    fn parse_prometheus_snapshot_handles_empty_input() {
        let snap = parse_prometheus_snapshot("");
        assert_eq!(snap.requests_total, 0);
        assert_eq!(snap.avg_response_time_ms, 0.0);
    }

    #[test]
    fn max_offset_keeps_the_last_page_full() {
        // 100 rows in a 20-row viewport: the last page starts at 80, not 99.
        assert_eq!(max_offset(100, 20), 80);
        // Everything fits: never scroll.
        assert_eq!(max_offset(5, 20), 0);
        assert_eq!(max_offset(0, 20), 0);
        // A degenerate viewport must not divide by / subtract zero.
        assert_eq!(max_offset(10, 0), 9);
    }

    #[test]
    fn tail_file_reports_missing_and_unreadable_files() {
        let text = tail_file("/definitely/not/a/log/file.log", 1024);
        assert!(text.starts_with("Cannot read"), "{text}");
    }

    #[test]
    fn tail_file_survives_non_utf8_bytes() {
        let dir = std::env::temp_dir().join("soli-tail-test");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bad.log");
        // An invalid UTF-8 byte used to make read_to_string fail, leaving the
        // log viewer blank with no indication why.
        std::fs::write(&path, b"first line\n\xffsecond line\n").unwrap();

        let text = tail_file(path.to_str().unwrap(), 1024);
        assert!(text.contains("first line"), "{text}");
        assert!(text.contains("second line"), "{text}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn tail_file_drops_the_partial_first_line() {
        let dir = std::env::temp_dir().join("soli-tail-test");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("long.log");
        std::fs::write(&path, "aaaaaaaaaa\nbbbbbbbbbb\ncccccccccc\n").unwrap();

        // 16 bytes back lands mid-way through the "bbb" line.
        let text = tail_file(path.to_str().unwrap(), 16);
        assert!(!text.contains("aaaa"), "{text}");
        assert!(text.starts_with("cccccccccc"), "{text}");
        let _ = std::fs::remove_file(&path);
    }
}
