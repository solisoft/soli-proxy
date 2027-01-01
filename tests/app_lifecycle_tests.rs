//! The app lifecycle, in process: an `AppManager` starting real processes
//! (`python3 -m http.server`) and moving traffic between their blue and green
//! slots — deploy, restart, rollback, failover after a crash, a start that
//! fails its health check, the restart trigger file, a wake from sleep,
//! discovery and the site watcher, aliases.
//!
//! Every relative path the app manager writes (`run/logs/…`,
//! `run/app_state.json`, `run/spawned.json`, `run/aliases.json`) lands in a
//! directory this test binary owns: the process moves into it once, before
//! any test builds a manager, and removes it at exit. Each test runs its apps
//! on its own band of loopback ports, and kills whatever it started even when
//! it fails. Skipped where there is no python3.
//!
//! `docker` is a stand-in written by this binary and put first on its
//! `PATH` (see `FAKE_DOCKER`): a "container" is a python server started in
//! the site directory. The container test checks that the stand-in is the
//! `docker` it reaches before doing anything, so no real daemon is touched.

use soli_proxy::app::{AppConfig, AppInstance, InstanceStatus};
use soli_proxy::app::{AppEvent, AppInfo, AppManager, DeploymentManager, PortManager};
use soli_proxy::circuit_breaker::{CircuitBreaker, CircuitBreakerConfig};
use soli_proxy::config::{ConfigManager, RuleMatcher};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::sync::broadcast;

const PYTHON_APP: &str = "python3 -m http.server $PORT --bind 127.0.0.1";

static WORKDIR: OnceLock<PathBuf> = OnceLock::new();

extern "C" fn remove_workdir() {
    if let Some(dir) = WORKDIR.get() {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// A `docker` for these tests: enough of the CLI for the proxy's container
/// path, where a container is `python3 -m http.server $PORT` started in the
/// site directory. State (containers, networks, every call) lives in
/// `state/` next to the script.
const FAKE_DOCKER: &str = r#"#!/bin/sh
state="$(dirname "$0")/state"
mkdir -p "$state"
printf '%s\n' "$*" >> "$state/calls"
cmd="$1"; shift
alive() { [ -n "$1" ] && kill -0 "$1" 2>/dev/null; }
case "$cmd" in
network)
  sub="$1"; shift
  case "$sub" in
    inspect) test -e "$state/net-$1" ;;
    create) for a in "$@"; do last="$a"; done; : > "$state/net-$last" ;;
    rm) test -e "$state/net-$1" && rm -f "$state/net-$1" ;;
    *) exit 1 ;;
  esac ;;
run)
  name=""; port=""; labels=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --name) name="$2"; shift 2 ;;
      -e) case "$2" in PORT=*) port="${2#PORT=}" ;; esac; shift 2 ;;
      --label) labels="$labels $2"; shift 2 ;;
      --) shift; break ;;
      *) shift ;;
    esac
  done
  if [ -e "$state/c-$name" ]; then echo "name $name in use" >&2; exit 125; fi
  if command -v setsid >/dev/null; then run=setsid; else run=; fi
  $run python3 -m http.server "$port" --bind 127.0.0.1 >/dev/null 2>&1 </dev/null &
  printf '%s\n%s\n' "$!" "$labels" > "$state/c-$name"
  echo "cid-$name" ;;
inspect)
  format="$2"; name="${3#cid-}"
  test -e "$state/c-$name" || { echo "No such object: $3" >&2; exit 1; }
  pid=$(sed -n 1p "$state/c-$name"); labels=$(sed -n 2p "$state/c-$name")
  case "$format" in
    *"json .State"*)
      if alive "$pid"; then running=true; else running=false; fi
      printf '{"Running":%s,"Pid":%s}\n' "$running" "$pid"
      json=""
      for l in $labels; do json="$json\"${l%%=*}\":\"${l#*=}\","; done
      printf '{%s}\n' "${json%,}"
      echo "cid-$name" ;;
    *.State.Pid*) echo "$pid" ;;
    *.State.Status*) if alive "$pid"; then echo running; else echo exited; fi ;;
    *) echo "cid-$name" ;;
  esac ;;
stop)
  name="$3"
  test -e "$state/c-$name" || exit 1
  pid=$(sed -n 1p "$state/c-$name")
  kill "$pid" 2>/dev/null
  i=0; while alive "$pid" && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done ;;
rm)
  name="$1"; [ "$name" = "-f" ] && name="$2"
  test -e "$state/c-$name" || exit 1
  pid=$(sed -n 1p "$state/c-$name")
  alive "$pid" && kill -9 "$pid"
  rm -f "$state/c-$name" ;;
*) echo "fake docker: unsupported: $cmd" >&2; exit 1 ;;
esac
"#;

/// Move the process into its private working directory (once), with the
/// fake `docker` first on `PATH`. Every test calls this before anything
/// else — before it forks, in particular, so no child can hold the script
/// open for writing when it is executed.
fn enter_workdir() {
    WORKDIR.get_or_init(|| {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("app-lifecycle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_current_dir(&dir).unwrap();
        // SAFETY: registers a plain function with no captured state.
        unsafe { libc::atexit(remove_workdir) };

        let bin = dir.join("fake-bin");
        std::fs::create_dir_all(&bin).unwrap();
        let docker = bin.join("docker");
        std::fs::write(&docker, FAKE_DOCKER).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&docker, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = std::env::var_os("PATH").unwrap_or_default();
        let path =
            std::env::join_paths(std::iter::once(bin).chain(std::env::split_paths(&path))).unwrap();
        std::env::set_var("PATH", path);
        dir
    });
}

fn fake_docker_dir() -> PathBuf {
    WORKDIR.get().unwrap().join("fake-bin")
}

/// Every call made to the fake `docker`, one per line.
fn docker_calls() -> String {
    std::fs::read_to_string(fake_docker_dir().join("state/calls")).unwrap_or_default()
}

fn have_python() -> bool {
    enter_workdir();
    static PYTHON: OnceLock<bool> = OnceLock::new();
    *PYTHON.get_or_init(|| {
        std::process::Command::new("python3")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
    })
}

/// A band of ports of its own for each test's apps.
fn port_band() -> (u16, u16) {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let start = 47100 + 20 * NEXT.fetch_add(1, Ordering::Relaxed);
    (start, start + 19)
}

fn port_open(port: u16) -> bool {
    std::net::TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_millis(200),
    )
    .is_ok()
}

/// Poll `cond` until it holds, for at most `within`.
async fn eventually<F, Fut>(within: Duration, mut cond: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = Instant::now() + within;
    loop {
        if cond().await {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Every event received so far.
fn drain(rx: &mut broadcast::Receiver<AppEvent>) -> Vec<AppEvent> {
    let mut out = Vec::new();
    while let Ok(event) = rx.try_recv() {
        out.push(event);
    }
    out
}

/// The deploy stages announced for `app`, in order.
fn stages(events: &[AppEvent], app: &str) -> Vec<String> {
    events
        .iter()
        .filter_map(|e| match e {
            AppEvent::DeployStage {
                app_name, stage, ..
            } if app_name == app => Some(stage.clone()),
            _ => None,
        })
        .collect()
}

/// A temporary installation: a sites directory, a proxy.conf, and on drop,
/// every process still running from one of its sites killed.
struct Install {
    dir: TempDir,
    band: (u16, u16),
}

impl Install {
    fn new() -> Self {
        enter_workdir();
        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("sites")).unwrap();
        std::fs::write(dir.path().join("proxy.conf"), "").unwrap();
        Self {
            dir,
            band: port_band(),
        }
    }

    fn sites(&self) -> PathBuf {
        self.dir.path().join("sites")
    }

    fn conf(&self) -> PathBuf {
        self.dir.path().join("proxy.conf")
    }

    /// Write `sites/<name>/app.infos`: the python app on this install's
    /// ports, then `extra` manifest lines.
    fn site(&self, name: &str, start_script: &str, extra: &str) -> PathBuf {
        let site = self.sites().join(name);
        std::fs::create_dir_all(&site).unwrap();
        std::fs::write(
            site.join("app.infos"),
            format!(
                "name = \"{name}\"\ndomain = \"{name}\"\nstart_script = \"{start_script}\"\n\
                 health_check = \"/\"\ngraceful_timeout = 2\ndrain_delay = 0\n\
                 port_range_start = {}\nport_range_end = {}\n{extra}",
                self.band.0, self.band.1
            ),
        )
        .unwrap();
        site
    }

    fn config_manager(&self) -> Arc<ConfigManager> {
        Arc::new(ConfigManager::new(self.conf().to_str().unwrap()).unwrap())
    }

    fn manager_with(&self, config: Arc<ConfigManager>) -> AppManager {
        let ports =
            Arc::new(PortManager::new(self.dir.path().join("run").to_str().unwrap()).unwrap());
        AppManager::new(self.sites().to_str().unwrap(), ports, config, false).unwrap()
    }

    fn manager(&self) -> AppManager {
        self.manager_with(self.config_manager())
    }

    /// A manager as `soli-proxy --dev` runs it.
    fn dev_manager(&self) -> AppManager {
        let ports =
            Arc::new(PortManager::new(self.dir.path().join("run").to_str().unwrap()).unwrap());
        AppManager::new(
            self.sites().to_str().unwrap(),
            ports,
            self.config_manager(),
            true,
        )
        .unwrap()
    }
}

impl Drop for Install {
    fn drop(&mut self) {
        // The apps run in their own sessions, so nothing ties them to this
        // process: find them by working directory.
        let sites = self.sites();
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return;
        };
        for entry in entries.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|n| n.parse::<i32>().ok())
            else {
                continue;
            };
            if std::fs::read_link(entry.path().join("cwd")).is_ok_and(|cwd| cwd.starts_with(&sites))
            {
                // SAFETY: kill(2) on a process this test started.
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
        }
    }
}

async fn app(manager: &AppManager, name: &str) -> AppInfo {
    manager.get_app(name).await.expect("app discovered")
}

fn live_pid(app: &AppInfo) -> Option<u32> {
    if app.current_slot == "blue" {
        app.blue.pid
    } else {
        app.green.pid
    }
}

/// The port a request for `host` is routed to, if any.
async fn routed_port(manager: &AppManager, host: &str) -> Option<u16> {
    manager
        .resolve_app_request(host, &|_| true)
        .await
        .and_then(|t| t.target.url.port())
}

async fn get_status(port: u16) -> u16 {
    reqwest::get(format!("http://127.0.0.1:{port}/"))
        .await
        .map(|r| r.status().as_u16())
        .unwrap_or(0)
}

/// A deploy starts the slot, waits for its health check, switches traffic
/// to it, prunes the static rule that would shadow it and resets its
/// circuit; a restart moves the app to the other slot and stops the old
/// one; a rollback moves it back; a stop takes the live slot off routing.
#[tokio::test]
async fn deploy_restart_rollback_and_stop_move_traffic_between_slots() {
    if !have_python() {
        eprintln!("python3 not available; skipping");
        return;
    }
    let install = Install::new();
    let name = "deploy.lifecycle.test";
    install.site(name, PYTHON_APP, "");
    std::fs::write(
        install.conf(),
        format!("{name} -> http://127.0.0.1:9\nkeep.lifecycle.test -> http://127.0.0.1:9\n"),
    )
    .unwrap();
    let config = install.config_manager();
    let mut manager = install.manager_with(config.clone());
    let breaker = Arc::new(CircuitBreaker::new(CircuitBreakerConfig::default()));
    manager.set_circuit_breaker(breaker.clone());
    manager.discover_apps_readonly().await.unwrap();
    let mut events = manager.subscribe();

    let before = app(&manager, name).await;
    let (blue, green) = (before.blue.port, before.green.port);
    assert!((install.band.0..=install.band.1).contains(&blue));
    assert!((install.band.0..=install.band.1).contains(&green));
    assert_ne!(blue, green);
    assert_eq!(manager.get_app_name(blue).await.as_deref(), Some(name));
    assert_eq!(routed_port(&manager, name).await, None, "nothing runs yet");

    // An open circuit on the blue target, left from an earlier life.
    let blue_url = format!("http://127.0.0.1:{blue}/");
    for _ in 0..5 {
        breaker.record_failure(&blue_url);
    }
    assert!(!breaker.is_available(&blue_url));

    manager.deploy(name, "blue").await.unwrap();
    let deployed = app(&manager, name).await;
    assert_eq!(deployed.current_slot, "blue");
    assert_eq!(deployed.blue.status, InstanceStatus::Running);
    assert!(deployed.blue.last_started.is_some());
    let first_pid = deployed.blue.pid.expect("a blue process");
    assert_eq!(routed_port(&manager, name).await, Some(blue));
    assert_eq!(get_status(blue).await, 200);
    assert!(
        breaker.is_available(&blue_url),
        "the deploy reset its circuit"
    );
    assert_eq!(
        manager.running_pids().await.get(name),
        Some(&vec![first_pid])
    );
    let events_seen = drain(&mut events);
    assert_eq!(
        stages(&events_seen, name),
        ["start", "health", "switch", "done"],
        "same slot as before: nothing to drain"
    );
    assert!(events_seen.iter().any(
        |e| matches!(e, AppEvent::Deployed { app_name, slot } if app_name == name && slot == "blue")
    ));

    // The shadowing static rule is gone, the unrelated one stays.
    let rules = config.get_config().rules.clone();
    assert!(!rules
        .iter()
        .any(|r| matches!(&r.matcher, RuleMatcher::Domain(d) if d == name)));
    assert!(rules
        .iter()
        .any(|r| matches!(&r.matcher, RuleMatcher::Domain(d) if d == "keep.lifecycle.test")));
    let conf = std::fs::read_to_string(install.conf()).unwrap();
    assert!(!conf.contains(&format!("{name} ->")), "{conf}");

    // The slot's output went to its log, health check request included.
    let log = manager
        .deployment_manager
        .get_deployment_log(name, "blue")
        .await
        .unwrap();
    assert!(log.contains("\"GET / HTTP/1.1\" 200"), "{log}");
    assert!(Path::new(&format!("run/logs/{name}/blue.log")).is_file());

    // Restart: onto green, and blue is stopped.
    manager.restart(name).await.unwrap();
    let restarted = app(&manager, name).await;
    assert_eq!(restarted.current_slot, "green");
    let second_pid = restarted.green.pid.expect("a green process");
    assert_ne!(second_pid, first_pid);
    assert_eq!(restarted.blue.pid, None);
    assert_eq!(restarted.blue.status, InstanceStatus::Stopped);
    assert_eq!(routed_port(&manager, name).await, Some(green));
    assert!(eventually(Duration::from_secs(5), || async { !port_open(blue) }).await);
    let events_seen = drain(&mut events);
    assert_eq!(
        stages(&events_seen, name),
        ["start", "health", "switch", "drain", "done"]
    );
    assert!(events_seen.iter().any(|e| matches!(
        e,
        AppEvent::DeployStage { stage, from, detail, .. }
            if stage == "drain" && from == "blue" && detail.as_deref() == Some("0")
    )));

    // Rollback: back onto blue.
    manager.rollback(name).await.unwrap();
    let rolled_back = app(&manager, name).await;
    assert_eq!(rolled_back.current_slot, "blue");
    assert!(rolled_back.blue.pid.is_some());
    assert_eq!(rolled_back.green.pid, None);
    assert_eq!(routed_port(&manager, name).await, Some(blue));
    assert!(eventually(Duration::from_secs(5), || async { !port_open(green) }).await);

    // Stop: the live slot is gone from routing.
    drain(&mut events);
    manager.stop(name).await.unwrap();
    let stopped = app(&manager, name).await;
    assert_eq!(stopped.blue.pid, None);
    assert_eq!(stopped.blue.status, InstanceStatus::Stopped);
    assert_eq!(routed_port(&manager, name).await, None);
    assert!(eventually(Duration::from_secs(5), || async { !port_open(blue) }).await);
    assert!(drain(&mut events).iter().any(
        |e| matches!(e, AppEvent::Stopped { app_name, slot } if app_name == name && slot == "blue")
    ));
    assert!(manager.stop("missing.lifecycle.test").await.is_err());
    assert!(manager.restart("missing.lifecycle.test").await.is_err());
}

/// A new slot whose process dies before its health check passes fails the
/// deploy quickly with the exit reason, quarantines the app — no failover
/// while it is — and leaves the live slot serving; an explicit deploy of a
/// fixed manifest lifts the quarantine.
#[tokio::test]
async fn a_slot_that_dies_before_its_health_check_quarantines_the_app() {
    if !have_python() {
        eprintln!("python3 not available; skipping");
        return;
    }
    let install = Install::new();
    let name = "crashy.lifecycle.test";
    install.site(name, PYTHON_APP, "");
    let manager = install.manager();
    manager.discover_apps_readonly().await.unwrap();
    manager.deploy(name, "blue").await.unwrap();
    let blue = app(&manager, name).await.blue;
    let blue_pid = blue.pid.unwrap();
    let mut events = manager.subscribe();

    // The next version exits at once.
    install.site(name, "false", "");
    manager.discover_apps_readonly().await.unwrap();
    let started = Instant::now();
    let err = manager.restart(name).await.unwrap_err().to_string();
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "an exit is not waited out"
    );
    assert!(err.contains("exited with status 1"), "{err}");
    assert!(err.contains("before becoming healthy"), "{err}");
    assert!(manager.is_quarantined(name));

    let after = app(&manager, name).await;
    assert!(after.quarantined);
    assert_eq!(after.current_slot, "blue");
    assert_eq!(after.blue.pid, Some(blue_pid), "the live slot is untouched");
    assert_eq!(after.green.pid, None);
    assert_eq!(after.green.status, InstanceStatus::Failed);
    assert_eq!(routed_port(&manager, name).await, Some(blue.port));
    assert_eq!(get_status(blue.port).await, 200);
    let seen = drain(&mut events);
    assert!(seen.iter().any(|e| matches!(
        e,
        AppEvent::DeployStage { stage, detail, .. }
            if stage == "failed" && detail.as_deref() == Some("health check never passed")
    )));
    assert!(seen.iter().any(|e| matches!(
        e,
        AppEvent::StatusChanged { status, .. } if status == "quarantined"
    )));

    // Quarantined: a failover does nothing.
    manager.failover(name).await.unwrap();
    assert_eq!(app(&manager, name).await.blue.pid, Some(blue_pid));

    // Fixed, and deployed explicitly: released.
    install.site(name, PYTHON_APP, "");
    manager.discover_apps_readonly().await.unwrap();
    manager.restart(name).await.unwrap();
    assert!(!manager.is_quarantined(name));
    let fixed = app(&manager, name).await;
    assert_eq!(fixed.current_slot, "green");
    assert_eq!(fixed.green.status, InstanceStatus::Running);

    manager.stop_all().await;
    let all_stopped = app(&manager, name).await;
    assert_eq!((all_stopped.blue.pid, all_stopped.green.pid), (None, None));
    assert!(
        eventually(Duration::from_secs(5), || async {
            !port_open(fixed.green.port)
        })
        .await
    );
}

/// A live slot that dies unexpectedly is noticed by the exit monitor and
/// replaced on the other slot without waiting for a health check; a
/// request-triggered failover moves it again.
#[tokio::test]
async fn an_unexpected_exit_fails_over_to_the_other_slot() {
    if !have_python() {
        eprintln!("python3 not available; skipping");
        return;
    }
    let install = Install::new();
    let name = "failover.lifecycle.test";
    install.site(name, PYTHON_APP, "");
    let manager = install.manager();
    manager.discover_apps_readonly().await.unwrap();
    manager.spawn_process_exit_monitor();
    manager.deploy(name, "blue").await.unwrap();
    let blue_pid = app(&manager, name).await.blue.pid.unwrap();

    // SAFETY: kill(2) on the process this test's manager started.
    unsafe { libc::kill(blue_pid as i32, libc::SIGKILL) };
    assert!(
        eventually(Duration::from_secs(10), || async {
            let a = app(&manager, name).await;
            a.current_slot == "green" && a.green.status == InstanceStatus::Running
        })
        .await,
        "no failover: {:?}",
        app(&manager, name).await
    );
    let failed_over = app(&manager, name).await;
    assert_eq!(failed_over.blue.pid, None);
    assert_eq!(failed_over.blue.status, InstanceStatus::Failed);
    assert_eq!(
        routed_port(&manager, name).await,
        Some(failed_over.green.port)
    );
    assert_eq!(get_status(failed_over.green.port).await, 200);

    // A backend connection failure seen by a request: back to blue.
    manager.trigger_async_failover(name.to_string());
    assert!(
        eventually(Duration::from_secs(10), || async {
            let a = app(&manager, name).await;
            a.current_slot == "blue" && a.blue.status == InstanceStatus::Running
        })
        .await
    );
    assert!(
        eventually(Duration::from_secs(5), || async {
            !port_open(failed_over.green.port)
        })
        .await
    );
    manager.stop_all().await;
}

/// Touching a site's restart trigger file redeploys the app onto its other
/// slot; the first poll only records what is there.
#[tokio::test]
async fn touching_the_restart_trigger_file_redeploys_the_app() {
    if !have_python() {
        eprintln!("python3 not available; skipping");
        return;
    }
    let install = Install::new();
    let name = "trigger.lifecycle.test";
    let site = install.site(name, PYTHON_APP, "");
    // Present before the first poll: not a reason to deploy.
    std::fs::write(site.join("restart.txt"), "").unwrap();
    let manager = install.manager();
    manager.discover_apps_readonly().await.unwrap();
    manager.deploy(name, "blue").await.unwrap();

    manager.check_restart_triggers().await;
    manager.check_restart_triggers().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!manager.deployment_manager.is_deploying(name));
    assert_eq!(app(&manager, name).await.current_slot, "blue");

    // Removed then created again: a new file, a deploy.
    std::fs::remove_file(site.join("restart.txt")).unwrap();
    manager.check_restart_triggers().await;
    std::fs::write(site.join("restart.txt"), "").unwrap();
    manager.check_restart_triggers().await;
    assert!(
        eventually(Duration::from_secs(10), || async {
            let a = app(&manager, name).await;
            a.current_slot == "green" && !manager.deployment_manager.is_deploying(name)
        })
        .await
    );
    assert!(app(&manager, name).await.green.pid.is_some());
    manager.stop_all().await;
}

/// The first request for a sleeping app starts it and is answered by the
/// new process. Put back to sleep on request, `wake_if_asleep` brings it up
/// again.
///
/// The app is put to sleep by hand rather than left asleep by a first-boot
/// `discover_apps()`: that discovery's background task reclaims the ports
/// of the apps it left asleep, and when a request has woken one before the
/// task reaches it, it kills the freshly started process — a race in
/// `discover_apps_inner`, not something this test is about.
#[tokio::test]
async fn a_request_for_a_sleeping_app_starts_it() {
    if !have_python() {
        eprintln!("python3 not available; skipping");
        return;
    }
    let install = Install::new();
    let name = "sleepy.lifecycle.test";
    install.site(name, PYTHON_APP, "idle_timeout = 600\n");
    let manager = install.manager();
    let mut events = manager.subscribe();
    manager.discover_apps_readonly().await.unwrap();
    manager.put_to_sleep(name).await.unwrap();
    assert_eq!(manager.asleep_apps(), vec![name.to_string()]);
    assert_eq!(live_pid(&app(&manager, name).await), None);

    let port = routed_port(&manager, name)
        .await
        .expect("held until the wake switched traffic");
    let woken = app(&manager, name).await;
    assert_eq!(port, woken.blue.port);
    assert!(woken.blue.pid.is_some());
    assert!(!manager.is_asleep(name) && !manager.is_waking(name));
    assert_eq!(get_status(port).await, 200);
    assert!(drain(&mut events)
        .iter()
        .any(|e| matches!(e, AppEvent::Waking { app_name } if app_name == name)));

    manager.put_to_sleep(name).await.unwrap();
    assert!(manager.is_asleep(name));
    assert!(eventually(Duration::from_secs(5), || async { !port_open(port) }).await);
    // Asleep: a failover does nothing either.
    manager.failover(name).await.unwrap();
    assert_eq!(live_pid(&app(&manager, name).await), None);

    assert!(!manager.wake_if_asleep("unknown.lifecycle.test").await);
    assert!(manager.wake_if_asleep(name).await);
    assert!(live_pid(&app(&manager, name).await).is_some());
    assert!(!manager.wake_if_asleep(name).await, "awake: nothing to do");
    manager.stop_all().await;
}

/// At first boot the ports of apps left asleep are reclaimed from processes
/// this proxy spawned — but never from a process a wake started. An app a
/// request woke meanwhile, or is waking (its deploy mark is held), keeps its
/// process; only one still asleep with a leftover process loses it.
/// `discover_apps_inner` reclaimed regardless, killing a woken app under the
/// request that woke it.
#[tokio::test]
async fn reclaiming_sleeping_slots_spares_a_woken_app() {
    if !have_python() {
        eprintln!("python3 not available; skipping");
        return;
    }
    let install = Install::new();
    let name = "reclaim.lifecycle.test";
    install.site(name, PYTHON_APP, "idle_timeout = 600\n");
    let manager = install.manager();
    manager.discover_apps_readonly().await.unwrap();
    manager.put_to_sleep(name).await.unwrap();
    let names = vec![name.to_string()];

    // Woken by a request: no longer asleep.
    assert!(manager.wake_if_asleep(name).await);
    let port = app(&manager, name).await.blue.port;
    manager.reclaim_sleeping_slots(&names).await;
    assert!(port_open(port), "the woken app's process was killed");
    assert!(live_pid(&app(&manager, name).await).is_some());

    // Asleep again, with a process of ours on its port (a leftover).
    manager.put_to_sleep(name).await.unwrap();
    assert!(eventually(Duration::from_secs(5), || async { !port_open(port) }).await);
    let leftover = app(&manager, name).await;
    manager
        .deployment_manager
        .start_instance(&leftover, "blue")
        .await
        .unwrap();
    assert!(eventually(Duration::from_secs(5), || async { port_open(port) }).await);

    // A wake holds the deploy mark: the process is its own, left alone, and
    // the mark is still the wake's afterwards.
    assert!(manager.deployment_manager.mark_deploying(name));
    manager.reclaim_sleeping_slots(&names).await;
    assert!(port_open(port), "a waking app's process was killed");
    assert!(manager.deployment_manager.is_deploying(name));
    manager.deployment_manager.unmark_deploying(name);

    // Still asleep and nobody waking it: the leftover is reclaimed, and the
    // mark taken for it released.
    manager.reclaim_sleeping_slots(&names).await;
    assert!(eventually(Duration::from_secs(5), || async { !port_open(port) }).await);
    assert!(!manager.deployment_manager.is_deploying(name));
    manager.stop_all().await;
}

/// A site found by a running discovery is started at once when it does not
/// sleep; a site whose directory goes away leaves the apps map but its
/// process is not stopped (moving a directory must not take a site down).
#[tokio::test]
async fn discovery_starts_a_new_app_and_forgets_a_removed_one() {
    if !have_python() {
        eprintln!("python3 not available; skipping");
        return;
    }
    let install = Install::new();
    let name = "eager.lifecycle.test";
    let site = install.site(name, PYTHON_APP, "idle_timeout = 0\n");
    let manager = install.manager();
    manager.discover_apps().await.unwrap();
    assert!(manager.asleep_apps().is_empty());
    assert!(
        eventually(Duration::from_secs(15), || async {
            let a = app(&manager, name).await;
            a.blue.status == InstanceStatus::Running
                && !manager.deployment_manager.is_deploying(name)
        })
        .await
    );
    let running = app(&manager, name).await;
    let pid = running.blue.pid.unwrap();
    assert_eq!(get_status(running.blue.port).await, 200);

    std::fs::remove_dir_all(&site).unwrap();
    manager.discover_apps_readonly().await.unwrap();
    assert!(manager.get_app(name).await.is_none());
    assert_eq!(routed_port(&manager, name).await, None);
    assert!(port_open(running.blue.port), "still running");

    // SAFETY: kill(2) on the process group this test's manager started.
    unsafe { libc::kill(-(pid as i32), libc::SIGKILL) };
    assert!(
        eventually(Duration::from_secs(5), || async {
            !port_open(running.blue.port)
        })
        .await
    );
}

/// The sites watcher rediscovers on its own when a site appears and when
/// one goes away.
#[tokio::test]
async fn the_site_watcher_follows_sites_coming_and_going() {
    let install = Install::new();
    let manager = install.manager();
    manager.discover_apps_readonly().await.unwrap();
    manager.start_watcher().await.unwrap();

    let name = "watched.lifecycle.test";
    let site = install.sites().join(name);
    std::fs::create_dir_all(&site).unwrap();
    std::fs::write(
        site.join("app.infos"),
        format!("name = \"{name}\"\ndomain = \"{name}\"\n"),
    )
    .unwrap();
    assert!(
        eventually(Duration::from_secs(10), || async {
            manager.get_app(name).await.is_some()
        })
        .await,
        "a new site is discovered"
    );
    assert_eq!(manager.app_name_for_host(name).await.as_deref(), Some(name));

    std::fs::remove_dir_all(&site).unwrap();
    assert!(
        eventually(Duration::from_secs(10), || async {
            manager.get_app(name).await.is_none()
        })
        .await,
        "a removed site is forgotten"
    );
}

/// Aliases: refused for a non-domain, the admin app, an unknown app or
/// another app's own domain; once set they route to the app, survive a new
/// manager (they are persisted), and removing one is reported once.
#[tokio::test]
async fn aliases_route_to_their_app_and_are_persisted() {
    let install = Install::new();
    for name in ["one.alias.test", "two.alias.test"] {
        let site = install.sites().join(name);
        std::fs::create_dir_all(&site).unwrap();
        std::fs::write(
            site.join("app.infos"),
            format!("name = \"{name}\"\ndomain = \"{name}\"\n"),
        )
        .unwrap();
    }
    let manager = install.manager();
    manager.discover_apps_readonly().await.unwrap();

    assert!(manager.set_alias("nodot", "one.alias.test").await.is_err());
    assert!(manager.set_alias("x.alias.test", "_admin").await.is_err());
    assert!(manager
        .set_alias("x.alias.test", "nope.alias.test")
        .await
        .is_err());
    let err = manager
        .set_alias("two.alias.test", "one.alias.test")
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("already the site domain of app two.alias.test"),
        "{err}"
    );
    assert!(manager.get_aliases().await.is_empty());

    manager
        .set_alias("  WWW.Alias.Test ", "one.alias.test")
        .await
        .unwrap();
    assert_eq!(
        manager
            .get_aliases()
            .await
            .get("www.alias.test")
            .map(String::as_str),
        Some("one.alias.test")
    );
    assert_eq!(
        manager.app_name_for_host("www.alias.test").await.as_deref(),
        Some("one.alias.test")
    );
    let saved = std::fs::read_to_string("run/aliases.json").unwrap();
    assert!(
        saved.contains("\"www.alias.test\": \"one.alias.test\""),
        "{saved}"
    );

    // Read back by the next manager.
    let next = install.manager();
    assert_eq!(
        next.get_aliases()
            .await
            .get("www.alias.test")
            .map(String::as_str),
        Some("one.alias.test")
    );

    assert!(manager.remove_alias("www.alias.test").await);
    assert!(!manager.remove_alias("www.alias.test").await);
    assert_eq!(manager.app_name_for_host("www.alias.test").await, None);
    let saved = std::fs::read_to_string("run/aliases.json").unwrap();
    assert!(!saved.contains("www.alias.test"), "{saved}");
}

fn bare_app(site: &Path, name: &str, start_script: &str, blue: u16, green: u16) -> AppInfo {
    let instance = |slot: &str, port| AppInstance {
        name: name.to_string(),
        slot: slot.to_string(),
        port,
        pid: None,
        status: InstanceStatus::Stopped,
        last_started: None,
    };
    AppInfo {
        config: AppConfig {
            name: name.to_string(),
            domain: name.to_string(),
            start_script: Some(start_script.to_string()),
            health_check: Some("/".to_string()),
            graceful_timeout: 2,
            ..AppConfig::default()
        },
        path: site.to_path_buf(),
        blue: instance("blue", blue),
        green: instance("green", green),
        current_slot: "blue".to_string(),
        quarantined: false,
        maintenance: false,
        error_pages: None,
        static_site: None,
    }
}

/// `DeploymentManager::deploy` returns the PID of a slot once it is
/// healthy, refuses a second deploy of the same app meanwhile, and stops a
/// slot that never becomes healthy; `switch_traffic` stops the slot left
/// behind and `rollback` deploys the other one.
#[tokio::test]
async fn the_deployment_manager_deploys_switches_and_rolls_back() {
    if !have_python() {
        eprintln!("python3 not available; skipping");
        return;
    }
    let install = Install::new();
    let name = "dm.lifecycle.test";
    let site = install.sites().join(name);
    std::fs::create_dir_all(&site).unwrap();
    let (blue, green) = (install.band.0, install.band.0 + 1);
    let mut app = bare_app(&site, name, PYTHON_APP, blue, green);
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let dm = DeploymentManager::new(false, None, None, tx)
        .with_spawn_registry(install.dir.path().join("spawned.json"));

    let (first, second) = tokio::join!(dm.deploy(&app, "blue"), dm.deploy(&app, "blue"));
    let pid = first.unwrap();
    let err = second.unwrap_err().to_string();
    assert!(err.contains("already in progress"), "{err}");
    assert!(!dm.is_deploying(name), "the guard released the app");
    assert_eq!(get_status(blue).await, 200);
    assert_eq!(dm.recorded_pid(name, "blue"), Some(pid));
    app.blue.pid = Some(pid);

    // Rollback from blue deploys green.
    dm.rollback(&app).await.unwrap();
    let green_pid = dm.recorded_pid(name, "green").expect("green recorded");
    assert_eq!(get_status(green).await, 200);
    app.green.pid = Some(green_pid);

    // Traffic on green: blue is stopped.
    dm.switch_traffic(&app, "green").await.unwrap();
    assert!(eventually(Duration::from_secs(5), || async { !port_open(blue) }).await);
    assert_eq!(dm.recorded_pid(name, "blue"), None);
    assert!(port_open(green));

    // A slot that exits before its health check is stopped and reported.
    let broken = bare_app(&site, name, "false", blue, green);
    let err = dm.deploy(&broken, "blue").await.unwrap_err().to_string();
    assert!(err.contains("exited with status 1"), "{err}");

    dm.stop_all_recorded(Duration::from_secs(2)).await;
    assert!(eventually(Duration::from_secs(5), || async { !port_open(green) }).await);
    assert_eq!(dm.recorded_pid(name, "green"), None);
}

/// A slot's log is served whole while small, and as its last 256 KiB —
/// from the first full line — once it grows past that.
#[tokio::test]
async fn a_long_slot_log_is_served_from_its_tail() {
    let install = Install::new();
    let name = "logs.lifecycle.test";
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let dm = DeploymentManager::new(false, None, None, tx);
    std::fs::create_dir_all(format!("run/logs/{name}")).unwrap();
    std::fs::write(format!("run/logs/{name}/green.log"), "short\n").unwrap();
    assert_eq!(
        dm.get_deployment_log(name, "green").await.unwrap(),
        "short\n"
    );

    let mut long = String::new();
    let mut n = 0;
    while long.len() < 300 * 1024 {
        long.push_str(&format!(
            "line {n:06} ............................................\n"
        ));
        n += 1;
    }
    std::fs::write(format!("run/logs/{name}/blue.log"), &long).unwrap();
    let tail = dm.get_deployment_log(name, "blue").await.unwrap();
    assert!(tail.len() <= 256 * 1024);
    assert!(tail.len() > 250 * 1024);
    assert!(tail.starts_with("line "), "starts on a full line");
    assert!(long.ends_with(&tail));
    assert!(tail.ends_with(&format!(
        "line {:06} ............................................\n",
        n - 1
    )));
    drop(install);
}

/// In dev mode the watcher follows the whole tree, and a change to a
/// running app's code restarts it onto its other slot.
#[tokio::test]
async fn in_dev_mode_a_code_change_restarts_the_running_app() {
    if !have_python() {
        eprintln!("python3 not available; skipping");
        return;
    }
    let install = Install::new();
    let name = "dev.lifecycle.test";
    let site = install.site(name, PYTHON_APP, "idle_timeout = 0\n");
    let manager = install.dev_manager();
    manager.discover_apps_readonly().await.unwrap();
    manager.deploy(name, "blue").await.unwrap();
    manager.start_watcher().await.unwrap();

    std::fs::create_dir_all(site.join("app")).unwrap();
    std::fs::write(site.join("app/main.py"), "print('v2')\n").unwrap();
    assert!(
        eventually(Duration::from_secs(15), || async {
            let a = app(&manager, name).await;
            a.current_slot == "green"
                && a.green.status == InstanceStatus::Running
                && !manager.deployment_manager.is_deploying(name)
        })
        .await,
        "not restarted: {:?}",
        app(&manager, name).await
    );
    assert_eq!(app(&manager, name).await.blue.pid, None);
    manager.stop_all().await;
}

/// A multi-tenant app runs in a container: its private network is created
/// with inter-container traffic off, the container is started hardened and
/// published on loopback, adoption recognises it by its labels — and not
/// once its launch or port changed — a restart replaces it by name, and a
/// tenant whose site is removed has its containers and network removed.
#[tokio::test]
async fn a_tenant_container_is_deployed_adopted_replaced_and_retired() {
    use soli_proxy::app::SlotOwnership;
    if !have_python() {
        eprintln!("python3 not available; skipping");
        return;
    }
    // Never reach a real docker daemon.
    let found = std::process::Command::new("sh")
        .args(["-c", "command -v docker"])
        .output()
        .unwrap();
    assert_eq!(
        Path::new(String::from_utf8_lossy(&found.stdout).trim()),
        fake_docker_dir().join("docker"),
        "the fake docker is not first on PATH"
    );

    let install = Install::new();
    std::fs::write(
        install.dir.path().join("config.toml"),
        format!(
            "[apps]\nmulti_tenant = true\nport_range_start = {}\nport_range_end = {}\n",
            install.band.0, install.band.1
        ),
    )
    .unwrap();
    let name = "box.docker.test";
    let site = install.sites().join(name);
    std::fs::create_dir_all(&site).unwrap();
    std::fs::write(
        site.join("app.infos"),
        "domain = \"box.docker.test\"\ndocker_image = \"soli-test/fake:1\"\n\
         start_script = \"serve $PORT\"\n\
         health_check = \"/\"\ngraceful_timeout = 1\ndrain_delay = 0\n",
    )
    .unwrap();
    let manager = install.manager();
    assert!(manager.multi_tenant());
    manager.discover_apps_readonly().await.unwrap();

    manager.deploy(name, "blue").await.unwrap();
    let deployed = app(&manager, name).await;
    let blue = deployed.blue.port;
    let blue_pid = deployed.blue.pid.expect("the container's pid");
    assert_eq!(get_status(blue).await, 200);
    assert_eq!(routed_port(&manager, name).await, Some(blue));
    let calls = docker_calls();
    let network = format!("soli-app-{name}");
    assert!(
        calls.contains(
            "network create --driver bridge --opt com.docker.network.bridge.enable_icc=false"
        ) && calls.contains(&format!("--label soli-proxy.app={name} {network}")),
        "{calls}"
    );
    let run = calls
        .lines()
        .find(|l| l.starts_with(&format!("run -d --name {name}-blue")))
        .unwrap_or_else(|| panic!("no docker run: {calls}"));
    assert!(run.contains(&format!("--network {network}")), "{run}");
    assert!(run.contains("--cap-drop ALL"), "{run}");
    assert!(
        run.contains(&format!("-p 127.0.0.1:{blue}:{blue}")),
        "{run}"
    );
    assert!(run.contains("-- soli-test/fake:1 serve"), "{run}");

    // Adoption: the running container is ours, as long as nothing changed.
    let dm = &manager.deployment_manager;
    assert_eq!(
        dm.verify_slot(&deployed, "blue").await,
        SlotOwnership::Ours { pid: blue_pid }
    );
    assert_eq!(
        dm.verify_slot(&deployed, "green").await,
        SlotOwnership::Absent
    );
    let mut new_image = deployed.clone();
    new_image.config.docker_image = Some("soli-test/fake:2".to_string());
    assert!(matches!(
        dm.verify_slot(&new_image, "blue").await,
        SlotOwnership::Stale { reason, .. } if reason.contains("changed since")
    ));
    let mut moved = deployed.clone();
    moved.blue.port = deployed.green.port;
    assert!(matches!(
        dm.verify_slot(&moved, "blue").await,
        SlotOwnership::Stale { reason, .. } if reason.contains("another port")
    ));

    // Restart: green comes up, blue's container is stopped and removed.
    manager.restart(name).await.unwrap();
    let restarted = app(&manager, name).await;
    assert_eq!(restarted.current_slot, "green");
    let green = restarted.green.port;
    assert_eq!(get_status(green).await, 200);
    assert!(eventually(Duration::from_secs(5), || async { !port_open(blue) }).await);
    let calls = docker_calls();
    assert!(calls.contains(&format!("stop -t 1 {name}-blue")), "{calls}");
    assert!(calls.contains(&format!("rm -f {name}-blue")), "{calls}");
    assert!(
        !fake_docker_dir()
            .join(format!("state/c-{name}-blue"))
            .exists(),
        "the old container is gone, not just stopped"
    );

    // The tenant is deprovisioned: its container and network go with it.
    std::fs::remove_dir_all(&site).unwrap();
    manager.discover_apps_readonly().await.unwrap();
    assert!(manager.get_app(name).await.is_none());
    assert!(
        eventually(Duration::from_secs(10), || async {
            docker_calls().contains(&format!("network rm {network}"))
        })
        .await,
        "{}",
        docker_calls()
    );
    assert!(eventually(Duration::from_secs(5), || async { !port_open(green) }).await);
    // The fake docker logs `network rm` before it removes its state file:
    // seen at once, the file was sometimes still there (flaky on CI).
    let state = fake_docker_dir().join(format!("state/net-{network}"));
    assert!(
        eventually(Duration::from_secs(5), || {
            let state = state.clone();
            async move { !state.exists() }
        })
        .await,
        "{} still exists",
        state.display()
    );
}
