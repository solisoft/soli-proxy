//! End-to-end tests of the admin HTTP API: each test starts a real admin
//! listener (and, where needed, an app manager over a temporary `sites/`, a
//! proxy, a TLS manager or an ACME challenge store) and drives it over HTTP,
//! checking status codes, JSON bodies and the state left behind.
//!
//! Several stores the admin API writes to are relative to the working
//! directory (`./run/aliases.json`, `run/logs/...`, the spawn registry), so
//! the whole test binary runs from a private temporary directory: nothing is
//! written next to the sources.

mod common;

use serde_json::{json, Value};
use soli_proxy::admin::{run_admin_server, AdminState};
use soli_proxy::app::{AppManager, PortManager};
use soli_proxy::circuit_breaker::{CircuitBreaker, CircuitBreakerConfig};
use soli_proxy::{
    build_rate_limiter, new_challenge_store, new_metrics, ChallengeStore, ConfigManager,
    ProxyServer, ShutdownCoordinator, TlsManager,
};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

/// Run the whole binary from a private temporary directory (see the module
/// doc). Called by every harness entry point before anything reads `./run`.
fn hermetic_cwd() -> &'static Path {
    static CWD: OnceLock<PathBuf> = OnceLock::new();
    CWD.get_or_init(|| {
        let dir = tempfile::Builder::new()
            .prefix("soli-admin-api-tests")
            .tempdir()
            .unwrap();
        let path = dir.path().to_path_buf();
        // Kept for the life of the process: it is the working directory.
        std::mem::forget(dir);
        std::env::set_current_dir(&path).unwrap();
        path
    })
}

#[derive(Default)]
struct Opts<'a> {
    /// `proxy.conf`.
    conf: &'a str,
    /// Lines added to `[admin]`.
    admin_extra: &'a str,
    /// Sections appended to `config.toml`.
    toml: &'a str,
    /// A sites directory: an app manager is built over it (nothing started).
    sites: Option<&'a Path>,
    /// Ports already assigned, as `(app, slot, port)`, written to `ports.lock`.
    ports: Vec<(&'a str, &'a str, u16)>,
    /// Build a `TlsManager` from the `[tls]` section.
    tls: bool,
    challenges: Option<ChallengeStore>,
    /// Also start a proxy sharing the app manager and challenge store.
    proxy: bool,
}

struct Admin {
    port: u16,
    proxy_port: u16,
    state: Arc<AdminState>,
    dir: TempDir,
    toml: String,
    shutdown: ShutdownCoordinator,
}

impl Drop for Admin {
    fn drop(&mut self) {
        self.shutdown.initiate();
    }
}

async fn wait_for(port: u16) {
    for _ in 0..100 {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("nothing listening on {port}");
}

async fn start(opts: Opts<'_>) -> Admin {
    hermetic_cwd();
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let port = crate::common::unique_port();
    let proxy_port = crate::common::unique_port();
    let conf_path = dir.path().join("proxy.conf");
    std::fs::write(&conf_path, opts.conf).unwrap();
    let toml = format!(
        "[server]\nbind = \"127.0.0.1:{proxy_port}\"\nhttps_port = 443\n\n\
         [admin]\nenabled = true\nbind = \"127.0.0.1:{port}\"\n{}\n\n{}\n",
        opts.admin_extra, opts.toml
    );
    std::fs::write(dir.path().join("config.toml"), &toml).unwrap();
    let manager = Arc::new(ConfigManager::new(conf_path.to_str().unwrap()).unwrap());

    let app_manager = match opts.sites {
        Some(sites) => {
            let run = dir.path().join("run");
            std::fs::create_dir_all(&run).unwrap();
            if !opts.ports.is_empty() {
                let lock: serde_json::Map<String, Value> = opts
                    .ports
                    .iter()
                    .map(|(app, slot, p)| {
                        (
                            p.to_string(),
                            json!({ "app_name": app, "slot": slot, "port": p,
                                    "timestamp": "2026-01-01T00:00:00Z" }),
                        )
                    })
                    .collect();
                std::fs::write(run.join("ports.lock"), Value::Object(lock).to_string()).unwrap();
            }
            let ports = Arc::new(PortManager::new(run.to_str().unwrap()).unwrap());
            ports.load().await.unwrap();
            let apps =
                AppManager::new(sites.to_str().unwrap(), ports, manager.clone(), false).unwrap();
            apps.discover_apps_readonly().await.unwrap();
            Some(Arc::new(apps))
        }
        None => None,
    };

    let tls_manager = opts.tls.then(|| {
        let mut tls = TlsManager::new(&manager.get_config().tls).unwrap();
        tls.build().unwrap();
        tls
    });
    let breaker = Arc::new(CircuitBreaker::new(CircuitBreakerConfig::default()));
    let rate_limiter = build_rate_limiter(&manager);
    let shutdown = ShutdownCoordinator::new();
    if opts.proxy {
        let server = ProxyServer::new(
            manager.clone(),
            shutdown.clone(),
            new_metrics(),
            opts.challenges.clone().unwrap_or_else(new_challenge_store),
            crate::common::NO_LUA,
            breaker.clone(),
            app_manager.clone(),
            rate_limiter.clone(),
        )
        .unwrap();
        tokio::spawn(async move {
            let _ = server.run().await;
        });
    }
    let state = Arc::new(AdminState {
        config_manager: manager,
        metrics: new_metrics(),
        start_time: Instant::now(),
        circuit_breaker: breaker,
        app_manager,
        rate_limiter,
        tls_manager,
        challenge_store: opts.challenges,
    });
    let server_state = state.clone();
    tokio::spawn(async move {
        let _ = run_admin_server(server_state).await;
    });
    wait_for(port).await;
    if opts.proxy {
        wait_for(proxy_port).await;
    }
    Admin {
        port,
        proxy_port,
        state,
        dir,
        toml,
        shutdown,
    }
}

impl Admin {
    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{}", self.port, path)
    }

    /// Send a request as the TUI does (`X-Requested-With` set) and return the
    /// status and the body, parsed as JSON when it is JSON.
    async fn call(&self, method: &str, path: &str, body: Option<&str>) -> (u16, Value) {
        let method = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
        let mut req = reqwest::Client::new()
            .request(method, self.url(path))
            .header("X-Requested-With", "test");
        if let Some(body) = body {
            req = req
                .header("Content-Type", "application/json")
                .body(body.to_string());
        }
        let resp = req.send().await.unwrap();
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap();
        let value = serde_json::from_str(&text).unwrap_or(Value::String(text));
        (status, value)
    }

    async fn get(&self, path: &str) -> (u16, Value) {
        self.call("GET", path, None).await
    }

    /// `data` of a successful GET.
    async fn data(&self, path: &str) -> Value {
        let (status, body) = self.get(path).await;
        assert_eq!(status, 200, "GET {path}: {body}");
        assert_eq!(body["ok"], true, "GET {path}: {body}");
        body["data"].clone()
    }

    fn apps(&self) -> &Arc<AppManager> {
        self.state.app_manager.as_ref().unwrap()
    }
}

/// The `error` of a JSON error body.
fn err(body: &Value) -> String {
    assert_eq!(body["ok"], false, "{body}");
    body["error"].as_str().unwrap_or_default().to_string()
}

/// A site directory with this `app.infos`.
fn site(sites: &Path, dir: &str, infos: &str) {
    let path = sites.join(dir);
    std::fs::create_dir_all(&path).unwrap();
    std::fs::write(path.join("app.infos"), infos).unwrap();
}

fn app_infos(name: &str, domain: &str) -> String {
    format!("name = \"{name}\"\ndomain = \"{domain}\"\n")
}

/// A backend answering every request with `body`.
async fn text_backend(body: &'static str) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                read_head(&mut sock).await;
                let out = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(out.as_bytes()).await;
            });
        }
    });
    port
}

/// Read up to the end of a request (or response) head; returns the head and
/// whatever followed it in the same reads.
async fn read_head<S: AsyncReadExt + Unpin>(sock: &mut S) -> (String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos + 4]).to_string();
            return (head, buf[pos + 4..].to_vec());
        }
        match sock.read(&mut tmp).await {
            Ok(0) | Err(_) => return (String::from_utf8_lossy(&buf).to_string(), Vec::new()),
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
    }
}

fn content_length(head: &str) -> usize {
    head.lines()
        .find_map(|l| {
            let (name, value) = l.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().ok())?
        })
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Without an app manager, TLS or challenge store
// ---------------------------------------------------------------------------

/// Every endpoint that needs an app manager (or a TLS manager, or a challenge
/// store) answers 501 with a JSON error when the proxy has none, instead of
/// pretending to succeed; the rest of the API keeps working.
#[tokio::test]
async fn endpoints_needing_an_app_manager_answer_501_without_one() {
    let admin = start(Opts {
        conf: "default -> http://localhost:3000\n",
        ..Default::default()
    })
    .await;
    let cases: &[(&str, &str, Option<&str>)] = &[
        ("GET", "/api/v1/apps", None),
        ("GET", "/api/v1/apps/by-domain", None),
        ("GET", "/api/v1/aliases", None),
        ("GET", "/api/v1/routing-table", None),
        (
            "PUT",
            "/api/v1/routing-table",
            Some(r#"{"index":1,"routes":{}}"#),
        ),
        ("GET", "/api/v1/apps/shop.test", None),
        ("GET", "/api/v1/apps/shop.test/metrics", None),
        ("GET", "/api/v1/apps/shop.test/logs", None),
        ("GET", "/api/v1/app-metrics/system", None),
        ("GET", "/api/v1/events/apps", None),
        ("POST", "/api/v1/apps/shop.test/deploy", None),
        ("POST", "/api/v1/apps/shop.test/restart", None),
        ("POST", "/api/v1/apps/shop.test/rollback", None),
        ("POST", "/api/v1/apps/shop.test/sleep", None),
        ("POST", "/api/v1/apps/shop.test/stop", None),
        ("POST", "/api/v1/apps/stop-all", None),
        (
            "POST",
            "/api/v1/apps/shop.test/aliases",
            Some(r#"{"domain":"a.example.com"}"#),
        ),
        (
            "DELETE",
            "/api/v1/apps/shop.test/aliases/a.example.com",
            None,
        ),
        (
            "PUT",
            "/api/v1/apps/shop.test/maintenance",
            Some(r#"{"enabled":true}"#),
        ),
        ("POST", "/api/v1/certs/reload", None),
        ("GET", "/api/v1/acme-challenges", None),
        ("PUT", "/api/v1/acme-challenges", Some(r#"{"tokens":{}}"#)),
    ];
    for (method, path, body) in cases {
        let (status, json) = admin.call(method, path, *body).await;
        assert_eq!(status, 501, "{method} {path}: {json}");
        assert!(!err(&json).is_empty(), "{method} {path}: {json}");
    }

    // Traffic metrics need no app manager: an empty map, not an error.
    assert_eq!(admin.data("/api/v1/app-metrics").await, json!({}));
    // Maintenance still reports, with no flagged apps.
    let maintenance = admin.data("/api/v1/maintenance").await;
    assert_eq!(maintenance["flagged"], json!([]));
    assert_eq!(maintenance["default_retry_after"], 300);
    // Without an `_admin` app to hand it to, an unknown path is a plain 404.
    let (status, json) = admin.get("/ui/index.html").await;
    assert_eq!(status, 404);
    assert_eq!(err(&json), "Not found");
    // An unknown action under an app is a 404 too.
    let (status, _) = admin
        .call("POST", "/api/v1/apps/shop.test/explode", None)
        .await;
    assert_eq!(status, 404);
    // CORS preflights are refused rather than handed to the UI.
    let (status, _) = admin.call("OPTIONS", "/api/v1/status", None).await;
    assert_eq!(status, 405);
}

// ---------------------------------------------------------------------------
// Apps
// ---------------------------------------------------------------------------

/// `GET /apps` lists apps sorted by domain with their maintenance state
/// (the flag file's, or a window opened through the API); `GET
/// /apps/by-domain` groups them by parent domain; `GET /apps/{name}` returns
/// one app or a 404; `GET /status` counts them.
#[tokio::test]
async fn apps_are_listed_sorted_grouped_and_fetched_one_by_one() {
    let sites = tempfile::tempdir().unwrap();
    site(
        sites.path(),
        "zeta.test",
        &app_infos("zeta.test", "a.example.org"),
    );
    site(
        sites.path(),
        "alpha.test",
        &app_infos("alpha.test", "b.example.com"),
    );
    site(
        sites.path(),
        "flagged.test",
        &app_infos("flagged.test", "c.example.com"),
    );
    std::fs::write(sites.path().join("flagged.test/maintenance.flag"), "").unwrap();
    site(
        sites.path(),
        "intranet.test",
        &app_infos("intranet.test", "intranet"),
    );
    let admin = start(Opts {
        sites: Some(sites.path()),
        ..Default::default()
    })
    .await;

    assert_eq!(admin.data("/api/v1/status").await["app_count"], 4);

    let names = |apps: &Value| -> Vec<(String, bool)> {
        apps.as_array()
            .unwrap()
            .iter()
            .map(|a| {
                (
                    a["config"]["name"].as_str().unwrap().to_string(),
                    a["maintenance"].as_bool().unwrap(),
                )
            })
            .collect()
    };
    let apps = admin.data("/api/v1/apps").await;
    assert_eq!(
        names(&apps),
        vec![
            ("zeta.test".to_string(), false),
            ("alpha.test".to_string(), false),
            ("flagged.test".to_string(), true),
            ("intranet.test".to_string(), false),
        ],
        "sorted by domain, the flag file reported"
    );

    // A window opened through the API shows in the listing too...
    let (status, _) = admin
        .call(
            "PUT",
            "/api/v1/apps/alpha.test/maintenance",
            Some(r#"{"enabled":true}"#),
        )
        .await;
    assert_eq!(status, 200);
    let apps = admin.data("/api/v1/apps").await;
    assert!(names(&apps).contains(&("alpha.test".to_string(), true)));
    assert!(names(&apps).contains(&("zeta.test".to_string(), false)));
    // ...and a proxy-wide one puts every app in maintenance.
    let (status, _) = admin
        .call("PUT", "/api/v1/maintenance", Some(r#"{"enabled":true}"#))
        .await;
    assert_eq!(status, 200);
    let apps = admin.data("/api/v1/apps").await;
    assert!(names(&apps).iter().all(|(_, m)| *m), "{apps}");

    let grouped = admin.data("/api/v1/apps/by-domain").await;
    let group = |key: &str| -> Vec<String> {
        let mut names: Vec<String> = grouped[key]
            .as_array()
            .unwrap_or_else(|| panic!("no group {key}: {grouped}"))
            .iter()
            .map(|a| a["config"]["name"].as_str().unwrap().to_string())
            .collect();
        names.sort();
        names
    };
    assert_eq!(group("example.org"), vec!["zeta.test"]);
    assert_eq!(group("example.com"), vec!["alpha.test", "flagged.test"]);
    assert_eq!(group("intranet"), vec!["intranet.test"], "a dotless domain");
    assert_eq!(grouped.as_object().unwrap().len(), 3);

    let app = admin.data("/api/v1/apps/alpha.test").await;
    assert_eq!(app["config"]["domain"], "b.example.com");
    assert_eq!(app["current_slot"], "blue");
    let (status, body) = admin.get("/api/v1/apps/ghost.test").await;
    assert_eq!(status, 404);
    assert_eq!(err(&body), "App not found: ghost.test");
    // A nested path under an app that names no action is not an app.
    let (status, _) = admin.get("/api/v1/apps/alpha.test/nothing").await;
    assert_eq!(status, 404);
}

/// Lifecycle endpoints: an unknown app is an error naming it and a missing
/// name a 400, for every action; stopping an app that is not running
/// succeeds, marks it stopped and is announced on the SSE stream; sleeping
/// shows in both metrics endpoints; `stop-all` reports how many apps it
/// covered; deployment logs are read per slot.
#[tokio::test]
async fn app_lifecycle_endpoints_report_state_and_errors() {
    let sites = tempfile::tempdir().unwrap();
    site(
        sites.path(),
        "shop.test",
        &app_infos("shop.test", "shop.test"),
    );
    let admin = start(Opts {
        sites: Some(sites.path()),
        ..Default::default()
    })
    .await;

    // No `_admin` app: the UI passthrough says so.
    let (status, body) = admin.get("/").await;
    assert_eq!(status, 502);
    assert_eq!(err(&body), "_admin app not found");

    for action in ["deploy", "restart", "rollback", "stop"] {
        let (status, body) = admin
            .call("POST", &format!("/api/v1/apps/ghost.test/{action}"), None)
            .await;
        // A deploy re-reads the sites first, so it knows the app is not
        // there rather than failing to start it.
        let expected = if action == "deploy" { 404 } else { 500 };
        assert_eq!(status, expected, "{action}: {body}");
        assert!(
            err(&body).contains("App not found: ghost.test"),
            "{action}: {body}"
        );
    }
    let (status, body) = admin
        .call("POST", "/api/v1/apps/ghost.test/sleep", None)
        .await;
    assert_eq!(status, 409);
    assert!(err(&body).contains("App not found"), "{body}");
    for action in ["deploy", "restart", "rollback", "sleep", "stop"] {
        let (status, body) = admin
            .call("POST", &format!("/api/v1/apps//{action}"), None)
            .await;
        assert_eq!(status, 400, "{action}: {body}");
        assert_eq!(err(&body), "Invalid app name");
    }
    for action in ["metrics", "logs"] {
        let (status, body) = admin.get(&format!("/api/v1/apps//{action}")).await;
        assert_eq!(status, 400, "{action}: {body}");
    }
    let (status, _) = admin.get("/api/v1/apps/ghost.test/metrics").await;
    assert_eq!(status, 404);

    // Subscribe, then stop: the event arrives on the stream.
    let mut events = reqwest::Client::new()
        .get(admin.url("/api/v1/events/apps"))
        .send()
        .await
        .unwrap();
    assert_eq!(events.status(), 200);
    assert_eq!(
        events.headers()["content-type"].to_str().unwrap(),
        "text/event-stream"
    );
    let (status, body) = admin
        .call("POST", "/api/v1/apps/shop.test/stop", None)
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"]["app"], "shop.test");
    let seen = tokio::time::timeout(Duration::from_secs(3), async {
        let mut seen = String::new();
        while !seen.contains("\"Stopped\"") {
            let chunk = events.chunk().await.unwrap().expect("stream ended");
            seen.push_str(&String::from_utf8_lossy(&chunk));
        }
        seen
    })
    .await
    .expect("no Stopped event within 3s");
    assert!(seen.starts_with("data: "), "{seen}");
    assert!(seen.contains("\"app_name\":\"shop.test\""), "{seen}");
    let app = admin.data("/api/v1/apps/shop.test").await;
    assert_eq!(app["blue"]["status"], "Stopped");
    assert_eq!(app["blue"]["pid"], Value::Null);

    // Never requested: zeros and no timestamp, not the epoch.
    let metrics = admin.data("/api/v1/apps/shop.test/metrics").await;
    assert_eq!(metrics["requests"], 0);
    assert_eq!(metrics["last_request_ms"], Value::Null);
    assert_eq!(metrics["asleep"], false);

    let (status, body) = admin
        .call("POST", "/api/v1/apps/shop.test/sleep", None)
        .await;
    assert_eq!(status, 200, "{body}");
    assert!(admin.apps().is_asleep("shop.test"));
    assert_eq!(
        admin.data("/api/v1/apps/shop.test/metrics").await["asleep"],
        true
    );
    let all = admin.data("/api/v1/app-metrics").await;
    assert_eq!(all["shop.test"]["asleep"], true, "{all}");
    // System metrics list every app, with nothing measured for a stopped one.
    let system = admin.data("/api/v1/app-metrics/system").await;
    assert_eq!(system["shop.test"], json!({}), "{system}");

    let (status, body) = admin.call("POST", "/api/v1/apps/stop-all", None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"]["apps"], 1);

    // Logs are read from `run/logs/<app>/<slot>.log`; a missing one is empty.
    let logs = hermetic_cwd().join("run/logs/logs-app.test");
    std::fs::create_dir_all(&logs).unwrap();
    std::fs::write(logs.join("blue.log"), "booted on blue\n").unwrap();
    let data = admin.data("/api/v1/apps/logs-app.test/logs").await;
    assert_eq!(data["app"], "logs-app.test");
    assert_eq!(data["blue"], "booted on blue\n");
    assert_eq!(data["green"], "");
}

/// `_admin` cannot be put to sleep through the API: the admin listener
/// reaches it directly and a request would never wake it.
#[tokio::test]
async fn the_admin_app_refuses_to_sleep() {
    let sites = tempfile::tempdir().unwrap();
    site(sites.path(), "_admin", "name = \"_admin\"\n");
    let admin = start(Opts {
        sites: Some(sites.path()),
        ..Default::default()
    })
    .await;
    let (status, body) = admin.call("POST", "/api/v1/apps/_admin/sleep", None).await;
    assert_eq!(status, 409);
    assert!(err(&body).contains("_admin does not sleep"), "{body}");
    assert!(!admin.apps().is_asleep("_admin"));
}

/// Aliases: set (normalised), listed, persisted, repointed to another app,
/// removable only through the app that owns them; every malformed request is
/// a 400 that changes nothing.
#[tokio::test]
async fn aliases_are_set_repointed_and_removed_by_their_owner() {
    let sites = tempfile::tempdir().unwrap();
    site(
        sites.path(),
        "shop.test",
        &app_infos("shop.test", "shop.test"),
    );
    site(
        sites.path(),
        "blog.test",
        &app_infos("blog.test", "blog.test"),
    );
    let admin = start(Opts {
        sites: Some(sites.path()),
        ..Default::default()
    })
    .await;
    let alias = "promo-admin-api-test.example.org";

    let (status, body) = admin
        .call(
            "POST",
            "/api/v1/apps/shop.test/aliases",
            Some(&json!({ "domain": "  Promo-Admin-Api-Test.Example.ORG " }).to_string()),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"]["domain"], alias);
    assert_eq!(body["data"]["app"], "shop.test");
    assert_eq!(admin.data("/api/v1/aliases").await[alias], "shop.test");
    assert_eq!(
        admin.apps().app_name_for_host(alias).await.as_deref(),
        Some("shop.test"),
        "the alias routes to the app"
    );
    let persisted = std::fs::read_to_string(hermetic_cwd().join("run/aliases.json")).unwrap();
    assert!(persisted.contains(alias), "{persisted}");

    // Repointing is the same call naming another app.
    let (status, _) = admin
        .call(
            "POST",
            "/api/v1/apps/blog.test/aliases",
            Some(&json!({ "domain": alias }).to_string()),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(admin.data("/api/v1/aliases").await[alias], "blog.test");

    // Only the owner removes it.
    let (status, body) = admin
        .call(
            "DELETE",
            &format!("/api/v1/apps/shop.test/aliases/{alias}"),
            None,
        )
        .await;
    assert_eq!(status, 409);
    assert!(err(&body).contains("belongs to app blog.test"), "{body}");
    assert_eq!(admin.data("/api/v1/aliases").await[alias], "blog.test");
    let (status, body) = admin
        .call(
            "DELETE",
            "/api/v1/apps/blog.test/aliases/PROMO-admin-api-test.example.org",
            None,
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"]["domain"], alias);
    assert_eq!(admin.data("/api/v1/aliases").await.get(alias), None);
    let (status, body) = admin
        .call(
            "DELETE",
            &format!("/api/v1/apps/blog.test/aliases/{alias}"),
            None,
        )
        .await;
    assert_eq!(status, 404);
    assert!(err(&body).contains("No such alias"), "{body}");

    // Refused, and nothing set.
    let bad: &[(&str, &str, &str)] = &[
        ("shop.test", "not json", "Invalid JSON"),
        ("shop.test", r#"{"name":"x"}"#, "Missing \"domain\""),
        ("shop.test", r#"{"domain":"nodot"}"#, "Invalid alias domain"),
        (
            "ghost.test",
            r#"{"domain":"x.example.org"}"#,
            "App not found",
        ),
        (
            "shop.test",
            r#"{"domain":"blog.test"}"#,
            "already the site domain",
        ),
        (
            "_admin",
            r#"{"domain":"x.example.org"}"#,
            "bundled admin app",
        ),
    ];
    for (app, body, expected) in bad {
        let (status, json) = admin
            .call("POST", &format!("/api/v1/apps/{app}/aliases"), Some(*body))
            .await;
        assert_eq!(status, 400, "{app} {body}: {json}");
        assert!(err(&json).contains(expected), "{app} {body}: {json}");
    }
    let (status, _) = admin
        .call(
            "POST",
            "/api/v1/apps//aliases",
            Some(r#"{"domain":"x.example.org"}"#),
        )
        .await;
    assert_eq!(status, 400);
    let (status, _) = admin
        .call("DELETE", "/api/v1/apps/shop.test/aliases/", None)
        .await;
    assert_eq!(status, 400);
    let aliases = admin.data("/api/v1/aliases").await;
    assert!(aliases.get("x.example.org").is_none(), "{aliases}");
    assert!(aliases.get("blog.test").is_none(), "{aliases}");
}

// ---------------------------------------------------------------------------
// Cluster pushes: routing table and ACME challenges
// ---------------------------------------------------------------------------

/// A pushed routing table is read back as pushed (hosts lowercased, URLs and
/// weights kept), routes real traffic through the proxy, refuses a stale
/// index with 409, and is replaced whole by the next push. Malformed pushes
/// are 400s that leave the table alone.
#[tokio::test]
async fn a_pushed_routing_table_is_read_back_and_routes_traffic() {
    let sites = tempfile::tempdir().unwrap();
    let backend = text_backend("pushed-backend").await;
    let admin = start(Opts {
        sites: Some(sites.path()),
        proxy: true,
        ..Default::default()
    })
    .await;
    let through_proxy = || async {
        reqwest::Client::new()
            .get(format!("http://127.0.0.1:{}/", admin.proxy_port))
            .header("Host", "pushed.test")
            .send()
            .await
            .unwrap()
    };

    let table = json!({
        "index": 5,
        "routes": { "Pushed.Test": [ { "url": format!("http://127.0.0.1:{backend}"), "weight": 7 } ] },
        "auth": null
    });
    let (status, body) = admin
        .call("PUT", "/api/v1/routing-table", Some(&table.to_string()))
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["data"],
        json!({ "applied": true, "index": 5, "domains": 1 })
    );

    let read = admin.data("/api/v1/routing-table").await;
    assert_eq!(read["index"], 5);
    assert_eq!(
        read["routes"]["pushed.test"],
        json!([ { "url": format!("http://127.0.0.1:{backend}/"), "weight": 7 } ])
    );
    let resp = through_proxy().await;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text().await.unwrap(), "pushed-backend");

    // The same index again is stale.
    let (status, body) = admin
        .call("PUT", "/api/v1/routing-table", Some(&table.to_string()))
        .await;
    assert_eq!(status, 409);
    assert!(err(&body).contains("newer routing table"), "{body}");

    let bad: &[(&str, &str)] = &[
        ("not json", "Invalid JSON"),
        (r#"{"routes":{}}"#, "Missing index"),
        (r#"{"index":9}"#, "Missing routes"),
        (
            r#"{"index":9,"routes":{"a.test":"http://x"}}"#,
            "is not an array",
        ),
        (
            r#"{"index":9,"routes":{"a.test":[{"weight":1}]}}"#,
            "no url",
        ),
        (
            r#"{"index":9,"routes":{"a.test":[{"url":"http://[::1"}]}}"#,
            "invalid url",
        ),
        (
            r#"{"index":9,"routes":{"a.test":[{"url":"http://10.0.0.1"}]},"auth":[]}"#,
            "auth must be an object",
        ),
    ];
    for (body, expected) in bad {
        let (status, json) = admin
            .call("PUT", "/api/v1/routing-table", Some(*body))
            .await;
        assert_eq!(status, 400, "{body}: {json}");
        assert!(err(&json).contains(expected), "{body}: {json}");
    }
    assert_eq!(admin.data("/api/v1/routing-table").await["index"], 5);

    // A complete set, not a delta: an empty table removes the route.
    let (status, body) = admin
        .call(
            "PUT",
            "/api/v1/routing-table",
            Some(r#"{"index":6,"routes":{}}"#),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let read = admin.data("/api/v1/routing-table").await;
    assert_eq!(read["index"], 6);
    assert_eq!(read["routes"], json!({}));
    let resp = through_proxy().await;
    assert_ne!(resp.text().await.unwrap(), "pushed-backend");
}

/// `POST /apps/{name}/deploy` deploys the site as it is on disk now: a site
/// that appeared after the last scan is found, and a rewritten `app.infos` is
/// the one started, without waiting for the watcher. Skipped without python3.
#[tokio::test]
async fn a_deploy_reads_the_site_as_it_is_now() {
    if std::process::Command::new("python3")
        .arg("--version")
        .output()
        .is_err()
    {
        eprintln!("skipped: no python3");
        return;
    }
    let sites = tempfile::tempdir().unwrap();
    let band = crate::common::unique_band(31);
    let toml = format!(
        "[apps]\nport_range_start = {band}\nport_range_end = {}\n",
        band + 30
    );
    let admin = start(Opts {
        sites: Some(sites.path()),
        proxy: true,
        toml: &toml,
        ..Default::default()
    })
    .await;
    let site = sites.path().join("fresh.test");
    std::fs::create_dir_all(&site).unwrap();
    let infos = |script: &str| {
        format!("name = \"fresh.test\"\ndomain = \"fresh.test\"\nstart_script = \"{script}\"\nhealth_check = \"/\"\n")
    };
    std::fs::write(
        site.join("app.infos"),
        infos("python3 -m http.server $PORT --bind 127.0.0.1"),
    )
    .unwrap();

    // The watcher sees the new site too, and may start it first: the deploy
    // is then refused with a 409, to retry once that start is done.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let (status, body) = admin
            .call("POST", "/api/v1/apps/fresh.test/deploy", None)
            .await;
        if status == 409 && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            continue;
        }
        assert_eq!(status, 200, "{body}");
        break;
    }
    let served = reqwest::Client::new()
        .get(format!("http://127.0.0.1:{}/", admin.proxy_port))
        .header("Host", "fresh.test")
        .send()
        .await
        .unwrap();
    assert_eq!(served.status(), 200);

    // Rewritten, then deployed at once: the new start script is the one run.
    std::fs::write(site.join("app.infos"), infos("/nonexistent/soli-app $PORT")).unwrap();
    let (status, body) = admin
        .call("POST", "/api/v1/apps/fresh.test/deploy", None)
        .await;
    assert_eq!(status, 500, "{body}");

    let (status, body) = admin
        .call("POST", "/api/v1/apps/unknown.test/deploy", None)
        .await;
    assert_eq!(status, 404, "{body}");

    let (status, body) = admin
        .call("POST", "/api/v1/apps/fresh.test/stop", None)
        .await;
    assert_eq!(status, 200, "{body}");
}

/// A backend that answers with the head of the request it received.
async fn echo_head_backend() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (head, _) = read_head(&mut sock).await;
                let out = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{head}",
                    head.len()
                );
                let _ = sock.write_all(out.as_bytes()).await;
            });
        }
    });
    port
}

/// A port that behaves like a machine switched off: its SYNs go unanswered
/// (no RST). A listener that never accepts, with its accept queue full — the
/// kernel then drops further SYNs. The returned sockets keep it so.
async fn blackholed_port() -> (u16, Vec<TcpStream>, tokio::net::TcpListener) {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(1).unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut held = Vec::new();
    for _ in 0..16 {
        match tokio::time::timeout(
            Duration::from_millis(200),
            TcpStream::connect(("127.0.0.1", port)),
        )
        .await
        {
            Ok(Ok(stream)) => held.push(stream),
            Ok(Err(e)) => panic!("the blackhole refused a connection: {e}"),
            // A connect that hangs: the queue is full.
            Err(_) => return (port, held, listener),
        }
    }
    panic!("could not fill the accept queue of 127.0.0.1:{port}");
}

/// `[upstream] connect_timeout` applies to pushed routes: a relay to a target
/// that does not answer SYNs gives up after it (not the 5 s default) and the
/// `connect` retry takes the request to the other target.
#[tokio::test]
async fn a_pushed_route_to_a_dead_host_gives_up_within_the_connect_timeout() {
    let sites = tempfile::tempdir().unwrap();
    let (dead, _held, _listener) = blackholed_port().await;
    let live = text_backend("live").await;
    let admin = start(Opts {
        sites: Some(sites.path()),
        proxy: true,
        toml: "[upstream]\nconnect_timeout = \"300ms\"\n",
        ..Default::default()
    })
    .await;
    let table = json!({
        "index": 1,
        "routes": { "relay.test": [
            { "url": format!("http://127.0.0.1:{dead}"), "weight": 1 },
            { "url": format!("http://127.0.0.1:{live}"), "weight": 1 },
        ] }
    });
    let (status, body) = admin
        .call("PUT", "/api/v1/routing-table", Some(&table.to_string()))
        .await;
    assert_eq!(status, 200, "{body}");

    // The table takes turns, so two requests in a row try the dead target
    // first once (two failures stay under the circuit breaker's threshold).
    let mut slowest = Duration::ZERO;
    for _ in 0..2 {
        let started = Instant::now();
        let resp = reqwest::Client::new()
            .get(format!("http://127.0.0.1:{}/", admin.proxy_port))
            .header("Host", "relay.test")
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .unwrap();
        let took = started.elapsed();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "live");
        assert!(took < Duration::from_secs(2), "took {took:?}");
        slowest = slowest.max(took);
    }
    // One of them did wait on the dead target, for the configured 300 ms.
    assert!(slowest >= Duration::from_millis(280), "slowest {slowest:?}");
}

/// A pushed target may be another proxy, so a request forwarded to one is
/// marked, and a marked request is never forwarded through the pushed table
/// again: a table naming this proxy itself answers 421 at once instead of
/// looping until the connection limit.
#[tokio::test]
async fn a_request_crosses_at_most_one_proxy_through_pushed_routes() {
    let sites = tempfile::tempdir().unwrap();
    let echo = echo_head_backend().await;
    let admin = start(Opts {
        sites: Some(sites.path()),
        proxy: true,
        ..Default::default()
    })
    .await;
    let table = json!({
        "index": 1,
        "routes": {
            "echo.test": [ { "url": format!("http://127.0.0.1:{echo}") } ],
            "loop.test": [ { "url": format!("http://127.0.0.1:{}", admin.proxy_port) } ]
        }
    });
    let (status, body) = admin
        .call("PUT", "/api/v1/routing-table", Some(&table.to_string()))
        .await;
    assert_eq!(status, 200, "{body}");
    let get = |host: &'static str, forged: bool| {
        let port = admin.proxy_port;
        async move {
            let mut request = reqwest::Client::new()
                .get(format!("http://127.0.0.1:{port}/"))
                .header("Host", host)
                .timeout(Duration::from_secs(10));
            if forged {
                request = request.header("X-Soli-Proxy-Hop", "1");
            }
            let resp = request.send().await.unwrap();
            (resp.status().as_u16(), resp.text().await.unwrap())
        }
    };

    // The pushed target is told the request crossed a proxy.
    let (status, head) = get("echo.test", false).await;
    assert_eq!(status, 200);
    assert!(
        head.to_ascii_lowercase().contains("x-soli-proxy-hop: 1"),
        "{head}"
    );

    // A table that points back at this proxy: forwarded once, then refused.
    let started = Instant::now();
    let (status, _) = get("loop.test", false).await;
    assert_eq!(status, 421);
    assert!(started.elapsed() < Duration::from_secs(5), "it looped");

    // A client's own marker only keeps its request from being forwarded.
    let (status, _) = get("echo.test", true).await;
    assert_eq!(status, 421);
}

/// ACME tokens pushed through the admin API are read back in the shape `PUT`
/// takes and answered by the proxy on `/.well-known/acme-challenge/`; a push
/// replaces the whole set; a malformed push is refused and keeps the set.
#[tokio::test]
async fn pushed_acme_tokens_are_served_and_replaced_whole() {
    let store = new_challenge_store();
    let admin = start(Opts {
        challenges: Some(store.clone()),
        proxy: true,
        ..Default::default()
    })
    .await;
    let t1 = "token-one-aaaaaaaaaaaaaaaaaaaa";
    let t2 = "token_two_bbbbbbbbbbbbbbbbbbbb";
    let challenge = |token: &'static str| {
        let url = format!(
            "http://127.0.0.1:{}/.well-known/acme-challenge/{token}",
            admin.proxy_port
        );
        async move {
            let resp = reqwest::Client::new()
                .get(url)
                .header("Host", "acme.test")
                .send()
                .await
                .unwrap();
            (resp.status().as_u16(), resp.text().await.unwrap())
        }
    };

    assert_eq!(
        admin.data("/api/v1/acme-challenges").await,
        json!({ "tokens": {} })
    );
    let push = json!({ "tokens": { t1: format!("{t1}.key") } });
    let (status, body) = admin
        .call("PUT", "/api/v1/acme-challenges", Some(&push.to_string()))
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"], json!({ "applied": true, "tokens": 1 }));
    assert_eq!(admin.data("/api/v1/acme-challenges").await, push);
    assert_eq!(challenge(t1).await, (200, format!("{t1}.key")));

    // Replace, not merge.
    let push = json!({ "tokens": { t2: format!("{t2}.key") } });
    let (status, _) = admin
        .call("PUT", "/api/v1/acme-challenges", Some(&push.to_string()))
        .await;
    assert_eq!(status, 200);
    assert_eq!(admin.data("/api/v1/acme-challenges").await, push);
    assert_eq!(challenge(t1).await.0, 404);
    assert_eq!(challenge(t2).await, (200, format!("{t2}.key")));

    let bad = [
        ("not json".to_string(), "Invalid JSON"),
        (r#"{"token":{}}"#.to_string(), "Missing tokens"),
        (
            json!({ "tokens": { "../../etc/passwd-aaaaaaaaaa": "x" } }).to_string(),
            "implausible ACME token",
        ),
        (
            json!({ "tokens": { t1: "" } }).to_string(),
            "has no key authorization",
        ),
        (
            json!({ "tokens": { t1: 42 } }).to_string(),
            "has no key authorization",
        ),
    ];
    for (body, expected) in &bad {
        let (status, json) = admin
            .call("PUT", "/api/v1/acme-challenges", Some(body.as_str()))
            .await;
        assert_eq!(status, 400, "{body}: {json}");
        assert!(err(&json).contains(expected), "{body}: {json}");
    }
    assert_eq!(admin.data("/api/v1/acme-challenges").await, push);
}

/// A challenge store whose lock was poisoned by a panic is reported as a 500
/// on both read and write — never as an empty set, which a distributor would
/// push to every node, dropping every token in the cluster.
#[tokio::test]
async fn a_poisoned_challenge_store_fails_loudly() {
    let store = new_challenge_store();
    let poisoner = store.clone();
    let panicked = std::thread::spawn(move || {
        let _guard = poisoner.write().unwrap();
        panic!("poisoning the challenge store on purpose");
    })
    .join();
    assert!(panicked.is_err());
    let admin = start(Opts {
        challenges: Some(store),
        ..Default::default()
    })
    .await;
    let (status, body) = admin.get("/api/v1/acme-challenges").await;
    assert_eq!(status, 500);
    assert!(err(&body).contains("unreadable"), "{body}");
    let (status, body) = admin
        .call(
            "PUT",
            "/api/v1/acme-challenges",
            Some(r#"{"tokens":{"token-one-aaaaaaaaaaaaaaaaaaaa":"k"}}"#),
        )
        .await;
    assert_eq!(status, 500);
    assert!(err(&body).contains("poisoned"), "{body}");
}

// ---------------------------------------------------------------------------
// Maintenance and bots
// ---------------------------------------------------------------------------

/// Maintenance windows, proxy-wide and per app: opened with a message, a
/// duration and a `Retry-After`, read back, closed, persisted to the state
/// file; malformed toggles are 400s; enabling an unknown app is a 404 but
/// clearing one is allowed; a state file that cannot be written is a 500 that
/// leaves the live state as it was.
#[tokio::test]
async fn maintenance_windows_are_opened_read_closed_and_persisted() {
    let sites = tempfile::tempdir().unwrap();
    site(
        sites.path(),
        "shop.test",
        &app_infos("shop.test", "shop.test"),
    );
    site(
        sites.path(),
        "flag.test",
        &app_infos("flag.test", "flag.test"),
    );
    std::fs::write(sites.path().join("flag.test/maintenance.flag"), "").unwrap();
    let admin = start(Opts {
        sites: Some(sites.path()),
        toml: "[maintenance]\nretry_after = 120\n",
        ..Default::default()
    })
    .await;
    let state_file = admin.dir.path().join("state/maintenance.json");
    admin
        .state
        .config_manager
        .maintenance
        .persist_to(&state_file)
        .unwrap();

    let initial = admin.data("/api/v1/maintenance").await;
    assert_eq!(initial["global"], Value::Null);
    assert_eq!(initial["apps"], json!({}));
    assert_eq!(initial["flagged"], json!(["flag.test"]));
    assert_eq!(initial["default_retry_after"], 120);

    let (status, body) = admin
        .call(
            "PUT",
            "/api/v1/maintenance",
            Some(r#"{"enabled":true,"message":"Upgrading","for_secs":600,"retry_after":30}"#),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let global = &body["data"]["global"];
    assert_eq!(global["message"], "Upgrading");
    assert_eq!(global["retry_after"], 30);
    assert!(global["until"].is_string(), "{body}");
    assert_eq!(admin.data("/api/v1/maintenance").await["global"], *global);
    let saved: Value =
        serde_json::from_str(&std::fs::read_to_string(&state_file).unwrap()).unwrap();
    assert_eq!(saved["global"]["message"], "Upgrading");

    let (status, body) = admin
        .call(
            "PUT",
            "/api/v1/apps/shop.test/maintenance",
            Some(r#"{"enabled":true,"message":"Inventory"}"#),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"]["apps"]["shop.test"]["message"], "Inventory");

    for bad in [
        "not json",
        r#"{"enabled":true,"bogus":1}"#,
        r#"{"enabled":true,"for_secs":10,"until":"2999-01-01T00:00:00Z"}"#,
        r#"{"enabled":true,"for_secs":0}"#,
    ] {
        let (status, json) = admin.call("PUT", "/api/v1/maintenance", Some(bad)).await;
        assert_eq!(status, 400, "{bad}: {json}");
        let (status, json) = admin
            .call("PUT", "/api/v1/apps/shop.test/maintenance", Some(bad))
            .await;
        assert_eq!(status, 400, "{bad}: {json}");
    }

    let (status, body) = admin
        .call(
            "PUT",
            "/api/v1/apps/ghost.test/maintenance",
            Some(r#"{"enabled":true}"#),
        )
        .await;
    assert_eq!(status, 404);
    assert!(err(&body).contains("ghost.test"), "{body}");
    let (status, _) = admin
        .call(
            "PUT",
            "/api/v1/apps/ghost.test/maintenance",
            Some(r#"{"enabled":false}"#),
        )
        .await;
    assert_eq!(status, 200, "a stale entry can always be cleared");
    for path in ["/api/v1/apps//maintenance", "/api/v1/apps/a/b/maintenance"] {
        let (status, _) = admin.call("PUT", path, Some(r#"{"enabled":true}"#)).await;
        assert_eq!(status, 400, "{path}");
    }

    let (status, body) = admin
        .call("PUT", "/api/v1/maintenance", Some(r#"{"enabled":false}"#))
        .await;
    assert_eq!(status, 200);
    assert_eq!(body["data"]["global"], Value::Null);
    let now = admin.data("/api/v1/maintenance").await;
    assert_eq!(now["global"], Value::Null);
    assert_eq!(now["apps"]["shop.test"]["message"], "Inventory");

    // The disk refuses: 500, and the live state is what the file says.
    std::fs::remove_dir_all(admin.dir.path().join("state")).unwrap();
    std::fs::write(admin.dir.path().join("state"), "not a directory").unwrap();
    let (status, body) = admin
        .call("PUT", "/api/v1/maintenance", Some(r#"{"enabled":true}"#))
        .await;
    assert_eq!(status, 500);
    assert!(err(&body).contains("Could not save"), "{body}");
    let (status, _) = admin
        .call(
            "PUT",
            "/api/v1/apps/shop.test/maintenance",
            Some(r#"{"enabled":false}"#),
        )
        .await;
    assert_eq!(status, 500);
    let now = admin.data("/api/v1/maintenance").await;
    assert_eq!(now["global"], Value::Null);
    assert_eq!(now["apps"]["shop.test"]["message"], "Inventory");
}

/// `GET /bots` reports the policy (the built-in trap list when none is
/// configured), the bans in force and the runtime traps; a ban is lifted by
/// address (bare or as listed with a prefix) and only once; trap paths are
/// added and removed at run time, persisted, and validated.
#[tokio::test]
async fn bots_bans_and_runtime_traps_are_managed() {
    let admin = start(Opts::default()).await;
    let bots = &admin.state.config_manager.bots;
    let traps_file = admin.dir.path().join("run/bots_traps.json");
    bots.persist_traps_to(&traps_file).unwrap();

    let data = admin.data("/api/v1/bots").await;
    let defaults: Vec<&str> = soli_proxy::response::bots::DEFAULT_TRAP_PATHS.to_vec();
    assert_eq!(data["policy"]["trap_paths"], json!(defaults));
    assert_eq!(data["policy"]["traps"], false);
    assert_eq!(data["bans"], json!([]));
    assert_eq!(data["banned_total"], 0);
    assert_eq!(data["custom_traps"], json!([]));

    bots.ban(
        "203.0.113.7".parse().unwrap(),
        600,
        "asked for /wp-login.php",
        Instant::now(),
    );
    bots.ban(
        "2001:db8::1".parse().unwrap(),
        600,
        "too many 404s",
        Instant::now(),
    );
    let data = admin.data("/api/v1/bots").await;
    assert_eq!(data["banned_total"], 2);
    let bans = data["bans"].as_array().unwrap();
    assert_eq!(bans.len(), 2);
    let v4 = bans.iter().find(|b| b["ip"] == "203.0.113.7").unwrap();
    assert_eq!(v4["reason"], "asked for /wp-login.php");
    assert!(v4["until"].is_string());

    let (status, body) = admin
        .call("DELETE", "/api/v1/bots/bans/203.0.113.7", None)
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"]["unbanned"], "203.0.113.7");
    let (status, body) = admin
        .call("DELETE", "/api/v1/bots/bans/203.0.113.7", None)
        .await;
    assert_eq!(status, 404);
    assert!(err(&body).contains("is not banned"), "{body}");
    let (status, _) = admin
        .call("DELETE", "/api/v1/bots/bans/2001:db8::1/64", None)
        .await;
    assert_eq!(status, 200, "the prefix form GET lists is accepted");
    assert_eq!(admin.data("/api/v1/bots").await["bans"], json!([]));
    let (status, body) = admin
        .call("DELETE", "/api/v1/bots/bans/not-an-ip", None)
        .await;
    assert_eq!(status, 400);
    assert!(err(&body).contains("is not an IP address"), "{body}");

    let trap = r#"{"pattern":" /old-admin/* "}"#;
    let (status, body) = admin.call("POST", "/api/v1/bots/traps", Some(trap)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["data"],
        json!({ "pattern": "/old-admin/*", "added": true, "traps_on": false })
    );
    let (status, body) = admin.call("POST", "/api/v1/bots/traps", Some(trap)).await;
    assert_eq!(status, 200);
    assert_eq!(body["data"]["added"], false, "already there");
    assert_eq!(
        admin.data("/api/v1/bots").await["custom_traps"],
        json!(["/old-admin/*"])
    );
    let saved: Vec<String> =
        serde_json::from_str(&std::fs::read_to_string(&traps_file).unwrap()).unwrap();
    assert_eq!(saved, vec!["/old-admin/*"]);

    for bad in [r#"{"pattern":"/a/../b"}"#, r#"{"pattern":"/a b"}"#, "nope"] {
        let (status, json) = admin.call("POST", "/api/v1/bots/traps", Some(bad)).await;
        assert_eq!(status, 400, "{bad}: {json}");
    }
    let (status, _) = admin
        .call("DELETE", "/api/v1/bots/traps", Some("nope"))
        .await;
    assert_eq!(status, 400);

    let (status, body) = admin.call("DELETE", "/api/v1/bots/traps", Some(trap)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"]["removed"], "/old-admin/*");
    let (status, body) = admin.call("DELETE", "/api/v1/bots/traps", Some(trap)).await;
    assert_eq!(status, 404);
    assert!(
        err(&body).contains("not a trap added at run time"),
        "{body}"
    );
    assert_eq!(admin.data("/api/v1/bots").await["custom_traps"], json!([]));
    let saved: Vec<String> =
        serde_json::from_str(&std::fs::read_to_string(&traps_file).unwrap()).unwrap();
    assert!(saved.is_empty());

    // A traps file that can no longer be written: removing or adding is a
    // 500, and changes nothing.
    let (status, _) = admin
        .call("POST", "/api/v1/bots/traps", Some(r#"{"pattern":"/x"}"#))
        .await;
    assert_eq!(status, 200);
    std::fs::remove_dir_all(admin.dir.path().join("run")).unwrap();
    std::fs::write(admin.dir.path().join("run"), "not a directory").unwrap();
    let (status, body) = admin
        .call("DELETE", "/api/v1/bots/traps", Some(r#"{"pattern":"/x"}"#))
        .await;
    assert_eq!(status, 500);
    assert!(!err(&body).is_empty(), "{body}");
    assert_eq!(
        admin.data("/api/v1/bots").await["custom_traps"],
        json!(["/x"])
    );
    let (status, _) = admin
        .call("POST", "/api/v1/bots/traps", Some(r#"{"pattern":"/y"}"#))
        .await;
    assert_eq!(status, 500);
    assert_eq!(
        admin.data("/api/v1/bots").await["custom_traps"],
        json!(["/x"])
    );
}

/// The policy part of `GET /bots` is the configured `[bots]` section.
#[tokio::test]
async fn bots_policy_reflects_the_configuration() {
    let admin = start(Opts {
        toml: "[bots]\ntraps = true\ntrap_paths = [\"/old/*\", \"*.php\"]\n\
               max_404_per_minute = 50\nban_secs = 90\n",
        ..Default::default()
    })
    .await;
    let policy = &admin.data("/api/v1/bots").await["policy"];
    assert_eq!(policy["trap_paths"], json!(["/old/*", "*.php"]));
    assert_eq!(policy["traps"], true);
    assert_eq!(policy["max_404_per_minute"], 50);
    assert_eq!(policy["ban_secs"], 90);
    let (_, body) = admin
        .call(
            "POST",
            "/api/v1/bots/traps",
            Some(r#"{"pattern":"/hnap1"}"#),
        )
        .await;
    assert_eq!(body["data"]["traps_on"], true);
}

// ---------------------------------------------------------------------------
// Routes, config, settings, utilities
// ---------------------------------------------------------------------------

fn rule(prefix: &str, target: &str) -> Value {
    json!({
        "matcher": { "type": "prefix", "value": prefix },
        "targets": [ { "url": target, "weight": 100 } ],
        "headers": [],
        "scripts": []
    })
}

/// Route CRUD by index: a non-numeric index is a 400 and an index past the
/// end a 404 for every verb; a rule whose bcrypt hash is unusable is refused
/// by POST, PUT and the whole-table PUT; a valid rule is added, read, changed
/// and deleted, and `proxy.conf` follows.
#[tokio::test]
async fn routes_are_managed_by_index_with_validation() {
    let admin = start(Opts {
        conf: "default -> http://localhost:3000\n",
        ..Default::default()
    })
    .await;
    let conf = admin.dir.path().join("proxy.conf");
    let valid = rule("/api/", "http://localhost:4001/").to_string();

    for (method, body) in [
        ("GET", None),
        ("PUT", Some(valid.as_str())),
        ("DELETE", None),
    ] {
        let (status, json) = admin.call(method, "/api/v1/routes/abc", body).await;
        assert_eq!(status, 400, "{method}: {json}");
        assert_eq!(err(&json), "Invalid route index");
        let (status, json) = admin.call(method, "/api/v1/routes/9", body).await;
        assert_eq!(status, 404, "{method}: {json}");
    }

    let mut slow = rule("/slow/", "http://localhost:4002/");
    slow["auth"] = json!([{ "username": "ops", "hash": format!("$2b$31${}", "a".repeat(53)) }]);
    let (status, json) = admin
        .call("POST", "/api/v1/routes", Some(&slow.to_string()))
        .await;
    assert_eq!(status, 400);
    assert!(err(&json).contains("auth entry for ops"), "{json}");
    let (status, json) = admin
        .call("PUT", "/api/v1/routes/0", Some(&slow.to_string()))
        .await;
    assert_eq!(status, 400);
    assert!(err(&json).contains("auth entry for ops"), "{json}");
    let (status, json) = admin
        .call("PUT", "/api/v1/routes/0", Some("not json"))
        .await;
    assert_eq!(status, 400);
    assert!(err(&json).contains("Invalid route JSON"), "{json}");
    let (status, json) = admin.call("PUT", "/api/v1/config", Some("not json")).await;
    assert_eq!(status, 400);
    assert!(err(&json).contains("Invalid config JSON"), "{json}");
    // A new user with no hash has nothing to keep.
    let mut keep = rule("/new/", "http://localhost:4003/");
    keep["auth"] = json!([{ "username": "ops", "hash": "" }]);
    let (status, json) = admin
        .call(
            "PUT",
            "/api/v1/config",
            Some(&json!({ "rules": [keep] }).to_string()),
        )
        .await;
    assert_eq!(status, 400);
    assert!(err(&json).starts_with("rule 0:"), "{json}");
    assert_eq!(
        admin.data("/api/v1/routes").await.as_array().unwrap().len(),
        1
    );

    let (status, json) = admin.call("POST", "/api/v1/routes", Some(&valid)).await;
    assert_eq!(status, 201, "{json}");
    assert_eq!(json["data"]["index"], 1);
    assert_eq!(
        admin.data("/api/v1/routes/1").await["targets"][0]["url"],
        "http://localhost:4001/"
    );
    let changed = rule("/api/", "http://localhost:4009/").to_string();
    let (status, json) = admin.call("PUT", "/api/v1/routes/1", Some(&changed)).await;
    assert_eq!(status, 200, "{json}");
    assert_eq!(
        admin.data("/api/v1/routes/1").await["targets"][0]["url"],
        "http://localhost:4009/"
    );
    assert!(std::fs::read_to_string(&conf)
        .unwrap()
        .contains("localhost:4009"));
    let (status, _) = admin.call("DELETE", "/api/v1/routes/1", None).await;
    assert_eq!(status, 204);
    assert_eq!(
        admin.data("/api/v1/routes").await.as_array().unwrap().len(),
        1
    );
    assert!(!std::fs::read_to_string(&conf)
        .unwrap()
        .contains("localhost:4009"));
    assert_eq!(
        admin.data("/api/v1/config").await["rules"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

/// `POST /reload` re-reads the files: a broken `config.toml` is a 500 that
/// keeps the running configuration; a fixed one is applied.
#[tokio::test]
async fn reload_reports_a_broken_config_and_keeps_the_running_one() {
    let admin = start(Opts {
        conf: "default -> http://localhost:3000\n",
        ..Default::default()
    })
    .await;
    let toml_path = admin.dir.path().join("config.toml");
    std::fs::write(&toml_path, "[[[ not toml").unwrap();
    let (status, json) = admin.call("POST", "/api/v1/reload", None).await;
    assert_eq!(status, 500);
    assert!(err(&json).starts_with("Reload failed"), "{json}");
    assert_eq!(
        admin.data("/api/v1/routes").await.as_array().unwrap().len(),
        1
    );

    std::fs::write(
        admin.dir.path().join("proxy.conf"),
        "default -> http://localhost:3000\n/b/* -> http://localhost:3001\n",
    )
    .unwrap();
    std::fs::write(&toml_path, &admin.toml).unwrap();
    let (status, json) = admin.call("POST", "/api/v1/reload", None).await;
    assert_eq!(status, 200, "{json}");
    assert_eq!(json["data"]["message"], "Configuration reloaded");
    assert_eq!(
        admin.data("/api/v1/routes").await.as_array().unwrap().len(),
        2
    );
}

/// A request body over the admin API's 1 MiB cap is refused with 413 and
/// never applied. It used to be read as an empty body (the size check looked
/// for an error message http-body-util does not produce) and answered 400.
#[tokio::test]
async fn an_oversized_body_is_refused_with_413() {
    let admin = start(Opts {
        conf: "default -> http://localhost:3000\n",
        ..Default::default()
    })
    .await;
    let mut big = rule("/big/", "http://localhost:4001/");
    big["scripts"] = json!(["x".repeat(2 * 1024 * 1024)]);
    let (status, _) = admin
        .call("POST", "/api/v1/routes", Some(&big.to_string()))
        .await;
    assert_eq!(status, 413);
    assert_eq!(
        admin.data("/api/v1/routes").await.as_array().unwrap().len(),
        1
    );
}

/// Circuit breakers are listed per target with their state and counters,
/// and a reset closes every one of them.
#[tokio::test]
async fn circuit_breakers_are_listed_and_reset() {
    let admin = start(Opts::default()).await;
    let target = "http://10.0.0.1:1/";
    for _ in 0..5 {
        admin.state.circuit_breaker.record_failure(target);
    }
    let states = admin.data("/api/v1/circuit-breaker").await;
    assert_eq!(states[target]["state"], "open", "{states}");
    assert_eq!(states[target]["consecutive_failures"], 5);
    assert!(!admin.state.circuit_breaker.is_available(target));

    let (status, json) = admin
        .call("POST", "/api/v1/circuit-breaker/reset", None)
        .await;
    assert_eq!(status, 200, "{json}");
    let states = admin.data("/api/v1/circuit-breaker").await;
    assert_eq!(states[target]["state"], "closed");
    assert_eq!(states[target]["consecutive_failures"], 0);
    assert!(admin.state.circuit_breaker.is_available(target));
}

/// `POST /hash-password` returns a bcrypt hash of the password at the
/// default cost, which verifies; empty, oversized and malformed requests are
/// 400s.
#[tokio::test]
async fn hash_password_returns_a_verifiable_bcrypt_hash() {
    let admin = start(Opts::default()).await;
    let (status, json) = admin
        .call(
            "POST",
            "/api/v1/hash-password",
            Some(r#"{"password":"s3cret"}"#),
        )
        .await;
    assert_eq!(status, 200, "{json}");
    assert_eq!(json["data"]["format"], "bcrypt");
    let hash = json["data"]["hash"].as_str().unwrap();
    assert_eq!(soli_proxy::auth::cost_of(hash), 12);
    assert!(soli_proxy::auth::verify_password("s3cret", hash));
    assert!(!soli_proxy::auth::verify_password("other", hash));

    let long = json!({ "password": "a".repeat(1025) }).to_string();
    for (body, expected) in [
        ("{}", "Invalid JSON"),
        (r#"{"password":""}"#, "cannot be empty"),
        (long.as_str(), "too long"),
    ] {
        let (status, json) = admin
            .call("POST", "/api/v1/hash-password", Some(body))
            .await;
        assert_eq!(status, 400, "{json}");
        assert!(err(&json).contains(expected), "{json}");
    }
}

/// UI settings: the default theme, a chosen one persisted beside the config,
/// unknown themes refused (on write) or ignored (in the file), and a file
/// that cannot be written reported as a 500.
#[tokio::test]
async fn settings_persist_a_known_theme() {
    let admin = start(Opts::default()).await;
    let file = admin.dir.path().join("admin-settings.json");
    assert_eq!(
        admin.data("/api/v1/settings").await,
        json!({ "theme": "emerald" })
    );
    let (status, json) = admin
        .call("PUT", "/api/v1/settings", Some(r#"{"theme":"ocean"}"#))
        .await;
    assert_eq!(status, 200, "{json}");
    assert_eq!(json["data"]["theme"], "ocean");
    assert_eq!(admin.data("/api/v1/settings").await["theme"], "ocean");
    let saved: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    assert_eq!(saved, json!({ "theme": "ocean" }));

    for (body, expected) in [
        (r#"{"theme":"neon"}"#, "Unknown theme: neon"),
        ("not json", "Invalid settings JSON"),
    ] {
        let (status, json) = admin.call("PUT", "/api/v1/settings", Some(body)).await;
        assert_eq!(status, 400, "{json}");
        assert!(err(&json).contains(expected), "{json}");
    }
    assert_eq!(admin.data("/api/v1/settings").await["theme"], "ocean");

    std::fs::write(&file, r#"{"theme":"neon"}"#).unwrap();
    assert_eq!(admin.data("/api/v1/settings").await["theme"], "emerald");

    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();
    let (status, json) = admin
        .call("PUT", "/api/v1/settings", Some(r#"{"theme":"rose"}"#))
        .await;
    assert_eq!(status, 500);
    assert!(err(&json).contains("Failed to write settings"), "{json}");
}

/// `POST /config/validate` checks a proposed `proxy.conf` without applying
/// it, and refuses a body with unknown fields.
#[tokio::test]
async fn config_validate_checks_a_proposal_without_applying_it() {
    let admin = start(Opts {
        conf: "default -> http://localhost:3000\n",
        ..Default::default()
    })
    .await;
    // A fixed `config.toml` too: the harness's random ports could fall in
    // the default app port range, which the check rightly reports.
    let config_toml = "[server]\nbind = \"127.0.0.1:8080\"\nhttps_port = 8443\n\n\
                       [admin]\nbind = \"127.0.0.1:9090\"\n";
    let proposal =
        |conf: &str| json!({ "proxy_conf": conf, "config_toml": config_toml }).to_string();
    let (status, json) = admin
        .call(
            "POST",
            "/api/v1/config/validate",
            Some(&proposal("default -> http://localhost:3000\n")),
        )
        .await;
    assert_eq!(status, 200, "{json}");
    assert_eq!(json["data"]["valid"], true, "{json}");
    let (status, json) = admin
        .call(
            "POST",
            "/api/v1/config/validate",
            Some(&proposal("/a/* -> unix:relative.sock\n")),
        )
        .await;
    assert_eq!(status, 200, "{json}");
    assert_eq!(json["data"]["valid"], false, "{json}");
    assert!(json["data"]["errors"].as_u64().unwrap() >= 1, "{json}");
    assert_eq!(
        json["data"]["problems"][0]["file"], "proxy.conf (proposed)",
        "{json}"
    );
    assert_eq!(
        admin.data("/api/v1/routes").await.as_array().unwrap().len(),
        1
    );
    let (status, _) = admin
        .call("POST", "/api/v1/config/validate", Some(r#"{"bogus":1}"#))
        .await;
    assert_eq!(status, 400);
}

// ---------------------------------------------------------------------------
// Budgets and refusals
// ---------------------------------------------------------------------------

/// With `[rate_limiting]` on, the admin API has a per-client budget: past it,
/// 429 with `Retry-After`, before authentication runs.
#[tokio::test]
async fn the_admin_api_is_rate_limited_per_client() {
    let admin = start(Opts {
        toml: "[rate_limiting]\nenabled = true\nrequests_per_second = 1\nburst_size = 1\n",
        ..Default::default()
    })
    .await;
    let (status, _) = admin.get("/api/v1/status").await;
    assert_eq!(status, 200);
    let resp = reqwest::get(admin.url("/api/v1/status")).await.unwrap();
    assert_eq!(resp.status(), 429);
    assert_eq!(resp.headers()["retry-after"], "1");
    assert_eq!(resp.text().await.unwrap(), "Rate limit exceeded");
}

/// After ten wrong API keys from one address, further attempts are answered
/// 429 without being checked — but the right key still gets in, so an
/// operator is not locked out by someone guessing from the same address.
#[tokio::test]
async fn failed_api_keys_are_throttled_without_locking_out_the_right_one() {
    let admin = start(Opts {
        admin_extra: "api_key = \"the-right-key\"\n",
        ..Default::default()
    })
    .await;
    let with_key = |key: &'static str| {
        let url = admin.url("/api/v1/status");
        async move {
            reqwest::Client::new()
                .get(url)
                .header("X-Api-Key", key)
                .send()
                .await
                .unwrap()
        }
    };
    let mut statuses = Vec::new();
    for _ in 0..10 {
        statuses.push(with_key("wrong").await.status().as_u16());
    }
    assert!(
        statuses.iter().all(|s| *s == 401 || *s == 429),
        "{statuses:?}"
    );
    let resp = with_key("wrong").await;
    assert_eq!(resp.status(), 429);
    let retry: u64 = resp.headers()["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=60).contains(&retry), "{retry}");
    assert_eq!(
        resp.text().await.unwrap(),
        "Too many failed authentication attempts"
    );
    assert_eq!(with_key("the-right-key").await.status(), 200);
}

/// The admin API refuses to start on a non-loopback address with no
/// credential configured, before binding anything.
#[tokio::test]
async fn an_unauthenticated_admin_api_refuses_a_public_bind() {
    hermetic_cwd();
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("proxy.conf");
    std::fs::write(&conf, "").unwrap();
    let port = crate::common::unique_port();
    std::fs::write(
        dir.path().join("config.toml"),
        format!("[admin]\nenabled = true\nbind = \"0.0.0.0:{port}\"\n"),
    )
    .unwrap();
    let state = Arc::new(AdminState {
        config_manager: Arc::new(ConfigManager::new(conf.to_str().unwrap()).unwrap()),
        metrics: new_metrics(),
        start_time: Instant::now(),
        circuit_breaker: Arc::new(CircuitBreaker::new(CircuitBreakerConfig::default())),
        app_manager: None,
        rate_limiter: None,
        tls_manager: None,
        challenge_store: None,
    });
    let result = tokio::time::timeout(Duration::from_secs(2), run_admin_server(state))
        .await
        .expect("run_admin_server must return, not serve");
    let message = format!("{:#}", result.unwrap_err());
    assert!(message.contains("refusing to start admin API"), "{message}");
}

// ---------------------------------------------------------------------------
// Certificates
// ---------------------------------------------------------------------------

/// `POST /certs/reload` picks up a certificate dropped into the cache
/// directory: a handshake for its name fails before and presents exactly
/// that certificate after. A cache directory that cannot be read is a 500.
#[tokio::test]
async fn certs_reload_serves_a_new_certificate_without_restart() {
    let certs = tempfile::tempdir().unwrap();
    let toml = format!(
        "[tls]\nmode = \"self-signed\"\ncache_dir = \"{}\"\n",
        certs.path().display()
    );
    let admin = start(Opts {
        toml: &toml,
        tls: true,
        ..Default::default()
    })
    .await;
    let tls = admin.state.tls_manager.as_ref().unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(tls.server_config().unwrap().clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    read_head(&mut tls).await;
                    let _ = tls
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .tls_info(true)
        .http1_only()
        .resolve("site.test", addr)
        .build()
        .unwrap();
    let url = format!("https://site.test:{}/", addr.port());

    assert!(
        client.get(&url).send().await.is_err(),
        "no certificate for site.test yet"
    );

    let cert = rcgen::generate_simple_self_signed(vec!["site.test".to_string()]).unwrap();
    let cert_pem = cert.serialize_pem().unwrap();
    std::fs::write(certs.path().join("site.test.cert.pem"), &cert_pem).unwrap();
    std::fs::write(
        certs.path().join("site.test.key.pem"),
        cert.serialize_private_key_pem(),
    )
    .unwrap();
    let (status, json) = admin.call("POST", "/api/v1/certs/reload", None).await;
    assert_eq!(status, 200, "{json}");
    assert_eq!(
        json["data"]["cache_dir"],
        certs.path().display().to_string()
    );

    let resp = client.get(&url).send().await.unwrap();
    let presented = resp
        .extensions()
        .get::<reqwest::tls::TlsInfo>()
        .and_then(|info| info.peer_certificate())
        .unwrap()
        .to_vec();
    assert_eq!(presented, pem::parse(&cert_pem).unwrap().contents());
    assert_eq!(resp.text().await.unwrap(), "ok");
}

/// A certificate cache path that is not a readable directory makes the
/// reload a 500 naming the failure.
#[tokio::test]
async fn certs_reload_reports_an_unreadable_cache_dir() {
    let dir = tempfile::tempdir().unwrap();
    let not_a_dir = dir.path().join("certs");
    std::fs::write(&not_a_dir, "a file").unwrap();
    let toml = format!(
        "[tls]\nmode = \"self-signed\"\ncache_dir = \"{}\"\n",
        not_a_dir.display()
    );
    let admin = start(Opts {
        toml: &toml,
        tls: true,
        ..Default::default()
    })
    .await;
    let (status, json) = admin.call("POST", "/api/v1/certs/reload", None).await;
    assert_eq!(status, 500);
    assert!(
        err(&json).starts_with("Certificate reload failed"),
        "{json}"
    );
}

// ---------------------------------------------------------------------------
// The bundled `_admin` UI app
// ---------------------------------------------------------------------------

/// What the fake `_admin` backend saw: each request head (and body).
type Seen = Arc<Mutex<Vec<String>>>;

/// A fake `_admin` app on `listener`:
/// - `/cable-reject`: refuses the WebSocket upgrade with a 403;
/// - `/cable-busy`: refuses it with a 429 whose head holds "101" (its
///   `Content-Length`) and a `Retry-After`;
/// - `/cable...`: accepts it (`Sec-WebSocket-Accept: test-accept`, the
///   client's protocol echoed), sends `HELLO` right behind the 101, then
///   echoes bytes;
/// - anything else: 200 with the request it received as the body.
fn spawn_ui_backend(listener: TcpListener, seen: Seen) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let (head, mut body) = read_head(&mut sock).await;
                let want = content_length(&head);
                let mut tmp = [0u8; 4096];
                while body.len() < want {
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => body.extend_from_slice(&tmp[..n]),
                    }
                }
                let request = format!("{head}{}", String::from_utf8_lossy(&body));
                seen.lock().unwrap().push(request.clone());
                let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                if path.starts_with("/cable-busy") {
                    let body = "x".repeat(101);
                    let out = format!(
                        "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 7\r\n\
                         Content-Length: 101\r\n\r\n{body}"
                    );
                    let _ = sock.write_all(out.as_bytes()).await;
                } else if path.starts_with("/cable-reject") {
                    let _ = sock
                        .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                        .await;
                } else if path.starts_with("/cable") {
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                              Connection: Upgrade\r\nSec-WebSocket-Accept: test-accept\r\n\
                              Sec-WebSocket-Protocol: chat\r\n\r\nHELLO",
                        )
                        .await;
                    loop {
                        match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if sock.write_all(&tmp[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                } else {
                    let out = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Backend: admin-ui\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n{request}",
                        request.len()
                    );
                    let _ = sock.write_all(out.as_bytes()).await;
                }
            });
        }
    })
}

/// An admin API with an `_admin` app whose blue slot is `listener`'s port.
async fn start_with_ui(sites: &TempDir, listener_port: u16, toml: &str) -> Admin {
    site(
        sites.path(),
        "_admin",
        &format!(
            "name = \"_admin\"\nport_range_start = {listener_port}\nport_range_end = {}\n",
            listener_port + 1
        ),
    );
    let admin = start(Opts {
        sites: Some(sites.path()),
        ports: vec![("_admin", "blue", listener_port)],
        toml,
        ..Default::default()
    })
    .await;
    let app = admin.apps().get_app("_admin").await.unwrap();
    assert_eq!(app.blue.port, listener_port);
    admin
}

/// Requests outside the API are relayed to the `_admin` app with the path
/// and query intact and the body, minus the admin credentials, with the
/// proxy's own forwarding headers instead of the client's; the app's answer
/// comes back as is. With `[limits] max_request_size` (here applied by a
/// reload), bodies over it are 413 whether announced or chunked. With the
/// app gone, a 502 says how to fix it.
#[tokio::test]
async fn ui_requests_are_relayed_to_the_admin_app() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_port = listener.local_addr().unwrap().port();
    let seen: Seen = Arc::default();
    let backend = spawn_ui_backend(listener, seen.clone());
    let sites = tempfile::tempdir().unwrap();
    let admin = start_with_ui(&sites, ui_port, "").await;

    let resp = reqwest::Client::new()
        .get(admin.url("/ui/page?tab=apps&x=1"))
        .header("Authorization", "Basic b3BzOnNlY3JldA==")
        .header("X-Api-Key", "secret-key")
        .header("X-Forwarded-For", "6.6.6.6")
        .header("X-Custom", "kept")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["x-backend"], "admin-ui");
    let relayed = resp.text().await.unwrap().to_ascii_lowercase();
    assert!(
        relayed.starts_with("get /ui/page?tab=apps&x=1 http/1.1\r\n"),
        "{relayed}"
    );
    assert!(relayed.contains("x-custom: kept"), "{relayed}");
    assert!(!relayed.contains("authorization"), "{relayed}");
    assert!(!relayed.contains("x-api-key"), "{relayed}");
    assert!(!relayed.contains("secret"), "{relayed}");
    assert!(!relayed.contains("6.6.6.6"), "{relayed}");
    assert!(relayed.contains("x-forwarded-for: 127.0.0.1"), "{relayed}");
    assert!(relayed.contains("x-forwarded-proto: http"), "{relayed}");

    let resp = reqwest::Client::new()
        .post(admin.url("/ui/form"))
        .header("X-Requested-With", "test")
        .body("name=shop&enabled=1")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let relayed = resp.text().await.unwrap();
    assert!(relayed.starts_with("POST /ui/form "), "{relayed}");
    assert!(
        relayed.ends_with("\r\n\r\nname=shop&enabled=1"),
        "{relayed}"
    );

    // A body cap, applied by a reload.
    std::fs::write(
        admin.dir.path().join("config.toml"),
        format!("{}\n[limits]\nmax_request_size = \"64\"\n", admin.toml),
    )
    .unwrap();
    let (status, json) = admin.call("POST", "/api/v1/reload", None).await;
    assert_eq!(status, 200, "{json}");
    let before = seen.lock().unwrap().len();
    let resp = reqwest::Client::new()
        .post(admin.url("/ui/form"))
        .header("X-Requested-With", "test")
        .body("x".repeat(200))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 413);
    let mut raw = TcpStream::connect(("127.0.0.1", admin.port)).await.unwrap();
    raw.write_all(
        format!(
            "POST /ui/form HTTP/1.1\r\nHost: localhost\r\nX-Requested-With: t\r\n\
             Transfer-Encoding: chunked\r\nConnection: close\r\n\r\nc8\r\n{}\r\n0\r\n\r\n",
            "x".repeat(200)
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let (head, _) = tokio::time::timeout(Duration::from_secs(3), read_head(&mut raw))
        .await
        .unwrap();
    assert!(head.starts_with("HTTP/1.1 413"), "{head}");
    assert_eq!(
        seen.lock().unwrap().len(),
        before,
        "nothing oversized relayed"
    );

    // The app is gone.
    backend.abort();
    let _ = backend.await;
    let (status, json) = admin.get("/ui/page").await;
    assert_eq!(status, 502);
    assert!(err(&json).contains("deploy it first"), "{json}");
}

/// Write a WebSocket upgrade for `path` to the admin listener and return the
/// stream with the response head and whatever followed it.
async fn ws_upgrade(admin: &Admin, path: &str) -> (TcpStream, String, Vec<u8>) {
    let mut sock = TcpStream::connect(("127.0.0.1", admin.port)).await.unwrap();
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: localhost:{}\r\nUpgrade: websocket\r\n\
         Connection: Upgrade, X-Drop-Me\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: chat\r\nX-Api-Key: secret-key\r\n\
         X-Drop-Me: 1\r\nX-Custom: kept\r\nX-Forwarded-For: 6.6.6.6\r\n\r\n",
        admin.port
    );
    sock.write_all(request.as_bytes()).await.unwrap();
    let (head, rest) = tokio::time::timeout(Duration::from_secs(3), read_head(&mut sock))
        .await
        .unwrap();
    (sock, head, rest)
}

/// A WebSocket upgrade outside the API is tunnelled to the `_admin` app: the
/// app's 101 (accept key, protocol) reaches the client, so do bytes it sent
/// right behind it, then traffic flows both ways. The handshake the app sees
/// carries the client's key and its own headers, minus the credential,
/// `Connection`-listed and client-supplied forwarding headers. A refused
/// upgrade keeps the app's status (and `Retry-After`) — only its status
/// line decides, so a refusal with "101" elsewhere in its head is no
/// upgrade — and an app that is gone is a 502.
#[tokio::test]
async fn ui_websockets_are_tunnelled_to_the_admin_app() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_port = listener.local_addr().unwrap().port();
    let seen: Seen = Arc::default();
    let backend = spawn_ui_backend(listener, seen.clone());
    let sites = tempfile::tempdir().unwrap();
    let admin = start_with_ui(&sites, ui_port, "").await;

    let (mut sock, head, mut rest) = ws_upgrade(&admin, "/cable?room=1").await;
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    let lower = head.to_ascii_lowercase();
    assert!(
        lower.contains("sec-websocket-accept: test-accept"),
        "{head}"
    );
    assert!(lower.contains("sec-websocket-protocol: chat"), "{head}");
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut tmp = [0u8; 64];
        while rest.len() < 5 {
            let n = sock.read(&mut tmp).await.unwrap();
            assert!(n > 0, "tunnel closed");
            rest.extend_from_slice(&tmp[..n]);
        }
    })
    .await
    .unwrap();
    assert_eq!(rest, b"HELLO");
    sock.write_all(b"ping").await.unwrap();
    let mut echo = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(3), sock.read_exact(&mut echo))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echo, b"ping");

    let handshake = seen.lock().unwrap()[0].to_ascii_lowercase();
    assert!(
        handshake.starts_with("get /cable?room=1 http/1.1\r\n"),
        "{handshake}"
    );
    assert!(
        handshake.contains(&format!("host: 127.0.0.1:{ui_port}")),
        "{handshake}"
    );
    assert!(
        handshake.contains("sec-websocket-key: dghlihnhbxbszsbub25jzq=="),
        "{handshake}"
    );
    assert!(
        handshake.contains("sec-websocket-protocol: chat"),
        "{handshake}"
    );
    assert!(handshake.contains("x-custom: kept"), "{handshake}");
    assert!(!handshake.contains("x-api-key"), "{handshake}");
    assert!(!handshake.contains("x-drop-me"), "{handshake}");
    assert!(!handshake.contains("6.6.6.6"), "{handshake}");
    assert!(
        handshake.contains("x-forwarded-for: 127.0.0.1"),
        "{handshake}"
    );

    let (_sock, head, _) = ws_upgrade(&admin, "/cable-reject").await;
    assert!(head.starts_with("HTTP/1.1 403"), "{head}");
    let (_sock, head, _) = ws_upgrade(&admin, "/cable-busy").await;
    assert!(head.starts_with("HTTP/1.1 429"), "{head}");
    assert!(
        head.to_ascii_lowercase().contains("retry-after: 7"),
        "{head}"
    );

    backend.abort();
    let _ = backend.await;
    let (_sock, head, _) = ws_upgrade(&admin, "/cable").await;
    assert!(head.starts_with("HTTP/1.1 502"), "{head}");
}
