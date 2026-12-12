//! End-to-end tests for Lua `on_response` hooks as the proxy applies them —
//! global and per-route, on static routes and on cluster-pushed domains — and
//! for retries across a pushed domain's instances.

mod common;

use soli_proxy::app::external::ExternalRoutes;
use soli_proxy::app::{AppManager, PortManager};
use soli_proxy::circuit_breaker::{CircuitBreaker, CircuitBreakerConfig};
use soli_proxy::config::Target;
use soli_proxy::{
    new_challenge_store, new_metrics, ConfigManager, ProxyServer, ShutdownCoordinator,
};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Backend answering every request `200 backend`, with an `X-Backend` header
/// naming `who`.
async fn spawn_backend(who: &'static str) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let n = match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nX-Backend: {who}\r\nX-Internal: secret\r\n\
                     Content-Length: 7\r\nConnection: close\r\n\r\nbackend"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

/// A port nothing listens on.
fn dead_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

struct Proxy {
    port: u16,
    apps: Arc<AppManager>,
    shutdown: ShutdownCoordinator,
    _dir: TempDir,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.shutdown.initiate();
    }
}

/// Start a proxy routing `conf`, with `global` scripts run on every request
/// and `route` scripts named by rules (`@script:name`), and `toml_extra`
/// appended to config.toml. An app manager (no apps) is attached, so
/// cluster-pushed domains can be routed.
async fn start_proxy(
    conf: &str,
    global: &[(&str, &str)],
    route: &[(&str, &str)],
    toml_extra: &str,
) -> Proxy {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let scripts_dir = dir.path().join("lua");
    std::fs::create_dir_all(&scripts_dir).unwrap();
    for (name, src) in global.iter().chain(route) {
        std::fs::write(scripts_dir.join(name), src).unwrap();
    }
    let sites = dir.path().join("sites");
    std::fs::create_dir_all(&sites).unwrap();
    let port = crate::common::unique_port();
    let conf_path = dir.path().join("proxy.conf");
    std::fs::write(&conf_path, conf).unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        format!(
            "[server]\nbind = \"127.0.0.1:{port}\"\nhttps_port = 443\n\n\
             [tls]\nmode = \"self-signed\"\ncache_dir = \"{}\"\nforce_https = false\n\n{toml_extra}\n",
            dir.path().join("certs").display()
        ),
    )
    .unwrap();
    let manager = Arc::new(ConfigManager::new(conf_path.to_str().unwrap()).unwrap());
    #[cfg(feature = "scripting")]
    let names = |s: &[(&str, &str)]| s.iter().map(|(n, _)| n.to_string()).collect::<Vec<_>>();
    #[cfg(feature = "scripting")]
    let engine = soli_proxy::LuaEngine::with_route_scripts(
        &scripts_dir,
        1,
        Duration::from_millis(200),
        &names(global),
        &names(route),
        &[],
    )
    .unwrap();
    let ports = Arc::new(PortManager::new(dir.path().join("run").to_str().unwrap()).unwrap());
    let apps =
        Arc::new(AppManager::new(sites.to_str().unwrap(), ports, manager.clone(), false).unwrap());
    let shutdown = ShutdownCoordinator::new();
    let server = ProxyServer::new(
        manager,
        shutdown.clone(),
        new_metrics(),
        new_challenge_store(),
        #[cfg(feature = "scripting")]
        Some(engine),
        #[cfg(not(feature = "scripting"))]
        (),
        Arc::new(CircuitBreaker::new(CircuitBreakerConfig::default())),
        Some(apps.clone()),
        None,
    )
    .unwrap();
    tokio::spawn(async move {
        let _ = server.run().await;
    });
    for _ in 0..100 {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return Proxy {
                port,
                apps,
                shutdown,
                _dir: dir,
            };
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("proxy did not start on port {port}");
}

/// Route `host` to `ports` as a cluster push would.
fn push(proxy: &Proxy, index: u64, host: &str, ports: &[u16]) {
    let targets = ports
        .iter()
        .map(|p| Target {
            url: url::Url::parse(&format!("http://127.0.0.1:{p}/")).unwrap(),
            weight: 1,
        })
        .collect();
    let applied = proxy.apps.external_routes.push(ExternalRoutes {
        index,
        table: HashMap::from([(host.to_string(), targets)]),
        auth: HashMap::new(),
    });
    assert!(applied);
}

async fn get(proxy: &Proxy, host: &str, path: &str) -> reqwest::Response {
    reqwest::Client::builder()
        .resolve(host, ([127, 0, 0, 1], proxy.port).into())
        .build()
        .unwrap()
        .get(format!("http://{host}:{}{path}", proxy.port))
        .send()
        .await
        .unwrap()
}

#[cfg(feature = "scripting")]
const TAG_AND_SCRUB: &str = r#"
function on_response(req, resp)
    resp:set_header("X-Seen-Path", req.path)
    resp:set_header("X-Seen-Status", tostring(resp.status))
    resp:remove_header("X-Internal")
end
"#;

/// A global `on_response` sees the request and the backend's status, sets
/// headers and removes one; the backend's body streams through unchanged.
#[cfg(feature = "scripting")]
#[tokio::test]
async fn a_global_on_response_sets_and_removes_headers() {
    let backend = spawn_backend("one").await;
    let proxy = start_proxy(
        &format!("site.test -> http://127.0.0.1:{backend}/\n"),
        &[("tag.lua", TAG_AND_SCRUB)],
        &[],
        "",
    )
    .await;
    let resp = get(&proxy, "site.test", "/page").await;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["x-seen-path"], "/page");
    assert_eq!(resp.headers()["x-seen-status"], "200");
    assert_eq!(resp.headers()["x-backend"], "one");
    assert!(resp.headers().get("x-internal").is_none());
    assert_eq!(resp.text().await.unwrap(), "backend");
}

/// A route's `on_response` replaces the body (with a matching
/// Content-Length) and the status; an out-of-range status is ignored.
#[cfg(feature = "scripting")]
#[tokio::test]
async fn a_route_on_response_replaces_body_and_status() {
    let backend = spawn_backend("one").await;
    let proxy = start_proxy(
        &format!(
            "site.test/teapot/* -> http://127.0.0.1:{backend}/ @script:teapot.lua\n\
             site.test/odd/* -> http://127.0.0.1:{backend}/ @script:odd.lua\n\
             site.test -> http://127.0.0.1:{backend}/\n"
        ),
        &[],
        &[
            (
                "teapot.lua",
                r#"
                function on_response(req, resp)
                    resp:set_status(418)
                    resp:replace_body("short and stout")
                end
                "#,
            ),
            (
                "odd.lua",
                r#"
                function on_response(req, resp)
                    resp:set_status(700)
                    resp:set_header("X-Odd", "1")
                end
                "#,
            ),
        ],
        "",
    )
    .await;

    let resp = get(&proxy, "site.test", "/teapot/x").await;
    assert_eq!(resp.status(), 418);
    assert_eq!(resp.headers()["content-length"], "15");
    assert_eq!(resp.text().await.unwrap(), "short and stout");

    let resp = get(&proxy, "site.test", "/odd/x").await;
    assert_eq!(resp.status(), 200, "700 is not a status");
    assert_eq!(resp.headers()["x-odd"], "1");
    assert_eq!(resp.text().await.unwrap(), "backend");

    // The rule without the script is untouched.
    let resp = get(&proxy, "site.test", "/plain").await;
    assert_eq!(resp.status(), 200);
    assert!(resp.headers().get("x-odd").is_none());
}

/// With a global and a route hook, both run and their changes merge: the
/// route's runs last, so its body wins; headers from both are kept.
#[cfg(feature = "scripting")]
#[tokio::test]
async fn global_and_route_hooks_merge_with_the_route_last() {
    let backend = spawn_backend("one").await;
    let proxy = start_proxy(
        &format!("site.test -> http://127.0.0.1:{backend}/ @script:route.lua\n"),
        &[(
            "global.lua",
            r#"
            function on_response(req, resp)
                resp:set_header("X-Global", "1")
                resp:replace_body("global")
            end
            "#,
        )],
        &[(
            "route.lua",
            r#"
            function on_response(req, resp)
                resp:set_header("X-Route", "1")
                resp:replace_body("route")
            end
            "#,
        )],
        "",
    )
    .await;
    let resp = get(&proxy, "site.test", "/").await;
    assert_eq!(resp.headers()["x-global"], "1");
    assert_eq!(resp.headers()["x-route"], "1");
    assert_eq!(resp.text().await.unwrap(), "route");
}

/// A hook that only looks — or fails — changes nothing.
#[cfg(feature = "scripting")]
#[tokio::test]
async fn a_hook_that_asks_for_nothing_or_fails_leaves_the_response_alone() {
    let backend = spawn_backend("one").await;
    let proxy = start_proxy(
        &format!(
            "site.test/look/* -> http://127.0.0.1:{backend}/ @script:look.lua\n\
             site.test -> http://127.0.0.1:{backend}/ @script:boom.lua\n"
        ),
        &[],
        &[
            (
                "look.lua",
                "function on_response(req, resp) local _ = resp.headers['x-backend'] end",
            ),
            (
                "boom.lua",
                "function on_response(req, resp) error('boom') end",
            ),
        ],
        "",
    )
    .await;
    for path in ["/look/x", "/other"] {
        let resp = get(&proxy, "site.test", path).await;
        assert_eq!(resp.status(), 200, "{path}");
        assert_eq!(resp.headers()["x-internal"], "secret", "{path}");
        assert_eq!(resp.text().await.unwrap(), "backend", "{path}");
    }
}

/// Cluster-pushed domains have no route scripts, but the global
/// `on_response` runs for them as for any route.
#[cfg(feature = "scripting")]
#[tokio::test]
async fn a_global_on_response_applies_to_a_pushed_domain() {
    let backend = spawn_backend("pushed").await;
    let proxy = start_proxy("", &[("tag.lua", TAG_AND_SCRUB)], &[], "").await;
    push(&proxy, 1, "pushed.test", &[backend]);
    let resp = get(&proxy, "pushed.test", "/x").await;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["x-backend"], "pushed");
    assert_eq!(resp.headers()["x-seen-path"], "/x");
    assert!(resp.headers().get("x-internal").is_none());
}

/// With `[upstream] retries`, a request to a pushed domain whose instance
/// refuses the connection is retried on another instance.
#[tokio::test]
async fn a_pushed_domain_retries_on_another_instance() {
    let live = spawn_backend("live").await;
    let dead = dead_port();
    let proxy = start_proxy(
        "",
        &[],
        &[],
        "[upstream]\nretries = 1\nretry_on = [\"connect\", \"error\"]\n",
    )
    .await;
    push(&proxy, 1, "pushed.test", &[dead, live]);
    // Whichever instance the turn picks first, every request is answered by
    // the live one.
    for _ in 0..4 {
        let resp = get(&proxy, "pushed.test", "/").await;
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.headers()["x-backend"], "live");
    }
}

/// When no instance of a pushed domain answers, the client gets a 502.
#[tokio::test]
async fn a_pushed_domain_with_no_live_instance_is_a_bad_gateway() {
    let proxy = start_proxy(
        "",
        &[],
        &[],
        "[upstream]\nretries = 1\nretry_on = [\"connect\", \"error\"]\n",
    )
    .await;
    push(&proxy, 1, "pushed.test", &[dead_port(), dead_port()]);
    let resp = get(&proxy, "pushed.test", "/").await;
    assert_eq!(resp.status(), 502);
}
