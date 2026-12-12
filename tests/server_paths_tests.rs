//! End-to-end tests for request paths of the proxy core that no other suite
//! reaches: early refusals (body size, health), global Lua hooks
//! (`on_request` deny and rewrite, `on_request_end`), timeouts, the
//! circuit breaker refusing a broken target, regex rules, redirects for
//! prefix mounts, deflate HTML rewriting, and WebSocket tunnels to pushed
//! domains, TLS backends and backends that fail the upgrade.

mod common;

use flate2::write::DeflateEncoder;
use soli_proxy::app::external::ExternalRoutes;
use soli_proxy::app::{AppAuth, AppManager, PortManager};
use soli_proxy::auth::{hash_password, BasicAuth};
use soli_proxy::circuit_breaker::{CircuitBreaker, CircuitBreakerConfig};
use soli_proxy::config::Target;
use soli_proxy::{
    new_challenge_store, new_metrics, ConfigManager, ProxyServer, ShutdownCoordinator,
};
use std::collections::HashMap;
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

type Seen = mpsc::UnboundedReceiver<String>;

/// Read a request head (through the blank line) from `sock`.
async fn read_head<S: AsyncRead + Unpin>(sock: &mut S) -> Option<String> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let n = match sock.read(&mut tmp).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => n,
        };
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            return Some(String::from_utf8_lossy(&buf).to_string());
        }
    }
}

/// Backend answering every request with `resp`, reporting each request head.
async fn spawn_backend(resp: Vec<u8>) -> (u16, Seen) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::unbounded_channel();
    let resp = Arc::new(resp);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let (tx, resp) = (tx.clone(), resp.clone());
            tokio::spawn(async move {
                if let Some(head) = read_head(&mut sock).await {
                    let _ = tx.send(head);
                    let _ = sock.write_all(&resp).await;
                }
            });
        }
    });
    (port, rx)
}

/// Backend answering `200` with the request line it received as the body.
async fn spawn_echo_backend() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                if let Some(head) = read_head(&mut sock).await {
                    let line = head.lines().next().unwrap_or("").to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        line.len(),
                        line
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            });
        }
    });
    port
}

/// WebSocket backend side: report the upgrade head, answer `answer`, then
/// echo whatever arrives until the peer goes away.
async fn serve_ws<S: AsyncRead + AsyncWrite + Unpin>(
    mut sock: S,
    tx: mpsc::UnboundedSender<String>,
    answer: &[u8],
) {
    let Some(head) = read_head(&mut sock).await else {
        return;
    };
    let _ = tx.send(head);
    if sock.write_all(answer).await.is_err() {
        return;
    }
    let mut tmp = [0u8; 4096];
    while let Ok(n) = sock.read(&mut tmp).await {
        if n == 0 || sock.write_all(&tmp[..n]).await.is_err() {
            return;
        }
    }
}

const WS_101: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
    Connection: Upgrade\r\nSec-WebSocket-Accept: x\r\n\r\n";

async fn spawn_ws_backend(answer: &'static [u8]) -> (u16, Seen) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            tokio::spawn(serve_ws(sock, tx.clone(), answer));
        }
    });
    (port, rx)
}

/// The same WebSocket backend behind TLS, with a self-signed certificate.
async fn spawn_tls_ws_backend() -> (u16, Seen) {
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
    let cert_der = rustls::pki_types::CertificateDer::from(cert.serialize_der().unwrap());
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.serialize_private_key_der()),
    );
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let (acceptor, tx) = (acceptor.clone(), tx.clone());
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(sock).await {
                    serve_ws(tls, tx, WS_101).await;
                }
            });
        }
    });
    (port, rx)
}

/// A listener that accepts and immediately hangs up.
async fn spawn_hangup() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            drop(sock);
        }
    });
    port
}

/// A port nothing listens on.
fn dead_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

async fn next_head(seen: &mut Seen) -> String {
    tokio::time::timeout(Duration::from_secs(5), seen.recv())
        .await
        .expect("the backend saw no request")
        .unwrap()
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

/// Start a proxy routing `conf`, with `global` Lua scripts and `route`
/// scripts (named by rules with `@script:`), `toml_extra` appended to
/// config.toml (a `[tls]` section in it replaces the default one, which
/// turns `force_https` off), the circuit breaker built from the config, and
/// an app manager with no apps so domains can be pushed.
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
    let tls = if toml_extra.contains("[tls]") {
        String::new()
    } else {
        format!(
            "[tls]\nmode = \"self-signed\"\ncache_dir = \"{}\"\nforce_https = false\n",
            dir.path().join("certs").display()
        )
    };
    std::fs::write(
        dir.path().join("config.toml"),
        format!("[server]\nbind = \"127.0.0.1:{port}\"\nhttps_port = 443\n\n{tls}\n{toml_extra}\n"),
    )
    .unwrap();
    let manager = Arc::new(ConfigManager::new(conf_path.to_str().unwrap()).unwrap());
    #[cfg(feature = "scripting")]
    let engine = if global.is_empty() && route.is_empty() {
        None
    } else {
        let names = |s: &[(&str, &str)]| s.iter().map(|(n, _)| n.to_string()).collect::<Vec<_>>();
        Some(
            soli_proxy::LuaEngine::with_route_scripts(
                &scripts_dir,
                1,
                Duration::from_millis(200),
                &names(global),
                &names(route),
                &[],
            )
            .unwrap(),
        )
    };
    let cb_config = manager
        .get_config()
        .circuit_breaker
        .as_ref()
        .map(|t| CircuitBreakerConfig::from_toml(Some(t)))
        .unwrap_or_default();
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
        engine,
        #[cfg(not(feature = "scripting"))]
        (),
        Arc::new(CircuitBreaker::new(cb_config)),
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

/// Route `host` to `port` as a cluster push would, with `auth` if given.
fn push(proxy: &Proxy, host: &str, port: u16, auth: Option<AppAuth>) {
    let target = Target {
        url: url::Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap(),
        weight: 1,
    };
    let applied = proxy.apps.external_routes.push(ExternalRoutes {
        index: 1,
        table: HashMap::from([(host.to_string(), vec![target])]),
        auth: auth
            .map(|a| HashMap::from([(host.to_string(), a)]))
            .unwrap_or_default(),
    });
    assert!(applied);
}

/// Send `raw` and return everything the proxy answers until it closes the
/// connection or goes quiet.
async fn raw(port: u16, raw: &[u8]) -> Vec<u8> {
    let mut sock = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    sock.write_all(raw).await.unwrap();
    let mut resp = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_millis(1500), sock.read(&mut tmp)).await {
            Ok(Ok(n)) if n > 0 => resp.extend_from_slice(&tmp[..n]),
            _ => return resp,
        }
    }
}

fn status(resp: &[u8]) -> u16 {
    String::from_utf8_lossy(resp)
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or_else(|| panic!("no status line in {:?}", String::from_utf8_lossy(resp)))
}

fn header(resp: &[u8], name: &str) -> Option<String> {
    let text = String::from_utf8_lossy(resp);
    let head = text.split("\r\n\r\n").next()?;
    head.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case(name)
            .then(|| v.trim().to_string())
    })
}

fn body(resp: &[u8]) -> &[u8] {
    let start = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(resp.len(), |p| p + 4);
    &resp[start..]
}

fn get_req(host: &str, path: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").into_bytes()
}

fn ws_req(host: &str, path: &str, extra: &str) -> Vec<u8> {
    format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n{extra}\r\n"
    )
    .into_bytes()
}

/// Open a WebSocket through the proxy, check the 101, and check that bytes
/// sent are echoed back through the tunnel. Returns the 101 head.
async fn ws_round_trip(port: u16, req: &[u8]) -> String {
    let mut sock = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    sock.write_all(req).await.unwrap();
    let head = tokio::time::timeout(Duration::from_secs(5), read_head(&mut sock))
        .await
        .unwrap()
        .unwrap();
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    sock.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(5), sock.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"ping");
    head
}

fn deflate(data: &[u8]) -> Vec<u8> {
    let mut e = DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn html_response(encoding: &str, body: &[u8]) -> Vec<u8> {
    let mut resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: {encoding}\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    resp.extend_from_slice(body);
    resp
}

// ------------------------------------------------------------ early answers

/// A declared Content-Length over `max_request_size` is refused with 413
/// before routing: the backend never sees the request.
#[tokio::test]
async fn an_oversized_content_length_is_refused_before_routing() {
    let (backend, mut seen) =
        spawn_backend(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()).await;
    let proxy = start_proxy(
        &format!("site.test -> http://127.0.0.1:{backend}/\n"),
        &[],
        &[],
        "[limits]\nmax_request_size = \"10\"\n",
    )
    .await;
    let resp = raw(
        proxy.port,
        b"POST /up HTTP/1.1\r\nHost: site.test\r\nContent-Length: 100\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status(&resp), 413);
    assert_eq!(body(&resp), b"Payload Too Large");
    assert!(seen.try_recv().is_err(), "the backend was reached");

    // Within the limit, the request goes through.
    let resp = raw(
        proxy.port,
        b"POST /up HTTP/1.1\r\nHost: site.test\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    )
    .await;
    assert_eq!(status(&resp), 200);
    assert!(next_head(&mut seen).await.starts_with("POST /up "));
}

/// The configured liveness and readiness paths are answered `200 OK` by the
/// proxy itself, whatever the host; `enabled = false` hands them to routing.
#[tokio::test]
async fn health_paths_are_answered_by_the_proxy() {
    let backend = spawn_echo_backend().await;
    let proxy = start_proxy(
        &format!("site.test -> http://127.0.0.1:{backend}/\n"),
        &[],
        &[],
        "[health]\nliveness_path = \"/livez\"\nreadiness_path = \"/readyz\"\n",
    )
    .await;
    for path in ["/livez", "/readyz"] {
        let resp = raw(proxy.port, &get_req("anything.test", path)).await;
        assert_eq!(status(&resp), 200, "{path}");
        assert_eq!(body(&resp), b"OK");
    }
    // The default paths are not health checks once others are configured.
    let resp = raw(proxy.port, &get_req("site.test", "/health/live")).await;
    assert_eq!(body(&resp), b"GET /health/live HTTP/1.1");

    let proxy = start_proxy(
        &format!("site.test -> http://127.0.0.1:{backend}/\n"),
        &[],
        &[],
        "[health]\nenabled = false\n",
    )
    .await;
    let resp = raw(proxy.port, &get_req("site.test", "/health/live")).await;
    assert_eq!(body(&resp), b"GET /health/live HTTP/1.1");
}

/// With `force_https`, a request for a host the proxy serves only through a
/// path rule, or addressed by IP, is still redirected to https.
#[tokio::test]
async fn force_https_redirects_ip_hosts_and_path_rule_domains() {
    let backend = spawn_echo_backend().await;
    let proxy = start_proxy(
        &format!("site.test/app/* -> http://127.0.0.1:{backend}/\n"),
        &[],
        &[],
        "[tls]\nmode = \"self-signed\"\ncache_dir = \"/nonexistent\"\nforce_https = true\n",
    )
    .await;
    let resp = raw(proxy.port, &get_req("site.test", "/elsewhere?a=b")).await;
    assert_eq!(status(&resp), 308);
    assert_eq!(
        header(&resp, "location").unwrap(),
        "https://site.test/elsewhere?a=b"
    );

    let resp = raw(proxy.port, &get_req("[::1]:8443", "/x")).await;
    assert_eq!(status(&resp), 308);
    assert_eq!(header(&resp, "location").unwrap(), "https://[::1]:8443/x");

    let host = format!("127.0.0.1:{}", proxy.port);
    let resp = raw(proxy.port, &get_req(&host, "/x")).await;
    assert_eq!(status(&resp), 308);
    assert_eq!(
        header(&resp, "location").unwrap(),
        format!("https://{host}/x")
    );
}

// ------------------------------------------------------------ global Lua hooks

/// A global `on_request` can deny with its own status and body; the
/// backend is never asked.
#[cfg(feature = "scripting")]
#[tokio::test]
async fn a_global_on_request_denies_before_routing() {
    let (backend, mut seen) =
        spawn_backend(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()).await;
    let proxy = start_proxy(
        &format!("site.test -> http://127.0.0.1:{backend}/\n"),
        &[(
            "gate.lua",
            r#"
            function on_request(req)
                if req.path == "/private" then
                    return req:deny(451, "unavailable for legal reasons")
                end
            end
            "#,
        )],
        &[],
        "",
    )
    .await;
    let resp = raw(proxy.port, &get_req("site.test", "/private")).await;
    assert_eq!(status(&resp), 451);
    assert_eq!(body(&resp), b"unavailable for legal reasons");
    assert!(seen.try_recv().is_err(), "the backend was reached");

    let resp = raw(proxy.port, &get_req("site.test", "/public")).await;
    assert_eq!(status(&resp), 200);
}

/// A global `on_request` that rewrites `req.path` sends the backend the new
/// path, with the original query string kept.
#[cfg(feature = "scripting")]
#[tokio::test]
async fn a_global_on_request_rewrites_the_path_and_keeps_the_query() {
    let backend = spawn_echo_backend().await;
    let proxy = start_proxy(
        &format!("site.test -> http://127.0.0.1:{backend}/\n"),
        &[(
            "rewrite.lua",
            r#"
            function on_request(req)
                if req.path == "/old" then req.path = "/new" end
            end
            "#,
        )],
        &[],
        "",
    )
    .await;
    let resp = raw(proxy.port, &get_req("site.test", "/old?q=1")).await;
    assert_eq!(body(&resp), b"GET /new?q=1 HTTP/1.1");
    let resp = raw(proxy.port, &get_req("site.test", "/other")).await;
    assert_eq!(body(&resp), b"GET /other HTTP/1.1");
}

/// Global and route `on_request_end` hooks run after each response: what
/// they record is visible to the next request.
#[cfg(feature = "scripting")]
#[tokio::test]
async fn on_request_end_hooks_run_after_each_response() {
    let backend = spawn_echo_backend().await;
    let proxy = start_proxy(
        &format!("site.test -> http://127.0.0.1:{backend}/ @script:route.lua\n"),
        &[(
            "global.lua",
            r#"
            function on_request_end(req, resp, duration_ms, target)
                shared.incr("global_end")
                if resp.status == 200 and duration_ms >= 0 and target ~= "" then
                    shared.incr("seen_ok")
                end
            end
            "#,
        )],
        &[(
            "route.lua",
            r#"
            function on_response(req, resp)
                resp:set_header("X-Ends", string.format("%d/%d/%d",
                    shared.get("global_end") or 0,
                    shared.get("route_end") or 0,
                    shared.get("seen_ok") or 0))
            end
            function on_request_end(req, resp, duration_ms, target)
                shared.incr("route_end")
            end
            "#,
        )],
        "",
    )
    .await;
    let first = raw(proxy.port, &get_req("site.test", "/1")).await;
    assert_eq!(header(&first, "x-ends").unwrap(), "0/0/0");
    // The hooks run once the response is on its way; give them a moment.
    let mut last = String::new();
    for _ in 0..50 {
        let resp = raw(proxy.port, &get_req("site.test", "/2")).await;
        last = header(&resp, "x-ends").unwrap();
        if last != "0/0/0" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let counts: Vec<u32> = last.split('/').map(|n| n.parse().unwrap()).collect();
    assert!(counts.iter().all(|&n| n >= 1), "hooks did not run: {last}");
    assert_eq!(counts[0], counts[1], "global and route ran apiece: {last}");
}

// ------------------------------------------------------------ routing

/// A rule's `@timeout` bounds the whole request: a backend that never
/// answers gets the client a 504.
#[tokio::test]
async fn a_silent_backend_times_out_with_504() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((sock, _)) = listener.accept().await {
            held.push(sock); // never answered
        }
    });
    let proxy = start_proxy(
        &format!("site.test -> http://127.0.0.1:{backend}/ @timeout:500ms\n"),
        &[],
        &[],
        "",
    )
    .await;
    let started = std::time::Instant::now();
    let resp = raw(proxy.port, &get_req("site.test", "/slow")).await;
    assert_eq!(status(&resp), 504);
    assert_eq!(body(&resp), b"Gateway Timeout");
    assert!(started.elapsed() < Duration::from_secs(5));
}

/// Once a target's breaker opens, the rule answers 503 without trying it.
#[tokio::test]
async fn an_open_breaker_answers_503() {
    let dead = dead_port();
    let proxy = start_proxy(
        &format!("site.test -> http://127.0.0.1:{dead}/\n"),
        &[],
        &[],
        "[circuit_breaker]\nfailure_threshold = 1\nrecovery_timeout_secs = 60\n",
    )
    .await;
    let resp = raw(proxy.port, &get_req("site.test", "/")).await;
    assert_eq!(status(&resp), 502);
    let resp = raw(proxy.port, &get_req("site.test", "/")).await;
    assert_eq!(status(&resp), 503);
    assert_eq!(body(&resp), b"Service Unavailable");
}

/// A host-less regex rule matches on the path and substitutes its captures
/// into the target.
#[tokio::test]
async fn a_regex_rule_substitutes_captures() {
    let backend = spawn_echo_backend().await;
    let proxy = start_proxy(
        &format!("~^/items/(\\d+)$ -> http://127.0.0.1:{backend}/item/$1\n"),
        &[],
        &[],
        "",
    )
    .await;
    let resp = raw(proxy.port, &get_req("any.test", "/items/42")).await;
    assert_eq!(status(&resp), 200);
    assert_eq!(body(&resp), b"GET /item/42 HTTP/1.1");
    let resp = raw(proxy.port, &get_req("any.test", "/items/abc")).await;
    assert_ne!(status(&resp), 200);
}

/// A backend mounted under a path prefix redirecting to a root-relative
/// URL gets its Location prefixed, so the client stays under the mount.
#[tokio::test]
async fn a_prefix_mounts_root_relative_redirects_keep_the_prefix() {
    let (backend, mut seen) = spawn_backend(
        b"HTTP/1.1 302 Found\r\nLocation: /login?next=1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .to_vec(),
    )
    .await;
    let proxy = start_proxy(
        &format!("site.test/app/* -> http://127.0.0.1:{backend}/\n"),
        &[],
        &[],
        "",
    )
    .await;
    let resp = raw(proxy.port, &get_req("site.test", "/app/private")).await;
    assert_eq!(status(&resp), 302);
    assert_eq!(header(&resp, "location").unwrap(), "/app/login?next=1");
    assert!(next_head(&mut seen).await.starts_with("GET /private "));
}

// ------------------------------------------------------------ deflate HTML

/// Deflate HTML under a prefix mount is decoded and its root-relative URLs
/// rewritten; the response is sent decoded, with a matching length.
#[tokio::test]
async fn deflate_html_under_a_prefix_is_decoded_and_rewritten() {
    let page = br#"<a href="/x">x</a><img src="/i.png"><form action="/post"></form>"#;
    let (backend, _seen) = spawn_backend(html_response("deflate", &deflate(page))).await;
    let proxy = start_proxy(
        &format!("site.test/app/* -> http://127.0.0.1:{backend}/\n"),
        &[],
        &[],
        "",
    )
    .await;
    let resp = raw(proxy.port, &get_req("site.test", "/app/")).await;
    assert_eq!(status(&resp), 200);
    assert!(header(&resp, "content-encoding").is_none());
    let expected =
        br#"<a href="/app/x">x</a><img src="/app/i.png"><form action="/app/post"></form>"#;
    assert_eq!(body(&resp), expected);
    assert_eq!(
        header(&resp, "content-length").unwrap(),
        expected.len().to_string()
    );
}

/// Pages with Subresource Integrity or nonces are not rewritten — that
/// would break them — but are still sent decoded.
#[tokio::test]
async fn deflate_html_with_sri_is_decoded_but_not_rewritten() {
    let page = br#"<script src="/a.js" integrity="sha384-abc"></script><a href="/x">x</a>"#;
    let (backend, _seen) = spawn_backend(html_response("deflate", &deflate(page))).await;
    let proxy = start_proxy(
        &format!("site.test/app/* -> http://127.0.0.1:{backend}/\n"),
        &[],
        &[],
        "",
    )
    .await;
    let resp = raw(proxy.port, &get_req("site.test", "/app/")).await;
    assert!(header(&resp, "content-encoding").is_none());
    assert_eq!(body(&resp), page);
}

/// A body that does not inflate is passed through untouched, still marked
/// deflate, rather than mangled.
#[tokio::test]
async fn an_invalid_deflate_body_passes_through_untouched() {
    let junk = b"\xff\xfe this is not deflate \x00\x01".to_vec();
    let (backend, _seen) = spawn_backend(html_response("deflate", &junk)).await;
    let proxy = start_proxy(
        &format!("site.test/app/* -> http://127.0.0.1:{backend}/\n"),
        &[],
        &[],
        "",
    )
    .await;
    let resp = raw(proxy.port, &get_req("site.test", "/app/")).await;
    assert_eq!(status(&resp), 200);
    assert_eq!(header(&resp, "content-encoding").unwrap(), "deflate");
    assert_eq!(body(&resp), &junk[..]);
}

// ------------------------------------------------------------ WebSockets

/// A WebSocket to a cluster-pushed domain is tunnelled to its instance, with
/// the request's path and query.
#[tokio::test]
async fn a_websocket_to_a_pushed_domain_is_tunnelled() {
    let (backend, mut seen) = spawn_ws_backend(WS_101).await;
    let proxy = start_proxy("", &[], &[], "").await;
    push(&proxy, "pushed.test", backend, None);
    ws_round_trip(proxy.port, &ws_req("pushed.test", "/cable?room=1", "")).await;
    assert!(next_head(&mut seen)
        .await
        .starts_with("GET /cable?room=1 HTTP/1.1"));
}

/// A pushed domain's Basic Auth gates its WebSockets as it gates requests:
/// no credentials, 401; the right ones, a tunnel.
#[tokio::test]
async fn a_pushed_domains_basic_auth_gates_websockets() {
    let (backend, _seen) = spawn_ws_backend(WS_101).await;
    let proxy = start_proxy("", &[], &[], "").await;
    let auth = AppAuth {
        users: vec![BasicAuth {
            username: "ada".to_string(),
            hash: hash_password("lovelace", 4),
        }],
        noauth: vec![],
        forward: None,
    };
    push(&proxy, "pushed.test", backend, Some(auth));

    let resp = raw(proxy.port, &ws_req("pushed.test", "/ws", "")).await;
    assert_eq!(status(&resp), 401);

    // The same gate on a plain request.
    let resp = raw(proxy.port, &get_req("pushed.test", "/")).await;
    assert_eq!(status(&resp), 401);

    // base64("ada:lovelace")
    let creds = "Authorization: Basic YWRhOmxvdmVsYWNl\r\n";
    ws_round_trip(proxy.port, &ws_req("pushed.test", "/ws", creds)).await;
}

/// A WebSocket for a host nothing serves is refused with 421.
#[tokio::test]
async fn a_websocket_for_an_unknown_host_is_misdirected() {
    let proxy = start_proxy("", &[], &[], "").await;
    let resp = raw(proxy.port, &ws_req("nowhere.test", "/ws", "")).await;
    assert_eq!(status(&resp), 421);
}

/// A `redirect://` rule answers an upgrade with its 301 too.
#[tokio::test]
async fn a_websocket_to_a_redirect_rule_gets_the_redirect() {
    let proxy = start_proxy("old.test -> redirect://new.test\n", &[], &[], "").await;
    let resp = raw(proxy.port, &ws_req("old.test", "/ws?x=1", "")).await;
    assert_eq!(status(&resp), 301);
    assert_eq!(
        header(&resp, "location").unwrap(),
        "https://new.test/ws?x=1"
    );
}

/// The backend's subprotocol is relayed, and frames it sends in the same
/// segment as its 101 reach the client.
#[tokio::test]
async fn a_websocket_relays_the_subprotocol_and_early_frames() {
    let (backend, mut seen) = spawn_ws_backend(
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
          Sec-WebSocket-Accept: x\r\nSec-WebSocket-Protocol: chat\r\n\r\nHELLO",
    )
    .await;
    let proxy = start_proxy(
        &format!("ws.test -> http://127.0.0.1:{backend}/\n"),
        &[],
        &[],
        "",
    )
    .await;
    let mut sock = TcpStream::connect(("127.0.0.1", proxy.port)).await.unwrap();
    sock.write_all(&ws_req(
        "ws.test",
        "/ws",
        "Sec-WebSocket-Protocol: chat, superchat\r\n",
    ))
    .await
    .unwrap();
    let mut got = Vec::new();
    let mut tmp = [0u8; 4096];
    while !got.ends_with(b"HELLO") {
        let n = tokio::time::timeout(Duration::from_secs(5), sock.read(&mut tmp))
            .await
            .unwrap()
            .unwrap();
        assert!(
            n > 0,
            "closed before the early frame: {:?}",
            String::from_utf8_lossy(&got)
        );
        got.extend_from_slice(&tmp[..n]);
    }
    assert_eq!(status(&got), 101);
    assert_eq!(header(&got, "sec-websocket-protocol").unwrap(), "chat");
    let head = next_head(&mut seen).await;
    assert!(
        head.contains("Sec-WebSocket-Protocol: chat, superchat"),
        "{head}"
    );
}

/// A `wss://`-style (https) target with `@tls_insecure` is reached over TLS,
/// with the backend's own name as Host.
#[tokio::test]
async fn a_websocket_reaches_a_tls_backend() {
    let (backend, mut seen) = spawn_tls_ws_backend().await;
    let proxy = start_proxy(
        &format!("ws.test -> https://127.0.0.1:{backend}/ @tls_insecure\n"),
        &[],
        &[],
        "",
    )
    .await;
    ws_round_trip(proxy.port, &ws_req("ws.test", "/secure", "")).await;
    let head = next_head(&mut seen).await;
    assert!(head.starts_with("GET /secure HTTP/1.1"), "{head}");
    assert!(head.contains("Host: 127.0.0.1"), "{head}");
}

/// A backend that cannot be reached, cannot speak TLS, or closes without
/// answering the upgrade gets the client a 502 — never a hang.
#[tokio::test]
async fn failed_websocket_backends_are_a_bad_gateway() {
    // Hangs up mid-handshake: the TLS connect fails.
    let plain = spawn_hangup().await;
    // Reads the upgrade, then hangs up without a word.
    let (mute, _mute_seen) = spawn_backend(Vec::new()).await;
    let dir = tempfile::tempdir().unwrap();
    let missing_socket = dir.path().join("missing.sock");
    let proxy = start_proxy(
        &format!(
            "dead.test -> http://127.0.0.1:{}/\n\
             notls.test -> https://127.0.0.1:{plain}/\n\
             mute.test -> http://127.0.0.1:{mute}/\n\
             sock.test -> unix:{}\n",
            dead_port(),
            missing_socket.display()
        ),
        &[],
        &[],
        "",
    )
    .await;
    for host in ["dead.test", "notls.test", "sock.test"] {
        let resp = raw(proxy.port, &ws_req(host, "/ws", "")).await;
        assert_eq!(status(&resp), 502, "{host}");
        assert_eq!(body(&resp), b"Backend not reachable", "{host}");
    }
    let resp = raw(proxy.port, &ws_req("mute.test", "/ws", "")).await;
    assert_eq!(status(&resp), 502);
    assert_eq!(body(&resp), b"Backend did not respond to WebSocket upgrade");
}
