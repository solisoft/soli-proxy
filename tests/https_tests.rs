//! End-to-end tests for the HTTPS listener: ALPN picks HTTP/2 or HTTP/1.1
//! over TLS, HSTS rides on TLS responses only, idle HTTP/2 connections are
//! closed, shutdown sends GOAWAY, and a client that never completes a
//! handshake costs nothing. Each test starts a real proxy with a self-signed
//! certificate (the same `TlsManager` path `main` takes) in front of a raw-TCP
//! backend.

mod common;

use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use soli_proxy::app::external::ExternalRoutes;
use soli_proxy::app::{AppManager, PortManager};
use soli_proxy::circuit_breaker::{CircuitBreaker, CircuitBreakerConfig};
use soli_proxy::config::Target;
use soli_proxy::{
    new_challenge_store, new_metrics, ConfigManager, ProxyServer, ShutdownCoordinator, TlsManager,
};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// Backend answering every request `200` with the request line as its body.
async fn spawn_backend() -> u16 {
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
                let head = String::from_utf8_lossy(&buf);
                let line = head.lines().next().unwrap_or("").to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    line.len(),
                    line
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

struct Proxy {
    http: u16,
    https: u16,
    /// Set by `start_proxy_with_apps` only.
    apps: Option<Arc<AppManager>>,
    shutdown: ShutdownCoordinator,
    _dir: TempDir,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.shutdown.initiate();
    }
}

/// Start a proxy serving `conf` over HTTP and HTTPS. `tls_extra` lands in
/// `[tls]`; `toml_extra` follows as further sections.
async fn start_proxy(conf: &str, tls_extra: &str, toml_extra: &str) -> Proxy {
    start(conf, tls_extra, toml_extra, false).await
}

/// As `start_proxy`, with an app manager, so a test can push routes.
async fn start_proxy_with_apps() -> Proxy {
    start("", "", "", true).await
}

async fn start(conf: &str, tls_extra: &str, toml_extra: &str, with_apps: bool) -> Proxy {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let http = crate::common::unique_port();
    let https = crate::common::unique_port();
    let conf_path = dir.path().join("proxy.conf");
    std::fs::write(&conf_path, conf).unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        format!(
            "[server]\nbind = \"127.0.0.1:{http}\"\nhttps_port = {https}\n\n\
             [tls]\nmode = \"self-signed\"\ncache_dir = \"{}\"\n{tls_extra}\n\n{toml_extra}\n",
            dir.path().join("certs").display()
        ),
    )
    .unwrap();
    let manager = Arc::new(ConfigManager::new(conf_path.to_str().unwrap()).unwrap());
    let cfg = manager.get_config();
    let mut tls = TlsManager::new(&cfg.tls).unwrap();
    tls.load_self_signed_fallback().unwrap();
    tls.build().unwrap();
    let acceptor = TlsAcceptor::from(tls.server_config().unwrap().clone());
    let https_addr: SocketAddr = cfg.server.https_addr().unwrap();
    let apps = with_apps.then(|| {
        let sites = dir.path().join("sites");
        std::fs::create_dir_all(&sites).unwrap();
        let ports = Arc::new(PortManager::new(dir.path().join("run").to_str().unwrap()).unwrap());
        Arc::new(AppManager::new(sites.to_str().unwrap(), ports, manager.clone(), false).unwrap())
    });
    let shutdown = ShutdownCoordinator::new();
    let server = ProxyServer::with_https(
        manager.clone(),
        shutdown.clone(),
        acceptor,
        https_addr,
        new_metrics(),
        new_challenge_store(),
        crate::common::NO_LUA,
        Arc::new(CircuitBreaker::new(CircuitBreakerConfig::default())),
        apps.clone(),
        None,
    )
    .unwrap();
    tokio::spawn(async move {
        let _ = server.run().await;
    });
    for port in [http, https] {
        let mut up = false;
        for _ in 0..100 {
            if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                up = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(up, "proxy did not start on port {port}");
    }
    Proxy {
        http,
        https,
        apps,
        shutdown,
        _dir: dir,
    }
}

/// Accepts the proxy's self-signed certificate: these tests are about the
/// listener, not about certificate validation.
#[derive(Debug)]
struct AnyCert;

impl ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A TLS connection to the proxy offering `alpn`.
async fn tls_connect(port: u16, alpn: &[&[u8]]) -> tokio_rustls::client::TlsStream<TcpStream> {
    let mut config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCert))
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("site.test").unwrap(), tcp)
        .await
        .unwrap()
}

/// An HTTP/2 client connection over TLS, with its connection task.
async fn h2_client(
    port: u16,
) -> (
    hyper::client::conn::http2::SendRequest<Empty<Bytes>>,
    tokio::task::JoinHandle<Result<(), hyper::Error>>,
) {
    let tls = tls_connect(port, &[b"h2"]).await;
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let (send, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    (send, tokio::spawn(conn))
}

fn h2_get(path: &str) -> hyper::Request<Empty<Bytes>> {
    hyper::Request::builder()
        .uri(format!("https://site.test{path}"))
        .body(Empty::new())
        .unwrap()
}

/// A client that sends `site.test` and `nowhere.test` to the proxy's `port`.
fn reqwest_client(http2: bool, port: u16) -> reqwest::Client {
    let to: SocketAddr = ([127, 0, 0, 1], port).into();
    let b = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve("site.test", to)
        .resolve("nowhere.test", to)
        .redirect(reqwest::redirect::Policy::none());
    let b = if http2 { b } else { b.http1_only() };
    b.build().unwrap()
}

/// ALPN `h2` gets HTTP/2, the request reaches the backend, and the response
/// carries the default HSTS header.
#[tokio::test]
async fn h2_over_tls_is_proxied_with_hsts() {
    let backend = spawn_backend().await;
    let proxy = start_proxy(
        &format!("site.test -> http://127.0.0.1:{backend}/\n"),
        "",
        "",
    )
    .await;
    let resp = reqwest_client(true, proxy.https)
        .get(format!("https://site.test:{}/hello?x=1", proxy.https))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.version(), reqwest::Version::HTTP_2);
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers()["strict-transport-security"],
        "max-age=63072000; includeSubDomains"
    );
    assert_eq!(resp.text().await.unwrap(), "GET /hello?x=1 HTTP/1.1");
}

/// Without `h2` in ALPN the TLS connection is served as HTTP/1.1; HSTS
/// follows `[tls]`, and plain HTTP served as such never carries it.
#[tokio::test]
async fn http1_over_tls_follows_the_hsts_settings() {
    let backend = spawn_backend().await;
    let proxy = start_proxy(
        &format!("site.test -> http://127.0.0.1:{backend}/\n"),
        "hsts_max_age_seconds = 600\nhsts_include_subdomains = false\nforce_https = false\n",
        "",
    )
    .await;
    let resp = reqwest_client(false, proxy.https)
        .get(format!("https://site.test:{}/", proxy.https))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.version(), reqwest::Version::HTTP_11);
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["strict-transport-security"], "max-age=600");

    let resp = reqwest_client(false, proxy.http)
        .get(format!("http://site.test:{}/", proxy.http))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert!(resp.headers().get("strict-transport-security").is_none());
}

/// `force_https` (the default) answers plain HTTP with a 308 to the same
/// host, port, path and query on https, and refuses a host it does not serve
/// rather than redirect anywhere a forged Host names.
#[tokio::test]
async fn plain_http_is_redirected_to_https() {
    let backend = spawn_backend().await;
    let proxy = start_proxy(
        &format!("site.test -> http://127.0.0.1:{backend}/\n"),
        "",
        "",
    )
    .await;
    let resp = reqwest_client(false, proxy.http)
        .get(format!("http://site.test:{}/a/b?q=1", proxy.http))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 308);
    assert_eq!(
        resp.headers()["location"],
        format!("https://site.test:{}/a/b?q=1", proxy.http).as_str()
    );
    assert!(resp.headers().get("strict-transport-security").is_some());

    let resp = reqwest_client(false, proxy.http)
        .get(format!("http://nowhere.test:{}/", proxy.http))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 421);
    assert!(resp.headers().get("location").is_none());
    assert_eq!(resp.text().await.unwrap(), "Misdirected Request");
}

/// A host the proxy does not serve gets the operator's 421 page over plain
/// HTTP as it does over HTTPS; a client that asks for no HTML gets the text.
#[tokio::test]
async fn unknown_host_gets_the_same_page_over_http_and_https() {
    let pages = tempfile::tempdir().unwrap();
    std::fs::write(pages.path().join("421.html"), "nobody at {{host}}").unwrap();
    let proxy = start_proxy(
        "site.test -> http://127.0.0.1:9/\n",
        "",
        &format!("[error_pages]\ndir = \"{}\"\n", pages.path().display()),
    )
    .await;
    for (scheme, tls, port) in [("http", false, proxy.http), ("https", true, proxy.https)] {
        let url = format!("{scheme}://nowhere.test:{port}/");
        let client = reqwest_client(tls, port);
        let resp = client
            .get(&url)
            .header("accept", "text/html")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 421, "{scheme}");
        let page = resp.text().await.unwrap();
        assert!(
            page.starts_with("nobody at nowhere.test"),
            "{scheme}: {page}"
        );
        let resp = client
            .get(&url)
            .header("accept", "application/json")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 421, "{scheme}");
        assert_eq!(
            resp.text().await.unwrap(),
            "Misdirected Request",
            "{scheme}"
        );
    }
}

/// `hsts_max_age_seconds = 0` turns HSTS off.
#[tokio::test]
async fn hsts_can_be_turned_off() {
    let backend = spawn_backend().await;
    let proxy = start_proxy(
        &format!("site.test -> http://127.0.0.1:{backend}/\n"),
        "hsts_max_age_seconds = 0\n",
        "",
    )
    .await;
    let resp = reqwest_client(true, proxy.https)
        .get(format!("https://site.test:{}/", proxy.https))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert!(resp.headers().get("strict-transport-security").is_none());
}

/// `log_endpoints` wraps every request in a log line; the request itself,
/// over either listener, is served as before.
#[tokio::test]
async fn log_endpoints_leaves_responses_alone() {
    let backend = spawn_backend().await;
    let proxy = start_proxy(
        &format!("site.test -> http://127.0.0.1:{backend}/\n"),
        "force_https = false\n",
        "[logging]\nlog_endpoints = true\n",
    )
    .await;
    for (port, http2) in [(proxy.https, true), (proxy.http, false)] {
        let scheme = if http2 { "https" } else { "http" };
        let resp = reqwest_client(http2, port)
            .get(format!("{scheme}://site.test:{port}/logged"))
            .header("user-agent", "x".repeat(400))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "GET /logged HTTP/1.1");
    }
    // A host no rule serves is answered by the proxy itself (421), logged too.
    let resp = reqwest_client(false, proxy.http)
        .get(format!("http://nowhere.test:{}/", proxy.http))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 421);
}

/// Several requests share one HTTP/2 connection; once it has been idle for
/// `keep_alive_timeout` the proxy closes it with GOAWAY.
#[tokio::test]
async fn an_idle_h2_connection_is_closed() {
    let backend = spawn_backend().await;
    let proxy = start_proxy(
        &format!("site.test -> http://127.0.0.1:{backend}/\n"),
        "",
        "[limits]\nkeep_alive_timeout = 1\n",
    )
    .await;
    let (mut send, conn) = h2_client(proxy.https).await;
    for i in 0..3 {
        let resp = send.send_request(h2_get(&format!("/{i}"))).await.unwrap();
        assert_eq!(resp.status(), 200);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], format!("GET /{i} HTTP/1.1").as_bytes());
    }
    let ended = tokio::time::timeout(Duration::from_secs(5), conn).await;
    assert!(ended.is_ok(), "the idle connection was not closed");
}

/// A client that completes the TLS handshake with `h2` but never sends a
/// request is dropped after `keep_alive_timeout`.
#[tokio::test]
async fn an_h2_connection_that_never_asks_is_dropped() {
    let proxy = start_proxy(
        "site.test -> http://127.0.0.1:9/\n",
        "",
        "[limits]\nkeep_alive_timeout = 1\n",
    )
    .await;
    let mut tls = tls_connect(proxy.https, &[b"h2"]).await;
    let mut buf = [0u8; 1024];
    let closed = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match tls.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(_) => continue, // the server's SETTINGS
            }
        }
    })
    .await;
    assert!(closed.is_ok(), "a silent h2 connection was kept open");
}

/// Shutdown sends GOAWAY on open HTTP/2 connections, so clients go away
/// promptly instead of waiting out a PING timeout.
#[tokio::test]
async fn shutdown_closes_open_h2_connections() {
    let backend = spawn_backend().await;
    let proxy = start_proxy(
        &format!("site.test -> http://127.0.0.1:{backend}/\n"),
        "",
        "",
    )
    .await;
    let (mut send, conn) = h2_client(proxy.https).await;
    let resp = send.send_request(h2_get("/")).await.unwrap();
    assert_eq!(resp.status(), 200);
    proxy.shutdown.initiate();
    let ended = tokio::time::timeout(Duration::from_secs(5), conn).await;
    assert!(ended.is_ok(), "shutdown left the h2 connection open");
}

/// Bytes that are not a TLS ClientHello end the connection without
/// disturbing the listener.
#[tokio::test]
async fn a_failed_handshake_leaves_the_listener_serving() {
    let backend = spawn_backend().await;
    let proxy = start_proxy(
        &format!("site.test -> http://127.0.0.1:{backend}/\n"),
        "",
        "",
    )
    .await;
    let mut sock = TcpStream::connect(("127.0.0.1", proxy.https))
        .await
        .unwrap();
    sock.write_all(b"GET / HTTP/1.1\r\nHost: site.test\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), sock.read_to_end(&mut buf)).await;
    assert!(!buf.starts_with(b"HTTP/1.1 200"));

    let resp = reqwest_client(true, proxy.https)
        .get(format!("https://site.test:{}/", proxy.https))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
}

/// A backend that answers with the `Host` it was sent, in `X-Host`.
async fn spawn_host_echo() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&buf).to_string();
                let host = head
                    .lines()
                    .find_map(|l| {
                        let (name, value) = l.split_once(':')?;
                        name.eq_ignore_ascii_case("host")
                            .then(|| value.trim().to_string())
                    })
                    .unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nX-Host: {host}\r\nContent-Length: 2\r\n\
                     Connection: close\r\n\r\nok"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

/// An HTTP/2 request carries its host in `:authority`, not in a `Host` header.
/// Forwarded to a pushed instance — another node's proxy, which routes by
/// Host — it must still name the domain: it used to go with the target's
/// address as Host, and that proxy answered 421 for a domain it serves.
#[tokio::test]
async fn an_http2_request_to_a_pushed_domain_keeps_its_host() {
    let backend = spawn_host_echo().await;
    let proxy = start_proxy_with_apps().await;
    let target = Target {
        url: url::Url::parse(&format!("http://127.0.0.1:{backend}/")).unwrap(),
        weight: 1,
    };
    assert!(proxy
        .apps
        .as_ref()
        .unwrap()
        .external_routes
        .push(ExternalRoutes {
            index: 1,
            table: HashMap::from([("pushed.test".to_string(), vec![target])]),
            auth: HashMap::new(),
        }));
    let resp = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve("pushed.test", ([127, 0, 0, 1], proxy.https).into())
        .build()
        .unwrap()
        .get(format!("https://pushed.test:{}/", proxy.https))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.version(), reqwest::Version::HTTP_2);
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["x-host"], "pushed.test");
}
