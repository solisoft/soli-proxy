//! End-to-end integration tests for `[static]` sites served directly by the
//! proxy (auth, forward-auth, WebSocket, error pages, maintenance,
//! redirect_from, bots, compression/ETag/Range, per-app metrics, admin API,
//! path hardening, Markdown rendering, and Lua `on_response`).

mod common;

use soli_proxy::admin::{run_admin_server, AdminState};
use soli_proxy::app::{AppManager, PortManager};
use soli_proxy::circuit_breaker::{CircuitBreaker, CircuitBreakerConfig};
use soli_proxy::{
    build_rate_limiter, new_challenge_store, new_metrics, ConfigManager, ProxyServer,
    ShutdownCoordinator,
};
use std::io::Read;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct TestEnv {
    proxy_port: u16,
    admin_port: u16,
    admin_token: String,
    metrics: soli_proxy::SharedMetrics,
    _dir: TempDir,
}

async fn start_env(
    sites_setup: impl FnOnce(&std::path::Path),
    extra_toml: &str,
    #[cfg(feature = "scripting")] lua_on_response: Option<&str>,
) -> TestEnv {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = TempDir::new().unwrap();
    let sites = dir.path().join("sites");
    std::fs::create_dir_all(&sites).unwrap();
    sites_setup(&sites);

    let proxy_port = common::unique_port();
    let admin_port = common::unique_port();
    let admin_token = "static-test-token-0123456789abcdef".to_string();
    let conf = dir.path().join("proxy.conf");
    std::fs::write(&conf, "").unwrap();
    let scripts_dir = dir.path().join("scripts");
    #[cfg(feature = "scripting")]
    let lua_engine = if let Some(code) = lua_on_response {
        std::fs::create_dir_all(&scripts_dir).unwrap();
        std::fs::write(scripts_dir.join("resp.lua"), code).unwrap();
        let globals = vec!["resp.lua".to_string()];
        Some(
            soli_proxy::LuaEngine::new(&scripts_dir, 1, Duration::from_millis(200), &globals)
                .unwrap(),
        )
    } else {
        None
    };
    #[cfg(not(feature = "scripting"))]
    let lua_engine = ();
    let _ = scripts_dir;

    std::fs::write(
        dir.path().join("config.toml"),
        format!(
            "[server]\nbind = \"127.0.0.1:{proxy_port}\"\nhttps_port = 0\n\
             {extra_toml}\n\
             [admin]\nbind = \"127.0.0.1:{admin_port}\"\napi_key = \"{admin_token}\"\n"
        ),
    )
    .unwrap();

    let config_manager = Arc::new(ConfigManager::new(conf.to_str().unwrap()).unwrap());
    let run_dir = dir.path().join("run");
    let port_manager = Arc::new(PortManager::new(run_dir.to_str().unwrap()).unwrap());
    let app_manager = Arc::new(
        AppManager::new(
            sites.to_str().unwrap(),
            port_manager,
            config_manager.clone(),
            false,
        )
        .unwrap(),
    );
    app_manager.discover_apps_readonly().await.unwrap();

    let metrics = new_metrics();
    let cb = Arc::new(CircuitBreaker::new(CircuitBreakerConfig::default()));
    let challenges = new_challenge_store();
    let rate_limiter = build_rate_limiter(&config_manager);
    let shutdown = ShutdownCoordinator::new();

    let proxy = ProxyServer::new(
        config_manager.clone(),
        shutdown,
        metrics.clone(),
        challenges.clone(),
        lua_engine,
        cb.clone(),
        Some(app_manager.clone()),
        rate_limiter.clone(),
    )
    .unwrap();
    let admin = Arc::new(AdminState {
        config_manager,
        metrics: metrics.clone(),
        start_time: Instant::now(),
        circuit_breaker: cb,
        app_manager: Some(app_manager),
        rate_limiter,
        tls_manager: None,
        challenge_store: Some(challenges),
    });
    tokio::spawn(async move {
        let _ = proxy.run().await;
    });
    tokio::spawn(async move {
        let _ = run_admin_server(admin).await;
    });

    for _ in 0..50 {
        if TcpStream::connect(("127.0.0.1", proxy_port)).await.is_ok()
            && TcpStream::connect(("127.0.0.1", admin_port)).await.is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    TestEnv {
        proxy_port,
        admin_port,
        admin_token,
        metrics,
        _dir: dir,
    }
}

async fn send_raw(port: u16, request: &str) -> (u16, String, Vec<u8>) {
    let mut sock = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    sock.write_all(request.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let split = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = tokio::time::timeout(Duration::from_secs(5), sock.read(&mut tmp))
            .await
            .expect("timed out reading response headers")
            .unwrap();
        assert!(n > 0, "unexpected EOF before header terminator");
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..split]).to_string();
    let mut body = buf[split + 4..].to_vec();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    if let Some(cl) = header_val(&head, "content-length").and_then(|v| v.parse::<usize>().ok()) {
        while body.len() < cl {
            let n = tokio::time::timeout(Duration::from_secs(5), sock.read(&mut tmp))
                .await
                .expect("timed out reading response body")
                .unwrap();
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(cl);
    } else if status != 304 && status != 204 {
        sock.read_to_end(&mut body).await.unwrap();
        if header_val(&head, "transfer-encoding")
            .is_some_and(|te| te.to_ascii_lowercase().contains("chunked"))
        {
            body = decode_chunked(&body);
        }
    }
    (status, head, body)
}

fn decode_chunked(mut raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = raw.windows(2).position(|w| w == b"\r\n") {
        let size_hex = std::str::from_utf8(&raw[..pos]).unwrap().trim();
        let size = usize::from_str_radix(size_hex.split(';').next().unwrap(), 16).unwrap();
        raw = &raw[pos + 2..];
        if size == 0 {
            break;
        }
        out.extend_from_slice(&raw[..size]);
        raw = &raw[size + 2..];
    }
    out
}

fn header_val<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

fn gunzip(data: &[u8]) -> String {
    let mut d = flate2::read::GzDecoder::new(data);
    let mut out = String::new();
    d.read_to_string(&mut out).unwrap();
    out
}

async fn spawn_forward_auth(status: Arc<AtomicU16>) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let code = status.load(Ordering::Relaxed);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 {code} Auth\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

#[tokio::test]
async fn static_site_enforces_basic_and_forward_auth_and_blocks_websocket() {
    let auth_status = Arc::new(AtomicU16::new(403));
    let auth_port = spawn_forward_auth(auth_status.clone()).await;
    let hash = soli_proxy::auth::hash_password("s3cret", 4);

    let env = start_env(
        |sites| {
            let basic = sites.join("basic.example.com");
            std::fs::create_dir_all(basic.join("public")).unwrap();
            std::fs::write(basic.join("public/index.html"), "PRIVATE STATIC").unwrap();
            std::fs::write(basic.join("public/public.html"), "OPEN STATIC").unwrap();
            std::fs::write(
                basic.join("app.infos"),
                format!(
                    "[static]\nroot = \"public\"\n\
                     [auth]\nnoauth = [\"/public.html\"]\n\
                     [auth.users]\nalice = \"{hash}\"\n"
                ),
            )
            .unwrap();

            let fwd = sites.join("sso.example.com");
            std::fs::create_dir_all(fwd.join("public")).unwrap();
            std::fs::write(fwd.join("public/index.html"), "SSO STATIC").unwrap();
            std::fs::write(
                fwd.join("app.infos"),
                format!(
                    "[static]\nroot = \"public\"\n\
                     [auth]\nforward = \"http://127.0.0.1:{auth_port}/check\"\n"
                ),
            )
            .unwrap();
        },
        "",
        #[cfg(feature = "scripting")]
        None,
    )
    .await;

    // Basic auth denied without credentials.
    let (status, _, body) = send_raw(
        env.proxy_port,
        "GET / HTTP/1.1\r\nHost: basic.example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 401);
    assert!(!String::from_utf8_lossy(&body).contains("PRIVATE STATIC"));

    // noauth path served open.
    let (status, _, body) = send_raw(
        env.proxy_port,
        "GET /public.html HTTP/1.1\r\nHost: basic.example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body, b"OPEN STATIC");

    // Basic auth succeeds with valid credentials and sets private Cache-Control.
    use base64::Engine as _;
    let creds = base64::engine::general_purpose::STANDARD.encode("alice:s3cret");
    let (status, head, body) = send_raw(
        env.proxy_port,
        &format!(
            "GET / HTTP/1.1\r\nHost: basic.example.com\r\nAuthorization: Basic {creds}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body, b"PRIVATE STATIC");
    assert!(header_val(&head, "cache-control")
        .unwrap()
        .contains("private"));

    // WebSocket upgrade without credentials gets 401; with credentials gets 405 (Allow: GET, HEAD).
    let (status, _, _) = send_raw(
        env.proxy_port,
        "GET /ws HTTP/1.1\r\nHost: basic.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    )
    .await;
    assert_eq!(status, 401);

    let (status, head, _) = send_raw(
        env.proxy_port,
        &format!(
            "GET /ws HTTP/1.1\r\nHost: basic.example.com\r\nAuthorization: Basic {creds}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(status, 405);
    assert_eq!(header_val(&head, "allow"), Some("GET, HEAD"));

    // Forward auth denies then allows.
    let (status, _, body) = send_raw(
        env.proxy_port,
        "GET / HTTP/1.1\r\nHost: sso.example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 403);
    assert!(!String::from_utf8_lossy(&body).contains("SSO STATIC"));

    auth_status.store(200, Ordering::Relaxed);
    let (status, _, body) = send_raw(
        env.proxy_port,
        "GET / HTTP/1.1\r\nHost: sso.example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body, b"SSO STATIC");
}

#[tokio::test]
async fn static_site_features_error_pages_maintenance_redirect_bots_compress_metrics_and_admin() {
    #[cfg(feature = "scripting")]
    let lua = Some(
        r#"function on_response(req, resp)
            resp:set_header("X-Static-Lua", "applied")
        end"#,
    );

    let env = start_env(
        |sites| {
            let docs = sites.join("docs.example.com");
            std::fs::create_dir_all(docs.join("public/evil.com")).unwrap();
            std::fs::create_dir_all(docs.join("error_pages")).unwrap();
            std::fs::write(docs.join("error_pages/404.html"), "<h1>Custom 404 {{host}}</h1>")
                .unwrap();
            std::fs::write(
                docs.join("layout.html"),
                "<!doctype html><html><head><title>{{title}}</title></head><body>{{content}}</body></html>",
            )
            .unwrap();
            std::fs::write(
                docs.join("public/big.html"),
                format!("<p>{}</p>", "hello world ".repeat(300)),
            )
            .unwrap();
            std::fs::write(
                docs.join("public/hello.md"),
                "# A & B < C\n\n[x](javascript:alert(1)) ok\n",
            )
            .unwrap();
            std::fs::write(docs.join("public/evil.com/index.html"), "ok").unwrap();
            std::fs::write(
                docs.join("app.infos"),
                "compress = true\n\
                 redirect_from = [\"old.docs.example.com\"]\n\
                 [static]\nroot = \"public\"\nmarkdown = true\nlayout = \"layout.html\"\n\
                 [bots]\nblock_agents = [\"EvilBot\"]\n",
            )
            .unwrap();

            let maint = sites.join("maint.example.com");
            std::fs::create_dir_all(maint.join("public")).unwrap();
            std::fs::write(maint.join("public/index.html"), "SHOULD NOT SHOW").unwrap();
            std::fs::write(maint.join("maintenance.flag"), "").unwrap();
            std::fs::write(maint.join("app.infos"), "[static]\nroot = \"public\"\n").unwrap();
        },
        "trusted_proxies = [\"127.0.0.1\"]\n",
        #[cfg(feature = "scripting")]
        lua,
    )
    .await;

    // 404 with Accept: text/html uses custom error page (even with Lua on_response!).
    let (status, head, body) = send_raw(
        env.proxy_port,
        "GET /nope HTTP/1.1\r\nHost: docs.example.com\r\nAccept: text/html\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 404);
    assert_eq!(
        String::from_utf8_lossy(&body),
        "<h1>Custom 404 docs.example.com</h1>"
    );
    #[cfg(feature = "scripting")]
    assert_eq!(header_val(&head, "x-static-lua"), Some("applied"));
    let _ = head;

    // 404 without Accept: text/html stays plain text.
    let (status, _, body) = send_raw(
        env.proxy_port,
        "GET /nope HTTP/1.1\r\nHost: docs.example.com\r\nAccept: */*\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 404);
    assert_eq!(body, b"Not Found\n");

    // Markdown rendered with layout, escaped title, sanitized URL.
    let (status, head, body) = send_raw(
        env.proxy_port,
        "GET /hello HTTP/1.1\r\nHost: docs.example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200);
    let html = String::from_utf8_lossy(&body);
    assert!(html.contains("<title>A &amp; B &lt; C</title>"), "{html}");
    assert!(!html.contains("javascript:"), "{html}");
    #[cfg(feature = "scripting")]
    assert_eq!(header_val(&head, "x-static-lua"), Some("applied"));
    let _ = head;

    // Open redirect blocked on //evil.com directory.
    let (status, head, _) = send_raw(
        env.proxy_port,
        "GET //evil.com HTTP/1.1\r\nHost: docs.example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 301);
    assert_eq!(header_val(&head, "location"), Some("/evil.com/"));

    // Compression + weak ETag + 304 + Range 206 uncompressed.
    let (status, head, body) = send_raw(
        env.proxy_port,
        "GET /big.html HTTP/1.1\r\nHost: docs.example.com\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(header_val(&head, "content-encoding"), Some("gzip"));
    let weak_etag = header_val(&head, "etag").unwrap().to_string();
    assert!(weak_etag.starts_with("W/\""), "{weak_etag}");
    assert!(gunzip(&body).contains("hello world"));

    let (status, _, body) = send_raw(
        env.proxy_port,
        &format!(
            "GET /big.html HTTP/1.1\r\nHost: docs.example.com\r\nIf-None-Match: {weak_etag}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(status, 304);
    assert!(body.is_empty());

    let (status, head, body) = send_raw(
        env.proxy_port,
        "GET /big.html HTTP/1.1\r\nHost: docs.example.com\r\nAccept-Encoding: gzip\r\nRange: bytes=0-9\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 206);
    assert!(header_val(&head, "content-encoding").is_none());
    assert!(header_val(&head, "content-range")
        .unwrap()
        .starts_with("bytes 0-9/"));
    assert_eq!(body, b"<p>hello w");

    // Unsatisfiable Range returns 416 with Content-Range preserved.
    let (status, head, _) = send_raw(
        env.proxy_port,
        "GET /big.html HTTP/1.1\r\nHost: docs.example.com\r\nAccept: text/html\r\nRange: bytes=999999-\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 416);
    assert!(header_val(&head, "content-range")
        .unwrap()
        .starts_with("bytes */"));

    // redirect_from works on static site.
    let (status, head, _) = send_raw(
        env.proxy_port,
        "GET /hello?x=1 HTTP/1.1\r\nHost: old.docs.example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 301);
    assert_eq!(
        header_val(&head, "location"),
        Some("https://docs.example.com/hello?x=1")
    );

    // [bots] blocks matching User-Agent (from a non-loopback client IP via trusted_proxies).
    let (status, _, _) = send_raw(
        env.proxy_port,
        "GET /hello HTTP/1.1\r\nHost: docs.example.com\r\nX-Forwarded-For: 203.0.113.10\r\nUser-Agent: EvilBot/1.0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 403);

    // maintenance.flag returns 503.
    let (status, _, body) = send_raw(
        env.proxy_port,
        "GET / HTTP/1.1\r\nHost: maint.example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 503);
    assert!(!String::from_utf8_lossy(&body).contains("SHOULD NOT SHOW"));

    // Per-app metrics attributed to static site despite having no port.
    let app_metrics = env.metrics.get_app_metrics("docs.example.com").unwrap();
    assert!(app_metrics.requests >= 6, "metrics: {app_metrics:?}");
    assert!(app_metrics.bytes_sent > 0, "metrics: {app_metrics:?}");

    // Admin API lifecycle endpoints return 409 Conflict with clear message.
    for action in ["deploy", "restart", "rollback", "stop", "sleep"] {
        let (status, _, body) = send_raw(
            env.admin_port,
            &format!(
                "POST /api/v1/apps/docs.example.com/{action} HTTP/1.1\r\nHost: localhost\r\nX-Api-Key: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                env.admin_token
            ),
        )
        .await;
        assert_eq!(status, 409, "{action}: {}", String::from_utf8_lossy(&body));
        assert!(
            String::from_utf8_lossy(&body).contains("static site"),
            "{action}: {}",
            String::from_utf8_lossy(&body)
        );
    }
}
