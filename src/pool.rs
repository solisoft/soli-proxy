use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

/// Error type for outbound proxy request bodies (Incoming map + size limits).
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Type-erased request body used when forwarding to backends.
pub type ProxyRequestBody = http_body_util::combinators::BoxBody<Bytes, BoxError>;

/// The hyper client type used to proxy requests to backends.
/// The `HttpsConnector` wrapper handles both `http://` and `https://`
/// targets (TLS via rustls with webpki roots).
pub type ProxyClient = Client<HttpsConnector<TcpConnector>, ProxyRequestBody>;

/// An error reading the *inbound* request body — the client reset the
/// stream, closed the connection mid-upload, or sent a malformed chunk.
///
/// Wrapping the client side's errors in their own type is what lets a failed
/// backend request be attributed: when `client.request` fails because this
/// body failed, the backend did nothing wrong. Without the distinction a
/// client that starts uploads and aborts them counts as backend failures, and
/// five of them trip a healthy backend's circuit breaker — or, for an app,
/// trigger a failover to the standby.
#[derive(Debug)]
pub struct ClientBodyError(pub BoxError);

impl std::fmt::Display for ClientBodyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "client request body: {}", self.0)
    }
}

impl std::error::Error for ClientBodyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.0.as_ref())
    }
}

/// Wrap an inbound `Incoming` body for outbound proxying, optionally enforcing
/// a hard byte cap as frames are streamed (covers HTTP/2 and chunked bodies
/// that omit or understate `Content-Length`). Read errors are tagged as
/// `ClientBodyError` (see there).
pub fn proxy_request_body(body: Incoming, max_size: Option<usize>) -> ProxyRequestBody {
    let body = body.map_err(|e| ClientBodyError(Box::new(e)));
    match max_size {
        // `Limited`'s error type is already `BoxError`.
        Some(max) => http_body_util::Limited::new(body, max).boxed(),
        None => body.map_err(|e| -> BoxError { Box::new(e) }).boxed(),
    }
}

/// True when a `client.request` failure was caused by the inbound request
/// body — the client aborted or reset its upload, or it hit
/// `max_request_size` — rather than by the backend. Callers use it to keep
/// such failures out of the circuit breaker and app failover.
pub fn is_client_body_error(err: &(dyn std::error::Error + 'static)) -> bool {
    if is_body_limit_error(err) {
        return true;
    }
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = source {
        if e.downcast_ref::<ClientBodyError>().is_some() {
            return true;
        }
        source = e.source();
    }
    false
}

/// True when a client.request failure was caused by the inbound body exceeding
/// `max_request_size` (streamed limit), so callers can return 413 instead of 502.
pub fn is_body_limit_error(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = source {
        // Primary: the concrete type surfaced by `http_body_util::Limited`.
        if e.downcast_ref::<http_body_util::LengthLimitError>()
            .is_some()
        {
            return true;
        }
        // Fallback: intermediate layers may box the error behind `Box<dyn Error>`
        // so the concrete type is hidden; match its Display as a backstop.
        if e.to_string().contains("length limit exceeded") {
            return true;
        }
        source = e.source();
    }
    false
}

/// A shared connection pool for proxying HTTP requests to backends.
///
/// Wraps a hyper `Client` which maintains its own internal pool of
/// keep-alive connections (configured via `pool_max_idle_per_host` and
/// `pool_idle_timeout`). Cloning is cheap — all clones share the same
/// underlying pool — so a single `ConnectionPool` can be handed out
/// to every accept loop / task.
#[derive(Clone)]
pub struct ConnectionPool {
    client: ProxyClient,
}

/// Connect timeout of an upstream connection when neither `[upstream]
/// connect_timeout` nor the route's `@connect_timeout` says otherwise.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Where a [`TcpConnector`] takes its connect timeout from.
#[derive(Clone)]
pub enum ConnectTimeout {
    /// Always this long: a rule's dedicated client, built for one option set.
    Fixed(Duration),
    /// Asked anew on every connect: the shared pool, which is built once at
    /// startup and outlives reloads, reads `[upstream] connect_timeout` from
    /// the configuration in force.
    Live(Arc<dyn Fn() -> Duration + Send + Sync>),
}

/// The TCP connector every backend client starts from: hyper's
/// `HttpConnector` (and its errors, which the retry logic classifies), with a
/// connect timeout that may follow the live configuration.
#[derive(Clone)]
pub struct TcpConnector {
    timeout: ConnectTimeout,
    /// The connector for a `Fixed` timeout, built once.
    fixed: Option<HttpConnector>,
}

impl TcpConnector {
    pub fn new(timeout: ConnectTimeout) -> Self {
        let fixed = match &timeout {
            ConnectTimeout::Fixed(d) => Some(http_connector(*d)),
            ConnectTimeout::Live(_) => None,
        };
        Self { timeout, fixed }
    }
}

impl tower::Service<hyper::Uri> for TcpConnector {
    type Response = <HttpConnector as tower::Service<hyper::Uri>>::Response;
    type Error = <HttpConnector as tower::Service<hyper::Uri>>::Error;
    type Future = <HttpConnector as tower::Service<hyper::Uri>>::Future;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        // `HttpConnector` (with the getaddrinfo resolver) is always ready.
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, dst: hyper::Uri) -> Self::Future {
        match (&self.fixed, &self.timeout) {
            (Some(connector), _) => connector.clone().call(dst),
            // A fresh connector per connection — an `Arc` and a resolver
            // handle, nothing next to a TCP handshake — so a reload that
            // changes the timeout applies to the next connection.
            (None, ConnectTimeout::Live(current)) => http_connector(current()).call(dst),
            (None, ConnectTimeout::Fixed(d)) => http_connector(*d).call(dst),
        }
    }
}

/// A TCP connector with a fixed connect timeout.
pub(crate) fn tcp_connector(connect_timeout: Duration) -> TcpConnector {
    TcpConnector::new(ConnectTimeout::Fixed(connect_timeout))
}

fn http_connector(connect_timeout: Duration) -> HttpConnector {
    let mut connector = HttpConnector::new();
    connector.set_nodelay(true);
    connector.set_keepalive(Some(Duration::from_secs(30)));
    connector.set_connect_timeout(Some(connect_timeout));
    // Let https:// URIs through to the TLS layer above instead of
    // rejecting them at connect time.
    connector.enforce_http(false);
    connector
}

/// The pool settings every backend client shares — the shared pool below and
/// the dedicated clients of `crate::upstream` alike.
pub(crate) fn client_builder() -> hyper_util::client::legacy::Builder {
    let mut builder = Client::builder(TokioExecutor::new());
    builder
        // A pool timer is REQUIRED for `pool_idle_timeout` to take effect
        // (hyper-util docs). Without it the idle timeout is a silent no-op:
        // idle connections are never recycled by age, so the pool keeps
        // handing out keep-alive connections the backend has already closed.
        // Reusing such a half-closed socket stalls the request for seconds
        // (until TCP gives up and hyper retries) — observed as intermittent
        // multi-second hangs on otherwise-fast AJAX/asset requests.
        .pool_timer(TokioTimer::new())
        // Recycle idle connections well before typical backend keep-alive
        // timeouts (Cowboy/Bandit/nginx default to ~60s) so the proxy always
        // drops a connection before the backend does, avoiding the stale-
        // reuse race. Backends are usually localhost, so reconnecting is
        // cheap. If a backend uses a very short keep-alive (e.g. Node's 5s
        // default), lower this below it or raise the backend's.
        .pool_idle_timeout(Duration::from_secs(15))
        // Cap idle sockets per backend host so a multi-tenant deploy with
        // many origins cannot grow unbounded keep-alive pools. 256 rather
        // than 64: under a burst one busy backend easily has more than 64
        // requests in flight, and every one beyond the cap had its socket
        // closed on completion and paid a fresh connect on the next request.
        .pool_max_idle_per_host(256);
    builder
}

impl ConnectionPool {
    /// Create a new connection pool with sensible defaults for reverse
    /// proxying, connecting within [`DEFAULT_CONNECT_TIMEOUT`].
    pub fn new() -> Self {
        Self::with_connect_timeout(ConnectTimeout::Fixed(DEFAULT_CONNECT_TIMEOUT))
    }

    /// The same, with its connect timeout from `timeout` — the server passes
    /// a `Live` one reading `[upstream] connect_timeout`.
    pub fn with_connect_timeout(timeout: ConnectTimeout) -> Self {
        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_webpki_roots()
            .https_or_http()
            .enable_http1()
            .wrap_connector(TcpConnector::new(timeout));

        let client = client_builder().build(https);

        Self { client }
    }

    /// Get a clone of the underlying hyper client.
    ///
    /// The returned client shares the same connection pool as all other
    /// clones, so idle connections are reused transparently.
    pub fn client(&self) -> ProxyClient {
        self.client.clone()
    }
}

impl Default for ConnectionPool {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pool_creation_and_clone() {
        // The TLS connector needs a process-default crypto provider (main.rs
        // installs it at startup; tests must do it themselves).
        let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
        let pool = ConnectionPool::new();
        // Cloning should be cheap (Arc under the hood)
        let _pool2 = pool.clone();
        // Getting a client should succeed
        let _client = pool.client();
    }

    #[test]
    fn is_body_limit_error_detects_length_limit() {
        #[derive(Debug)]
        struct Fake;
        impl std::fmt::Display for Fake {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "length limit exceeded")
            }
        }
        impl std::error::Error for Fake {}
        let err: BoxError = Box::new(Fake);
        assert!(is_body_limit_error(err.as_ref()));
    }

    #[derive(Debug)]
    struct Wrapper(BoxError);
    impl std::fmt::Display for Wrapper {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "client error (SendRequest)")
        }
    }
    impl std::error::Error for Wrapper {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(self.0.as_ref())
        }
    }

    #[test]
    fn client_body_error_is_found_through_the_chain() {
        // hyper-util wraps hyper's error which wraps the body's: the tag must
        // be found however deep it sits.
        let reset = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
        let tagged: BoxError = Box::new(ClientBodyError(Box::new(reset)));
        let err = Wrapper(Box::new(Wrapper(tagged)));
        assert!(is_client_body_error(&err));
    }

    #[test]
    fn backend_failure_is_not_a_client_body_error() {
        let refused = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
        let err = Wrapper(Box::new(refused));
        assert!(!is_client_body_error(&err));
    }

    #[test]
    fn is_body_limit_error_ignores_unrelated() {
        #[derive(Debug)]
        struct Other;
        impl std::fmt::Display for Other {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "connection reset")
            }
        }
        impl std::error::Error for Other {}
        let err: BoxError = Box::new(Other);
        assert!(!is_body_limit_error(err.as_ref()));
    }
}
