//! Custom HTML pages for the errors the proxy itself generates.
//!
//! The proxy's own errors — 502 when a backend is unreachable, 503 when every
//! target's circuit is open, 504 on a timeout, 421 for an unknown host, 401,
//! 413, 429… — are short plain-text bodies. With `[error_pages] dir` set, a
//! browser gets an HTML page instead:
//!
//! ```text
//! /etc/soli-proxy/errors/
//!   502.html        one status
//!   5xx.html        any other 5xx
//!   4xx.html        any other 4xx
//!   default.html    anything else
//!   waiting.html    unavailable site (built-in fallback for HTML GETs)
//!   maintenance.html  the maintenance-mode page (see `maintenance`)
//! ```
//!
//! An app can carry its own in `<site>/error_pages/`, consulted first for
//! requests to its hosts. Pages are read once, when the config is loaded (or
//! the app discovered) — never per request — and each is capped at 64 KiB.
//!
//! Only proxy-generated errors are replaced. A backend's own error page is
//! the backend's business, and a Lua `deny` carries the body its script
//! chose; `intercept_upstream_errors = true` extends the pages to backend
//! errors too. A client that does not list `text/html` in `Accept` (an API
//! client, `curl`) keeps getting the plain text.
//!
//! An app's maintenance page may also live in `<site>/public/maintenance.html`,
//! next to its code; `error_pages/maintenance.html` wins when both exist.
//!
//! Templates may use `{{status}}`, `{{reason}}`, `{{host}}`, `{{request_id}}`
//! and, in the maintenance page, `{{message}}`, `{{app}}` (the app's
//! `display_name`, else the host), `{{since}}` and `{{until}}` (RFC 3339, empty
//! when not set). Values are HTML-escaped.
//! `{{request_id}}` is the response's request-ID header (`[server]
//! request_id_header`, `X-Request-Id` by default) if it has one, else the
//! request's ID, else empty.

use crate::server::BoxBody;
use bytes::Bytes;
use hyper::header::{self, HeaderValue};
use hyper::{Request, Response, StatusCode};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// `[error_pages]` in `config.toml`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ErrorPagesConfig {
    /// Directory holding the pages. Unset: no global pages.
    pub dir: Option<PathBuf>,
    /// Also replace error responses (4xx/5xx) that came from a backend.
    /// Default `false`: a backend's error page is its own.
    pub intercept_upstream_errors: bool,
    /// The pages read from `dir` when the config was loaded.
    #[serde(skip)]
    pub pages: Option<Arc<ErrorPages>>,
}

impl ErrorPagesConfig {
    /// Read the pages from `dir`. A missing or unreadable directory, or a page
    /// over the size cap, fails the config load like any other error in it:
    /// fatal at startup, the previous config kept on a reload.
    pub fn loaded(mut self) -> anyhow::Result<Self> {
        self.pages = match &self.dir {
            Some(dir) => {
                let pages = ErrorPages::load(dir, &mut |name| {
                    crate::app::read_tenant_file(&dir.join(name), true)
                })
                .map_err(|e| anyhow::anyhow!("[error_pages] dir {}: {}", dir.display(), e))?;
                Some(Arc::new(pages))
            }
            None => None,
        };
        Ok(self)
    }
}

/// Largest total size of one app's pages. Each is also capped at 64 KiB
/// (`read_tenant_file`); this bounds what a tenant can make the proxy hold.
const MAX_APP_PAGES_BYTES: usize = 256 * 1024;

/// A set of loaded pages.
#[derive(Default)]
pub struct ErrorPages {
    by_status: HashMap<u16, String>,
    client_errors: Option<String>,
    server_errors: Option<String>,
    default: Option<String>,
    maintenance: Option<String>,
    waiting: Option<String>,
}

impl std::fmt::Debug for ErrorPages {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut statuses: Vec<_> = self.by_status.keys().collect();
        statuses.sort();
        f.debug_struct("ErrorPages")
            .field("statuses", &statuses)
            .field("4xx", &self.client_errors.is_some())
            .field("5xx", &self.server_errors.is_some())
            .field("default", &self.default.is_some())
            .field("waiting", &self.waiting.is_some())
            .field("maintenance", &self.maintenance.is_some())
            .finish()
    }
}

/// Where a file name goes, if it is a page name at all.
enum Slot {
    Status(u16),
    ClientErrors,
    ServerErrors,
    Default,
    Maintenance,
    Waiting,
}

fn slot_for(file_name: &str) -> Option<Slot> {
    let stem = file_name.strip_suffix(".html")?;
    Some(match stem {
        "4xx" => Slot::ClientErrors,
        "5xx" => Slot::ServerErrors,
        "default" => Slot::Default,
        "waiting" => Slot::Waiting,
        "maintenance" => Slot::Maintenance,
        _ if stem.len() == 3 && stem.bytes().all(|b| b.is_ascii_digit()) => {
            let status: u16 = stem.parse().ok()?;
            if !(400..=599).contains(&status) {
                return None;
            }
            Slot::Status(status)
        }
        _ => return None,
    })
}

impl ErrorPages {
    /// Read every page in `dir` through `read` (a file name to its content).
    /// Other files are ignored.
    fn load(
        dir: &Path,
        read: &mut dyn FnMut(&str) -> anyhow::Result<Option<String>>,
    ) -> anyhow::Result<Self> {
        let mut names: Vec<String> = std::fs::read_dir(dir)?
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .filter(|name| slot_for(name).is_some())
            .collect();
        names.sort();
        let mut pages = ErrorPages::default();
        for name in names {
            let Some(content) = read(&name)? else {
                continue;
            };
            match slot_for(&name).expect("filtered above") {
                Slot::Status(status) => {
                    pages.by_status.insert(status, content);
                }
                Slot::ClientErrors => pages.client_errors = Some(content),
                Slot::ServerErrors => pages.server_errors = Some(content),
                Slot::Default => pages.default = Some(content),
                Slot::Waiting => pages.waiting = Some(content),
                Slot::Maintenance => pages.maintenance = Some(content),
            }
        }
        Ok(pages)
    }

    /// Load an app's `error_pages/` directory, which its tenant controls.
    ///
    /// `Ok(None)` when there is none. With `follow_symlinks` false (multi-
    /// tenant mode) neither the directory nor a page may be a symlink: the
    /// directory is opened `O_NOFOLLOW` and its pages read through that open
    /// descriptor (`/proc/self/fd/N/<page>`), so swapping the directory for a
    /// symlink after the check cannot redirect the reads to a file the tenant
    /// should not see — and then serve it as their error page. Each page goes
    /// through `read_tenant_file` (regular files only, non-blocking open,
    /// 64 KiB), and an app's pages together are capped at 256 KiB.
    pub fn load_for_site(site: &Path, follow_symlinks: bool) -> anyhow::Result<Option<Self>> {
        let mut total = 0;
        let mut pages = Self::load_site_dir(site, follow_symlinks, &mut total)?;
        let mut public = |name| {
            capped(
                &mut total,
                read_site_file(site, "public", name, follow_symlinks)?,
            )
        };
        // The page an app ships with its code, when `error_pages/` has none.
        if pages.as_ref().is_none_or(|p| p.maintenance.is_none()) {
            if let Some(page) = public("maintenance.html")? {
                pages.get_or_insert_with(Self::default).maintenance = Some(page);
            }
        }
        if pages.as_ref().is_none_or(|p| p.waiting.is_none()) {
            if let Some(page) = public("waiting.html")? {
                pages.get_or_insert_with(Self::default).waiting = Some(page);
            }
        }
        Ok(pages)
    }

    fn load_site_dir(
        site: &Path,
        follow_symlinks: bool,
        total: &mut usize,
    ) -> anyhow::Result<Option<Self>> {
        let dir = site.join("error_pages");
        if follow_symlinks {
            if !dir.is_dir() {
                return Ok(None);
            }
            return Self::load_capped(&dir, true, total).map(Some);
        }
        let handle = match open_dir_nofollow(&dir) {
            Ok(Some(handle)) => handle,
            Ok(None) => return Ok(None),
            Err(e) => anyhow::bail!("{}: {}", dir.display(), e),
        };
        let via_fd = PathBuf::from(format!("/proc/self/fd/{}", handle.as_raw()));
        Self::load_capped(&via_fd, false, total).map(Some)
    }

    fn load_capped(dir: &Path, follow_symlinks: bool, total: &mut usize) -> anyhow::Result<Self> {
        Self::load(dir, &mut |name| {
            capped(
                total,
                crate::app::read_tenant_file(&dir.join(name), follow_symlinks)?,
            )
        })
    }

    pub fn is_empty(&self) -> bool {
        self.by_status.is_empty()
            && self.client_errors.is_none()
            && self.server_errors.is_none()
            && self.default.is_none()
            && self.maintenance.is_none()
            && self.waiting.is_none()
    }

    /// The page for `status`: its own, then its class's, then the default.
    pub fn for_status(&self, status: u16) -> Option<&str> {
        self.by_status
            .get(&status)
            .or(match status {
                400..=499 => self.client_errors.as_ref(),
                500..=599 => self.server_errors.as_ref(),
                _ => None,
            })
            .or(self.default.as_ref())
            .map(String::as_str)
    }

    pub fn maintenance(&self) -> Option<&str> {
        self.maintenance.as_deref()
    }
}

fn capped(total: &mut usize, content: Option<String>) -> anyhow::Result<Option<String>> {
    if let Some(ref c) = content {
        *total += c.len();
        if *total > MAX_APP_PAGES_BYTES {
            anyhow::bail!(
                "pages total more than {} bytes; the rest are ignored",
                MAX_APP_PAGES_BYTES
            );
        }
    }
    Ok(content)
}

/// An open directory descriptor, closed on drop.
struct DirFd(std::fs::File);

impl DirFd {
    fn as_raw(&self) -> i32 {
        use std::os::fd::AsRawFd;
        self.0.as_raw_fd()
    }
}

/// Open `dir` as a directory without following a symlink in its last
/// component. `Ok(None)` when it does not exist.
fn open_dir_nofollow(dir: &Path) -> std::io::Result<Option<DirFd>> {
    use std::os::unix::fs::OpenOptionsExt;
    match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)
    {
        Ok(file) => Ok(Some(DirFd(file))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) if matches!(e.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) => Err(
            std::io::Error::other("not a directory, or a symlink (not followed)"),
        ),
        Err(e) => Err(e),
    }
}

/// Read `<site>/<dir>/<name>` as a tenant file: a regular file, 64 KiB at
/// most. Without `follow_symlinks` (multi-tenant), `<dir>` is opened without
/// following a symlink and the file is read through that descriptor, so a
/// tenant cannot point it at a file of the host's.
pub(crate) fn read_site_file(
    site: &Path,
    dir: &str,
    name: &str,
    follow_symlinks: bool,
) -> anyhow::Result<Option<String>> {
    let dir_path = site.join(dir);
    if follow_symlinks {
        if !dir_path.is_dir() {
            return Ok(None);
        }
        return crate::app::read_tenant_file(&dir_path.join(name), true);
    }
    let handle = match open_dir_nofollow(&dir_path) {
        Ok(Some(handle)) => handle,
        Ok(None) => return Ok(None),
        Err(e) => anyhow::bail!("{}: {}", dir_path.display(), e),
    };
    let via_fd = PathBuf::from(format!("/proc/self/fd/{}/{}", handle.as_raw(), name));
    crate::app::read_tenant_file(&via_fd, false)
}

/// [`read_site_file`] for bytes, up to `max_bytes`: a maintenance page's
/// stylesheet or logo.
pub(crate) fn read_site_bytes(
    site: &Path,
    dir: &str,
    name: &str,
    follow_symlinks: bool,
    max_bytes: u64,
) -> anyhow::Result<Option<Vec<u8>>> {
    let dir_path = site.join(dir);
    if follow_symlinks {
        if !dir_path.is_dir() {
            return Ok(None);
        }
        return crate::app::read_tenant_bytes(&dir_path.join(name), true, max_bytes);
    }
    let handle = match open_dir_nofollow(&dir_path) {
        Ok(Some(handle)) => handle,
        Ok(None) => return Ok(None),
        Err(e) => anyhow::bail!("{}: {}", dir_path.display(), e),
    };
    let via_fd = PathBuf::from(format!("/proc/self/fd/{}/{}", handle.as_raw(), name));
    crate::app::read_tenant_bytes(&via_fd, false, max_bytes)
}

/// The values a page is filled with.
#[derive(Default)]
pub(crate) struct PageVars<'a> {
    pub status: StatusCode,
    pub host: &'a str,
    pub request_id: &'a str,
    pub message: &'a str,
    /// The maintenance page's `{{app}}`, `{{since}}` and `{{until}}`.
    pub app: &'a str,
    pub since: &'a str,
    pub until: &'a str,
}

/// Fill a template's `{{variables}}`, escaping each value. Unknown
/// `{{names}}` are left as written.
pub(crate) fn render(template: &str, vars: &PageVars<'_>) -> String {
    let mut out = String::with_capacity(template.len() + 64);
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            out.push_str(&rest[start..]);
            return out;
        };
        let name = after[..end].trim();
        let value: Option<&str> = match name {
            "status" => Some(vars.status.as_str()),
            "reason" => Some(vars.status.canonical_reason().unwrap_or("")),
            "host" => Some(vars.host),
            "request_id" => Some(vars.request_id),
            "message" => Some(vars.message),
            "app" => Some(vars.app),
            "since" => Some(vars.since),
            "until" => Some(vars.until),
            _ => None,
        };
        match value {
            Some(v) => super::push_html_escaped(&mut out, v),
            None => out.push_str(&rest[start..start + 2 + end + 2]),
        }
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    out
}

/// Longest client-supplied value (`Host`, `X-Request-Id`) put into a page.
const MAX_VAR_LEN: usize = 256;

fn header_str(v: Option<&HeaderValue>) -> &str {
    let s = v.and_then(|v| v.to_str().ok()).unwrap_or("");
    match s.char_indices().nth(MAX_VAR_LEN) {
        Some((i, _)) => &s[..i],
        None => s,
    }
}

/// Distinguish open circuits and apps without a live slot from unrelated
/// 503s (authentication) and 421s (unknown host).
#[derive(Clone, Copy)]
pub(crate) struct Unavailable;

pub struct ErrorCtx {
    get: bool,
    language: Option<HeaderValue>,
    host: Option<HeaderValue>,
    request_id: Option<HeaderValue>,
    /// Set when some app has pages: looked up by host, on the error path only.
    apps: Option<Arc<crate::app::AppManager>>,
    /// What the static rules made of the request, so the app whose pages are
    /// used is the app that served it (see `AppManager::serving_route`).
    rule: crate::app::StaticRoute,
}

/// Capture what a page will need, if a page could be served at all.
pub fn capture<B>(
    req: &Request<B>,
    config: &crate::config::Config,
    apps: Option<&Arc<crate::app::AppManager>>,
) -> Option<ErrorCtx> {
    let apps = apps.filter(|m| m.any_error_pages()).cloned();
    let get = req.method() == hyper::Method::GET;
    if (!get && config.error_pages.pages.is_none() && apps.is_none())
        || !super::accepts_html(req.headers())
    {
        return None;
    }
    let host = req.headers().get(header::HOST).cloned().or_else(|| {
        req.uri()
            .authority()
            .and_then(|a| HeaderValue::from_str(a.as_str()).ok())
    });
    // Only worth a routing match when an app could have pages for the host.
    let rule = match apps {
        Some(_) => crate::server::static_route(req, &config.rules),
        None => crate::app::StaticRoute::None,
    };
    Some(ErrorCtx {
        get,
        language: req.headers().get(header::ACCEPT_LANGUAGE).cloned(),
        host,
        // The ID the door stamped, under whatever `request_id_header` names
        // (it used to be read from `X-Request-Id` whatever the setting).
        request_id: crate::edge::request_id(req.extensions())
            .or_else(|| {
                config
                    .server
                    .edge
                    .request_id_header
                    .0
                    .as_ref()
                    .and_then(|name| req.headers().get(name))
            })
            .cloned(),
        apps,
        rule,
    })
}

/// The pages of the app serving `host`, if it has any — the app that serves
/// the request, not merely one that claims the hostname: a tenant's derived
/// claim on an apex the operator's rule serves gets no say in its errors.
pub(crate) fn app_pages(
    apps: &crate::app::AppManager,
    host_header: &str,
    rule: crate::app::StaticRoute,
) -> Option<Arc<ErrorPages>> {
    let host = crate::server::host_without_port(host_header);
    apps.serving_route(host, rule)?.error_pages.clone()
}

/// Replace a proxy-generated error's body with its page, when there is one.
pub fn apply(
    result: Result<Response<BoxBody>, hyper::Error>,
    ctx: Option<ErrorCtx>,
    config: &crate::config::Config,
) -> Result<Response<BoxBody>, hyper::Error> {
    let resp = result?;
    let Some(ctx) = ctx else {
        return Ok(resp);
    };
    let status = resp.status();
    if !status.is_client_error() && !status.is_server_error() {
        return Ok(resp);
    }
    let replaceable = match super::tag(&resp).and_then(|t| t.owner) {
        None => true,
        Some(super::BodyOwner::Upstream) => config.error_pages.intercept_upstream_errors,
        Some(super::BodyOwner::Script | super::BodyOwner::Rendered) => false,
    };
    if !replaceable {
        return Ok(resp);
    }
    let host = header_str(ctx.host.as_ref());
    let app_pages = ctx
        .apps
        .as_deref()
        .and_then(|m| app_pages(m, host, ctx.rule));
    // Refresh only safe navigations, never a form submission or an
    // intercepted backend error. Existing status pages remain authoritative.
    let unavailable = ctx.get
        && super::tag(&resp).is_none()
        && (matches!(status.as_u16(), 502 | 504)
            || resp.extensions().get::<Unavailable>().is_some());
    let custom = [app_pages.as_deref(), config.error_pages.pages.as_deref()]
        .into_iter()
        .flatten()
        .find_map(|pages| {
            if unavailable && !pages.by_status.contains_key(&status.as_u16()) {
                if let Some(page) = pages.waiting.as_deref() {
                    return Some((page, true));
                }
            }
            pages.for_status(status.as_u16()).map(|page| (page, false))
        });
    let builtin;
    let (template, refresh) = match custom {
        Some(page) => page,
        None if unavailable => {
            builtin = waiting_page(super::maintenance::preferred_language(
                ctx.language.as_ref(),
                &config.maintenance.language,
            ));
            (builtin.as_str(), true)
        }
        None => return Ok(resp),
    };
    let id_header = config.server.edge.request_id_header.0.as_ref();
    let request_id = header_str(
        id_header
            .and_then(|name| resp.headers().get(name))
            .or(ctx.request_id.as_ref()),
    )
    .to_string();
    let html = render(
        template,
        &PageVars {
            status,
            host,
            request_id: &request_id,
            message: "",
            ..PageVars::default()
        },
    );
    let mut response = html_response(resp, html);
    if refresh {
        response
            .headers_mut()
            .insert("refresh", HeaderValue::from_static("10"));
    }
    Ok(response)
}

fn waiting_page(language: super::maintenance::Lang) -> String {
    use super::maintenance::Lang;
    let (lang, title, detail, retry) = match language {
        Lang::Fr => (
            "fr",
            "Le site ne répond pas encore",
            "Nouvelle tentative automatique dans 10 secondes.",
            "Réessayer maintenant",
        ),
        Lang::En => (
            "en",
            "The site isn’t responding yet",
            "We’ll try again automatically in 10 seconds.",
            "Try again now",
        ),
    };
    include_str!("waiting.html")
        .replace("@lang@", lang)
        .replace("@title@", title)
        .replace("@detail@", detail)
        .replace("@retry@", retry)
}

/// `resp` with `html` as its body: its status and its other headers
/// (`Retry-After`, `WWW-Authenticate`, `Allow`…) are kept.
pub(crate) fn html_response(resp: Response<BoxBody>, html: String) -> Response<BoxBody> {
    let (mut parts, _) = resp.into_parts();
    let headers = &mut parts.headers;
    // Whatever described the body that is being replaced — a backend's, under
    // `intercept_upstream_errors` — describes nothing now: its encoding, its
    // validators (a cache would revalidate the page against the backend's
    // ETag), a download name, a byte range.
    for name in [
        header::CONTENT_ENCODING,
        header::ETAG,
        header::LAST_MODIFIED,
        header::CONTENT_DISPOSITION,
        header::CONTENT_RANGE,
    ] {
        headers.remove(name);
    }
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(html.len()));
    headers
        .entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    Response::from_parts(parts, crate::server::full(Bytes::from(html)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    fn vars(status: u16) -> PageVars<'static> {
        PageVars {
            status: StatusCode::from_u16(status).unwrap(),
            host: "<b>evil.example</b>",
            request_id: "abc\"123",
            message: "",
            ..PageVars::default()
        }
    }

    #[test]
    fn templates_fill_and_escape() {
        let out = render(
            "<h1>{{status}} {{ reason }}</h1><p>{{host}}</p><i>{{request_id}}</i>{{unknown}}{{",
            &vars(502),
        );
        assert_eq!(
            out,
            "<h1>502 Bad Gateway</h1><p>&lt;b&gt;evil.example&lt;/b&gt;</p>\
             <i>abc&quot;123</i>{{unknown}}{{"
        );
    }

    #[test]
    fn page_names_map_to_slots() {
        assert!(matches!(slot_for("502.html"), Some(Slot::Status(502))));
        assert!(matches!(slot_for("4xx.html"), Some(Slot::ClientErrors)));
        assert!(matches!(
            slot_for("maintenance.html"),
            Some(Slot::Maintenance)
        ));
        assert!(slot_for("302.html").is_none());
        assert!(slot_for("502.htm").is_none());
        assert!(slot_for("index.html").is_none());
        assert!(slot_for("5022.html").is_none());
    }

    fn write(dir: &Path, name: &str, content: &str) {
        std::fs::write(dir.join(name), content).unwrap();
    }

    #[test]
    fn an_app_maintenance_page_can_live_in_public() {
        let site = tempfile::tempdir().unwrap();
        assert!(ErrorPages::load_for_site(site.path(), true)
            .unwrap()
            .is_none());

        std::fs::create_dir_all(site.path().join("public")).unwrap();
        write(
            &site.path().join("public"),
            "maintenance.html",
            "from public",
        );
        for follow in [true, false] {
            let pages = ErrorPages::load_for_site(site.path(), follow)
                .unwrap()
                .unwrap();
            assert_eq!(pages.maintenance(), Some("from public"), "follow={follow}");
        }

        // error_pages/ is the more specific place, and wins.
        std::fs::create_dir_all(site.path().join("error_pages")).unwrap();
        write(
            &site.path().join("error_pages"),
            "maintenance.html",
            "from error_pages",
        );
        let pages = ErrorPages::load_for_site(site.path(), true)
            .unwrap()
            .unwrap();
        assert_eq!(pages.maintenance(), Some("from error_pages"));
    }

    #[test]
    fn maintenance_templates_get_app_since_and_until() {
        let html = render(
            "{{app}}|{{since}}|{{until}}|{{message}}",
            &PageVars {
                app: "La <Boutique>",
                since: "2026-10-06T12:00:00Z",
                until: "2026-10-06T14:30:00Z",
                message: "m",
                ..PageVars::default()
            },
        );
        assert_eq!(
            html,
            "La &lt;Boutique&gt;|2026-10-06T12:00:00Z|2026-10-06T14:30:00Z|m"
        );
    }

    #[test]
    fn lookup_falls_back_from_status_to_class_to_default() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "502.html", "five-oh-two");
        write(dir.path(), "5xx.html", "server");
        write(dir.path(), "default.html", "anything");
        write(dir.path(), "notes.txt", "ignored");
        let config = ErrorPagesConfig {
            dir: Some(dir.path().to_path_buf()),
            ..Default::default()
        }
        .loaded()
        .unwrap();
        let pages = config.pages.unwrap();
        assert_eq!(pages.for_status(502), Some("five-oh-two"));
        assert_eq!(pages.for_status(504), Some("server"));
        assert_eq!(pages.for_status(404), Some("anything"));
        assert_eq!(pages.maintenance(), None);
    }

    #[test]
    fn a_missing_or_oversized_global_dir_fails_the_load() {
        let config = ErrorPagesConfig {
            dir: Some(PathBuf::from("/nonexistent/soli-error-pages")),
            ..Default::default()
        };
        assert!(config.loaded().is_err());

        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "502.html", &"x".repeat(65 * 1024));
        let config = ErrorPagesConfig {
            dir: Some(dir.path().to_path_buf()),
            ..Default::default()
        };
        assert!(config.loaded().is_err());
    }

    #[test]
    fn tenant_pages_refuse_symlinks_in_multi_tenant_mode() {
        let site = tempfile::tempdir().unwrap();
        let secret = tempfile::tempdir().unwrap();
        write(secret.path(), "502.html", "operator secret");

        // The directory itself a symlink to somewhere else.
        std::os::unix::fs::symlink(secret.path(), site.path().join("error_pages")).unwrap();
        assert!(ErrorPages::load_for_site(site.path(), false).is_err());
        // Single-tenant: the operator wrote it, the link is followed.
        let pages = ErrorPages::load_for_site(site.path(), true)
            .unwrap()
            .unwrap();
        assert_eq!(pages.for_status(502), Some("operator secret"));

        // A page that is a symlink.
        std::fs::remove_file(site.path().join("error_pages")).unwrap();
        std::fs::create_dir(site.path().join("error_pages")).unwrap();
        std::os::unix::fs::symlink(
            secret.path().join("502.html"),
            site.path().join("error_pages/502.html"),
        )
        .unwrap();
        assert!(ErrorPages::load_for_site(site.path(), false).is_err());

        // A plain page loads.
        std::fs::remove_file(site.path().join("error_pages/502.html")).unwrap();
        write(&site.path().join("error_pages"), "503.html", "tenant page");
        let pages = ErrorPages::load_for_site(site.path(), false)
            .unwrap()
            .unwrap();
        assert_eq!(pages.for_status(503), Some("tenant page"));

        // No directory at all.
        let empty = tempfile::tempdir().unwrap();
        assert!(ErrorPages::load_for_site(empty.path(), false)
            .unwrap()
            .is_none());
    }

    #[test]
    fn tenant_pages_are_capped_in_total() {
        let site = tempfile::tempdir().unwrap();
        let dir = site.path().join("error_pages");
        std::fs::create_dir(&dir).unwrap();
        for status in 500..504 {
            write(&dir, &format!("{status}.html"), &"x".repeat(60 * 1024));
        }
        std::fs::create_dir(site.path().join("public")).unwrap();
        write(
            &site.path().join("public"),
            "waiting.html",
            &"x".repeat(20 * 1024),
        );
        assert!(ErrorPages::load_for_site(site.path(), false).is_err());
    }

    fn config_with(dir: &Path, intercept: bool) -> crate::config::Config {
        let mut config = crate::response::test_config();
        config.error_pages = ErrorPagesConfig {
            dir: Some(dir.to_path_buf()),
            intercept_upstream_errors: intercept,
            pages: None,
        }
        .loaded()
        .unwrap();
        config
    }

    fn request(accept: &str) -> Request<()> {
        Request::builder()
            .uri("/x")
            .header("host", "site.example")
            .header("accept", accept)
            .header("x-request-id", "req-1")
            .body(())
            .unwrap()
    }

    fn error(status: u16) -> Response<BoxBody> {
        let mut resp = Response::new(crate::server::full("Bad Gateway"));
        *resp.status_mut() = StatusCode::from_u16(status).unwrap();
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        resp
    }

    async fn body(resp: Response<BoxBody>) -> String {
        String::from_utf8(
            resp.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn waiting_only_refreshes_unavailable_html_gets() {
        let config = crate::response::test_config();
        let mut html = request("text/html");
        for status in [502, 504, 503, 421] {
            let mut resp = error(status);
            if matches!(status, 503 | 421) {
                resp.extensions_mut().insert(Unavailable);
            }
            let resp = apply(Ok(resp), capture(&html, &config, None), &config).unwrap();
            assert_eq!(resp.status(), status);
            assert_eq!(resp.headers()["refresh"], "10");
            assert_eq!(resp.headers()["retry-after"], "1");
            assert!(body(resp).await.contains("Try again now"));
        }
        for status in [421, 503] {
            let resp = apply(Ok(error(status)), capture(&html, &config, None), &config).unwrap();
            assert!(!resp.headers().contains_key("refresh"));
        }
        let mut upstream = error(502);
        super::super::mark_upstream(&mut upstream, None);
        let resp = apply(Ok(upstream), capture(&html, &config, None), &config).unwrap();
        assert_eq!(body(resp).await, "Bad Gateway");
        *html.method_mut() = hyper::Method::POST;
        assert!(capture(&html, &config, None).is_none());
    }

    #[tokio::test]
    async fn only_proxy_errors_are_replaced_and_only_for_html_clients() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "5xx.html",
            "<p>{{status}} on {{host}} ({{request_id}})</p>",
        );
        let config = config_with(dir.path(), false);
        let html = request("text/html,*/*;q=0.8");

        // A proxy-generated 502 for a browser: the page.
        let ctx = capture(&html, &config, None);
        let resp = apply(Ok(error(502)), ctx, &config).unwrap();
        assert_eq!(resp.status(), 502);
        assert_eq!(
            resp.headers()[header::CONTENT_TYPE],
            "text/html; charset=utf-8"
        );
        assert_eq!(
            resp.headers()[header::RETRY_AFTER],
            "1",
            "other headers kept"
        );
        assert_eq!(body(resp).await, "<p>502 on site.example (req-1)</p>");

        // An API client: plain text, as before.
        assert!(capture(&request("application/json"), &config, None).is_none());

        // A backend's own 502: left alone.
        let mut upstream = error(502);
        crate::response::mark_upstream(&mut upstream, None);
        let resp = apply(Ok(upstream), capture(&html, &config, None), &config).unwrap();
        assert_eq!(body(resp).await, "Bad Gateway");

        // A Lua deny: left alone.
        let mut denied = error(503);
        crate::response::mark_owned(&mut denied, crate::response::BodyOwner::Script);
        let resp = apply(Ok(denied), capture(&html, &config, None), &config).unwrap();
        assert_eq!(body(resp).await, "Bad Gateway");

        // A success is never touched; a 4xx without a page neither.
        let ok = Response::new(crate::server::full("fine"));
        let resp = apply(Ok(ok), capture(&html, &config, None), &config).unwrap();
        assert_eq!(body(resp).await, "fine");
        let resp = apply(Ok(error(404)), capture(&html, &config, None), &config).unwrap();
        assert_eq!(body(resp).await, "Bad Gateway");

        // The response's own X-Request-Id wins over the request's.
        let mut with_id = error(504);
        with_id
            .headers_mut()
            .insert("x-request-id", HeaderValue::from_static("resp-9"));
        let resp = apply(Ok(with_id), capture(&html, &config, None), &config).unwrap();
        assert_eq!(body(resp).await, "<p>504 on site.example (resp-9)</p>");

        // intercept_upstream_errors extends the pages to backend errors.
        let config = config_with(dir.path(), true);
        let mut upstream = error(500);
        crate::response::mark_upstream(&mut upstream, None);
        let resp = apply(Ok(upstream), capture(&html, &config, None), &config).unwrap();
        assert_eq!(body(resp).await, "<p>500 on site.example (req-1)</p>");

        // What described the backend's body goes with it.
        let mut upstream = error(500);
        for (name, value) in [
            ("etag", "\"v1\""),
            ("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT"),
            ("content-disposition", "attachment; filename=x.bin"),
            ("content-range", "bytes 0-1/2"),
            ("content-encoding", "gzip"),
        ] {
            upstream
                .headers_mut()
                .insert(name, HeaderValue::from_static(value));
        }
        crate::response::mark_upstream(&mut upstream, None);
        let resp = apply(Ok(upstream), capture(&html, &config, None), &config).unwrap();
        for name in [
            "etag",
            "last-modified",
            "content-disposition",
            "content-range",
            "content-encoding",
        ] {
            assert!(resp.headers().get(name).is_none(), "{name} kept");
        }
        assert_eq!(resp.headers()[header::RETRY_AFTER], "1");
    }
}
