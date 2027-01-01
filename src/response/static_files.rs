//! Static site serving (`[static]` in `app.infos`).
//!
//! Serves files straight from disk in bounded chunks — never loading a whole
//! asset into memory — with optional on-demand Markdown rendering via
//! `pulldown-cmark`.
//!
//! Resource bounds for Markdown rendering (otherwise concurrent renders inflate
//! memory sharply, just like a dedicated dynamic worker):
//! - Source files are capped at [`MAX_MARKDOWN_SOURCE_BYTES`] (1 MiB).
//! - Rendered HTML is capped at [`MAX_MARKDOWN_HTML_BYTES`] (4 MiB).
//! - At most [`MAX_CONCURRENT_MARKDOWN_RENDERS`] renders run at once, on
//!   tokio's blocking pool (never on async worker threads).
//! - Rendered pages live in a process-wide LRU cache capped at
//!   [`MAX_MARKDOWN_CACHE_BYTES`] (8 MiB), skipping entries above
//!   [`MAX_MARKDOWN_CACHE_ENTRY_BYTES`] (1 MiB).
//!
//! Security rules:
//! - Percent-decode `%XX` before any check; reject NUL, control characters,
//!   encoded slashes/backslashes, `..`, `.`, hidden files/directories (names
//!   starting with `.`), `app.infos`, and any non-regular file (opened with
//!   `O_NONBLOCK` so a FIFO can never hang a thread).
//! - Single-tenant mode follows symlinks inside the site (and `sites/<domain>`
//!   itself) while confining every resolved target to `root`.
//! - Multi-tenant mode follows only the operator's `sites/<domain>` directory
//!   symlink, then walks every subsequent component with `openat(..., O_NOFOLLOW)`.
//! - Directory redirects rebuild `Location` strictly from validated,
//!   percent-encoded segments with a single leading `/` (never `//evil.com`).
//! - Markdown URLs are restricted to relative paths and `http`, `https`,
//!   `mailto`, `tel`. Multi-tenant mode also escapes raw HTML blocks/inlines.
//! - Layout `{{title}}`, `{{host}}`, and `{{app}}` values are HTML-escaped in a
//!   single pass (substituted values are never re-scanned for `{{...}}`).
//!
//! HTTP 404 (and 405) responses are left untagged (`BodyOwner` unset) so
//! `response::error_pages::apply` can substitute the site's or global custom
//! error pages. `416 Range Not Satisfiable` is marked `BodyOwner::Rendered` so
//! `Content-Range` is preserved.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::ffi::CString;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::{Bytes, BytesMut};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, SizeHint};
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use parking_lot::{Condvar, Mutex};
use pulldown_cmark::{
    html as cmark_html, CowStr, Event, HeadingLevel, Options, Parser, Tag, TagEnd,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::AsyncRead;
use tokio::sync::Semaphore;

use crate::pool::BoxError;
use crate::server::{empty, full, BoxBody};

/// Chunk size when streaming a regular file from disk (64 KiB).
pub const FILE_CHUNK_BYTES: usize = 64 * 1024;
/// Largest Markdown source file the proxy will read and render (1 MiB).
pub const MAX_MARKDOWN_SOURCE_BYTES: u64 = 1024 * 1024;
/// Largest rendered HTML body produced from a Markdown file (4 MiB).
pub const MAX_MARKDOWN_HTML_BYTES: usize = 4 * 1024 * 1024;
/// Maximum total memory held by the process-wide Markdown LRU cache (8 MiB).
pub const MAX_MARKDOWN_CACHE_BYTES: usize = 8 * 1024 * 1024;
/// Maximum single entry size eligible for the Markdown cache (1 MiB).
pub const MAX_MARKDOWN_CACHE_ENTRY_BYTES: usize = 1024 * 1024;
/// Maximum number of concurrent Markdown renders across the proxy.
pub const MAX_CONCURRENT_MARKDOWN_RENDERS: usize = 4;

/// `[static]` section of `app.infos`:
///
/// ```toml
/// [static]
/// root = "public"
/// markdown = true
/// layout = "layout.html"   # optional, relative to the site directory
/// ```
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct StaticSiteConfig {
    /// Directory inside the site to serve files from (relative, default `"public"`).
    pub root: String,
    /// Render `.md` files as HTML on demand using `pulldown-cmark`.
    pub markdown: bool,
    /// Optional HTML layout template, relative to the site directory.
    /// Must contain `{{content}}`; `{{title}}`, `{{host}}`, and `{{app}}` are
    /// HTML-escaped.
    pub layout: Option<String>,
}

impl Default for StaticSiteConfig {
    fn default() -> Self {
        Self {
            root: "public".to_string(),
            markdown: false,
            layout: None,
        }
    }
}

/// Validated, ready-to-serve representation of a `[static]` site.
#[derive(Debug)]
pub struct StaticSite {
    pub root_rel: String,
    root_segments: Vec<String>,
    site_path: PathBuf,
    canonical_root: Option<PathBuf>,
    canonical_manifest: Option<PathBuf>,
    canonical_layout: Option<PathBuf>,
    layout_segments: Option<Vec<String>>,
    pub markdown: bool,
    pub layout_rel: Option<String>,
    layout: Option<Arc<str>>,
    render_fingerprint: u64,
    layout_uses_host: bool,
    display_name: Option<Arc<str>>,
    follow_symlinks: bool,
    cache_site_key: Arc<str>,
}

impl StaticSite {
    /// Validate `[static]` settings, verify `root` exists as a directory, and
    /// load `layout` (if configured).
    ///
    /// With `follow_symlinks` false (multi-tenant mode), the operator's
    /// `sites/<domain>` directory symlink is followed, but no symlink inside
    /// the site (neither `root`, nor any parent of `layout`, nor `layout`
    /// itself) is followed.
    pub fn load(
        site_path: &Path,
        cfg: &StaticSiteConfig,
        display_name: Option<&str>,
        follow_symlinks: bool,
    ) -> anyhow::Result<Self> {
        let root_segments = validate_config_rel_path(&cfg.root, true, "[static] root")?;
        let root_rel = if root_segments.is_empty() {
            ".".to_string()
        } else {
            root_segments.join("/")
        };

        let (canonical_root, canonical_manifest) = if follow_symlinks {
            let joined = if root_segments.is_empty() {
                site_path.to_path_buf()
            } else {
                site_path.join(&root_rel)
            };
            let real = joined
                .canonicalize()
                .map_err(|e| anyhow::anyhow!("[static] root {:?}: {}", cfg.root, e))?;
            if !real.is_dir() {
                anyhow::bail!("[static] root {:?} is not a directory", cfg.root);
            }
            let manifest = site_path.join("app.infos").canonicalize().ok();
            (Some(real), manifest)
        } else {
            let site_fd = open_site_dir(site_path)
                .map_err(|e| anyhow::anyhow!("cannot open site directory: {}", e))?;
            let root_fd = walk_dirs_nofollow(&site_fd, &root_segments)
                .map_err(|e| anyhow::anyhow!("[static] root {:?}: {}", cfg.root, e))?;
            drop(root_fd);
            (None, None)
        };

        let (layout_rel, layout_segments, layout, canonical_layout) = match cfg.layout.as_deref() {
            Some(raw) => {
                let segments = validate_config_rel_path(raw, false, "[static] layout")?;
                let rel = segments.join("/");
                let (content, real_layout) = if follow_symlinks {
                    let site_real = site_path
                        .canonicalize()
                        .map_err(|e| anyhow::anyhow!("cannot resolve site directory: {}", e))?;
                    let real = site_path
                        .join(&rel)
                        .canonicalize()
                        .map_err(|e| anyhow::anyhow!("[static] layout {:?}: {}", raw, e))?;
                    if !real.starts_with(&site_real) {
                        anyhow::bail!(
                            "[static] layout {:?} resolves outside the site directory",
                            raw
                        );
                    }
                    let text = crate::app::read_tenant_file(&real, true)?
                        .ok_or_else(|| anyhow::anyhow!("[static] layout {:?} not found", raw))?;
                    (text, Some(real))
                } else {
                    let site_fd = open_site_dir(site_path)
                        .map_err(|e| anyhow::anyhow!("cannot open site directory: {}", e))?;
                    let text =
                        read_file_nofollow(&site_fd, &segments, crate::app::MAX_TENANT_FILE_BYTES)
                            .map_err(|e| anyhow::anyhow!("[static] layout {:?}: {}", raw, e))?
                            .ok_or_else(|| {
                                anyhow::anyhow!("[static] layout {:?} not found", raw)
                            })?;
                    (text, None)
                };
                if !template_has_placeholder(&content, "content") {
                    anyhow::bail!(
                        "[static] layout {:?} must contain a {{{{content}}}} placeholder",
                        raw
                    );
                }
                (
                    Some(rel),
                    Some(segments),
                    Some(Arc::from(content)),
                    real_layout,
                )
            }
            None => (None, None, None, None),
        };

        let layout_uses_host = layout.as_deref().is_some_and(|tpl| {
            template_has_placeholder(tpl, "host") || template_has_placeholder(tpl, "app")
        });

        let mut hasher = Sha256::new();
        hasher.update(b"soli-proxy-md-v1\0");
        hasher.update([u8::from(cfg.markdown), u8::from(!follow_symlinks)]);
        if let Some(tpl) = layout.as_deref() {
            hasher.update([1u8]);
            hasher.update(tpl.as_bytes());
        } else {
            hasher.update([0u8]);
        }
        let digest = hasher.finalize();
        let render_fingerprint = u64::from_le_bytes(digest[..8].try_into().unwrap());

        let cache_site_key: Arc<str> = match &canonical_root {
            Some(p) => Arc::from(p.to_string_lossy().as_ref()),
            None => Arc::from(site_path.join(&root_rel).to_string_lossy().as_ref()),
        };

        Ok(Self {
            root_rel,
            root_segments,
            site_path: site_path.to_path_buf(),
            canonical_root,
            canonical_manifest,
            canonical_layout,
            layout_segments,
            markdown: cfg.markdown,
            layout_rel,
            layout,
            render_fingerprint,
            layout_uses_host,
            display_name: display_name.map(Arc::from),
            follow_symlinks,
            cache_site_key,
        })
    }
}

/// Serve an HTTP request against a `[static]` site.
///
/// The caller MUST have enforced `[auth]` (Basic and forward auth) before
/// calling this function.
pub async fn serve<B>(
    req: &Request<B>,
    site: Arc<StaticSite>,
    host: &str,
    authenticated: bool,
) -> Response<BoxBody> {
    let method = req.method();
    if method != Method::GET && method != Method::HEAD {
        return method_not_allowed();
    }
    let is_head = method == Method::HEAD;

    let decoded = match decode_request_path(req.uri().path()) {
        Ok(d) => d,
        Err(PathError::BadRequest) => return plain_error(StatusCode::BAD_REQUEST, "Bad Request\n"),
        Err(PathError::NotFound) => return plain_error(StatusCode::NOT_FOUND, "Not Found\n"),
    };
    let query = req.uri().query().map(str::to_owned);
    let headers = req.headers().clone();
    let host_owned = host.to_owned();

    // Reject path matching the site's layout when layout sits under root.
    if is_disallowed_site_path(&site, &decoded.segments) {
        return plain_error(StatusCode::NOT_FOUND, "Not Found\n");
    }

    // Phase 1: open/stat off the async worker threads.
    let site_for_open = site.clone();
    let decoded_for_open = decoded.clone();
    let resolved =
        tokio::task::spawn_blocking(move || resolve_target(&site_for_open, &decoded_for_open))
            .await
            .unwrap_or(ResolveOutcome::IoError(
                "static lookup task failed".to_string(),
            ));

    let target = match resolved {
        ResolveOutcome::RedirectDir => {
            return build_dir_redirect(&decoded.segments, query.as_deref());
        }
        ResolveOutcome::File(file) => file,
        ResolveOutcome::NotFound => return plain_error(StatusCode::NOT_FOUND, "Not Found\n"),
        ResolveOutcome::IoError(err) => {
            tracing::warn!(
                "static file error for {} {}: {}",
                host_owned,
                req.uri().path(),
                err
            );
            return plain_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error\n");
        }
    };

    let cache_control = if authenticated {
        "private, max-age=0, must-revalidate"
    } else {
        "public, max-age=0, must-revalidate"
    };

    if target.is_markdown {
        serve_markdown(site, target, &headers, &host_owned, is_head, cache_control).await
    } else {
        serve_regular_file(target, &headers, is_head, cache_control).await
    }
}

/// Build the `405 Method Not Allowed` response for non-GET/HEAD requests
/// (including WebSocket upgrades targeting a static site).
pub fn method_not_allowed() -> Response<BoxBody> {
    Response::builder()
        .status(StatusCode::METHOD_NOT_ALLOWED)
        .header(header::ALLOW, "GET, HEAD")
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header("x-content-type-options", "nosniff")
        .body(full(Bytes::from_static(b"Method Not Allowed\n")))
        .unwrap()
}

fn plain_error(status: StatusCode, body: &'static str) -> Response<BoxBody> {
    // Deliberately untagged so custom error pages apply.
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header("x-content-type-options", "nosniff")
        .body(full(Bytes::from_static(body.as_bytes())))
        .unwrap()
}

fn build_dir_redirect(segments: &[String], query: Option<&str>) -> Response<BoxBody> {
    // Rebuild strictly from validated non-empty segments so Location always
    // starts with a single '/' — never '//evil.com'.
    let mut location = String::with_capacity(64);
    location.push('/');
    for seg in segments {
        push_percent_encoded_segment(&mut location, seg);
        location.push('/');
    }
    if location.starts_with("//") {
        return plain_error(StatusCode::BAD_REQUEST, "Bad Request\n");
    }
    if let Some(q) = query.filter(|q| !q.is_empty()) {
        location.push('?');
        location.push_str(q);
    }
    let Ok(loc) = HeaderValue::from_str(&location) else {
        return plain_error(StatusCode::BAD_REQUEST, "Bad Request\n");
    };
    Response::builder()
        .status(StatusCode::MOVED_PERMANENTLY)
        .header(header::LOCATION, loc)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(full(Bytes::from_static(b"Moved Permanently\n")))
        .unwrap()
}

fn push_percent_encoded_segment(out: &mut String, seg: &str) {
    for &b in seg.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~');
        if unreserved {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{:02X}", b);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DecodedPath {
    segments: Vec<String>,
    trailing_slash: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathError {
    BadRequest,
    NotFound,
}

fn decode_request_path(raw_path: &str) -> Result<DecodedPath, PathError> {
    if !raw_path.starts_with('/') {
        return Err(PathError::BadRequest);
    }
    let raw_bytes = raw_path.as_bytes();
    // Reject encoded '/' or '\', and literal '\', before splitting so an
    // encoded separator can never smuggle a segment even if the proxy's
    // global `allow_encoded_slash` is enabled.
    let mut i = 0;
    while i < raw_bytes.len() {
        if raw_bytes[i] == b'\\' {
            return Err(PathError::BadRequest);
        }
        if raw_bytes[i] == b'%' {
            if i + 2 >= raw_bytes.len() {
                return Err(PathError::BadRequest);
            }
            let hi = raw_bytes[i + 1] | 0x20;
            let lo = raw_bytes[i + 2] | 0x20;
            if (hi == b'2' && lo == b'f') || (hi == b'5' && lo == b'c') {
                return Err(PathError::BadRequest);
            }
        }
        i += 1;
    }

    let trailing_slash = raw_path.ends_with('/');
    let mut segments = Vec::new();
    for raw_seg in raw_path[1..].split('/') {
        if raw_seg.is_empty() {
            continue;
        }
        let seg = percent_decode_segment(raw_seg)?;
        if seg.contains('\0')
            || seg.contains('/')
            || seg.contains('\\')
            || seg.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(PathError::BadRequest);
        }
        if seg == "." || seg == ".." {
            return Err(PathError::BadRequest);
        }
        if seg.starts_with('.') || seg.eq_ignore_ascii_case("app.infos") {
            return Err(PathError::NotFound);
        }
        segments.push(seg);
    }

    Ok(DecodedPath {
        segments,
        trailing_slash,
    })
}

fn percent_decode_segment(raw: &str) -> Result<String, PathError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(PathError::BadRequest);
            }
            let hi = hex_val(bytes[i + 1]).ok_or(PathError::BadRequest)?;
            let lo = hex_val(bytes[i + 2]).ok_or(PathError::BadRequest)?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| PathError::BadRequest)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn validate_config_rel_path(
    raw: &str,
    allow_dot: bool,
    label: &str,
) -> anyhow::Result<Vec<String>> {
    let trimmed = raw.strip_suffix('/').unwrap_or(raw);
    if trimmed.is_empty() {
        anyhow::bail!("{label} cannot be empty");
    }
    if trimmed.contains('\0') || trimmed.contains('\\') || trimmed.starts_with('/') {
        anyhow::bail!("{label} {:?} must be a relative path inside the site", raw);
    }
    if trimmed == "." && allow_dot {
        return Ok(Vec::new());
    }
    let mut segments = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            anyhow::bail!("{label} {:?} contains an invalid path segment", raw);
        }
        if seg.starts_with('.') {
            anyhow::bail!("{label} {:?} cannot contain hidden segments", raw);
        }
        if seg.eq_ignore_ascii_case("app.infos") {
            anyhow::bail!("{label} {:?} cannot reference app.infos", raw);
        }
        segments.push(seg.to_string());
    }
    Ok(segments)
}

fn is_disallowed_site_path(site: &StaticSite, segments: &[String]) -> bool {
    if segments
        .iter()
        .any(|s| s.starts_with('.') || s.eq_ignore_ascii_case("app.infos"))
    {
        return true;
    }
    if site.root_segments.is_empty() {
        if segments.first().is_some_and(|s| s == "error_pages") {
            return true;
        }
        if segments.len() == 1 && segments[0] == crate::app::MAINTENANCE_FLAG {
            return true;
        }
    }
    if let Some(layout_segs) = &site.layout_segments {
        if layout_segs.len() == site.root_segments.len() + segments.len()
            && layout_segs[..site.root_segments.len()] == site.root_segments[..]
            && layout_segs[site.root_segments.len()..] == segments[..]
        {
            return true;
        }
    }
    false
}

struct OpenedFile {
    file: File,
    len: u64,
    mtime: SystemTime,
    inode: u64,
    rel_path: String,
    content_type: &'static str,
    is_markdown: bool,
}

enum OpenOutcome {
    File(OpenedFile),
    Dir,
    NotFound,
    IoError(String),
}

enum ResolveOutcome {
    File(OpenedFile),
    RedirectDir,
    NotFound,
    IoError(String),
}

fn resolve_target(site: &StaticSite, decoded: &DecodedPath) -> ResolveOutcome {
    if decoded.segments.is_empty() {
        return resolve_index(site, &[]);
    }
    if decoded.trailing_slash {
        return resolve_index(site, &decoded.segments);
    }

    match open_candidate(site, &decoded.segments) {
        OpenOutcome::File(file) => ResolveOutcome::File(file),
        OpenOutcome::Dir => {
            if dir_has_index(site, &decoded.segments) {
                ResolveOutcome::RedirectDir
            } else {
                resolve_extensionless(site, &decoded.segments)
            }
        }
        OpenOutcome::NotFound => resolve_extensionless(site, &decoded.segments),
        OpenOutcome::IoError(e) => ResolveOutcome::IoError(e),
    }
}

fn resolve_index(site: &StaticSite, dir_segments: &[String]) -> ResolveOutcome {
    let mut index_html = dir_segments.to_vec();
    index_html.push("index.html".to_string());
    match open_candidate(site, &index_html) {
        OpenOutcome::File(f) => return ResolveOutcome::File(f),
        OpenOutcome::IoError(e) => return ResolveOutcome::IoError(e),
        OpenOutcome::Dir | OpenOutcome::NotFound => {}
    }
    if site.markdown {
        let mut index_md = dir_segments.to_vec();
        index_md.push("index.md".to_string());
        match open_candidate(site, &index_md) {
            OpenOutcome::File(f) => return ResolveOutcome::File(f),
            OpenOutcome::IoError(e) => return ResolveOutcome::IoError(e),
            OpenOutcome::Dir | OpenOutcome::NotFound => {}
        }
    }
    ResolveOutcome::NotFound
}

fn dir_has_index(site: &StaticSite, dir_segments: &[String]) -> bool {
    let mut index_html = dir_segments.to_vec();
    index_html.push("index.html".to_string());
    if matches!(open_candidate(site, &index_html), OpenOutcome::File(_)) {
        return true;
    }
    if site.markdown {
        let mut index_md = dir_segments.to_vec();
        index_md.push("index.md".to_string());
        if matches!(open_candidate(site, &index_md), OpenOutcome::File(_)) {
            return true;
        }
    }
    false
}

fn resolve_extensionless(site: &StaticSite, segments: &[String]) -> ResolveOutcome {
    let Some(last) = segments.last() else {
        return ResolveOutcome::NotFound;
    };
    let lower = last.to_ascii_lowercase();
    if lower.ends_with(".html") || lower.ends_with(".md") {
        return ResolveOutcome::NotFound;
    }

    let mut html_segs = segments.to_vec();
    *html_segs.last_mut().unwrap() = format!("{last}.html");
    match open_candidate(site, &html_segs) {
        OpenOutcome::File(f) => return ResolveOutcome::File(f),
        OpenOutcome::IoError(e) => return ResolveOutcome::IoError(e),
        OpenOutcome::Dir | OpenOutcome::NotFound => {}
    }

    if site.markdown {
        let mut md_segs = segments.to_vec();
        *md_segs.last_mut().unwrap() = format!("{last}.md");
        match open_candidate(site, &md_segs) {
            OpenOutcome::File(f) => return ResolveOutcome::File(f),
            OpenOutcome::IoError(e) => return ResolveOutcome::IoError(e),
            OpenOutcome::Dir | OpenOutcome::NotFound => {}
        }
    }

    ResolveOutcome::NotFound
}

fn open_candidate(site: &StaticSite, segments: &[String]) -> OpenOutcome {
    if is_disallowed_site_path(site, segments) {
        return OpenOutcome::NotFound;
    }
    let rel_path = segments.join("/");
    let is_markdown = site.markdown && is_markdown_name(&rel_path);
    let (file, meta) = if site.follow_symlinks {
        match open_confined_follow(site, segments) {
            Ok(Some(fm)) => fm,
            Ok(None) => return OpenOutcome::NotFound,
            Err(OpenErr::Dir) => return OpenOutcome::Dir,
            Err(OpenErr::Io(e)) => return OpenOutcome::IoError(e),
        }
    } else {
        match open_confined_nofollow(site, segments) {
            Ok(Some(fm)) => fm,
            Ok(None) => return OpenOutcome::NotFound,
            Err(OpenErr::Dir) => return OpenOutcome::Dir,
            Err(OpenErr::Io(e)) => return OpenOutcome::IoError(e),
        }
    };
    let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
    let content_type = if is_markdown {
        "text/html; charset=utf-8"
    } else {
        content_type_for(&rel_path)
    };
    OpenOutcome::File(OpenedFile {
        file,
        len: meta.len(),
        mtime,
        inode: meta.ino(),
        rel_path,
        content_type,
        is_markdown,
    })
}

enum OpenErr {
    Dir,
    Io(String),
}

fn open_confined_follow(
    site: &StaticSite,
    segments: &[String],
) -> Result<Option<(File, std::fs::Metadata)>, OpenErr> {
    use std::os::unix::fs::OpenOptionsExt;

    let Some(root_real) = site.canonical_root.as_deref() else {
        return Err(OpenErr::Io("missing canonical root".to_string()));
    };
    let mut joined = root_real.to_path_buf();
    for seg in segments {
        joined.push(seg);
    }
    let real = match joined.canonicalize() {
        Ok(p) => p,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) => return Ok(None),
        Err(e) => return Err(OpenErr::Io(format!("resolve {}: {}", joined.display(), e))),
    };
    if !real.starts_with(root_real) {
        return Ok(None);
    }
    if site.canonical_manifest.as_ref() == Some(&real)
        || site.canonical_layout.as_ref() == Some(&real)
    {
        return Ok(None);
    }
    let Ok(rel) = real.strip_prefix(root_real) else {
        return Ok(None);
    };
    let rel_segs: Vec<String> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str().map(str::to_owned),
            _ => None,
        })
        .collect();
    if is_disallowed_site_path(site, &rel_segs) {
        return Ok(None);
    }

    // Open with O_NONBLOCK so a FIFO never blocks the thread.
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&real)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) => return Ok(None),
        Err(e) => return Err(OpenErr::Io(format!("open {}: {}", real.display(), e))),
    };
    let meta = file
        .metadata()
        .map_err(|e| OpenErr::Io(format!("stat {}: {}", real.display(), e)))?;
    if meta.file_type().is_dir() {
        return Err(OpenErr::Dir);
    }
    if !meta.file_type().is_file() {
        return Ok(None);
    }
    Ok(Some((file, meta)))
}

fn open_confined_nofollow(
    site: &StaticSite,
    segments: &[String],
) -> Result<Option<(File, std::fs::Metadata)>, OpenErr> {
    let Some((last, parents)) = segments.split_last() else {
        return Err(OpenErr::Dir);
    };
    let site_fd = open_site_dir(&site.site_path).map_err(|e| OpenErr::Io(e.to_string()))?;
    let root_fd = match walk_dirs_nofollow(&site_fd, &site.root_segments) {
        Ok(fd) => fd,
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP)
            ) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(OpenErr::Io(e.to_string())),
    };
    let parent_fd = match walk_dirs_nofollow(&root_fd, parents) {
        Ok(fd) => fd,
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP)
            ) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(OpenErr::Io(e.to_string())),
    };
    let file = match openat_file_nofollow(&parent_fd, last) {
        Ok(f) => f,
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP)
            ) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(OpenErr::Io(e.to_string())),
    };
    let meta = file
        .metadata()
        .map_err(|e| OpenErr::Io(format!("stat {}: {}", last, e)))?;
    if meta.file_type().is_dir() {
        return Err(OpenErr::Dir);
    }
    if !meta.file_type().is_file() {
        return Ok(None);
    }
    Ok(Some((file, meta)))
}

/// Open the site directory itself, following an operator-managed symlink in
/// `sites/<domain>`.
fn open_site_dir(site_path: &Path) -> std::io::Result<OwnedFd> {
    let c_path = path_to_cstring(site_path)?;
    // SAFETY: `c_path` is a valid NUL-terminated string. `open` returns either
    // a new owned fd (>= 0) or -1 with errno set.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` was just returned by `open` and is uniquely owned here.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn walk_dirs_nofollow(base: &OwnedFd, segments: &[String]) -> std::io::Result<OwnedFd> {
    let mut current = base.try_clone()?;
    for seg in segments {
        let c_seg = seg_to_cstring(seg)?;
        // SAFETY: `current` is an open directory fd and `c_seg` is a valid
        // NUL-terminated single path component.
        let fd = unsafe {
            libc::openat(
                current.as_raw_fd(),
                c_seg.as_ptr(),
                libc::O_RDONLY
                    | libc::O_DIRECTORY
                    | libc::O_NOFOLLOW
                    | libc::O_NONBLOCK
                    | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fd` was just returned by `openat` and is uniquely owned here.
        current = unsafe { OwnedFd::from_raw_fd(fd) };
    }
    Ok(current)
}

fn openat_file_nofollow(dir: &OwnedFd, name: &str) -> std::io::Result<File> {
    let c_name = seg_to_cstring(name)?;
    // SAFETY: `dir` is an open directory fd and `c_name` is a valid
    // NUL-terminated single path component. `O_NONBLOCK` prevents blocking on
    // a FIFO; `O_NOFOLLOW` refuses a symlink.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` was just returned by `openat` and is uniquely owned here.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn read_file_nofollow(
    site_fd: &OwnedFd,
    segments: &[String],
    max_bytes: u64,
) -> anyhow::Result<Option<String>> {
    let Some((last, parents)) = segments.split_last() else {
        anyhow::bail!("empty file path");
    };
    let parent_fd = match walk_dirs_nofollow(site_fd, parents) {
        Ok(fd) => fd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            anyhow::bail!("parent directory is a symlink, which is not followed")
        }
        Err(e) => return Err(e.into()),
    };
    let file = match openat_file_nofollow(&parent_fd, last) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            anyhow::bail!("file is a symlink, which is not followed")
        }
        Err(e) => return Err(e.into()),
    };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        anyhow::bail!("not a regular file");
    }
    if meta.len() > max_bytes {
        anyhow::bail!(
            "file is {} bytes, above the {} byte limit",
            meta.len(),
            max_bytes
        );
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(max_bytes + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        anyhow::bail!("file is above the {} byte limit", max_bytes);
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| anyhow::anyhow!("file is not valid UTF-8"))
}

fn path_to_cstring(path: &Path) -> std::io::Result<CString> {
    use std::os::unix::ffi::OsStrExt;
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path"))
}

fn seg_to_cstring(seg: &str) -> std::io::Result<CString> {
    CString::new(seg.as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in segment"))
}

fn is_markdown_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".md") || lower.ends_with(".markdown")
}

fn content_type_for(path: &str) -> &'static str {
    let ext = path
        .rsplit('.')
        .next()
        .filter(|e| *e != path)
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" | "map" => "application/json",
        "webmanifest" => "application/manifest+json",
        "xml" => "application/xml",
        "rss" => "application/rss+xml",
        "atom" => "application/atom+xml",
        "txt" => "text/plain; charset=utf-8",
        "md" | "markdown" => "text/markdown; charset=utf-8",
        "csv" => "text/csv; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "ico" => "image/x-icon",
        "bmp" => "image/bmp",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "eot" => "application/vnd.ms-fontobject",
        "wasm" => "application/wasm",
        "pdf" => "application/pdf",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "ogv" => "video/ogg",
        "mp3" => "audio/mpeg",
        "ogg" => "audio/ogg",
        "wav" => "audio/wav",
        "m4a" => "audio/mp4",
        "flac" => "audio/flac",
        "aac" => "audio/aac",
        "zip" => "application/zip",
        "gz" => "application/gzip",
        "tar" => "application/x-tar",
        _ => "application/octet-stream",
    }
}

// ---------------------------------------------------------------------------
// HTTP validators & Range parsing
// ---------------------------------------------------------------------------

fn mtime_secs_nanos(mtime: SystemTime) -> (i64, u32) {
    match mtime.duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
        Err(e) => {
            let d = e.duration();
            (-(d.as_secs() as i64), d.subsec_nanos())
        }
    }
}

fn file_etag(inode: u64, len: u64, mtime: SystemTime) -> String {
    let (secs, nanos) = mtime_secs_nanos(mtime);
    format!("\"{inode:x}-{len:x}-{secs:x}-{nanos:x}\"")
}

fn markdown_etag(
    len: u64,
    mtime: SystemTime,
    render_fingerprint: u64,
    host_variant: Option<&str>,
) -> String {
    let (secs, nanos) = mtime_secs_nanos(mtime);
    match host_variant {
        Some(host) => {
            let mut hasher = Sha256::new();
            hasher.update(host.as_bytes());
            let h = u64::from_le_bytes(hasher.finalize()[..8].try_into().unwrap());
            format!("\"md-{len:x}-{secs:x}-{nanos:x}-{render_fingerprint:x}-{h:x}\"")
        }
        None => format!("\"md-{len:x}-{secs:x}-{nanos:x}-{render_fingerprint:x}\""),
    }
}

fn format_http_date(mtime: SystemTime) -> Option<String> {
    let ts = jiff::Timestamp::try_from(mtime).ok()?;
    Some(ts.strftime("%a, %d %b %Y %H:%M:%S GMT").to_string())
}

/// Parse an IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`) into Unix seconds.
fn parse_http_date(raw: &str) -> Option<i64> {
    let s = raw.trim();
    let (_, rest) = s.split_once(", ")?;
    let mut parts = rest.split_ascii_whitespace();
    let day: i8 = parts.next()?.parse().ok()?;
    let month: i8 = match parts.next()? {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i16 = parts.next()?.parse().ok()?;
    let time = parts.next()?;
    let tz = parts.next()?;
    if tz != "GMT" || parts.next().is_some() {
        return None;
    }
    let mut t = time.split(':');
    let hour: i8 = t.next()?.parse().ok()?;
    let minute: i8 = t.next()?.parse().ok()?;
    let second: i8 = t.next()?.parse().ok()?;
    if t.next().is_some() {
        return None;
    }
    if !(1970..=9999).contains(&year)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let max_day: i8 = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if day < 1 || day > max_day {
        return None;
    }
    // Howard Hinnant's civil-from-days inverse (UTC, Unix epoch 1970-01-01).
    let y = i64::from(year) - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400
        + i64::from(hour) * 3_600
        + i64::from(minute) * 60
        + i64::from(second.min(59));
    Some(secs)
}

fn strip_weak(tag: &str) -> &str {
    tag.strip_prefix("W/").unwrap_or(tag)
}

fn if_none_match_hits(headers: &HeaderMap, current_etag: &str) -> bool {
    let Some(values) = headers.get_all(header::IF_NONE_MATCH).iter().next() else {
        return false;
    };
    let _ = values;
    let current = strip_weak(current_etag.trim());
    headers.get_all(header::IF_NONE_MATCH).iter().any(|v| {
        let Ok(s) = v.to_str() else { return false };
        s.split(',').any(|item| {
            let item = item.trim();
            item == "*" || strip_weak(item) == current
        })
    })
}

fn is_not_modified(headers: &HeaderMap, current_etag: &str, mtime: SystemTime) -> bool {
    // RFC 9110 §13.1.2: If-None-Match takes precedence over If-Modified-Since.
    if headers.contains_key(header::IF_NONE_MATCH) {
        return if_none_match_hits(headers, current_etag);
    }
    if let Some(ims) = headers
        .get(header::IF_MODIFIED_SINCE)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_http_date)
    {
        let (mtime_secs, _) = mtime_secs_nanos(mtime);
        return mtime_secs <= ims;
    }
    false
}

fn if_range_allows(headers: &HeaderMap, current_etag: &str, last_modified: Option<&str>) -> bool {
    let Some(raw) = headers.get(header::IF_RANGE).and_then(|v| v.to_str().ok()) else {
        return true;
    };
    let raw = raw.trim();
    if raw.starts_with('"') || raw.starts_with("W/") {
        // RFC 9110 §13.1.5: If-Range requires strong ETag comparison.
        !raw.starts_with("W/") && raw == current_etag
    } else if let Some(lm) = last_modified {
        raw == lm
    } else {
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RangeSpec {
    Slice { start: u64, end: u64 },
    Unsatisfiable,
}

/// Parse a single RFC 9110 §14.1.2 byte range. Returns `None` when absent,
/// non-bytes, malformed, or multi-range (in which case the full 200 is served).
fn parse_byte_range(headers: &HeaderMap, total_len: u64) -> Option<RangeSpec> {
    let raw = headers.get(header::RANGE)?.to_str().ok()?.trim();
    let spec = raw.strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None;
    }
    let (start_s, end_s) = spec.split_once('-')?;
    let start_s = start_s.trim();
    let end_s = end_s.trim();

    if start_s.is_empty() && end_s.is_empty() {
        return None;
    }
    if start_s.is_empty() {
        // Suffix range: bytes=-N
        let suffix: u64 = end_s.parse().ok()?;
        if suffix == 0 || total_len == 0 {
            return Some(RangeSpec::Unsatisfiable);
        }
        let start = total_len.saturating_sub(suffix);
        return Some(RangeSpec::Slice {
            start,
            end: total_len - 1,
        });
    }
    let start: u64 = start_s.parse().ok()?;
    if start >= total_len {
        return Some(RangeSpec::Unsatisfiable);
    }
    if end_s.is_empty() {
        return Some(RangeSpec::Slice {
            start,
            end: total_len - 1,
        });
    }
    let end: u64 = end_s.parse().ok()?;
    if end < start {
        return Some(RangeSpec::Unsatisfiable);
    }
    Some(RangeSpec::Slice {
        start,
        end: end.min(total_len - 1),
    })
}

fn not_modified_response(
    etag: &str,
    last_modified: Option<&str>,
    cache_control: &str,
) -> Response<BoxBody> {
    let mut builder = Response::builder()
        .status(StatusCode::NOT_MODIFIED)
        .header(header::ETAG, etag)
        .header(header::CACHE_CONTROL, cache_control);
    if let Some(lm) = last_modified {
        builder = builder.header(header::LAST_MODIFIED, lm);
    }
    builder.body(empty()).unwrap()
}

fn range_not_satisfiable_response(total_len: u64) -> Response<BoxBody> {
    let mut resp = Response::builder()
        .status(StatusCode::RANGE_NOT_SATISFIABLE)
        .header(header::CONTENT_RANGE, format!("bytes */{total_len}"))
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(empty())
        .unwrap();
    // Preserve Content-Range: never let error pages overwrite this response.
    super::mark_owned(&mut resp, super::BodyOwner::Rendered);
    resp
}

// ---------------------------------------------------------------------------
// Regular file streaming
// ---------------------------------------------------------------------------

async fn serve_regular_file(
    opened: OpenedFile,
    headers: &HeaderMap,
    is_head: bool,
    cache_control: &str,
) -> Response<BoxBody> {
    let etag = file_etag(opened.inode, opened.len, opened.mtime);
    let last_modified = format_http_date(opened.mtime);

    if is_not_modified(headers, &etag, opened.mtime) {
        return not_modified_response(&etag, last_modified.as_deref(), cache_control);
    }

    let range = if !is_head && if_range_allows(headers, &etag, last_modified.as_deref()) {
        parse_byte_range(headers, opened.len)
    } else {
        None
    };

    let (status, start, slice_len) = match range {
        Some(RangeSpec::Unsatisfiable) => return range_not_satisfiable_response(opened.len),
        Some(RangeSpec::Slice { start, end }) => {
            (StatusCode::PARTIAL_CONTENT, start, end - start + 1)
        }
        None => (StatusCode::OK, 0, opened.len),
    };

    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, opened.content_type)
        .header(header::CONTENT_LENGTH, slice_len)
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::ETAG, &etag)
        .header(header::CACHE_CONTROL, cache_control)
        .header("x-content-type-options", "nosniff");
    if let Some(lm) = &last_modified {
        builder = builder.header(header::LAST_MODIFIED, lm);
    }
    if status == StatusCode::PARTIAL_CONTENT {
        let end = start + slice_len - 1;
        builder = builder.header(
            header::CONTENT_RANGE,
            format!("bytes {start}-{end}/{}", opened.len),
        );
    }

    if is_head || slice_len == 0 {
        return builder.body(empty()).unwrap();
    }

    let mut file = opened.file;
    if start > 0 {
        let seek_res =
            tokio::task::spawn_blocking(move || file.seek(SeekFrom::Start(start)).map(|_| file))
                .await;
        file = match seek_res {
            Ok(Ok(f)) => f,
            Ok(Err(e)) => {
                tracing::warn!("static seek failed for {}: {}", opened.rel_path, e);
                return plain_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error\n");
            }
            Err(e) => {
                tracing::warn!("static seek task failed for {}: {}", opened.rel_path, e);
                return plain_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error\n");
            }
        };
    }

    let mut async_file = tokio::fs::File::from_std(file);
    async_file.set_max_buf_size(FILE_CHUNK_BYTES);
    let body = FileRangeBody {
        file: async_file,
        remaining: slice_len,
        buf: BytesMut::new(),
    }
    .boxed();
    builder.body(body).unwrap()
}

struct FileRangeBody {
    file: tokio::fs::File,
    remaining: u64,
    buf: BytesMut,
}

impl Body for FileRangeBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.remaining == 0 {
            return Poll::Ready(None);
        }
        let to_read = (this.remaining as usize).min(FILE_CHUNK_BYTES);
        this.buf.resize(to_read, 0);
        let mut read_buf = tokio::io::ReadBuf::new(&mut this.buf);
        match Pin::new(&mut this.file).poll_read(cx, &mut read_buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                let n = read_buf.filled().len();
                if n == 0 {
                    this.remaining = 0;
                    return Poll::Ready(Some(Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "static file shrank during streaming",
                    )
                    .into())));
                }
                this.remaining -= n as u64;
                let data = this.buf.split_to(n).freeze();
                this.buf.clear();
                Poll::Ready(Some(Ok(Frame::data(data))))
            }
            Poll::Ready(Err(e)) => {
                this.remaining = 0;
                Poll::Ready(Some(Err(e.into())))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.remaining == 0
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.remaining)
    }
}

// ---------------------------------------------------------------------------
// Bounded Markdown rendering & LRU cache
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CacheKey {
    site: Arc<str>,
    rel_path: String,
    len: u64,
    mtime_secs: i64,
    mtime_nanos: u32,
    render_fingerprint: u64,
    host_variant: Option<String>,
}

impl CacheKey {
    fn overhead_bytes(&self) -> usize {
        self.site.len()
            + self.rel_path.len()
            + self.host_variant.as_ref().map_or(0, String::len)
            + 128
    }
}

struct CacheEntry {
    html: Bytes,
    cost: usize,
    seq: u64,
}

struct MarkdownCache {
    max_bytes: usize,
    used_bytes: usize,
    seq: u64,
    entries: HashMap<CacheKey, CacheEntry>,
    lru: BTreeMap<u64, CacheKey>,
}

impl MarkdownCache {
    fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            used_bytes: 0,
            seq: 0,
            entries: HashMap::new(),
            lru: BTreeMap::new(),
        }
    }

    fn get(&mut self, key: &CacheKey) -> Option<Bytes> {
        let entry = self.entries.get_mut(key)?;
        self.lru.remove(&entry.seq);
        self.seq = self.seq.wrapping_add(1);
        entry.seq = self.seq;
        self.lru.insert(entry.seq, key.clone());
        Some(entry.html.clone())
    }

    fn insert(&mut self, key: CacheKey, html: Bytes) {
        let cost = html.len().saturating_add(key.overhead_bytes());
        if cost > MAX_MARKDOWN_CACHE_ENTRY_BYTES || cost > self.max_bytes {
            return;
        }
        if let Some(old) = self.entries.remove(&key) {
            self.lru.remove(&old.seq);
            self.used_bytes = self.used_bytes.saturating_sub(old.cost);
        }
        while self.used_bytes.saturating_add(cost) > self.max_bytes {
            let Some((_, oldest_key)) = self.lru.pop_first() else {
                break;
            };
            if let Some(evicted) = self.entries.remove(&oldest_key) {
                self.used_bytes = self.used_bytes.saturating_sub(evicted.cost);
            }
        }
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        self.lru.insert(seq, key.clone());
        self.entries.insert(key, CacheEntry { html, cost, seq });
        self.used_bytes = self.used_bytes.saturating_add(cost);
    }

    #[cfg(test)]
    fn used_bytes(&self) -> usize {
        self.used_bytes
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

fn markdown_cache() -> &'static Mutex<MarkdownCache> {
    static CACHE: OnceLock<Mutex<MarkdownCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(MarkdownCache::new(MAX_MARKDOWN_CACHE_BYTES)))
}

fn markdown_semaphore() -> &'static Arc<Semaphore> {
    static SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| Arc::new(Semaphore::new(MAX_CONCURRENT_MARKDOWN_RENDERS)))
}

/// Reusable per-worker buffers so repeated Markdown renders do not churn
/// glibc arenas with transient 150–300 KiB allocations.
#[derive(Default)]
struct RenderScratch {
    raw: Vec<u8>,
    content: String,
    out: String,
    title: String,
}

impl RenderScratch {
    const RETAIN_CAP_BYTES: usize = 512 * 1024;

    fn clear_and_trim(&mut self) {
        self.raw.clear();
        self.content.clear();
        self.out.clear();
        self.title.clear();
        if self.raw.capacity() > Self::RETAIN_CAP_BYTES {
            self.raw.shrink_to(Self::RETAIN_CAP_BYTES);
        }
        if self.content.capacity() > Self::RETAIN_CAP_BYTES {
            self.content.shrink_to(Self::RETAIN_CAP_BYTES);
        }
        if self.out.capacity() > Self::RETAIN_CAP_BYTES {
            self.out.shrink_to(Self::RETAIN_CAP_BYTES);
        }
    }
}

struct RenderJob {
    file: File,
    rel_path: String,
    site: Arc<StaticSite>,
    host: String,
    reply: tokio::sync::oneshot::Sender<Result<Bytes, RenderError>>,
}

struct MarkdownPool {
    queue: Mutex<VecDeque<RenderJob>>,
    wake: Condvar,
}

impl MarkdownPool {
    fn new(workers: usize) -> Arc<Self> {
        let pool = Arc::new(Self {
            queue: Mutex::new(VecDeque::new()),
            wake: Condvar::new(),
        });
        for idx in 0..workers {
            let shared = pool.clone();
            let spawned = std::thread::Builder::new()
                .name(format!("soli-md-{idx}"))
                .spawn(move || {
                    let mut scratch = RenderScratch::default();
                    loop {
                        let job = {
                            let mut q = shared.queue.lock();
                            while q.is_empty() {
                                shared.wake.wait(&mut q);
                            }
                            q.pop_front()
                        };
                        let Some(job) = job else { continue };
                        let result = read_and_render_markdown(
                            job.file,
                            &job.rel_path,
                            &job.site,
                            &job.host,
                            &mut scratch,
                        );
                        scratch.clear_and_trim();
                        let _ = job.reply.send(result);
                    }
                });
            if let Err(e) = spawned {
                tracing::error!("failed to spawn markdown worker {idx}: {e}");
            }
        }
        pool
    }
}

/// Fixed, lazily-spawned Markdown worker pool: keeps all Markdown parsing and
/// output allocation confined to at most `MAX_CONCURRENT_MARKDOWN_RENDERS`
/// threads (and glibc arenas) instead of spreading across tokio's whole
/// blocking pool.
fn markdown_pool() -> &'static Arc<MarkdownPool> {
    static POOL: OnceLock<Arc<MarkdownPool>> = OnceLock::new();
    POOL.get_or_init(|| MarkdownPool::new(MAX_CONCURRENT_MARKDOWN_RENDERS))
}

async fn run_markdown_render(
    file: File,
    rel_path: String,
    site: Arc<StaticSite>,
    host: String,
) -> Result<Bytes, RenderError> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    {
        let pool = markdown_pool();
        let mut q = pool.queue.lock();
        q.push_back(RenderJob {
            file,
            rel_path,
            site,
            host,
            reply: tx,
        });
        pool.wake.notify_one();
    }
    rx.await
        .map_err(|_| RenderError::Io("markdown render worker exited".to_string()))?
}

#[derive(Debug)]
enum RenderError {
    SourceTooLarge,
    OutputTooLarge,
    InvalidUtf8,
    Io(String),
}

async fn serve_markdown(
    site: Arc<StaticSite>,
    opened: OpenedFile,
    headers: &HeaderMap,
    host: &str,
    is_head: bool,
    cache_control: &str,
) -> Response<BoxBody> {
    let host_variant = site.layout_uses_host.then(|| host.to_owned());
    let etag = markdown_etag(
        opened.len,
        opened.mtime,
        site.render_fingerprint,
        host_variant.as_deref(),
    );
    let last_modified = format_http_date(opened.mtime);

    if is_not_modified(headers, &etag, opened.mtime) {
        return not_modified_response(&etag, last_modified.as_deref(), cache_control);
    }

    let (mtime_secs, mtime_nanos) = mtime_secs_nanos(opened.mtime);
    let cache_key = CacheKey {
        site: site.cache_site_key.clone(),
        rel_path: opened.rel_path.clone(),
        len: opened.len,
        mtime_secs,
        mtime_nanos,
        render_fingerprint: site.render_fingerprint,
        host_variant: host_variant.clone(),
    };

    let cached = markdown_cache().lock().get(&cache_key);
    let html_bytes = match cached {
        Some(bytes) => bytes,
        None => {
            if opened.len > MAX_MARKDOWN_SOURCE_BYTES {
                tracing::warn!(
                    "markdown source {} is {} bytes (limit {} bytes)",
                    opened.rel_path,
                    opened.len,
                    MAX_MARKDOWN_SOURCE_BYTES
                );
                return plain_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Markdown file exceeds size limit\n",
                );
            }
            let Ok(_permit) = markdown_semaphore().clone().acquire_owned().await else {
                return plain_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error\n");
            };
            // Re-check after waiting on the semaphore so concurrent requests
            // for the same cold page only render it once. Drop the lock guard
            // before awaiting the blocking render task.
            let cached_after = markdown_cache().lock().get(&cache_key);
            if let Some(bytes) = cached_after {
                bytes
            } else {
                let rendered = run_markdown_render(
                    opened.file,
                    opened.rel_path.clone(),
                    site.clone(),
                    host.to_owned(),
                )
                .await;
                let bytes = match rendered {
                    Ok(bytes) => bytes,
                    Err(RenderError::SourceTooLarge) => {
                        tracing::warn!(
                            "markdown source {} grew past {} bytes",
                            opened.rel_path,
                            MAX_MARKDOWN_SOURCE_BYTES
                        );
                        return plain_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "Markdown file exceeds size limit\n",
                        );
                    }
                    Err(RenderError::OutputTooLarge) => {
                        tracing::warn!(
                            "rendered markdown {} exceeded {} bytes",
                            opened.rel_path,
                            MAX_MARKDOWN_HTML_BYTES
                        );
                        return plain_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "Rendered Markdown exceeds size limit\n",
                        );
                    }
                    Err(RenderError::InvalidUtf8) => {
                        return plain_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "Markdown file is not valid UTF-8\n",
                        );
                    }
                    Err(RenderError::Io(e)) => {
                        tracing::warn!("failed to read markdown {}: {}", opened.rel_path, e);
                        return plain_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "Internal Server Error\n",
                        );
                    }
                };
                markdown_cache().lock().insert(cache_key, bytes.clone());
                bytes
            }
        }
    };

    let total_len = html_bytes.len() as u64;
    let range = if !is_head && if_range_allows(headers, &etag, last_modified.as_deref()) {
        parse_byte_range(headers, total_len)
    } else {
        None
    };

    let (status, body_bytes, content_range) = match range {
        Some(RangeSpec::Unsatisfiable) => return range_not_satisfiable_response(total_len),
        Some(RangeSpec::Slice { start, end }) => {
            let slice = html_bytes.slice(start as usize..=end as usize);
            (
                StatusCode::PARTIAL_CONTENT,
                slice,
                Some(format!("bytes {start}-{end}/{total_len}")),
            )
        }
        None => (StatusCode::OK, html_bytes, None),
    };

    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CONTENT_LENGTH, body_bytes.len())
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::ETAG, &etag)
        .header(header::CACHE_CONTROL, cache_control)
        .header("x-content-type-options", "nosniff");
    if let Some(lm) = &last_modified {
        builder = builder.header(header::LAST_MODIFIED, lm);
    }
    if let Some(cr) = content_range {
        builder = builder.header(header::CONTENT_RANGE, cr);
    }

    if is_head || body_bytes.is_empty() {
        builder.body(empty()).unwrap()
    } else {
        builder.body(full(body_bytes)).unwrap()
    }
}

fn read_and_render_markdown(
    file: File,
    rel_path: &str,
    site: &StaticSite,
    host: &str,
    scratch: &mut RenderScratch,
) -> Result<Bytes, RenderError> {
    scratch.raw.clear();
    file.take(MAX_MARKDOWN_SOURCE_BYTES + 1)
        .read_to_end(&mut scratch.raw)
        .map_err(|e| RenderError::Io(e.to_string()))?;
    if scratch.raw.len() as u64 > MAX_MARKDOWN_SOURCE_BYTES {
        return Err(RenderError::SourceTooLarge);
    }
    let source = std::str::from_utf8(&scratch.raw).map_err(|_| RenderError::InvalidUtf8)?;
    let fallback_title = title_fallback(rel_path, host);
    let strip_raw_html = !site.follow_symlinks;
    let app_label = site.display_name.as_deref().unwrap_or(host);
    render_markdown_into(
        source,
        &fallback_title,
        site.layout.as_deref(),
        host,
        app_label,
        strip_raw_html,
        MAX_MARKDOWN_HTML_BYTES,
        &mut scratch.title,
        &mut scratch.content,
        &mut scratch.out,
    )?;
    // Copy into an exact-sized Bytes buffer so the reusable scratch buffers stay
    // on the worker thread and cached entries carry zero spare capacity.
    Ok(Bytes::copy_from_slice(scratch.out.as_bytes()))
}

fn title_fallback<'a>(rel_path: &'a str, host: &'a str) -> String {
    let file_name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    let stem = file_name
        .rsplit_once('.')
        .map(|(s, _)| s)
        .unwrap_or(file_name);
    if stem.eq_ignore_ascii_case("index") {
        if let Some((parent, _)) = rel_path.rsplit_once('/') {
            return parent.rsplit('/').next().unwrap_or(host).to_string();
        }
        return host.to_string();
    }
    stem.to_string()
}

struct CappedWriter<'a> {
    buf: &'a mut String,
    limit: usize,
}

impl<'a> CappedWriter<'a> {
    fn new(buf: &'a mut String, limit: usize) -> Self {
        buf.clear();
        Self { buf, limit }
    }

    fn push_str_capped(&mut self, s: &str) -> Result<(), RenderError> {
        if self.buf.len().saturating_add(s.len()) > self.limit {
            return Err(RenderError::OutputTooLarge);
        }
        self.buf.push_str(s);
        Ok(())
    }

    fn push_escaped_capped(&mut self, value: &str) -> Result<(), RenderError> {
        if self.buf.len().saturating_add(value.len()) > self.limit {
            return Err(RenderError::OutputTooLarge);
        }
        for c in value.chars() {
            let esc = match c {
                '&' => "&amp;",
                '<' => "&lt;",
                '>' => "&gt;",
                '"' => "&quot;",
                '\'' => "&#39;",
                c => {
                    if self.buf.len().saturating_add(c.len_utf8()) > self.limit {
                        return Err(RenderError::OutputTooLarge);
                    }
                    self.buf.push(c);
                    continue;
                }
            };
            self.push_str_capped(esc)?;
        }
        Ok(())
    }
}

impl std::fmt::Write for CappedWriter<'_> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        if self.buf.len().saturating_add(s.len()) > self.limit {
            return Err(std::fmt::Error);
        }
        self.buf.push_str(s);
        Ok(())
    }
}

#[cfg(test)]
fn render_markdown_document(
    source: &str,
    fallback_title: &str,
    layout: Option<&str>,
    host: &str,
    app_label: &str,
    strip_raw_html: bool,
    max_output_bytes: usize,
) -> Result<String, RenderError> {
    let mut scratch = RenderScratch::default();
    render_markdown_into(
        source,
        fallback_title,
        layout,
        host,
        app_label,
        strip_raw_html,
        max_output_bytes,
        &mut scratch.title,
        &mut scratch.content,
        &mut scratch.out,
    )?;
    Ok(scratch.out)
}

#[allow(clippy::too_many_arguments)]
fn render_markdown_into(
    source: &str,
    fallback_title: &str,
    layout: Option<&str>,
    host: &str,
    app_label: &str,
    strip_raw_html: bool,
    max_output_bytes: usize,
    title_buf: &mut String,
    content_buf: &mut String,
    out_buf: &mut String,
) -> Result<(), RenderError> {
    let options = Options::ENABLE_TABLES
        | Options::ENABLE_STRIKETHROUGH
        | Options::ENABLE_TASKLISTS
        | Options::ENABLE_FOOTNOTES;

    title_buf.clear();
    let mut in_first_h1 = false;
    let mut found_h1 = false;

    let events = Parser::new_ext(source, options).filter_map(|event| match event {
        Event::Start(Tag::Heading {
            level: HeadingLevel::H1,
            id,
            classes,
            attrs,
        }) => {
            if !found_h1 {
                in_first_h1 = true;
                found_h1 = true;
            }
            Some(Event::Start(Tag::Heading {
                level: HeadingLevel::H1,
                id,
                classes,
                attrs,
            }))
        }
        Event::End(TagEnd::Heading(HeadingLevel::H1)) => {
            in_first_h1 = false;
            Some(Event::End(TagEnd::Heading(HeadingLevel::H1)))
        }
        Event::Start(Tag::Link {
            link_type,
            dest_url,
            title: link_title,
            id,
        }) => {
            let safe_url = if is_safe_url(&dest_url) {
                dest_url
            } else {
                CowStr::Borrowed("")
            };
            Some(Event::Start(Tag::Link {
                link_type,
                dest_url: safe_url,
                title: link_title,
                id,
            }))
        }
        Event::Start(Tag::Image {
            link_type,
            dest_url,
            title: img_title,
            id,
        }) => {
            let safe_url = if is_safe_url(&dest_url) {
                dest_url
            } else {
                CowStr::Borrowed("")
            };
            Some(Event::Start(Tag::Image {
                link_type,
                dest_url: safe_url,
                title: img_title,
                id,
            }))
        }
        Event::Start(Tag::HtmlBlock) if strip_raw_html => None,
        Event::End(TagEnd::HtmlBlock) if strip_raw_html => None,
        Event::Html(html) | Event::InlineHtml(html) if strip_raw_html => {
            if in_first_h1 && title_buf.len() < 512 {
                title_buf.push_str(&html);
            }
            Some(Event::Text(html))
        }
        Event::Text(t) => {
            if in_first_h1 && title_buf.len() < 512 {
                title_buf.push_str(&t);
            }
            Some(Event::Text(t))
        }
        Event::Code(c) => {
            if in_first_h1 && title_buf.len() < 512 {
                title_buf.push_str(&c);
            }
            Some(Event::Code(c))
        }
        other => Some(other),
    });

    {
        let mut content = CappedWriter::new(content_buf, max_output_bytes);
        cmark_html::write_html_fmt(&mut content, events)
            .map_err(|_| RenderError::OutputTooLarge)?;
    }

    let final_title = if title_buf.trim().is_empty() {
        fallback_title
    } else {
        title_buf.trim()
    };

    match layout {
        Some(tpl) => apply_layout(
            tpl,
            final_title,
            content_buf,
            host,
            app_label,
            max_output_bytes,
            out_buf,
        ),
        None => {
            let mut out = CappedWriter::new(out_buf, max_output_bytes);
            out.push_str_capped(
                "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
                 <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
                 <title>",
            )?;
            out.push_escaped_capped(final_title)?;
            out.push_str_capped("</title>\n</head>\n<body>\n")?;
            out.push_str_capped(content_buf)?;
            out.push_str_capped("</body>\n</html>\n")?;
            Ok(())
        }
    }
}

/// Allow only relative URLs (no scheme before `/`, `?`, `#`) or explicit
/// `http`, `https`, `mailto`, `tel` schemes after stripping ASCII whitespace
/// and control characters.
fn is_safe_url(url: &str) -> bool {
    let mut scheme = String::new();
    for c in url
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && !c.is_ascii_control())
    {
        match c {
            ':' => {
                return matches!(
                    scheme.to_ascii_lowercase().as_str(),
                    "http" | "https" | "mailto" | "tel"
                );
            }
            '/' | '?' | '#' => return true,
            _ => {
                if scheme.len() < 16 {
                    scheme.push(c);
                }
            }
        }
    }
    true
}

fn template_has_placeholder(template: &str, wanted: &str) -> bool {
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            return false;
        };
        if after[..end].trim() == wanted {
            return true;
        }
        rest = &after[end + 2..];
    }
    false
}

/// Single-pass `{{variable}}` layout renderer matching `error_pages::render`:
/// `{{title}}`, `{{host}}`, and `{{app}}` are HTML-escaped; `{{content}}` is
/// inserted raw. Substituted values are never re-scanned.
fn apply_layout(
    template: &str,
    title: &str,
    content_html: &str,
    host: &str,
    app_label: &str,
    max_output_bytes: usize,
    out_buf: &mut String,
) -> Result<(), RenderError> {
    let mut out = CappedWriter::new(out_buf, max_output_bytes);
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        out.push_str_capped(&rest[..start])?;
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            out.push_str_capped(&rest[start..])?;
            return Ok(());
        };
        match after[..end].trim() {
            "content" => out.push_str_capped(content_html)?,
            "title" => out.push_escaped_capped(title)?,
            "host" => out.push_escaped_capped(host)?,
            "app" => out.push_escaped_capped(app_label)?,
            _ => out.push_str_capped(&rest[start..start + 2 + end + 2])?,
        }
        rest = &after[end + 2..];
    }
    out.push_str_capped(rest)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use tempfile::TempDir;

    fn make_req(method: Method, uri: &str, headers: &[(&str, &str)]) -> Request<()> {
        let mut builder = Request::builder().method(method).uri(uri);
        for (k, v) in headers {
            builder = builder.header(*k, *v);
        }
        builder.body(()).unwrap()
    }

    async fn read_body(resp: Response<BoxBody>) -> Bytes {
        resp.into_body().collect().await.unwrap().to_bytes()
    }

    fn setup_site(markdown: bool, layout: Option<&str>) -> (TempDir, Arc<StaticSite>) {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("public")).unwrap();
        if let Some(tpl) = layout {
            std::fs::write(dir.path().join("layout.html"), tpl).unwrap();
        }
        let cfg = StaticSiteConfig {
            root: "public".to_string(),
            markdown,
            layout: layout.map(|_| "layout.html".to_string()),
        };
        let site = Arc::new(StaticSite::load(dir.path(), &cfg, Some("Docs"), true).unwrap());
        (dir, site)
    }

    #[test]
    fn path_decoding_blocks_nul_encoded_separators_hidden_and_manifest() {
        assert_eq!(
            decode_request_path("/docs/hello%20world.html").unwrap(),
            DecodedPath {
                segments: vec!["docs".into(), "hello world.html".into()],
                trailing_slash: false,
            }
        );
        for bad in [
            "/%00.html",
            "/a%2fb.html",
            "/a%2Fb.html",
            "/a%5cb.html",
            "/a\\b.html",
            "/%2e%2e/secret",
            "/a/../b",
            "/%ZZ",
            "/%2",
            "relative",
            "/a%0Ab",
        ] {
            assert_eq!(
                decode_request_path(bad),
                Err(PathError::BadRequest),
                "{bad}"
            );
        }
        for hidden in [
            "/.env",
            "/%2eenv",
            "/.git/config",
            "/sub/%2ehidden/page.html",
            "/app.infos",
            "/app.%69nfos",
            "/APP.INFOS",
        ] {
            assert_eq!(
                decode_request_path(hidden),
                Err(PathError::NotFound),
                "{hidden}"
            );
        }
    }

    #[tokio::test]
    async fn fifo_does_not_block_and_is_refused() {
        let (dir, site) = setup_site(false, None);
        let fifo = dir.path().join("public/pipe.html");
        let c_fifo = CString::new(fifo.to_str().unwrap()).unwrap();
        let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed");

        let req = make_req(Method::GET, "/pipe.html", &[]);
        let resp = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            serve(&req, site, "example.com", false),
        )
        .await
        .expect("FIFO must not block");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn symlinks_confined_in_single_tenant_and_refused_in_multi_tenant() {
        let dir = TempDir::new().unwrap();
        let site_dir = dir.path().join("real-site");
        let public = site_dir.join("public");
        std::fs::create_dir_all(&public).unwrap();
        std::fs::write(public.join("target.html"), "<h1>Inside</h1>").unwrap();
        let secret = dir.path().join("secret.html");
        std::fs::write(&secret, "SECRET").unwrap();

        std::os::unix::fs::symlink(public.join("target.html"), public.join("inside-link.html"))
            .unwrap();
        std::os::unix::fs::symlink(&secret, public.join("escape.html")).unwrap();
        std::os::unix::fs::symlink(public.join(".hidden"), public.join("hidden-link.html"))
            .unwrap();
        std::fs::write(public.join(".hidden"), "HIDDEN").unwrap();

        // Operator symlink at sites/<domain> -> real-site
        let site_link = dir.path().join("example.com");
        std::os::unix::fs::symlink(&site_dir, &site_link).unwrap();

        let cfg = StaticSiteConfig::default();

        // Single-tenant: follows site symlink and inside-root symlink; blocks escape & hidden.
        let single = Arc::new(StaticSite::load(&site_link, &cfg, None, true).unwrap());
        let r = serve(
            &make_req(Method::GET, "/inside-link.html", &[]),
            single.clone(),
            "example.com",
            false,
        )
        .await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(read_body(r).await, Bytes::from_static(b"<h1>Inside</h1>"));

        let r = serve(
            &make_req(Method::GET, "/escape.html", &[]),
            single.clone(),
            "example.com",
            false,
        )
        .await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);

        let r = serve(
            &make_req(Method::GET, "/hidden-link.html", &[]),
            single,
            "example.com",
            false,
        )
        .await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);

        // Multi-tenant: follows operator's sites/<domain> link, refuses tenant symlinks.
        let multi = Arc::new(StaticSite::load(&site_link, &cfg, None, false).unwrap());
        let r = serve(
            &make_req(Method::GET, "/target.html", &[]),
            multi.clone(),
            "example.com",
            false,
        )
        .await;
        assert_eq!(r.status(), StatusCode::OK);

        let r = serve(
            &make_req(Method::GET, "/inside-link.html", &[]),
            multi.clone(),
            "example.com",
            false,
        )
        .await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);

        let r = serve(
            &make_req(Method::GET, "/escape.html", &[]),
            multi,
            "example.com",
            false,
        )
        .await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);

        // Multi-tenant refuses symlinked root directory itself.
        let alt_site = dir.path().join("tenant.example.com");
        std::fs::create_dir_all(&alt_site).unwrap();
        std::os::unix::fs::symlink(&public, alt_site.join("public")).unwrap();
        assert!(StaticSite::load(&alt_site, &cfg, None, false).is_err());
        assert!(StaticSite::load(&alt_site, &cfg, None, true).is_ok());
    }

    #[tokio::test]
    async fn directory_redirect_prevents_open_redirect_with_double_slash() {
        let (dir, site) = setup_site(false, None);
        std::fs::create_dir_all(dir.path().join("public/evil.com")).unwrap();
        std::fs::write(dir.path().join("public/evil.com/index.html"), "hi").unwrap();

        let resp = serve(
            &make_req(Method::GET, "//evil.com?a=1", &[]),
            site.clone(),
            "example.com",
            false,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::MOVED_PERMANENTLY);
        let loc = resp.headers()[header::LOCATION].to_str().unwrap();
        assert_eq!(loc, "/evil.com/?a=1");
        assert!(!loc.starts_with("//"), "open redirect: {loc}");

        // Missing directory never redirects.
        let resp = serve(
            &make_req(Method::GET, "//missing.evil.com", &[]),
            site,
            "example.com",
            false,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn http_methods_index_extensionless_validators_and_range() {
        let (dir, site) = setup_site(true, None);
        let pub_dir = dir.path().join("public");
        std::fs::write(pub_dir.join("index.html"), "<html>root</html>").unwrap();
        std::fs::create_dir_all(pub_dir.join("guide")).unwrap();
        std::fs::write(pub_dir.join("guide/index.md"), "# Guide\n\nHello").unwrap();
        std::fs::write(pub_dir.join("about.html"), "about-html").unwrap();
        std::fs::write(pub_dir.join("notes.md"), "# Notes\n\nBody").unwrap();
        std::fs::write(pub_dir.join("data.txt"), "0123456789").unwrap();

        // 405 with Allow
        let r = serve(
            &make_req(Method::POST, "/data.txt", &[]),
            site.clone(),
            "example.com",
            false,
        )
        .await;
        assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(r.headers()[header::ALLOW], "GET, HEAD");
        assert!(crate::response::tag(&r).is_none());

        // index.html precedence and index.md fallback
        let r = serve(
            &make_req(Method::GET, "/", &[]),
            site.clone(),
            "example.com",
            false,
        )
        .await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(read_body(r).await, Bytes::from_static(b"<html>root</html>"));

        let r = serve(
            &make_req(Method::GET, "/guide/", &[]),
            site.clone(),
            "example.com",
            false,
        )
        .await;
        assert_eq!(r.status(), StatusCode::OK);
        assert!(String::from_utf8_lossy(&read_body(r).await).contains("<h1>Guide</h1>"));

        // Extensionless .html and .md
        let r = serve(
            &make_req(Method::GET, "/about", &[]),
            site.clone(),
            "example.com",
            false,
        )
        .await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(read_body(r).await, Bytes::from_static(b"about-html"));

        let r = serve(
            &make_req(Method::GET, "/notes", &[]),
            site.clone(),
            "example.com",
            false,
        )
        .await;
        assert_eq!(r.status(), StatusCode::OK);
        assert!(String::from_utf8_lossy(&read_body(r).await).contains("<h1>Notes</h1>"));

        // HEAD returns headers with empty body
        let r = serve(
            &make_req(Method::HEAD, "/data.txt", &[]),
            site.clone(),
            "example.com",
            false,
        )
        .await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.headers()[header::CONTENT_LENGTH], "10");
        assert_eq!(r.headers()[header::ACCEPT_RANGES], "bytes");
        let etag = r.headers()[header::ETAG].to_str().unwrap().to_string();
        let lm = r.headers()[header::LAST_MODIFIED]
            .to_str()
            .unwrap()
            .to_string();
        assert!(read_body(r).await.is_empty());

        // 304 via strong and weak ETag (weak ETag comes back from compress::apply)
        let weak_etag = format!("W/{etag}");
        for inm in [etag.as_str(), weak_etag.as_str(), "*"] {
            let r = serve(
                &make_req(Method::GET, "/data.txt", &[("if-none-match", inm)]),
                site.clone(),
                "example.com",
                false,
            )
            .await;
            assert_eq!(r.status(), StatusCode::NOT_MODIFIED, "inm={inm}");
            assert!(read_body(r).await.is_empty());
        }

        // 304 via If-Modified-Since
        let r = serve(
            &make_req(Method::GET, "/data.txt", &[("if-modified-since", &lm)]),
            site.clone(),
            "example.com",
            false,
        )
        .await;
        assert_eq!(r.status(), StatusCode::NOT_MODIFIED);

        // Range 206 and 416
        let r = serve(
            &make_req(Method::GET, "/data.txt", &[("range", "bytes=2-5")]),
            site.clone(),
            "example.com",
            false,
        )
        .await;
        assert_eq!(r.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(r.headers()[header::CONTENT_RANGE], "bytes 2-5/10");
        assert_eq!(r.headers()[header::CONTENT_LENGTH], "4");
        assert_eq!(read_body(r).await, Bytes::from_static(b"2345"));

        // Interaction with compress::apply: 206 is left untouched!
        let r_for_compress = serve(
            &make_req(Method::GET, "/data.txt", &[("range", "bytes=2-5")]),
            site.clone(),
            "example.com",
            false,
        )
        .await;
        let mut comp_cfg = crate::response::compress::CompressionConfig::default();
        comp_cfg.enabled = true;
        comp_cfg.min_length = 1;
        let comp_req = make_req(Method::GET, "/data.txt", &[("accept-encoding", "gzip")]);
        let requested = crate::response::compress::Requested::capture(&comp_req, &comp_cfg);
        let compressed_206 = crate::response::compress::apply(r_for_compress, requested, &comp_cfg);
        assert_eq!(compressed_206.status(), StatusCode::PARTIAL_CONTENT);
        assert!(compressed_206
            .headers()
            .get(header::CONTENT_ENCODING)
            .is_none());
        assert_eq!(
            compressed_206.headers()[header::CONTENT_RANGE],
            "bytes 2-5/10"
        );

        // 416 Range Not Satisfiable (marked Rendered so error_pages preserves Content-Range)
        let r = serve(
            &make_req(Method::GET, "/data.txt", &[("range", "bytes=99-100")]),
            site.clone(),
            "example.com",
            false,
        )
        .await;
        assert_eq!(r.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(r.headers()[header::CONTENT_RANGE], "bytes */10");
        assert_eq!(
            crate::response::tag(&r).and_then(|t| t.owner),
            Some(crate::response::BodyOwner::Rendered)
        );

        // 200 with compress::apply weakens ETag and removes Content-Length / Accept-Ranges
        let big = "hello static world ".repeat(200);
        std::fs::write(pub_dir.join("big.html"), &big).unwrap();
        let r = serve(
            &make_req(Method::GET, "/big.html", &[]),
            site.clone(),
            "example.com",
            false,
        )
        .await;
        let strong = r.headers()[header::ETAG].to_str().unwrap().to_string();
        let compressed_200 = crate::response::compress::apply(r, requested, &comp_cfg);
        assert_eq!(compressed_200.headers()[header::CONTENT_ENCODING], "gzip");
        assert_eq!(
            compressed_200.headers()[header::ETAG].to_str().unwrap(),
            format!("W/{strong}")
        );
        assert!(compressed_200
            .headers()
            .get(header::CONTENT_LENGTH)
            .is_none());
        assert!(compressed_200
            .headers()
            .get(header::ACCEPT_RANGES)
            .is_none());

        // 404 is untagged so error_pages applies
        let r = serve(
            &make_req(Method::GET, "/missing", &[]),
            site,
            "example.com",
            false,
        )
        .await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        assert!(crate::response::tag(&r).is_none());
    }

    #[test]
    fn markdown_sanitizes_urls_strips_raw_html_in_multi_tenant_and_escapes_title() {
        let md = "# <script>alert(1)</script> {{content}}\n\n\
                  [bad](javascript:alert(1))\n\
                  [obf](&#106;ava&#x09;script:alert(2))\n\
                  [vb](vbscript:msgbox(1))\n\
                  [data](data:text/html,<script>x</script>)\n\
                  [ok](https://example.com/path)\n\
                  [rel](/docs/intro)\n\
                  ![img](javascript:alert(3))\n\n\
                  <div><b>raw</b></div>\n";
        let layout =
            "<html><head><title>{{title}} | {{host}}</title></head><body>{{content}}</body></html>";

        // Multi-tenant strips raw HTML and neutralizes obfuscated dangerous URLs.
        let out_mt = render_markdown_document(
            md,
            "fallback",
            Some(layout),
            "<b>h</b>",
            "app",
            true,
            64 * 1024,
        )
        .unwrap();
        assert!(
            out_mt.contains("<title>&lt;script&gt;alert(1)&lt;/script&gt; {{content}} | &lt;b&gt;h&lt;/b&gt;</title>"),
            "{out_mt}"
        );
        assert!(
            !out_mt.to_ascii_lowercase().contains("javascript:"),
            "{out_mt}"
        );
        assert!(
            !out_mt.to_ascii_lowercase().contains("vbscript:"),
            "{out_mt}"
        );
        assert!(
            !out_mt.to_ascii_lowercase().contains("data:text/html"),
            "{out_mt}"
        );
        assert!(out_mt.contains("<a href=\"\">obf</a>"), "{out_mt}");
        assert!(
            out_mt.contains("href=\"https://example.com/path\""),
            "{out_mt}"
        );
        assert!(out_mt.contains("href=\"/docs/intro\""), "{out_mt}");
        assert!(
            out_mt.contains("&lt;div&gt;&lt;b&gt;raw&lt;/b&gt;&lt;/div&gt;"),
            "{out_mt}"
        );
        assert!(!out_mt.contains("<div><b>raw</b></div>"), "{out_mt}");

        // Output size cap triggers immediately.
        let err = render_markdown_document(&"a".repeat(200), "t", None, "h", "a", true, 50);
        assert!(matches!(err, Err(RenderError::OutputTooLarge)));
    }

    #[test]
    fn markdown_cache_enforces_byte_cap_and_evicts_lru() {
        let mut cache = MarkdownCache::new(600);
        let mk_key = |name: &str| CacheKey {
            site: Arc::from("site"),
            rel_path: name.to_string(),
            len: 10,
            mtime_secs: 1,
            mtime_nanos: 0,
            render_fingerprint: 42,
            host_variant: None,
        };
        let payload = Bytes::from(vec![b'x'; 100]); // cost ~ 100 + 4 + 1 + 128 = 233
        cache.insert(mk_key("a"), payload.clone());
        cache.insert(mk_key("b"), payload.clone());
        assert_eq!(cache.len(), 2);
        assert!(cache.used_bytes() <= 600);
        // Touch "a" so "b" becomes LRU.
        assert!(cache.get(&mk_key("a")).is_some());
        cache.insert(mk_key("c"), payload);
        assert!(cache.used_bytes() <= 600);
        assert!(cache.get(&mk_key("a")).is_some());
        assert!(cache.get(&mk_key("b")).is_none());
        assert!(cache.get(&mk_key("c")).is_some());
    }

    #[test]
    fn layout_requires_content_placeholder_and_root_cannot_escape() {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("public")).unwrap();
        std::fs::write(
            dir.path().join("layout.html"),
            "<html>no placeholder</html>",
        )
        .unwrap();
        let bad = StaticSiteConfig {
            root: "public".into(),
            markdown: true,
            layout: Some("layout.html".into()),
        };
        assert!(StaticSite::load(dir.path(), &bad, None, true).is_err());

        let traversal = StaticSiteConfig {
            root: "../escape".into(),
            markdown: false,
            layout: None,
        };
        assert!(StaticSite::load(dir.path(), &traversal, None, true).is_err());
    }
}
