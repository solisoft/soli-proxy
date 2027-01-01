use arc_swap::ArcSwap;
use notify::{RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::SystemTime;
use tokio::sync::broadcast;
use tokio::sync::mpsc;
use tokio::sync::Mutex;
use url::Url;

pub mod deployment;
pub mod external;
pub mod port_manager;
pub mod soli_cache;

use crate::circuit_breaker::SharedCircuitBreaker;
use crate::metrics::Metrics as AppMetrics;
pub use deployment::{DeploymentManager, DeploymentStatus, ProcessExit, SlotOwnership};
pub use port_manager::{PortAllocator, PortManager};

/// Authentication for an app, from the `[auth]` section of `app.infos`:
///
/// ```toml
/// [auth]
/// noauth = ["/webhooks/stripe", "/hooks/*"]
/// # Forward authentication (optional): ask an SSO service first.
/// forward = "http://auth.internal:4180/oauth2/auth"
/// forward_headers = ["X-Auth-Request-User", "X-Auth-Request-Email"]
///
/// [auth.users]
/// admin = "$2b$12$..."
/// ```
///
/// Apps are routed by `AppManager`, not by `proxy.conf` rules — `sync_routes`
/// actively prunes whole-domain static rules for app-managed domains — so a
/// `@auth` rule on one cannot protect an app. (A `host/path/*` carve-out
/// survives, because it shadows nothing; see `shadowing_domain`.) This is the equivalent, living where the rest of the
/// app's config already lives.
///
/// Basic Auth (`users`) and forward-auth (`forward`) may be combined: Basic
/// runs first and both must pass; `noauth` paths skip both. In
/// `[apps] multi_tenant` mode `forward` must be covered by `[forward_auth]
/// allowed_urls` (checked at discovery), since the proxy fetches it.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(try_from = "AppAuthToml")]
pub struct AppAuth {
    /// Accounts allowed through, parsed from a `username = "bcrypt hash"`
    /// table into the same shape route auth uses.
    pub users: Vec<crate::auth::BasicAuth>,
    /// Paths served without credentials, same syntax as the `@noauth:`
    /// directive on a route: an exact path, or a prefix ending in `*`.
    pub noauth: Vec<String>,
    /// `forward` + `forward_headers`, checked and compiled at load time.
    pub forward: Option<crate::forward_auth::ForwardAuth>,
}

/// `[auth]` as written. `forward` and `forward_headers` only mean something
/// together, so they are compiled into one [`crate::forward_auth::ForwardAuth`]
/// — and a bad URL fails the manifest — on the way to [`AppAuth`].
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct AppAuthToml {
    #[serde(deserialize_with = "deserialize_auth_users")]
    users: Vec<crate::auth::BasicAuth>,
    noauth: Vec<String>,
    forward: Option<String>,
    forward_headers: Vec<String>,
}

impl TryFrom<AppAuthToml> for AppAuth {
    type Error = String;

    fn try_from(raw: AppAuthToml) -> Result<Self, String> {
        let forward = match raw.forward {
            Some(url) => Some(
                crate::forward_auth::ForwardAuth::new(&url, &raw.forward_headers)
                    .map_err(|e| format!("[auth] forward: {e:#}"))?,
            ),
            None if raw.forward_headers.is_empty() => None,
            None => return Err("[auth] forward_headers is set without forward".to_string()),
        };
        Ok(Self {
            users: raw.users,
            noauth: raw.noauth,
            forward,
        })
    }
}

/// Read `[auth.users]` as a `username = "hash"` table.
///
/// A `BTreeMap` rather than a `HashMap` so the order is stable: it decides
/// which duplicate wins nothing here, but it keeps `GET /api/v1/apps` output
/// and log lines from reshuffling between runs.
fn deserialize_auth_users<'de, D>(d: D) -> Result<Vec<crate::auth::BasicAuth>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let table = std::collections::BTreeMap::<String, String>::deserialize(d)?;
    Ok(table
        .into_iter()
        .map(|(username, hash)| crate::auth::BasicAuth { username, hash })
        .collect())
}

/// Serialized for the admin API, which must never hand back password hashes
/// (the route-auth API has the same contract). Usernames are emitted so the
/// UI can show who is configured; `users` is not accepted back on input, so
/// there is no round trip to break.
impl Serialize for AppAuth {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(4))?;
        let usernames: Vec<&str> = self.users.iter().map(|u| u.username.as_str()).collect();
        map.serialize_entry("usernames", &usernames)?;
        map.serialize_entry("noauth", &self.noauth)?;
        let forward_headers: Vec<&str> = self
            .forward
            .iter()
            .flat_map(|f| f.copy_headers().iter().map(|h| h.as_str()))
            .collect();
        map.serialize_entry("forward", &self.forward.as_ref().map(|f| f.url()))?;
        map.serialize_entry("forward_headers", &forward_headers)?;
        map.end()
    }
}

impl AppAuth {
    /// Whether a request for `path` must present credentials.
    pub fn requires_auth(&self, path: &str) -> bool {
        !self.users.is_empty() && !self.is_exempt(path)
    }

    /// Whether `path` is one of the `noauth` carve-outs (skipping Basic Auth
    /// and forward-auth alike).
    pub fn is_exempt(&self, path: &str) -> bool {
        crate::config::path_is_auth_exempt(&self.noauth, path)
    }

    /// Whether this section gates anything: accounts, or a forward-auth.
    pub fn is_active(&self) -> bool {
        !self.users.is_empty() || self.forward.is_some()
    }

    /// Reject a manifest whose auth section cannot be enforced as written.
    ///
    /// An empty username or hash would be a silently unusable account, and a
    /// `noauth` pattern that cannot be compared literally is refused for the
    /// same reason the route directive refuses it: it must never widen into a
    /// bypass. Callers treat this as a load failure, so the app is skipped
    /// rather than served with auth the operator thinks is on. A cluster push
    /// carrying auth for a domain goes through the same check.
    pub(crate) fn validate(&self) -> Result<(), anyhow::Error> {
        for user in &self.users {
            if user.username.is_empty() {
                anyhow::bail!("[auth.users] has an entry with an empty username");
            }
            if user.hash.is_empty() {
                anyhow::bail!(
                    "[auth.users] entry {:?} has an empty password hash (generate one with \
                     `hash-password`)",
                    user.username
                );
            }
            // The hash is written by whoever owns the manifest — a tenant, in
            // multi-tenant mode — and its cost is a work factor they would be
            // choosing for the proxy's CPU: `$2b$31$` is days of bcrypt per
            // request. Only well-formed hashes at cost 4..=13 are accepted.
            if let Err(e) = crate::auth::validate_hash(&user.hash) {
                anyhow::bail!(
                    "[auth.users] entry {:?} has an unusable password hash: {}",
                    user.username,
                    e
                );
            }
        }
        for pattern in &self.noauth {
            if crate::config::validate_auth_exempt_path(pattern).is_none() {
                anyhow::bail!(
                    "auth.noauth path {:?} is invalid: expected an absolute path such as \
                     /webhooks/stripe or /hooks/*, with no '..' segment and no percent-encoding",
                    pattern
                );
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub name: String,
    pub domain: String,
    pub start_script: Option<String>,
    pub stop_script: Option<String>,
    pub health_check: Option<String>,
    pub graceful_timeout: u32,
    pub drain_delay: u32,
    pub port_range_start: u16,
    pub port_range_end: u16,
    pub workers: u16,
    pub user: Option<String>,
    pub group: Option<String>,
    pub docker_image: Option<String>,
    pub docker_options: Option<String>,
    pub docker_network: Option<String>,
    /// HTTP Basic Auth for this app's domains. Empty by default.
    pub auth: AppAuth,
    /// Seconds without a request before the proxy stops the app and restarts
    /// it on the next one (scale to zero). `None` inherits `[apps]
    /// idle_timeout` from `config.toml`; `0` means the app is never put to
    /// sleep — the default, and the only sane one for anything with cron
    /// jobs, sockets or a warm cache it cannot rebuild in a second.
    #[serde(default)]
    pub idle_timeout: Option<u64>,
    /// `compress = false` keeps the proxy from compressing this app's
    /// responses; `true` asks for it even with `[compression] enabled =
    /// false` (ignored in multi-tenant mode, where it would spend the
    /// operator's CPU). Unset follows `[compression]`.
    #[serde(default)]
    pub compress: Option<bool>,
    /// How the app is named to visitors on the proxy's own pages (the
    /// maintenance page's `{{app}}`). Unset: the domain they asked for.
    #[serde(default)]
    pub display_name: Option<String>,
    /// `[bots]`: this app's exceptions to `config.toml`'s `[bots]`.
    #[serde(default)]
    pub bots: crate::response::bots::AppBots,
    /// More hosts the app serves besides `domain`: a migration's preprod
    /// URL and the domain it will take over. Each gets its certificate.
    #[serde(default)]
    pub domains: Vec<String>,
    /// Hosts that answer with a redirect to `domain`, path and query kept:
    /// a site's old names. Served without waking the app.
    #[serde(default)]
    pub redirect_from: Vec<String>,
    /// The status of those redirects: 301 (the default), 302, 307 or 308.
    #[serde(default)]
    pub redirect_status: Option<u16>,
    /// Memory ceiling, as systemd's `MemoryMax=`: bytes, or a number with
    /// `K`, `M`, `G` or `T`. Applied when `[apps] systemd_scope` starts the
    /// app in a scope of its own; overrides `[apps] default_memory`.
    #[serde(default)]
    pub memory: Option<String>,
    /// CPU ceiling in cores (`1.5` is `CPUQuota=150%`), under the same
    /// condition; overrides `[apps] default_cpus`.
    #[serde(default)]
    pub cpus: Option<f64>,
    /// Most processes and threads the app may have (`TasksMax=`), under the
    /// same condition; overrides `[apps] default_tasks_max`.
    #[serde(default)]
    pub tasks_max: Option<u32>,
    /// `[env]`: variables added to the app's environment, after the proxy's
    /// own. `PORT` and `WORKERS` are the proxy's and cannot be set here.
    #[serde(default)]
    pub env: std::collections::BTreeMap<String, String>,
    /// `[static]`: serve HTML and Markdown files directly from disk without
    /// spawning a process or allocating a port.
    #[serde(default, rename = "static")]
    pub static_site: Option<crate::response::static_files::StaticSiteConfig>,
}

/// `[apps] systemd_scope` as the deployment manager takes it: the default
/// ceilings when native apps start in scopes, `None` when they do not.
pub(crate) fn scope_defaults(
    apps: &crate::config::AppsTomlConfig,
) -> Option<deployment::ScopeLimits> {
    apps.systemd_scope().then(|| {
        deployment::ScopeLimits::defaults(
            apps.default_memory.as_deref(),
            apps.default_cpus,
            apps.default_tasks_max,
        )
    })
}

/// Most variables `[env]` may set.
const MAX_ENV_VARS: usize = 256;

/// Variables the proxy sets for every app, which `[env]` may not replace:
/// the slot's port is the proxy's to choose, and `WORKERS` mirrors `workers`.
const RESERVED_ENV: [&str; 2] = ["PORT", "WORKERS"];

/// A memory size as `MemoryMax=` takes it, in bytes: digits, then
/// optionally one of `K`, `M`, `G`, `T` (powers of 1024, either case).
/// Returned in bytes, so what reaches systemd never depends on its suffix
/// parsing.
pub(crate) fn parse_memory(value: &str) -> Result<u64, anyhow::Error> {
    let value = value.trim();
    let (digits, shift) = match value.char_indices().last() {
        Some((at, c)) if c.is_ascii_alphabetic() => {
            let shift = match c.to_ascii_uppercase() {
                'K' => 10,
                'M' => 20,
                'G' => 30,
                'T' => 40,
                _ => anyhow::bail!("{value:?}: the unit must be K, M, G or T"),
            };
            (&value[..at], shift)
        }
        _ => (value, 0),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        anyhow::bail!("{value:?} is not a size: digits, then K, M, G or T");
    }
    let number: u64 = digits
        .parse()
        .map_err(|_| anyhow::anyhow!("{value:?} is too large"))?;
    let bytes = number
        .checked_mul(1u64 << shift)
        .ok_or_else(|| anyhow::anyhow!("{value:?} is too large"))?;
    // Below a megabyte no runtime starts, and the app would be OOM-killed in
    // a loop that looks like a crash in the app.
    if bytes < 1 << 20 {
        anyhow::bail!("{value:?} is below 1M, too little for any app to start");
    }
    Ok(bytes)
}

/// Whether `name` can be an environment variable: a letter or `_`, then
/// letters, digits and `_`.
pub(crate) fn is_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Most hosts `domains` or `redirect_from` may list.
const MAX_EXTRA_DOMAINS: usize = 50;

impl AppConfig {
    /// The redirect status for `redirect_from` hosts.
    pub fn redirect_status(&self) -> u16 {
        self.redirect_status.unwrap_or(301)
    }

    /// Check `memory`, `cpus`, `tasks_max` and `[env]`.
    ///
    /// Refused rather than ignored: a limit that does not parse would
    /// otherwise start the app with no limit at all, and an `[env]` entry the
    /// app expects would be missing without a word.
    fn validate_runtime(&self) -> Result<(), anyhow::Error> {
        if let Some(memory) = &self.memory {
            parse_memory(memory).map_err(|e| anyhow::anyhow!("memory = {e}"))?;
        }
        if let Some(cpus) = self.cpus {
            if !cpus.is_finite() || cpus <= 0.0 || cpus > 1024.0 {
                anyhow::bail!("cpus = {cpus}: expected a number of cores above 0, at most 1024");
            }
        }
        if self.tasks_max == Some(0) {
            anyhow::bail!("tasks_max = 0 would let the app start nothing, not even itself");
        }
        if self.env.len() > MAX_ENV_VARS {
            anyhow::bail!(
                "[env] sets {} variables; at most {MAX_ENV_VARS}",
                self.env.len()
            );
        }
        for (name, value) in &self.env {
            if !is_env_name(name) {
                anyhow::bail!("[env] {name:?} is not a variable name (letters, digits, _)");
            }
            if RESERVED_ENV.contains(&name.as_str()) {
                anyhow::bail!("[env] cannot set {name}: the proxy sets it for every app");
            }
            if value.contains('\0') {
                anyhow::bail!("[env] {name} contains a NUL byte");
            }
        }
        Ok(())
    }

    /// Check `domains`, `redirect_from` and `redirect_status`, lowercasing
    /// the hosts. Run once `domain` is final (after auto-detection).
    fn validate_extra_domains(
        &mut self,
        folder_name: &str,
        multi_tenant: bool,
    ) -> Result<(), anyhow::Error> {
        if let Some(status) = self.redirect_status {
            if !matches!(status, 301 | 302 | 307 | 308) {
                anyhow::bail!("redirect_status = {status}: expected 301, 302, 307 or 308");
            }
        }
        if self.domains.is_empty() && self.redirect_from.is_empty() {
            return Ok(());
        }
        if multi_tenant {
            anyhow::bail!(
                "domains and redirect_from are not allowed in multi_tenant mode: a tenant \
                 answers for its site directory's name only"
            );
        }
        if self.domain.is_empty() {
            anyhow::bail!(
                "domains and redirect_from need a domain: it is the one served first and the \
                 target of the redirects"
            );
        }
        let primary = self.domain.to_ascii_lowercase();
        let mut seen: std::collections::HashSet<String> = std::iter::once(primary).collect();
        for (label, list) in [
            ("domains", &mut self.domains),
            ("redirect_from", &mut self.redirect_from),
        ] {
            if list.len() > MAX_EXTRA_DOMAINS {
                anyhow::bail!(
                    "{label} lists {} hosts; at most {MAX_EXTRA_DOMAINS}",
                    list.len()
                );
            }
            for host in list.iter_mut() {
                *host = host.trim().to_ascii_lowercase();
                validate_hostname_field(host, label, folder_name)?;
                if !seen.insert(host.clone()) {
                    anyhow::bail!(
                        "{label} entry {host:?} is listed twice (domain, domains and \
                         redirect_from must not overlap)"
                    );
                }
            }
        }
        Ok(())
    }
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            domain: String::new(),
            start_script: None,
            stop_script: None,
            health_check: Some("/health".to_string()),
            graceful_timeout: 30,
            drain_delay: 5,
            port_range_start: 20000,
            port_range_end: 30000,
            workers: 1,
            user: None,
            group: None,
            docker_image: None,
            docker_options: None,
            docker_network: None,
            auth: AppAuth::default(),
            idle_timeout: None,
            compress: None,
            display_name: None,
            bots: Default::default(),
            domains: Vec::new(),
            redirect_from: Vec::new(),
            redirect_status: None,
            memory: None,
            cpus: None,
            tasks_max: None,
            env: std::collections::BTreeMap::new(),
            static_site: None,
        }
    }
}

/// The environment overlay sections an `app.infos` may carry. Which one is
/// folded in is decided by the proxy's `--dev` flag — the same flag that
/// already appends `--dev` to an auto-detected Soli start script and registers
/// each app's `.test` alias — so an app has one manifest and the environment
/// it runs in picks the values, instead of dev and prod drifting apart in two
/// files nobody diffs.
///
/// Both sections are optional and a manifest carrying neither parses exactly
/// as it did before they existed.
const ENV_SECTIONS: [&str; 2] = ["development", "production"];

/// Every root key `AppConfig` understands.
///
/// Serde ignores what it does not recognise here, without a word: `worker = 4`
/// has always run the app with one worker and said nothing. Ignoring stays the
/// behaviour — refusing the manifest would take a running app off the routing
/// table over a stray key — but discovery now logs what it skipped, which is
/// the difference between a five-minute puzzle and a five-hour one. The
/// overlay sections make the stakes higher: a key that lands in the wrong
/// section is ignored just as quietly.
///
/// `known_root_keys_match_app_config` fails if a field is added to
/// `AppConfig` without being listed here.
const KNOWN_ROOT_KEYS: [&str; 28] = [
    "name",
    "domain",
    "start_script",
    "stop_script",
    "health_check",
    "graceful_timeout",
    "drain_delay",
    "port_range_start",
    "port_range_end",
    "workers",
    "user",
    "group",
    "docker_image",
    "docker_options",
    "docker_network",
    "auth",
    "idle_timeout",
    "compress",
    "display_name",
    "bots",
    "domains",
    "redirect_from",
    "redirect_status",
    "memory",
    "cpus",
    "tasks_max",
    "env",
    "static",
];

/// Parse an `app.infos`, folding in the overlay for the environment this proxy
/// runs as.
///
/// ```toml
/// workers = 4
/// idle_timeout = 1800
///
/// [development]
/// workers = 1          # one worker and no sleeping while developing
/// idle_timeout = 0
/// ```
///
/// The active section is applied key by key over the top-level table, and a
/// nested table merges into its counterpart rather than replacing it — so
/// `[production.auth.users]` adds accounts without discarding the `noauth`
/// list written at the top level. The inactive section is dropped unread:
/// `[production]` may name settings this proxy build has never heard of, and a
/// developer's machine will not refuse to start over them.
///
/// `label` names the app in log lines, and is the site directory name.
fn parse_app_infos(content: &str, dev_mode: bool, label: &str) -> Result<AppConfig, anyhow::Error> {
    let mut root: toml::Table = toml::from_str(content)?;
    let active = if dev_mode {
        "development"
    } else {
        "production"
    };

    let mut overlay = None;
    for section in ENV_SECTIONS {
        let Some(value) = root.remove(section) else {
            continue;
        };
        let found = value.type_str();
        let toml::Value::Table(table) = value else {
            anyhow::bail!("[{section}] in app.infos must be a section, found a {found}");
        };
        if section == active {
            overlay = Some(table);
        }
    }

    warn_unknown_keys(&root, label, None);

    let Some(overlay) = overlay else {
        // No overlay to apply: deserialize the source text itself rather than
        // the table we parsed to look for sections. Identical result, and it
        // keeps the line and column spans `toml` attaches to a type error —
        // which is most manifests, so most error messages.
        return Ok(toml::from_str(content)?);
    };

    warn_unknown_keys(&overlay, label, Some(active));
    merge_into(&mut root, overlay);
    Ok(toml::Value::Table(root).try_into()?)
}

/// Apply `overlay` onto `base`, recursing so a table present on both sides
/// merges key by key instead of replacing wholesale.
fn merge_into(base: &mut toml::Table, overlay: toml::Table) {
    for (key, value) in overlay {
        match (base.get_mut(&key), value) {
            (Some(toml::Value::Table(base_table)), toml::Value::Table(overlay_table)) => {
                merge_into(base_table, overlay_table);
            }
            (_, value) => {
                base.insert(key, value);
            }
        }
    }
}

/// Log the keys of `table` that `AppConfig` will silently drop. `section` is
/// the overlay the table came from, or `None` for the manifest's top level.
fn warn_unknown_keys(table: &toml::Table, label: &str, section: Option<&str>) {
    for key in table.keys() {
        if KNOWN_ROOT_KEYS.contains(&key.as_str()) {
            continue;
        }
        match section {
            Some(section) => tracing::warn!(
                "app.infos for {}: unknown setting {:?} in [{}] — ignored",
                label,
                key,
                section
            ),
            None => tracing::warn!(
                "app.infos for {}: unknown setting {:?} — ignored",
                label,
                key
            ),
        }
    }
}

/// Largest `app.infos` the proxy will read. A real manifest is a few hundred
/// bytes; the cap is what keeps a tenant's `app.infos -> /dev/zero` (or a
/// multi-gigabyte file) from being read into memory whole.
pub(crate) const MAX_TENANT_FILE_BYTES: u64 = 64 * 1024;

/// Ceiling on `graceful_timeout` and `drain_delay`, in seconds.
const MAX_APP_TIMEOUT_SECS: u32 = 3600;

/// Read a small file that a tenant controls, safely.
///
/// `std::fs::read_to_string` on tenant input fails three ways at once: a FIFO
/// blocks the reading thread forever (and discovery ran it on an async
/// worker, under the lock every request takes), a symlink to `/dev/zero` is
/// read until the process is OOM-killed — at every boot, so the proxy
/// crash-loops — and a symlink can point at a file the tenant should not be
/// able to name. So: open with `O_NONBLOCK` (a FIFO opens immediately instead
/// of waiting for a writer), refuse anything but a regular file after
/// `fstat`, and read at most [`MAX_TENANT_FILE_BYTES`]. With `follow_symlinks`
/// false the open also carries `O_NOFOLLOW`, so a symlink in the last
/// component is an error rather than an indirection.
///
/// `Ok(None)` means the file does not exist, which is not an error: most
/// manifests are optional.
pub(crate) fn read_tenant_file(
    path: &Path,
    follow_symlinks: bool,
) -> Result<Option<String>, anyhow::Error> {
    match read_tenant_bytes(path, follow_symlinks, MAX_TENANT_FILE_BYTES)? {
        Some(buf) => String::from_utf8(buf)
            .map(Some)
            .map_err(|_| anyhow::anyhow!("{} is not UTF-8", path.display())),
        None => Ok(None),
    }
}

/// [`read_tenant_file`] for any bytes, up to `max_bytes`: a regular file,
/// opened without blocking (a FIFO cannot hang the proxy) and, without
/// `follow_symlinks`, without following a symlink.
pub(crate) fn read_tenant_bytes(
    path: &Path,
    follow_symlinks: bool,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, anyhow::Error> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    let mut flags = libc::O_NONBLOCK | libc::O_CLOEXEC;
    if !follow_symlinks {
        flags |= libc::O_NOFOLLOW;
    }
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            anyhow::bail!("{} is a symlink, which is not followed", path.display())
        }
        Err(e) => return Err(anyhow::anyhow!("cannot open {}: {}", path.display(), e)),
    };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        anyhow::bail!("{} is not a regular file", path.display());
    }
    if meta.len() > max_bytes {
        anyhow::bail!(
            "{} is {} bytes, above the {} byte limit",
            path.display(),
            meta.len(),
            max_bytes
        );
    }
    // The size above is a hint, not a bound: the file can grow between the
    // fstat and the read. `take` is the bound.
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(max_bytes + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        anyhow::bail!("{} is above the {} byte limit", path.display(), max_bytes);
    }
    Ok(Some(buf))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppInstance {
    pub name: String,
    pub slot: String,
    pub port: u16,
    pub pid: Option<u32>,
    pub status: InstanceStatus,
    pub last_started: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum InstanceStatus {
    Stopped,
    Starting,
    Running,
    Unhealthy,
    Failed,
}

impl std::fmt::Display for InstanceStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InstanceStatus::Stopped => write!(f, "Stopped"),
            InstanceStatus::Starting => write!(f, "Starting"),
            InstanceStatus::Running => write!(f, "Running"),
            InstanceStatus::Unhealthy => write!(f, "Unhealthy"),
            InstanceStatus::Failed => write!(f, "Failed"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppInfo {
    pub config: AppConfig,
    pub path: PathBuf,
    pub blue: AppInstance,
    pub green: AppInstance,
    pub current_slot: String,
    /// True when the app failed to start and automatic remediation has been
    /// suspended. Derived from `AppManager` state on read, never persisted.
    #[serde(default, skip_deserializing)]
    pub quarantined: bool,
    /// `<site>/maintenance.flag` exists (see `response::maintenance`). The
    /// admin API's `GET /apps` also reports a window opened through the API.
    #[serde(default, skip_deserializing)]
    pub maintenance: bool,
    /// Pages from `<site>/error_pages/`, read at discovery.
    #[serde(skip)]
    pub error_pages: Option<Arc<crate::response::error_pages::ErrorPages>>,
    /// Loaded `[static]` site (validated root and optional layout template).
    #[serde(skip)]
    pub static_site: Option<Arc<crate::response::static_files::StaticSite>>,
}

impl AppInfo {
    /// True when the site is configured with `[static]` and served directly
    /// by the proxy without a backend process or port.
    pub fn is_static(&self) -> bool {
        self.config.static_site.is_some()
    }

    /// Load an app from its site directory.
    ///
    /// `multi_tenant` means `app.infos` is tenant input: `name` and `domain`
    /// are then bound to the directory name (the one thing the operator, not
    /// the tenant, chose), so a tenant cannot claim another site's `Host` or
    /// another app's entry in the apps map. Single-tenant keeps them free-form
    /// — the operator wrote both sides.
    pub fn from_path(
        path: &std::path::Path,
        dev_mode: bool,
        multi_tenant: bool,
    ) -> Result<Self, anyhow::Error> {
        // Validate that folder name is a valid domain (contains at least one dot)
        let folder_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if !is_valid_domain(folder_name) {
            return Err(anyhow::anyhow!(
                "folder '{}' is not a valid domain (must contain at least one dot)",
                folder_name
            ));
        }

        // In multi_tenant mode the file is tenant input, and so is its *type*:
        // a symlink is not followed (it could name another tenant's manifest,
        // or a host file whose first line a TOML error would then quote into
        // the log). Either way it must be a small regular file.
        let mut config = match read_tenant_file(&path.join("app.infos"), !multi_tenant)? {
            Some(content) if !content.trim().is_empty() => {
                parse_app_infos(&content, dev_mode, folder_name)?
            }
            _ => AppConfig::default(),
        };

        // Bound the two timeouts: a deploy sleeps `drain_delay` with the old
        // slot still holding its memory, and a stop waits `graceful_timeout`
        // before escalating — a year-long value would pin a slot (and, for a
        // tenant, its share of the host) indefinitely.
        for (value, label) in [
            (&mut config.graceful_timeout, "graceful_timeout"),
            (&mut config.drain_delay, "drain_delay"),
        ] {
            if *value > MAX_APP_TIMEOUT_SECS {
                tracing::warn!(
                    "app.infos for {}: {} = {} is above the {}s ceiling, clamped",
                    folder_name,
                    label,
                    value,
                    MAX_APP_TIMEOUT_SECS
                );
                *value = MAX_APP_TIMEOUT_SECS;
            }
        }

        // Clamp drain_delay to be less than graceful_timeout
        if config.drain_delay >= config.graceful_timeout {
            config.drain_delay = config.graceful_timeout / 2;
        }

        let app_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();

        // Name fallback: use directory name if not set in app.infos
        if config.name.is_empty() {
            config.name = app_name.clone();
        }

        // Load-time validation, so a bad manifest is skipped (and logged) by
        // discovery instead of reaching container names, log paths, the
        // routing table or the admin UI. `name` and `domain` are hostnames;
        // `health_check` is a URL path the proxy will request.
        validate_hostname_field(&config.name, "name", folder_name)?;
        if !config.domain.is_empty() {
            validate_hostname_field(&config.domain, "domain", folder_name)?;
        }
        if let Some(ref health_check) = config.health_check {
            validate_health_check_path(health_check)?;
        }
        config.auth.validate()?;
        config.bots.validate()?;
        config.validate_runtime()?;
        if multi_tenant && config.compress == Some(true) {
            // Opting in spends the operator's CPU, which is the operator's
            // call (`[compression] enabled`); opting out is the tenant's.
            config.compress = None;
        }

        if multi_tenant {
            if config.name != app_name {
                anyhow::bail!(
                    "name {:?} must equal the site directory name {:?} in multi_tenant mode",
                    config.name,
                    app_name
                );
            }
            // An app may answer for its own domain or its `www.` twin only.
            // (`strip_www` already maps `www.<dir>` back to `<dir>`; the empty
            // domain is the bundled `_admin`, which is never routed publicly.)
            if !config.domain.is_empty()
                && config.domain != app_name
                && config.domain != format!("www.{}", app_name)
            {
                anyhow::bail!(
                    "domain {:?} must equal the site directory name {:?} (or www.{}) in \
                     multi_tenant mode",
                    config.domain,
                    app_name,
                    app_name
                );
            }
        }

        if config.static_site.is_some() {
            if config.start_script.is_some() || config.docker_image.is_some() {
                anyhow::bail!("[static] cannot be combined with start_script or docker_image");
            }
            config.health_check = None;
            if config.domain.is_empty() {
                config.domain = app_name.clone();
            }
        }

        // LuaOnBeans auto-detection: if no start_script and luaonbeans.org binary exists
        if config.static_site.is_none()
            && config.start_script.is_none()
            && path.join("luaonbeans.org").exists()
        {
            config.start_script = Some("./luaonbeans.org -D . -p $PORT -s".to_string());
            config.health_check = Some("/".to_string());
            if config.domain.is_empty() {
                config.domain = app_name.clone();
            }
        }

        // Soli auto-detection: if no start_script and app/models directory exists
        if config.static_site.is_none()
            && config.start_script.is_none()
            && path.join("app").exists()
            && path.join("app/models").exists()
        {
            let start_script = if dev_mode {
                "soli serve . --dev --port $PORT --workers $WORKERS".to_string()
            } else {
                "soli serve . --port $PORT --workers $WORKERS".to_string()
            };
            config.start_script = Some(start_script);
            // Gate blue/green promotion on Soli's built-in readiness probe
            // rather than a bare liveness check. `/up` returns 503 until the
            // app's session-store connection is warmed and 200 afterwards, so
            // `wait_for_health` keeps the old slot serving until the new slot
            // can actually complete a session round-trip — instead of switching
            // traffic the moment the HTTP server answers `/` and landing real
            // requests in the cold-connection window (a ~10s stall). Requires
            // a Soli runtime new enough to serve `/up` (every current build).
            config.health_check = Some("/up".to_string());
            if config.domain.is_empty() {
                config.domain = app_name.clone();
            }
        }
        config.validate_extra_domains(folder_name, multi_tenant)?;

        let static_site = match config.static_site.as_ref() {
            Some(static_cfg) => Some(Arc::new(crate::response::static_files::StaticSite::load(
                path,
                static_cfg,
                config.display_name.as_deref(),
                !multi_tenant,
            )?)),
            None => None,
        };

        Ok(Self {
            config,
            path: path.to_path_buf(),
            blue: AppInstance {
                name: app_name.clone(),
                slot: "blue".to_string(),
                port: 0,
                pid: None,
                status: InstanceStatus::Stopped,
                last_started: None,
            },
            green: AppInstance {
                name: app_name.clone(),
                slot: "green".to_string(),
                port: 0,
                pid: None,
                status: InstanceStatus::Stopped,
                last_started: None,
            },
            current_slot: "blue".to_string(),
            quarantined: false,
            // Presence is all that counts; a symlink is not followed.
            maintenance: std::fs::symlink_metadata(path.join(MAINTENANCE_FLAG)).is_ok(),
            error_pages: load_site_error_pages(path, folder_name, multi_tenant),
            static_site,
        })
    }
}

/// The file whose presence puts an app in maintenance mode.
pub const MAINTENANCE_FLAG: &str = "maintenance.flag";

/// An app's own error pages, if it has any. A directory that cannot be read
/// costs the app its pages, not its place in the routing table.
fn load_site_error_pages(
    path: &Path,
    label: &str,
    multi_tenant: bool,
) -> Option<Arc<crate::response::error_pages::ErrorPages>> {
    match crate::response::error_pages::ErrorPages::load_for_site(path, !multi_tenant) {
        Ok(Some(pages)) if !pages.is_empty() => Some(Arc::new(pages)),
        Ok(_) => None,
        Err(e) => {
            tracing::warn!("{}: error_pages ignored: {:#}", label, e);
            None
        }
    }
}

#[derive(Clone)]
pub struct AppManager {
    sites_dir: PathBuf,
    port_allocator: Arc<PortManager>,
    apps: Arc<Mutex<HashMap<String, AppInfo>>>,
    config_manager: Arc<dyn super::config::ConfigManagerTrait + Send + Sync>,
    pub deployment_manager: Arc<DeploymentManager>,
    watcher: Arc<Mutex<Option<RecommendedWatcher>>>,
    acme_service: Arc<Mutex<Option<Arc<crate::acme::AcmeService>>>>,
    dev_mode: bool,
    /// `[apps] multi_tenant`: treat `app.infos` as untrusted. See
    /// `AppInfo::from_path` for what that changes at load time.
    multi_tenant: bool,
    event_tx: broadcast::Sender<AppEvent>,
    #[allow(dead_code)]
    health_check_path: String,
    health_check_interval_secs: u64,
    circuit_breaker: Option<SharedCircuitBreaker>,
    process_exit_rx:
        Arc<parking_lot::Mutex<Option<tokio::sync::mpsc::UnboundedReceiver<ProcessExit>>>>,
    last_failover: Arc<parking_lot::Mutex<HashMap<String, std::time::Instant>>>,
    failure_count: Arc<parking_lot::Mutex<HashMap<String, u32>>>,
    /// Consecutive failed health checks per app; see `check_health`.
    health_failures: Arc<parking_lot::Mutex<HashMap<String, u32>>>,
    /// `[apps] health_failure_threshold`.
    health_failure_threshold: u32,
    /// Apps whose start failed and for which automatic remediation (health-check
    /// failover, process-exit failover) is suspended until an explicit deploy.
    quarantined: Arc<parking_lot::Mutex<HashSet<String>>>,
    /// app name -> mtime of its trigger file as of the last poll. The outer
    /// `Option` distinguishes "never polled" (no entry) from "file absent"
    /// (`Some(None)`); the first poll only records a baseline.
    restart_triggers: Arc<parking_lot::Mutex<HashMap<String, Option<SystemTime>>>>,
    restart_trigger_file: String,
    /// Routes served but not supervised here — the cluster migration seam.
    ///
    /// Empty by default, and an empty table changes no behaviour anywhere.
    pub external_routes: Arc<external::ExternalRouteTable>,
    restart_trigger_poll_secs: u64,
    /// `[apps] prune_soli_cache`: remove unneeded interpreters from soli's
    /// cache once a week (see [`soli_cache`]).
    prune_soli_cache: bool,
    /// `[apps] idle_timeout` from `config.toml`: the sleep threshold for apps
    /// whose `app.infos` does not set one. `0` (the default) disables it.
    default_idle_timeout: u64,
    /// When each app last received a request, keyed by app name: milliseconds
    /// since `epoch`, plus one, so that 0 means "not observed yet" — the
    /// reaper starts its clock on first sight rather than sleeping the app
    /// on the spot. Atomics, so the request path records itself with a
    /// store; the routing table holds the same cells.
    activity: Arc<parking_lot::Mutex<HashMap<String, Arc<AppActivity>>>>,
    epoch: std::time::Instant,
    /// Apps the reaper stopped for inactivity, and the ones the first
    /// discovery left asleep. A request for one of these is held while the
    /// app is started again, instead of answering 421.
    asleep: Arc<parking_lot::Mutex<HashSet<String>>>,
    /// Apps leaving `asleep` whose deploy has not finished yet: no longer
    /// asleep, not yet serving. A request that finds one of these with no
    /// target is held like a request for a sleeping app — between the start
    /// of the deploy and the traffic switch the route has no target, and
    /// without this the request saw neither "asleep" nor a target and got
    /// 421.
    waking: Arc<parking_lot::Mutex<HashSet<String>>>,
    /// When each adopted app's process started, until its first request (or
    /// a deploy) here: with no request seen since this proxy started, the
    /// app has been idle since it came up, not since the restart — a
    /// restart must not buy every idle app another `idle_timeout`.
    adopted_since: Arc<parking_lot::Mutex<HashMap<String, std::time::SystemTime>>>,
    /// Set by the first auto-starting discovery: the apps it finds not
    /// running and allowed to sleep are left asleep rather than started.
    booted: Arc<AtomicBool>,
    /// Apps an intentional [`stop`](Self::stop) is taking down right now.
    /// The health check runs concurrently and would otherwise count the
    /// refused connection of a process that is exiting on purpose.
    stopping: Arc<parking_lot::Mutex<HashSet<String>>>,
    /// Extra domain -> app name mappings, managed through the admin API.
    ///
    /// A site directory gives an app exactly one domain, which ties "the URL"
    /// to "the checkout currently behind it". Aliases break that coupling: many
    /// domains can point at one running app, and repointing an alias is an
    /// atomic map swap with no restart — the primitive behind production
    /// aliases, per-branch URLs and instant rollback.
    aliases: Arc<parking_lot::Mutex<HashMap<String, String>>>,
    /// The routing table, rebuilt and swapped whenever something it depends
    /// on changes (apps, slots, processes, aliases) and read lock-free by
    /// every request: one load and one hash lookup.
    routes: Arc<ArcSwap<AppRoutes>>,
    /// Serialises discoveries: see `discover_apps_inner`.
    discover_lock: Arc<Mutex<()>>,
    /// `[apps] port_range_*`, validated at construction.
    port_range: (u16, u16),
    /// The proxy's own listener ports, never handed to an app.
    reserved_ports: Vec<u16>,
}

/// Where the alias table is persisted, alongside `app_state.json` and
/// `ports.lock`. Paths in `run/` are CWD-relative, matching the rest of the
/// runtime state.
const ALIASES_FILE: &str = "./run/aliases.json";

/// The native processes this proxy spawned, with their start times, so a
/// restarted proxy reclaims its own leftovers and nothing else. Kept in the
/// run directory next to `ports.lock` (`./run` for the proxy), never one
/// found from the working directory: two app managers sharing a registry
/// each take the other's processes for their own, and stop them.
const SPAWN_REGISTRY_FILE: &str = "spawned.json";

/// Convert a domain to its `.test` alias by replacing the TLD.
/// e.g. "soli.solisoft.net" → "soli.solisoft.test"
fn dev_domain(domain: &str) -> Option<String> {
    if domain.ends_with(".test") || domain.ends_with(".localhost") {
        return None;
    }
    let dot = domain.rfind('.')?;
    Some(format!("{}.test", &domain[..dot]))
}

/// Check if a domain is eligible for ACME cert issuance
/// (not localhost, not an IP address).
fn is_acme_eligible(domain: &str) -> bool {
    domain != "localhost"
        && !domain.ends_with(".localhost")
        && !domain.ends_with(".test")
        && domain.parse::<std::net::IpAddr>().is_err()
}

/// Check if a folder name is a valid domain (must contain at least one dot, or start with underscore).
fn is_valid_domain(name: &str) -> bool {
    !name.is_empty() && (!name.starts_with('.') && (name.contains('.') || name.starts_with('_')))
}

/// Check an `app.infos` hostname field (`name`, `domain`) against the charset
/// `[A-Za-z0-9._-]`. That is RFC 1123 plus `_`: underscores are not valid in
/// DNS host labels but are common in site directory names (`my_app.test`),
/// were accepted before this check existed, and are harmless everywhere the
/// value is used (container names, log paths, the routing table, the admin
/// UI). A leading `_` is reserved for bundled apps and is only accepted when
/// the site directory itself starts with `_` — otherwise a tenant directory
/// could name itself `_admin` and take over the bundled admin app's entry in
/// the apps map.
fn validate_hostname_field(
    value: &str,
    label: &str,
    folder_name: &str,
) -> Result<(), anyhow::Error> {
    let body = match value.strip_prefix('_') {
        Some(rest) => {
            if !folder_name.starts_with('_') {
                anyhow::bail!(
                    "{} {:?} starts with '_', which is reserved for bundled apps",
                    label,
                    value
                );
            }
            rest
        }
        None => value,
    };
    if body.is_empty()
        || !body
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        anyhow::bail!(
            "{} {:?} is not a valid hostname (letters, digits, '.', '-' and '_' only)",
            label,
            value
        );
    }
    Ok(())
}

/// `health_check` is interpolated into the URL the proxy polls and exported to
/// the container as `HEALTH_CHECK`: it must be an absolute URL path made of
/// unreserved characters plus `/ ? = & %`.
fn validate_health_check_path(path: &str) -> Result<(), anyhow::Error> {
    let valid = path.starts_with('/')
        && path.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '-' | '.' | '_' | '~' | '/' | '?' | '=' | '&' | '%')
        });
    if !valid {
        anyhow::bail!(
            "health_check {:?} must be an absolute URL path (unreserved characters and / ? = & % only)",
            path
        );
    }
    Ok(())
}

/// Get the non-www version of a domain if it starts with www.
/// e.g. "www.solisoft.net" → Some("solisoft.net")
fn strip_www(domain: &str) -> Option<String> {
    if domain.starts_with("www.") && domain.len() > 4 {
        Some(domain[4..].to_string())
    } else {
        None
    }
}

/// How a host came to point at an app. Decides who wins a host two apps
/// could both answer for: declared beats alias beats derived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim {
    /// The app's own `domain`.
    Declared,
    /// An admin-managed alias (`set_alias`).
    Alias,
    /// Derived from `domain` by the proxy: its `www.`-stripped apex, or its
    /// `.test` twin in dev mode. Nobody chose it explicitly, so it never
    /// displaces an explicit claim — and in multi_tenant mode, where the
    /// `domain` it derives from is tenant input, it does not displace an
    /// operator's static rule or a cluster-pushed route either.
    Derived,
}

/// Where one host goes, and everything the request path needs about it.
///
/// Routing, Basic Auth, idle tracking and metrics attribution are all read
/// from this one entry. They used to be four separate lookups with four
/// separate rules — routing skipped apps that were not running, the name
/// lookup did not — so a `www.` twin could be served a request while another
/// app's `[auth]` (or none) was enforced on it.
#[derive(Debug)]
pub struct AppRoute {
    pub app: Arc<str>,
    pub claim: Claim,
    /// `http://127.0.0.1:<port>/` of the live slot, or `None` while the app
    /// has no running process (stopped, asleep, failed). Such an app still
    /// owns its hosts — nobody else is routed them — it just cannot serve.
    pub target: Option<Url>,
    /// The other slot, while it has a process too (a blue/green deploy, or
    /// the drain after one): where a request the live slot failed may be
    /// retried (`crate::upstream::retry`).
    pub standby: Option<Url>,
    pub port: u16,
    pub health_check: Option<String>,
    /// The app's `[auth]`, when it has accounts.
    pub auth: Option<Arc<AppAuth>>,
    /// `compress =` from `app.infos`.
    pub compress: Option<bool>,
    /// `<site>/maintenance.flag` exists.
    pub maintenance: bool,
    /// The app's `error_pages/` (and `public/maintenance.html`).
    pub error_pages: Option<Arc<crate::response::error_pages::ErrorPages>>,
    /// The site directory: where a maintenance page's own assets
    /// (`public/maintenance/`) are served from while the app is closed.
    pub site: Arc<Path>,
    /// `display_name` from `app.infos`.
    pub display_name: Option<Arc<str>>,
    /// `[bots]` from `app.infos`, when it sets anything.
    pub bots: Option<Arc<crate::response::bots::AppBotsPolicy>>,
    /// Set on a host of the app's `redirect_from`: answer with a redirect to
    /// this, never proxy (nor wake the app).
    pub redirect_to: Option<AppRedirect>,
    /// Set for `[static]` sites: served straight from disk without a backend
    /// process or port.
    pub static_site: Option<Arc<crate::response::static_files::StaticSite>>,
    /// The app's idle clock (see `AppManager::touch`), shared by all of its
    /// hosts and across rebuilds: a request records itself with one store.
    activity: Arc<AppActivity>,
}

/// Where a `redirect_from` host sends its requests: the app's `domain`, with
/// `redirect_status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppRedirect {
    pub host: Arc<str>,
    pub status: u16,
}

/// An app's idle clock: when it last had a request, and how many of its
/// requests — response bodies still streaming, WebSocket tunnels — are still
/// open. Scale to zero counts idleness from the end of the last one, and
/// never stops an app that has one open: a chat socket or a server-sent
/// event stream can last far longer than `idle_timeout` without a single new
/// request.
#[derive(Debug, Default)]
pub struct AppActivity {
    last: AtomicU64,
    open: AtomicUsize,
    /// Open WebSocket tunnels, a subset of `open`.
    websockets: AtomicUsize,
    /// Who is there: clients by address (see [`Presence`]).
    presence: parking_lot::Mutex<Presence>,
}

/// How long a client counts as a visitor after its last request.
pub const VISITOR_WINDOW_MS: u64 = 5 * 60 * 1000;
/// Most clients remembered per app; past it the oldest are forgotten.
const MAX_REMEMBERED_CLIENTS: usize = 65_536;

/// The clients of one app: when each was last seen (milliseconds on the
/// manager's clock), and how many WebSockets each has open. A person is
/// counted by address — a household behind one router counts once, a phone
/// moving from wifi to 4G twice.
#[derive(Debug, Default)]
struct Presence {
    seen: HashMap<std::net::IpAddr, u64>,
    websockets: HashMap<std::net::IpAddr, usize>,
}

/// Who is on an app right now, for the admin API and the TUI.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PresenceCount {
    /// Distinct clients with a request in the last [`VISITOR_WINDOW_MS`].
    pub visitors: u64,
    /// Open WebSocket tunnels.
    pub websockets: u64,
    /// Distinct clients those tunnels belong to.
    pub websocket_visitors: u64,
    /// Requests still being answered, WebSockets aside: a streaming
    /// response, a large download.
    pub open_requests: u64,
}

impl AppActivity {
    fn note_visitor(&self, ip: std::net::IpAddr, now_ms: u64) {
        let mut presence = self.presence.lock();
        presence.seen.insert(ip.to_canonical(), now_ms);
        if presence.seen.len() > MAX_REMEMBERED_CLIENTS {
            let since = now_ms.saturating_sub(VISITOR_WINDOW_MS);
            presence.seen.retain(|_, at| *at >= since);
            if presence.seen.len() > MAX_REMEMBERED_CLIENTS {
                presence.seen.clear();
            }
        }
    }

    /// Who is there at `now_ms`; forgets the clients past the window.
    fn presence(&self, now_ms: u64) -> PresenceCount {
        let since = now_ms.saturating_sub(VISITOR_WINDOW_MS);
        let mut presence = self.presence.lock();
        presence.seen.retain(|_, at| *at >= since);
        let websockets = self.websockets.load(Ordering::Relaxed) as u64;
        PresenceCount {
            visitors: presence.seen.len() as u64,
            websockets,
            websocket_visitors: presence.websockets.len() as u64,
            open_requests: (self.open.load(Ordering::Relaxed) as u64).saturating_sub(websockets),
        }
    }
}

impl AppActivity {
    fn store(&self, ms: u64, order: Ordering) {
        self.last.store(ms, order);
    }

    fn load(&self, order: Ordering) -> u64 {
        self.last.load(order)
    }

    fn open(&self) -> usize {
        self.open.load(Ordering::Relaxed)
    }
}

/// One open request to an app: while it lives the app is not idle, and when
/// it drops the app's idle clock restarts from then. The proxy keeps it for
/// as long as the response body streams, or the WebSocket tunnel stays up.
pub struct OpenRequest {
    cell: Arc<AppActivity>,
    epoch: std::time::Instant,
    /// Set once the request became a WebSocket tunnel: its client, if known.
    websocket: Option<Option<std::net::IpAddr>>,
}

impl OpenRequest {
    fn new(cell: Arc<AppActivity>, epoch: std::time::Instant) -> Self {
        cell.open.fetch_add(1, Ordering::Relaxed);
        Self {
            cell,
            epoch,
            websocket: None,
        }
    }

    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64 + 1
    }

    /// Count `ip` among the app's visitors (the last five minutes).
    pub fn note_visitor(&self, ip: std::net::IpAddr) {
        self.cell.note_visitor(ip, self.now_ms());
    }

    /// This request is a WebSocket tunnel from `ip`: counted as one until
    /// the guard drops with the tunnel.
    pub fn websocket(mut self, ip: Option<std::net::IpAddr>) -> Self {
        if self.websocket.is_none() {
            self.cell.websockets.fetch_add(1, Ordering::Relaxed);
            if let Some(ip) = ip {
                *self
                    .cell
                    .presence
                    .lock()
                    .websockets
                    .entry(ip.to_canonical())
                    .or_default() += 1;
            }
            self.websocket = Some(ip.map(|ip| ip.to_canonical()));
        }
        self
    }
}

impl Clone for OpenRequest {
    fn clone(&self) -> Self {
        Self::new(self.cell.clone(), self.epoch)
    }
}

impl Drop for OpenRequest {
    fn drop(&mut self) {
        self.cell.store(
            self.epoch.elapsed().as_millis() as u64 + 1,
            Ordering::Relaxed,
        );
        if let Some(ip) = self.websocket {
            self.cell.websockets.fetch_sub(1, Ordering::Relaxed);
            if let Some(ip) = ip {
                let mut presence = self.cell.presence.lock();
                if let Some(n) = presence.websockets.get_mut(&ip) {
                    *n -= 1;
                    if *n == 0 {
                        presence.websockets.remove(&ip);
                    }
                }
            }
        }
        self.cell.open.fetch_sub(1, Ordering::Relaxed);
    }
}

impl std::fmt::Debug for OpenRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OpenRequest")
    }
}

/// Returned by lifecycle actions (`deploy`, `restart`, `stop`, `wake`,
/// `put_to_sleep`) when called on a `[static]` site.
#[derive(Debug)]
pub struct StaticSiteError(pub String);

impl std::fmt::Display for StaticSiteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StaticSiteError {}

/// A resolved request: either a proxied target (local app or cluster push) or
/// a `[static]` site served straight from disk.
#[derive(Debug, Clone)]
pub enum ResolvedApp {
    Proxy(AppTarget),
    Static {
        app: Arc<str>,
        site: Arc<crate::response::static_files::StaticSite>,
        auth: Option<Arc<AppAuth>>,
        compress: Option<bool>,
        open: OpenRequest,
    },
}

/// A resolved request: where to send it, and — for the proxy's own apps —
/// which app that is and the Basic Auth it requires.
#[derive(Debug, Clone)]
pub struct AppTarget {
    pub target: super::config::Target,
    /// The app's other running slot, if any (see `AppRoute::standby`).
    pub standby: Option<super::config::Target>,
    /// `None` for a cluster-pushed route.
    pub app: Option<Arc<str>>,
    pub auth: Option<Arc<AppAuth>>,
    /// The app's `compress =`; `None` for a cluster-pushed route.
    pub compress: Option<bool>,
    /// Keeps the app awake while held (see [`OpenRequest`]); `None` for a
    /// cluster-pushed route.
    pub open: Option<OpenRequest>,
}

/// What the operator's static `proxy.conf` rules make of a request — the
/// half of the routing decision [`AppManager::serving_route`] cannot see.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaticRoute {
    /// No rule matches: the request goes to the apps, then to cluster pushes.
    None,
    /// A whole-domain rule for the host (`example.com -> …`): the one kind of
    /// rule an app can take over (blue/green deploys of a domain the operator
    /// also wrote a rule for).
    WholeDomain,
    /// Any other rule — a `host/path` carve-out, a path, regex or default
    /// rule. It is served as written; no app is involved.
    Other,
}

/// The routing table for every app the proxy manages: host -> entry, plus
/// slot port -> app for attributing a proxied request to its app.
#[derive(Debug, Default)]
pub struct AppRoutes {
    hosts: HashMap<String, Arc<AppRoute>>,
    ports: HashMap<u16, Arc<str>>,
    /// App name -> currently active slot port (`live_port(app)`).
    active_ports: HashMap<Arc<str>, u16>,
    /// Some app has a `maintenance.flag`: the request path looks hosts up
    /// for maintenance only then.
    any_maintenance: bool,
    /// Some app has error pages: only then is a request's host kept for them.
    any_error_pages: bool,
    /// Some app has a `[bots]` section: only then does the bots check look
    /// the host up.
    any_bots: bool,
}

impl AppRoutes {
    pub fn get(&self, host: &str) -> Option<&Arc<AppRoute>> {
        self.hosts.get(host)
    }
}

/// What [`AppManager::try_adopt`] made of an app.
#[derive(Default)]
struct Adoption {
    /// The slot and PID adopted.
    adopted: Option<(String, u32)>,
    /// Whether anything of the app's was running at all, adopted or not.
    was_running: bool,
    /// The adopted process runs a binary replaced since it started (`soli`
    /// upgraded): it is redeployed onto the new one once adopted.
    outdated: bool,
}

/// What [`AppManager::adopt_running`] did, by app name.
#[derive(Default)]
struct AdoptionReport {
    adopted: HashSet<String>,
    was_running: HashSet<String>,
    outdated: Vec<String>,
}

/// The port of the slot that should take traffic: the current slot, or the
/// other one when the current slot has no process (so a dead `current_slot`
/// does not mean a permanent 421 while the other slot runs). `None` when
/// neither slot has a process.
fn live_port(app: &AppInfo) -> Option<u16> {
    let (current, other) = if app.current_slot == "blue" {
        (&app.blue, &app.green)
    } else {
        (&app.green, &app.blue)
    };
    [current, other]
        .into_iter()
        .find(|instance| instance.pid.is_some() && instance.port > 0)
        .map(|instance| instance.port)
}

/// The port of the slot that is running but not taking traffic, if any.
fn standby_port(app: &AppInfo) -> Option<u16> {
    let live = live_port(app)?;
    [&app.blue, &app.green]
        .into_iter()
        .find(|instance| instance.pid.is_some() && instance.port > 0 && instance.port != live)
        .map(|instance| instance.port)
}

fn slot_url(port: u16) -> Option<Url> {
    Url::parse(&format!("http://127.0.0.1:{}/", port)).ok()
}

/// Build the routing table from the apps map and the alias table.
///
/// Deterministic whatever the maps' iteration order: claims are taken in
/// three passes — declared domains, then aliases, then derived domains — and
/// within a pass apps are visited in name order (aliases in domain order).
/// A host, once claimed, is never overwritten. A clash on a declared domain
/// is logged as an error, since it is a misconfiguration that leaves one app
/// unreachable; a derived clash is routine (`x/` and `www.x/` both map to
/// `x`) and stays at debug.
///
/// Ownership does not depend on whether an app is running: a stopped app
/// keeps its hosts (with no target) instead of releasing them to whichever
/// app derives the same name. Otherwise stopping a site would hand its apex
/// to a `www.` directory owned by someone else.
fn build_routes(
    apps: &HashMap<String, AppInfo>,
    aliases: &HashMap<String, String>,
    dev_mode: bool,
    activity: &mut HashMap<String, Arc<AppActivity>>,
) -> AppRoutes {
    let mut ordered: Vec<&AppInfo> = apps.values().collect();
    ordered.sort_by(|a, b| a.config.name.cmp(&b.config.name));

    // An entry per claimed host; an app's entries share its idle clock.
    let mut entry = |app: &AppInfo, claim: Claim, redirect_to: Option<AppRedirect>| {
        let is_static = app.static_site.is_some();
        AppRoute {
            app: Arc::from(app.config.name.as_str()),
            claim,
            target: (!is_static)
                .then(|| live_port(app).and_then(slot_url))
                .flatten(),
            standby: (!is_static)
                .then(|| standby_port(app).and_then(slot_url))
                .flatten(),
            port: if is_static {
                0
            } else {
                live_port(app).unwrap_or(0)
            },
            health_check: app.config.health_check.clone(),
            auth: app
                .config
                .auth
                .is_active()
                .then(|| Arc::new(app.config.auth.clone())),
            compress: app.config.compress,
            maintenance: app.maintenance,
            error_pages: app.error_pages.clone(),
            site: Arc::from(app.path.as_path()),
            display_name: app.config.display_name.as_deref().map(Arc::from),
            bots: app.config.bots.compiled(),
            redirect_to,
            static_site: app.static_site.clone(),
            activity: activity.entry(app.config.name.clone()).or_default().clone(),
        }
    };
    let mut routes = AppRoutes::default();
    let mut claim = |host: String, app: &AppInfo, kind: Claim, redirect: Option<AppRedirect>| {
        if let Some(existing) = routes.hosts.get(&host) {
            if kind == Claim::Declared {
                tracing::error!(
                    "app {} declares domain {}, already claimed by app {}; keeping the first",
                    app.config.name,
                    host,
                    existing.app
                );
            } else {
                tracing::debug!(
                    "{:?} host {} of app {} is already claimed by app {}",
                    kind,
                    host,
                    app.config.name,
                    existing.app
                );
            }
            return;
        }
        routes
            .hosts
            .insert(host, Arc::new(entry(app, kind, redirect)));
    };

    // The bundled `_admin` app is served only via the authenticated admin
    // listener (which reaches it through `get_app("_admin")` directly). It
    // must never be reachable through the public proxy's Host-based app
    // routing: the admin API strips credentials before forwarding, so
    // `_admin` does no auth of its own, and exposing it here would let any
    // client reach the admin UI/actions unauthenticated with
    // `Host: <admin-domain>`. Same for an alias pointing at it.
    let routable = |app: &AppInfo| app.config.name != "_admin" && !app.config.domain.is_empty();

    // An app's own hosts: `domain`, then `domains` (served too), then
    // `redirect_from` (redirected to `domain`). All declared: they are the
    // operator's, written in the app's manifest.
    for app in ordered.iter().copied().filter(|app| routable(app)) {
        claim(app.config.domain.clone(), app, Claim::Declared, None);
        for host in &app.config.domains {
            claim(host.clone(), app, Claim::Declared, None);
        }
        let redirect = AppRedirect {
            host: Arc::from(app.config.domain.as_str()),
            status: app.config.redirect_status(),
        };
        for host in &app.config.redirect_from {
            claim(host.clone(), app, Claim::Declared, Some(redirect.clone()));
        }
    }

    // Aliases resolve to whatever their target app is serving right now, so
    // repointing one takes effect on the next request without touching the
    // running processes. After the declared pass, so an alias can never
    // shadow an app's own domain.
    let mut alias_list: Vec<(&String, &String)> = aliases.iter().collect();
    alias_list.sort();
    for (alias, target) in alias_list {
        if let Some(app) = apps.get(target).filter(|app| app.config.name != "_admin") {
            claim(alias.clone(), app, Claim::Alias, None);
        }
    }

    for app in ordered.iter().copied().filter(|app| routable(app)) {
        for served in std::iter::once(&app.config.domain).chain(&app.config.domains) {
            if let Some(apex) = strip_www(served) {
                claim(apex, app, Claim::Derived, None);
            }
            if dev_mode {
                if let Some(dev) = dev_domain(served) {
                    claim(dev, app, Claim::Derived, None);
                }
            }
        }
    }

    routes.any_maintenance = routes.hosts.values().any(|r| r.maintenance);
    routes.any_error_pages = routes.hosts.values().any(|r| r.error_pages.is_some());
    routes.any_bots = routes.hosts.values().any(|r| r.bots.is_some());

    for app in &ordered {
        let name: Arc<str> = Arc::from(app.config.name.as_str());
        for port in [app.blue.port, app.green.port] {
            if port > 0 {
                routes.ports.entry(port).or_insert_with(|| name.clone());
            }
        }
        if let Some(live) = live_port(app) {
            routes.active_ports.insert(name, live);
        }
    }

    routes
}

/// A static-route target rewritten to a managed app's live slot port, with
/// the activity guard that keeps the app awake while the request is in flight.
pub struct ManagedTarget {
    pub url: String,
    pub open: OpenRequest,
}

/// Replace only the port digits in a `scheme://host:port...` authority,
/// preserving the raw path and query verbatim (no `Url::parse` normalization).
fn replace_loopback_port(url: &str, new_port: u16) -> Option<String> {
    let rest_start = url.find("://").map(|i| i + 3)?;
    let after_scheme = &url[rest_start..];
    let auth_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..auth_end];
    let colon = authority.rfind(':')?;
    let port_str = &authority[colon + 1..];
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut out = String::with_capacity(url.len() + 5);
    out.push_str(&url[..rest_start + colon + 1]);
    out.push_str(&new_port.to_string());
    out.push_str(&after_scheme[auth_end..]);
    Some(out)
}

/// The port of a loopback target URL (`http://127.0.0.1:20001/x`), parsed by
/// hand: this runs once per proxied request, to attribute it to an app.
fn loopback_port(target_url: &str) -> Option<u16> {
    let rest = target_url.split_once("://")?.1;
    let authority = rest.split(['/', '?', '#']).next()?;
    let (host, port) = authority.rsplit_once(':')?;
    matches!(host, "127.0.0.1" | "localhost" | "[::1]")
        .then(|| port.parse().ok())
        .flatten()
}

/// Load every site directory under `sites_dir`, in path order.
///
/// Synchronous and lock-free on purpose: discovery runs it on the blocking
/// pool, so a site directory that is slow to read (or built to be) costs a
/// blocking thread, never an async worker or the apps lock.
pub(crate) fn scan_sites(
    sites_dir: &Path,
    dev_mode: bool,
    multi_tenant: bool,
) -> std::io::Result<Vec<(PathBuf, Result<AppInfo, anyhow::Error>)>> {
    // Directory order is filesystem-dependent; sort so that when two
    // directories collide on a name, "first wins" is stable across restarts.
    let mut entries: Vec<PathBuf> = std::fs::read_dir(sites_dir)?
        .map(|entry| entry.map(|e| e.path()))
        .collect::<Result<_, _>>()?;
    entries.sort();

    let mut out = Vec::new();
    for path in entries {
        // Skip directories starting with '.' (like .claude)
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            if name.starts_with('.') {
                continue;
            }
        }
        // `is_dir` follows a symlinked site, which is the common layout.
        if path.is_dir() {
            let result = AppInfo::from_path(&path, dev_mode, multi_tenant);
            out.push((path, result));
        }
    }
    Ok(out)
}

/// Why a port range cannot be used for app slots, if it cannot.
///
/// Below 1024 are the privileged ports (and in practice every system service
/// worth squatting); `reserved` are the proxy's own listeners, which are not
/// bound yet when discovery first allocates at boot — so the allocator's
/// bind probe would happily hand the admin port to an app. The size cap keeps
/// the allocator's linear probe bounded.
pub(crate) fn port_range_problem(start: u16, end: u16, reserved: &[u16]) -> Option<String> {
    if start < 1024 {
        return Some(format!("starts at {start}, below 1024"));
    }
    if end <= start {
        return Some(format!(
            "{start}-{end} holds fewer than the two ports blue/green needs"
        ));
    }
    if u32::from(end - start) + 1 > MAX_PORT_RANGE_SIZE {
        return Some(format!(
            "{start}-{end} spans more than {MAX_PORT_RANGE_SIZE} ports"
        ));
    }
    if let Some(port) = reserved.iter().find(|p| (start..=end).contains(*p)) {
        return Some(format!(
            "{start}-{end} contains port {port}, one of the proxy's own listeners"
        ));
    }
    None
}

/// Largest app port range accepted.
const MAX_PORT_RANGE_SIZE: u32 = 20_000;

/// The ports the proxy itself listens on, from its configuration.
pub(crate) fn proxy_listener_ports(cfg: &crate::config::Config) -> Vec<u16> {
    let port_of = |bind: &str| {
        bind.rsplit_once(':')
            .and_then(|(_, port)| port.parse::<u16>().ok())
    };
    [
        port_of(&cfg.server.bind),
        Some(cfg.server.https_port),
        port_of(&cfg.admin.bind),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// Defaults for the platform-owned app port range (`[apps] port_range_start`
/// / `port_range_end`), the same values `AppConfig` has always defaulted to.
const DEFAULT_APP_PORT_RANGE: (u16, u16) = (20000, 30000);

impl crate::config::AppsTomlConfig {
    /// The platform's app port range: every app's range in multi_tenant mode,
    /// and the fallback for an app whose own range is unusable otherwise.
    pub fn app_port_range(&self) -> (u16, u16) {
        (
            self.port_range_start.unwrap_or(DEFAULT_APP_PORT_RANGE.0),
            self.port_range_end.unwrap_or(DEFAULT_APP_PORT_RANGE.1),
        )
    }

    /// Consecutive failed health checks before an app is failed over.
    pub fn health_failure_threshold(&self) -> u32 {
        self.health_failure_threshold.unwrap_or(3).max(1)
    }

    /// Whether the proxy's egress variables (`HTTP_PROXY` & co.) reach tenant
    /// containers. Off by default in multi_tenant mode: they are the
    /// operator's, and often carry credentials.
    pub fn tenant_proxy_env(&self) -> bool {
        self.tenant_proxy_env.unwrap_or(false)
    }

    /// Whether a forwarded variable may carry `user:password@` — only with
    /// this explicit second opt-in.
    pub fn tenant_proxy_env_credentials(&self) -> bool {
        self.tenant_proxy_env_credentials.unwrap_or(false)
    }
}

/// Check if a port is currently in use by attempting to connect to it.
async fn is_port_in_use(port: u16) -> bool {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    tokio::task::spawn_blocking(move || {
        std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(100)).is_ok()
    })
    .await
    .unwrap_or(false)
}

/// What one health-check response says about an app.
#[derive(Debug, Clone, PartialEq)]
enum HealthVerdict {
    Healthy,
    /// The app answered, with a 4xx: it is up, its health path is not.
    Misconfigured(u16),
    /// Cannot serve: no answer, or a 5xx.
    Failed(String),
}

fn health_verdict(status: u16) -> HealthVerdict {
    match status {
        200..=299 => HealthVerdict::Healthy,
        400..=499 => HealthVerdict::Misconfigured(status),
        _ => HealthVerdict::Failed(format!("HTTP {}", status)),
    }
}

/// Decide whether a change to a site's trigger file should fire a deploy, and
/// return the mtime to remember for the next poll.
///
/// `baseline` is the entry previously recorded for this app: `None` means the
/// app has never been polled, `Some(&None)` means the file was absent last time.
/// The first poll of an app only records a baseline — otherwise every daemon
/// restart would redeploy every site that already has a trigger file on disk,
/// on top of the auto-start `discover_apps()` already performs.
fn trigger_decision(
    baseline: Option<&Option<SystemTime>>,
    current: Option<SystemTime>,
) -> (bool, Option<SystemTime>) {
    match baseline {
        // First time we look at this app: record, never fire.
        None => (false, current),
        // File appeared, or was touched/rewritten since the last poll.
        Some(previous) => (current.is_some() && *previous != current, current),
    }
}

/// Whether a sites-watcher event (outside dev mode) can change what
/// discovery finds. `relative` is the path under the sites directory.
///
/// Depth 1 is a site directory: it matters when it appears, disappears or
/// is renamed — not when its metadata changes, which a tenant can do at will.
/// Depth 2 matters only for `app.infos` itself. (The restart trigger file is
/// polled, not watched; see `check_restart_triggers`.)
/// The prefixes stripped from watcher event paths. notify reports absolute
/// paths, so a relative `--sites-dir` (the default `./sites`) must be made
/// absolute too, or no event ever matches and the watcher goes silently deaf.
fn watch_roots(sites_dir: &Path, watch_path: &Path) -> [PathBuf; 2] {
    let absolute = |p: &Path| std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    [absolute(sites_dir), absolute(watch_path)]
}

fn watch_event_is_relevant(relative: &Path, kind: &notify::EventKind) -> bool {
    use notify::event::ModifyKind;
    use notify::EventKind;
    match relative.components().count() {
        1 => matches!(
            kind,
            EventKind::Create(_) | EventKind::Remove(_) | EventKind::Modify(ModifyKind::Name(_))
        ),
        2 => relative
            .file_name()
            .is_some_and(|name| name == "app.infos" || name == MAINTENANCE_FLAG),
        _ => false,
    }
}

/// Make the per-site watches match `sites`: watch new site directories
/// (non-recursively — inotify follows a symlinked site to its target),
/// unwatch removed ones. Best effort: a site that cannot be watched is still
/// found by the next rediscovery.
fn sync_site_watches(
    watcher: &mut RecommendedWatcher,
    watched: &mut HashSet<PathBuf>,
    sites: &[PathBuf],
) {
    let wanted: HashSet<&PathBuf> = sites.iter().collect();
    watched.retain(|path| {
        if wanted.contains(path) {
            return true;
        }
        let _ = watcher.unwatch(path);
        false
    });
    for path in sites {
        if watched.contains(path) {
            continue;
        }
        match watcher.watch(path, RecursiveMode::NonRecursive) {
            Ok(()) => {
                watched.insert(path.clone());
            }
            Err(e) => tracing::warn!("Cannot watch {}: {}", path.display(), e),
        }
    }
}

/// Whether `path` is a SQLite database, or one of the files SQLite keeps beside
/// it (`-wal`, `-shm`, `-journal`). An app writes them while it runs, and opening
/// the database is enough: restarting on such a write makes the new process
/// write in turn, and the app restarts for ever.
fn is_sqlite_file(path: &Path) -> bool {
    const EXTENSIONS: &[&str] = &["sqlite", "sqlite3", "db", "db3"];
    const SIDE_FILES: &[&str] = &["-wal", "-shm", "-journal"];

    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let database = SIDE_FILES
        .iter()
        .find_map(|suffix| name.strip_suffix(suffix))
        .unwrap_or(name);
    Path::new(database)
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| EXTENSIONS.contains(&extension))
}

/// Extract app names from changed file paths, filtering out irrelevant directories
/// and the databases the apps write.
/// Each path is expected to be under `sites_dir/<app_name>/...`.
fn affected_app_names(
    sites_dir: &Path,
    paths: &HashSet<PathBuf>,
    trigger_file: &str,
) -> HashSet<String> {
    const IGNORED_SEGMENTS: &[&str] = &[
        "node_modules",
        ".git",
        ".soli",
        "tmp",
        "target",
        "__pycache__",
    ];
    // What a running app writes, at the top of its own directory only:
    // `app/services/storage/` is code.
    const DATA_DIRECTORIES: &[&str] = &["var", "storage"];

    let mut names = HashSet::new();
    for path in paths {
        let relative = match path.strip_prefix(sites_dir) {
            Ok(r) => r,
            Err(_) => continue,
        };

        // Skip paths in irrelevant directories
        let skip = relative.components().any(|c| {
            if let std::path::Component::Normal(s) = c {
                IGNORED_SEGMENTS
                    .iter()
                    .any(|ignored| s.to_str() == Some(*ignored))
            } else {
                false
            }
        });
        let in_data_directory = relative
            .components()
            .nth(1)
            .and_then(|c| c.as_os_str().to_str())
            .is_some_and(|directory| DATA_DIRECTORIES.contains(&directory));
        if skip || in_data_directory || is_sqlite_file(relative) {
            continue;
        }

        // Skip top-level files that have their own handling: `app.infos` is
        // picked up by discover_apps, and the trigger file is polled separately
        // (sites that are real directories, like _admin, would otherwise be
        // restarted twice for one touch).
        if relative.components().count() == 2 {
            if let Some(filename) = relative.file_name() {
                if filename == "app.infos"
                    || filename == MAINTENANCE_FLAG
                    || filename == trigger_file
                {
                    continue;
                }
            }
        }

        // First component is the app directory name
        if let Some(std::path::Component::Normal(app_dir)) = relative.components().next() {
            if let Some(name) = app_dir.to_str() {
                names.insert(name.to_string());
            }
        }
    }
    names
}

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "type")]
pub enum AppEvent {
    StatusChanged {
        app_name: String,
        slot: String,
        status: String,
    },
    Deployed {
        app_name: String,
        slot: String,
    },
    Stopped {
        app_name: String,
        slot: String,
    },
    Restarted {
        app_name: String,
    },
    /// A step of a blue/green deploy, as it happens: `start` (the new slot's
    /// process is being spawned), `health` (waiting for its health check),
    /// `switch` (traffic moves to it), `drain` (the old slot finishes its
    /// requests, `detail` = seconds), then `done` or `failed` (`detail` =
    /// why). Restarts, failovers and wake-ups are deploys too. `from` is the
    /// slot that served before.
    DeployStage {
        app_name: String,
        slot: String,
        from: String,
        stage: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
    /// The idle reaper stopped the app after `idle_secs` without a request.
    Asleep {
        app_name: String,
        idle_secs: u64,
    },
    /// A request arrived for a sleeping app, which is being started.
    Waking {
        app_name: String,
    },
}

/// The domain a static rule would shadow an app on, if it would shadow one.
///
/// Only a whole-domain rule can: it claims every path, so an app-managed
/// domain that also carries `host -> http://…` never reaches the AppManager
/// and a blue-green switch moves nothing. A `host/path/* -> …` carve-out
/// claims one prefix and is *meant* to beat the app there — `override_with_app`
/// in `server/mod.rs` defers to the AppManager for domain rules precisely so
/// that a DomainPath still wins. Returning `Some` for one had `sync_routes`
/// delete it and rewrite proxy.conf, on every restart and every traffic
/// switch, taking an operator's hand-written route with it.
fn shadowing_domain(matcher: &super::config::RuleMatcher) -> Option<&str> {
    match matcher {
        super::config::RuleMatcher::Domain(d) => Some(d.as_str()),
        _ => None,
    }
}

impl AppManager {
    pub fn new(
        sites_dir: &str,
        port_allocator: Arc<PortManager>,
        config_manager: Arc<dyn super::config::ConfigManagerTrait + Send + Sync>,
        dev_mode: bool,
    ) -> Result<Self, anyhow::Error> {
        Self::with_health_check(sites_dir, port_allocator, config_manager, dev_mode, "/", 30)
    }

    pub fn with_health_check(
        sites_dir: &str,
        port_allocator: Arc<PortManager>,
        config_manager: Arc<dyn super::config::ConfigManagerTrait + Send + Sync>,
        dev_mode: bool,
        health_check_path: &str,
        health_check_interval_secs: u64,
    ) -> Result<Self, anyhow::Error> {
        let sites_path = PathBuf::from(sites_dir);
        if !sites_path.exists() {
            std::fs::create_dir_all(&sites_path)?;
        }

        let cfg = config_manager.get_config();
        let (process_exit_tx, process_exit_rx) = tokio::sync::mpsc::unbounded_channel();
        let multi_tenant = cfg.apps.multi_tenant();
        if multi_tenant {
            tracing::info!(
                "multi_tenant mode: apps must declare a docker_image and are started with \
                 platform-imposed container hardening"
            );
        }
        let deployment_manager = Arc::new(
            DeploymentManager::new(
                dev_mode,
                cfg.apps.default_user.clone(),
                cfg.apps.default_group.clone(),
                process_exit_tx,
            )
            .with_tenant_isolation(multi_tenant, cfg.apps.mandatory_docker_args())
            .with_tenant_env(
                cfg.apps.tenant_proxy_env(),
                cfg.apps.tenant_proxy_env_credentials(),
            )
            .with_systemd_scope(scope_defaults(&cfg.apps))
            .with_spawn_registry(port_allocator.run_dir().join(SPAWN_REGISTRY_FILE)),
        );
        let (event_tx, _) = broadcast::channel(32);

        let reserved_ports = proxy_listener_ports(&cfg);
        let port_range = {
            let (start, end) = cfg.apps.app_port_range();
            match port_range_problem(start, end, &reserved_ports) {
                None => (start, end),
                Some(problem) => {
                    tracing::error!(
                        "[apps] port range unusable ({}); using {}-{}",
                        problem,
                        DEFAULT_APP_PORT_RANGE.0,
                        DEFAULT_APP_PORT_RANGE.1
                    );
                    DEFAULT_APP_PORT_RANGE
                }
            }
        };

        let manager = Self {
            sites_dir: sites_path,
            port_allocator,
            apps: Arc::new(Mutex::new(HashMap::new())),
            config_manager,
            deployment_manager,
            watcher: Arc::new(Mutex::new(None)),
            acme_service: Arc::new(Mutex::new(None)),
            dev_mode,
            multi_tenant,
            event_tx,
            health_check_path: health_check_path.to_string(),
            health_check_interval_secs,
            circuit_breaker: None,
            process_exit_rx: Arc::new(parking_lot::Mutex::new(Some(process_exit_rx))),
            last_failover: Arc::new(parking_lot::Mutex::new(HashMap::new())),
            failure_count: Arc::new(parking_lot::Mutex::new(HashMap::new())),
            health_failures: Arc::new(parking_lot::Mutex::new(HashMap::new())),
            health_failure_threshold: cfg.apps.health_failure_threshold(),
            quarantined: Arc::new(parking_lot::Mutex::new(HashSet::new())),
            restart_triggers: Arc::new(parking_lot::Mutex::new(HashMap::new())),
            restart_trigger_file: cfg.apps.restart_trigger_file(),
            restart_trigger_poll_secs: cfg.apps.restart_trigger_poll_secs(),
            prune_soli_cache: cfg.apps.prune_soli_cache(),
            default_idle_timeout: cfg.apps.idle_timeout(dev_mode),
            activity: Arc::new(parking_lot::Mutex::new(HashMap::new())),
            epoch: std::time::Instant::now(),
            asleep: Arc::new(parking_lot::Mutex::new(HashSet::new())),
            waking: Arc::new(parking_lot::Mutex::new(HashSet::new())),
            booted: Arc::new(AtomicBool::new(false)),
            adopted_since: Arc::new(parking_lot::Mutex::new(HashMap::new())),
            stopping: Arc::new(parking_lot::Mutex::new(HashSet::new())),
            aliases: Arc::new(parking_lot::Mutex::new(read_aliases_file())),
            routes: Arc::new(ArcSwap::from_pointee(AppRoutes::default())),
            external_routes: Arc::new(external::ExternalRouteTable::default()),
            discover_lock: Arc::new(Mutex::new(())),
            port_range,
            reserved_ports,
        };
        // Next to the spawn registry: the run directory outlives a restart.
        manager
            .external_routes
            .keep_in(manager.port_allocator.run_dir().join(external::STORE_FILE));

        Ok(manager)
    }

    /// The port range an app's slots are allocated from.
    ///
    /// Multi-tenant: always the platform's. A tenant choosing its own range
    /// could aim it at 5432, the admin port, or a band another tenant's slots
    /// live in. Single-tenant: the app's own, when it is usable.
    fn port_range_for(&self, config: &AppConfig) -> (u16, u16) {
        let requested = (config.port_range_start, config.port_range_end);
        if self.multi_tenant {
            let default = AppConfig::default();
            let declared = requested != (default.port_range_start, default.port_range_end);
            if declared && requested != self.port_range {
                tracing::warn!(
                    "app.infos for {}: port_range_start/port_range_end are ignored in \
                     multi_tenant mode; using the platform range {}-{}",
                    config.name,
                    self.port_range.0,
                    self.port_range.1
                );
            }
            return self.port_range;
        }
        match port_range_problem(requested.0, requested.1, &self.reserved_ports) {
            None => requested,
            Some(problem) => {
                tracing::error!(
                    "app.infos for {}: port range unusable ({}); using {}-{}",
                    config.name,
                    problem,
                    self.port_range.0,
                    self.port_range.1
                );
                self.port_range
            }
        }
    }

    /// Stop an app that switched from dynamic to `[static]`, releasing its
    /// previously allocated ports so nothing stays bound or tracked.
    fn retire_transitioned_app(&self, app: AppInfo) {
        let manager = self.clone();
        tokio::spawn(async move {
            let name = app.config.name.clone();
            manager.stopping.lock().insert(name.clone());
            let stopping = manager.stopping.clone();
            let stopping_name = name.clone();
            let _stopping = scopeguard::guard((), move |_| {
                stopping.lock().remove(&stopping_name);
            });
            let app = manager.with_recorded_pids(app);
            for (slot, pid) in [("blue", app.blue.pid), ("green", app.green.pid)] {
                if app.config.docker_image.is_none() && pid.is_none() {
                    continue;
                }
                if let (Some(pid), Some(_)) = (pid, &app.config.docker_image) {
                    manager.deployment_manager.mark_stopping(pid);
                }
                if let Err(e) = manager.deployment_manager.stop_instance(&app, slot).await {
                    tracing::warn!(
                        "Failed to stop {} slot {} after switch to [static]: {}",
                        name,
                        slot,
                        e
                    );
                }
            }
            if app.config.docker_image.is_some() {
                manager.deployment_manager.remove_app_network(&name).await;
            }
            manager.port_allocator.release(&name, "blue").await;
            manager.port_allocator.release(&name, "green").await;
        });
    }

    /// Clean up after an app whose site directory is gone.
    ///
    /// Multi-tenant docker apps are stopped and their private network
    /// removed: the tenant was deprovisioned, and an untrusted container that
    /// outlives its site is still running someone's code on the host. Other
    /// apps are left running as before — dropping them from the map is all
    /// discovery ever did — so an operator who moves a directory does not
    /// take a site down by accident.
    fn retire_removed_app(&self, app: AppInfo) {
        if !(self.multi_tenant && app.config.docker_image.is_some()) {
            return;
        }
        let dm = self.deployment_manager.clone();
        tokio::spawn(async move {
            for slot in ["blue", "green"] {
                if let Err(e) = dm.stop_instance(&app, slot).await {
                    tracing::warn!("Failed to stop {} slot {}: {}", app.config.name, slot, e);
                }
            }
            dm.remove_app_network(&app.config.name).await;
        });
    }

    pub fn subscribe(&self) -> broadcast::Receiver<AppEvent> {
        self.event_tx.subscribe()
    }

    fn emit_event(&self, event: AppEvent) {
        let _ = self.event_tx.send(event);
    }

    fn emit_stage(
        &self,
        app_name: &str,
        slot: &str,
        from: &str,
        stage: &str,
        detail: Option<String>,
    ) {
        self.emit_event(AppEvent::DeployStage {
            app_name: app_name.to_string(),
            slot: slot.to_string(),
            from: from.to_string(),
            stage: stage.to_string(),
            detail,
        });
    }

    pub fn set_circuit_breaker(&mut self, cb: SharedCircuitBreaker) {
        self.circuit_breaker = Some(cb);
    }

    pub async fn set_acme_service(&self, service: Arc<crate::acme::AcmeService>) {
        *self.acme_service.lock().await = Some(service);
    }

    /// The routing table: one entry per host, see [`AppRoute`].
    pub fn routes(&self) -> Arc<AppRoutes> {
        self.routes.load_full()
    }

    /// Whether some app has a `maintenance.flag`. One atomic load.
    pub fn any_maintenance_flag(&self) -> bool {
        self.routes.load().any_maintenance
    }

    /// `[apps] multi_tenant`: site files are tenant input, read without
    /// following symlinks.
    pub fn multi_tenant(&self) -> bool {
        self.multi_tenant
    }

    /// Whether some app has error pages. One atomic load.
    pub fn any_error_pages(&self) -> bool {
        self.routes.load().any_error_pages
    }

    /// Whether some app has a `[bots]` section. One atomic load.
    pub fn any_bots(&self) -> bool {
        self.routes.load().any_bots
    }

    /// Rebuild the routing table from `apps` and publish it.
    ///
    /// Called with the apps lock held, after every change routing depends on
    /// — discovery, a slot's process starting or going away, a traffic
    /// switch, an alias — so tables are published in lock order and no
    /// reader is handed an older table after a newer one. The request path
    /// never builds anything: it used to lock the apps map up to five times
    /// per request and rebuild a domain table on each, under the one mutex
    /// every deploy and health check also takes.
    fn publish_routes(&self, apps: &HashMap<String, AppInfo>) {
        let aliases = self.aliases.lock();
        let mut activity = self.activity.lock();
        activity.retain(|name, _| apps.contains_key(name));
        let routes = build_routes(apps, &aliases, self.dev_mode, &mut activity);
        self.routes.store(Arc::new(routes));
    }

    /// Milliseconds since `epoch`, plus one (0 is "never").
    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64 + 1
    }

    /// `app_name`'s idle clock.
    fn activity_cell(&self, app_name: &str) -> Arc<AppActivity> {
        self.activity
            .lock()
            .entry(app_name.to_string())
            .or_default()
            .clone()
    }

    /// Domain -> (port, health_check) for every host currently served by a
    /// running app.
    /// Every host an app claims, running or not: what a dev-mode certificate
    /// must cover, since a sleeping app's first request arrives over TLS
    /// before it can wake.
    pub fn app_hosts(&self) -> Vec<String> {
        self.routes().hosts.keys().cloned().collect()
    }

    pub async fn get_running_app_domains(&self) -> HashMap<String, (u16, Option<String>)> {
        self.routes()
            .hosts
            .iter()
            .filter(|(_, route)| route.target.is_some())
            .map(|(host, route)| (host.clone(), (route.port, route.health_check.clone())))
            .collect()
    }

    /// Current alias table (domain -> app name).
    pub async fn get_aliases(&self) -> HashMap<String, String> {
        self.aliases.lock().clone()
    }

    /// Point `domain` at `app`, replacing any existing alias for that domain.
    ///
    /// Rejects a domain that is already an app's own site domain: those are
    /// owned by the sites directory, and letting an alias override one would
    /// make routing depend on map iteration order.
    pub async fn set_alias(&self, domain: &str, app: &str) -> Result<(), anyhow::Error> {
        let domain = domain.trim().to_lowercase();
        if domain.is_empty() || !domain.contains('.') {
            anyhow::bail!("Invalid alias domain: {}", domain);
        }
        if app == "_admin" {
            anyhow::bail!("Refusing to alias the bundled admin app");
        }

        {
            let apps = self.apps.lock().await;
            if !apps.contains_key(app) {
                anyhow::bail!("App not found: {}", app);
            }
            if let Some(owner) = apps.values().find(|info| {
                info.config.domain == domain
                    || info.config.domains.contains(&domain)
                    || info.config.redirect_from.contains(&domain)
            }) {
                anyhow::bail!(
                    "{} is already the site domain of app {}",
                    domain,
                    owner.config.name
                );
            }
            self.aliases.lock().insert(domain.clone(), app.to_string());
            self.publish_routes(&apps);
        }

        self.persist_aliases().await;
        tracing::info!("Alias {} -> {}", domain, app);

        // Register the alias for a certificate and drop any static rule that
        // would now shadow it.
        self.sync_routes().await;
        Ok(())
    }

    /// Remove an alias. Returns whether it existed.
    pub async fn remove_alias(&self, domain: &str) -> bool {
        let domain = domain.trim().to_lowercase();
        let removed = {
            let apps = self.apps.lock().await;
            let removed = self.aliases.lock().remove(&domain).is_some();
            if removed {
                self.publish_routes(&apps);
            }
            removed
        };
        if removed {
            self.persist_aliases().await;
            tracing::info!("Removed alias {}", domain);
        }
        removed
    }

    async fn persist_aliases(&self) {
        let state = {
            let aliases = self.aliases.lock();
            serde_json::Value::Object(
                aliases
                    .iter()
                    .map(|(domain, app)| (domain.clone(), serde_json::Value::String(app.clone())))
                    .collect(),
            )
        };
        let path = PathBuf::from(ALIASES_FILE);
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        match serde_json::to_string_pretty(&state) {
            Ok(content) => {
                if let Err(e) = crate::config::write_atomic(&path, content.as_bytes()) {
                    tracing::error!("Failed to write {}: {}", ALIASES_FILE, e);
                }
            }
            Err(e) => tracing::error!("Failed to serialize aliases: {}", e),
        }
    }

    pub async fn resolve_app_target(&self, host: &str) -> Option<super::config::Target> {
        self.resolve_app_target_with(host, &|_| true).await
    }

    /// [`Self::resolve_app_request`], for callers that only need the target.
    pub async fn resolve_app_target_with(
        &self,
        host: &str,
        is_available: &(dyn Fn(&str) -> bool + Sync),
    ) -> Option<super::config::Target> {
        self.resolve_app_request(host, is_available)
            .await
            .map(|resolved| resolved.target)
    }

    /// Resolve a request for `host`: where it goes, which app that is, and
    /// the Basic Auth to enforce — all from one routing entry, so the app
    /// whose credentials are checked is always the app that is served.
    ///
    /// Records the request for scale to zero, and wakes a sleeping app (the
    /// request is held until it is healthy) rather than answering 421.
    /// Cluster-pushed routes come back with no app, and with the `auth` the
    /// pusher sent for that domain (see [`Self::auth_for_host`]).
    pub async fn resolve_app_request(
        &self,
        host: &str,
        is_available: &(dyn Fn(&str) -> bool + Sync),
    ) -> Option<AppTarget> {
        self.resolve_app_request_via(host, is_available, true).await
    }

    /// [`Self::resolve_app_request`], with `pushed` false for a request that
    /// already crossed a proxy (see [`external::HOP_HEADER`]): only this
    /// proxy's own apps answer it, never the cluster-pushed table.
    pub async fn resolve_app_request_via(
        &self,
        host: &str,
        is_available: &(dyn Fn(&str) -> bool + Sync),
        pushed: bool,
    ) -> Option<AppTarget> {
        match self
            .resolve_app_or_static_via(host, is_available, pushed)
            .await
        {
            Some(ResolvedApp::Proxy(target)) => Some(target),
            Some(ResolvedApp::Static { .. }) | None => None,
        }
    }

    /// Resolve a request for `host` to either a proxied backend (local app or
    /// cluster push) or a local `[static]` site. Local static sites take
    /// precedence over cluster-pushed routes, just like running apps do.
    pub async fn resolve_app_or_static_via(
        &self,
        host: &str,
        is_available: &(dyn Fn(&str) -> bool + Sync),
        pushed: bool,
    ) -> Option<ResolvedApp> {
        // A derived claim is the weakest there is; in multi_tenant mode it is
        // tenant input and yields to a route the cluster pushed — and an app
        // that yields is neither counted as active nor woken for the request.
        let mut route = self.serving_route(host, StaticRoute::None);
        if let Some(ref r) = route {
            r.activity.store(self.now_ms(), Ordering::Relaxed);
            if let Some(ref site) = r.static_site {
                return Some(ResolvedApp::Static {
                    app: r.app.clone(),
                    site: site.clone(),
                    auth: r.auth.clone(),
                    compress: r.compress,
                    open: OpenRequest::new(r.activity.clone(), self.epoch),
                });
            }
            // Waking, the route already has a target: a wake starts the app
            // on its current slot, and the route points at that slot's port
            // as soon as the process has a PID — before it listens. Only the
            // end of the wake says the port answers; a request sent there
            // sooner was refused and answered 502.
            if self.is_waking(&r.app) || (r.target.is_none() && self.is_asleep(&r.app)) {
                match self.wake(&r.app).await {
                    // Woken and healthy: this request is the one that woke
                    // it, and it should be served, not told 421.
                    Ok(()) => route = self.serving_route(host, StaticRoute::None),
                    Err(e) => tracing::warn!("Could not wake {} for {}: {}", r.app, host, e),
                }
            }
        }
        if let Some(route) = route {
            if let Some(url) = &route.target {
                return Some(ResolvedApp::Proxy(AppTarget {
                    target: super::config::Target {
                        url: url.clone(),
                        weight: 100,
                    },
                    standby: route
                        .standby
                        .clone()
                        .map(|url| super::config::Target { url, weight: 100 }),
                    app: Some(route.app.clone()),
                    auth: route.auth.clone(),
                    compress: route.compress,
                    open: Some(OpenRequest::new(route.activity.clone(), self.epoch)),
                }));
            }
        }
        // Then routes pushed from the cluster. **After** the proxy's own apps,
        // never before: during a migration a domain may briefly exist on both
        // sides, and the node that actually holds the process has to win.
        // Preferring the pushed table would hand traffic to a workload that may
        // not have started yet.
        if !pushed {
            return None;
        }
        self.external_routes.pick(host, is_available).map(|target| {
            ResolvedApp::Proxy(AppTarget {
                target,
                // Another instance, if any, is found by asking the table
                // again without the failed one (see the server's retry).
                standby: None,
                app: None,
                // A pushed target is a raw workload port: nothing in front of
                // it enforces the app's `[auth]` but this proxy.
                auth: self.external_routes.auth(host).map(Arc::new),
                compress: None,
                open: None,
            })
        })
    }

    /// Whether a whole-domain static rule for `host` should step aside for
    /// the app manager (`override_with_app` in the server).
    ///
    /// Any claim does in single-tenant mode, where the operator wrote both
    /// the rule and the manifest. In multi_tenant mode a derived claim does
    /// not: `www.example.com/` deriving `example.com` would otherwise take
    /// the operator's own rule for the apex — and whatever `@auth` it had.
    pub async fn overrides_domain_rule(&self, host: &str) -> bool {
        self.serving_route(host, StaticRoute::WholeDomain).is_some()
    }

    /// The app entry that actually serves `host`, given what the static rules
    /// make of the request — the same precedence routing applies, for
    /// everything that must follow the request rather than the hostname: an
    /// app's error pages, its `maintenance.flag`.
    ///
    /// ⚠️ `routes().get(host)` alone answers "which app *claims* this host",
    /// which is not the same question. In multi_tenant mode a tenant's
    /// `www.victim.com/` site derives a claim on `victim.com`; routing lets
    /// that claim yield to the operator's rule or a cluster push for the apex,
    /// but a lookup by hostname still found the tenant's app — and served its
    /// error pages (tenant HTML, scripts included, on the victim's origin) and
    /// its maintenance flag on traffic the tenant does not serve.
    pub fn serving_route(&self, host: &str, rule: StaticRoute) -> Option<Arc<AppRoute>> {
        self.routes()
            .get(host)
            .filter(|route| self.app_serves(route, host, rule))
            .cloned()
    }

    /// Whether `route`, the app entry for `host`, serves a request the static
    /// rules see as `rule`. The one place the precedence is written down:
    /// a non-domain rule always wins; a whole-domain rule steps aside for any
    /// claim in single-tenant mode (the operator wrote both) but not for a
    /// derived one in multi_tenant mode, where it is tenant input; with no
    /// rule, a derived claim in multi_tenant mode still yields to a pushed
    /// route.
    fn app_serves(&self, route: &AppRoute, host: &str, rule: StaticRoute) -> bool {
        let tenant_derived = self.multi_tenant && route.claim == Claim::Derived;
        match rule {
            StaticRoute::Other => false,
            StaticRoute::WholeDomain => !tenant_derived,
            StaticRoute::None => !(tenant_derived && self.external_routes.serves(host)),
        }
    }

    /// The app a proxied request went to, from its target URL's port: how a
    /// request is attributed to an app for per-app metrics, including one
    /// that reached an app's port through a static rule.
    pub async fn app_for_target_url(&self, target_url: &str) -> Option<Arc<str>> {
        let port = loopback_port(target_url)?;
        self.routes().ports.get(&port).cloned()
    }

    /// Every domain this proxy will answer for — its own apps plus pushed ones.
    ///
    /// Used where the *set* of domains matters rather than where each one
    /// points: ACME registration and stale-static-rule pruning. Kept separate
    /// from `get_running_app_domains`, whose value type is a local port and
    /// means nothing for a workload on another machine.
    pub async fn all_routable_domains(&self) -> Vec<String> {
        let mut domains: Vec<String> = self.get_running_app_domains().await.into_keys().collect();
        // A sleeping app has no process and so no running domain, but it is
        // still ours: its certificate must stay registered and its static
        // rules pruned, or the first request after a nap would find nothing to
        // wake.
        let asleep = self.asleep.lock().clone();
        if !asleep.is_empty() {
            let apps = self.apps.lock().await;
            for name in asleep {
                if let Some(app) = apps.get(&name) {
                    domains.extend(self.domains_of(&app.config));
                }
            }
        }
        // Static sites and `redirect_from` hosts answer without a backend
        // process, so they keep their certificate and have shadowing static
        // rules pruned whatever state they are in.
        domains.extend(
            self.routes()
                .hosts
                .iter()
                .filter(|(_, route)| route.static_site.is_some() || route.redirect_to.is_some())
                .map(|(host, _)| host.clone()),
        );
        domains.extend(self.external_routes.domains());
        domains.sort();
        domains.dedup();
        domains
    }

    /// Basic Auth configured for the app serving `host`, if any.
    ///
    /// `None` — the common case — means the request needs no credential check
    /// at all, so a request for an unprotected app never clones anything.
    ///
    /// Only an app that is actually serving `host` answers for its own
    /// `[auth]`: one that owns the host but is not running has no request to
    /// protect — and the request then goes to a cluster-pushed route, if there
    /// is one, whose auth applies instead.
    ///
    /// ⚠️ **A cluster-pushed domain is enforced here too, or nowhere.** Its
    /// target is the workload's raw port on another node — no proxy runs in
    /// front of it there — so the `[auth]` the pusher sends along with the
    /// route (`PUT /api/v1/routing-table`, `auth`) is checked by this proxy.
    /// A pushed domain without one is served open. A local app wins over a
    /// pushed route for the same host, as it does for routing.
    pub async fn auth_for_host(&self, host: &str) -> Option<Arc<AppAuth>> {
        if let Some(route) = self.serving_route(host, StaticRoute::None) {
            if route.target.is_some() || route.static_site.is_some() {
                return route.auth.clone();
            }
        }
        self.external_routes.auth(host).map(Arc::new)
    }

    /// The app that owns `host` — by its declared domain, an alias, or a
    /// derived domain, whether or not it is running. Ties are settled the way
    /// [`build_routes`] settles them, so this is always the app that would
    /// serve the host.
    pub async fn app_name_for_host(&self, host: &str) -> Option<String> {
        self.routes().get(host).map(|route| route.app.to_string())
    }

    /// Trigger a failover for the given app in a background task.
    /// Used by the request handler as a safety net when a backend connection fails.
    pub fn trigger_async_failover(&self, app_name: String) {
        let manager = self.clone();
        tokio::spawn(async move {
            // Skip if a deploy is already in progress
            if manager.deployment_manager.is_deploying(&app_name) {
                tracing::debug!(
                    "Skipping request-triggered failover for {} — deploy already in progress",
                    app_name
                );
                return;
            }
            if manager.is_quarantined(&app_name) {
                tracing::debug!(
                    "Skipping request-triggered failover for {} — app is quarantined",
                    app_name
                );
                return;
            }
            tracing::warn!(
                "Request-triggered failover for {} (backend connection failed)",
                app_name
            );
            if let Err(e) = manager.failover(&app_name).await {
                tracing::error!("Request-triggered failover failed for {}: {}", app_name, e);
            }
        });
    }

    pub async fn discover_apps(&self) -> Result<(), anyhow::Error> {
        self.discover_apps_inner(true).await
    }

    /// Discover apps without auto-starting them. Used by the TUI to populate
    /// the app list without interfering with an already-running daemon.
    pub async fn discover_apps_readonly(&self) -> Result<(), anyhow::Error> {
        self.discover_apps_inner(false).await
    }

    async fn discover_apps_inner(&self, auto_start: bool) -> Result<(), anyhow::Error> {
        // One discovery at a time. The phases below release the apps lock
        // between them, so two overlapping scans could otherwise both take an
        // app for new and both queue its auto-start.
        let _discovering = self.discover_lock.lock().await;
        tracing::info!("Discovering apps in {}", self.sites_dir.display());

        // Phase 1 — the filesystem, on the blocking pool and under no lock.
        // Every `app.infos` read and parse happens here: this used to run on
        // an async worker while holding the lock every proxied request takes,
        // so one slow (or hostile) site directory stalled all routing.
        let sites_dir = self.sites_dir.clone();
        let (dev_mode, multi_tenant) = (self.dev_mode, self.multi_tenant);
        let scanned =
            tokio::task::spawn_blocking(move || scan_sites(&sites_dir, dev_mode, multi_tenant))
                .await
                .map_err(|e| anyhow::anyhow!("site scan failed: {}", e))??;

        let mut seen_names: HashSet<String> = HashSet::new();
        let mut loaded: Vec<AppInfo> = Vec::new();
        // In multi_tenant mode an `[auth] forward` URL is tenant input the
        // proxy will fetch: only the operator's `[forward_auth] allowed_urls`.
        let forward_auth_settings =
            multi_tenant.then(|| self.config_manager.get_config().forward_auth.clone());
        for (path, result) in scanned {
            let result = result.and_then(|app_info| {
                if let (Some(settings), Some(forward)) =
                    (&forward_auth_settings, &app_info.config.auth.forward)
                {
                    settings.check_tenant_url(forward.url())?;
                }
                Ok(app_info)
            });
            match result {
                Ok(app_info) => {
                    let name = app_info.config.name.clone();
                    // Two directories resolving to one name would otherwise
                    // share an apps-map entry: the later one inherits the
                    // earlier one's ports and PIDs while replacing its path
                    // and start command. Keep the first, never overwrite.
                    if !seen_names.insert(name.clone()) {
                        tracing::error!(
                            "Skipping {}: app name {:?} is already taken by another site \
                             directory in this scan",
                            path.display(),
                            name
                        );
                        continue;
                    }
                    loaded.push(app_info);
                }
                Err(e) => {
                    tracing::warn!("Failed to load app from {}: {:#}", path.display(), e);
                }
            }
        }

        // Phase 2 — ports for dynamic apps not in the map yet (or transitioning
        // from `[static]` to dynamic), again without the apps lock: allocation
        // probes the OS and persists `ports.lock`. Static sites get no ports.
        let needs_ports: HashSet<String> = {
            let apps = self.apps.lock().await;
            loaded
                .iter()
                .filter(|app| !app.is_static())
                .filter(|app| {
                    apps.get(&app.config.name)
                        .is_none_or(|existing| existing.is_static())
                })
                .map(|app| app.config.name.clone())
                .collect()
        };
        for app_info in loaded
            .iter_mut()
            .filter(|app| needs_ports.contains(&app.config.name))
        {
            let (start, end) = self.port_range_for(&app_info.config);
            for slot in ["blue", "green"] {
                match self
                    .port_allocator
                    .allocate_with_range(&app_info.config.name, slot, start, end)
                    .await
                {
                    Ok(port) if slot == "blue" => app_info.blue.port = port,
                    Ok(port) => app_info.green.port = port,
                    Err(e) => tracing::error!(
                        "Failed to allocate {} port for {}: {}",
                        slot,
                        app_info.config.name,
                        e
                    ),
                }
            }
        }

        // Phase 3 — apply, under a lock held only for map updates.
        let mut apps_to_start: Vec<String> = Vec::new();
        let mut apps_to_stop: Vec<AppInfo> = Vec::new();
        let removed: Vec<AppInfo> = {
            let mut apps = self.apps.lock().await;
            for mut app_info in loaded {
                let name = app_info.config.name.clone();
                if let Some(existing) = apps.get(&name) {
                    match (existing.is_static(), app_info.is_static()) {
                        (false, true) => {
                            // Dynamic app became [static]: drop runtime state,
                            // clear lifecycle flags, and stop its old process.
                            tracing::info!(
                                "App {} switched to [static]; stopping previous process(es)",
                                name
                            );
                            self.asleep.lock().remove(&name);
                            self.waking.lock().remove(&name);
                            self.quarantined.lock().remove(&name);
                            self.health_failures.lock().remove(&name);
                            self.failure_count.lock().remove(&name);
                            self.adopted_since.lock().remove(&name);
                            apps_to_stop.push(existing.clone());
                        }
                        (true, false) => {
                            // [static] site became dynamic: keep the freshly
                            // allocated ports and schedule auto-start.
                            tracing::info!("App {} switched from [static] to dynamic", name);
                            if app_info.config.start_script.is_some()
                                && !self.deployment_manager.is_deploying(&name)
                            {
                                apps_to_start.push(name.clone());
                            }
                        }
                        (true, true) => {
                            tracing::debug!("Refreshed config for static site: {}", name);
                        }
                        (false, false) => {
                            // Preserve runtime state from existing entry
                            app_info.blue.port = existing.blue.port;
                            app_info.blue.pid = existing.blue.pid;
                            app_info.blue.status = existing.blue.status.clone();
                            app_info.blue.last_started = existing.blue.last_started.clone();
                            app_info.green.port = existing.green.port;
                            app_info.green.pid = existing.green.pid;
                            app_info.green.status = existing.green.status.clone();
                            app_info.green.last_started = existing.green.last_started.clone();
                            app_info.current_slot = existing.current_slot.clone();
                            tracing::debug!("Refreshed config for app: {}", name);
                        }
                    }
                } else {
                    tracing::info!("Discovered new app: {}", name);
                    if !app_info.is_static()
                        && app_info.config.start_script.is_some()
                        && !self.deployment_manager.is_deploying(&name)
                    {
                        apps_to_start.push(name.clone());
                    }
                }
                apps.insert(name, app_info);
            }

            // Remove apps that no longer exist on disk
            let gone: Vec<String> = apps
                .keys()
                .filter(|name| !seen_names.contains(*name))
                .cloned()
                .collect();
            let removed = gone.iter().filter_map(|name| apps.remove(name)).collect();
            self.publish_routes(&apps);
            removed
        };
        for app in apps_to_stop {
            self.retire_transitioned_app(app);
        }
        for app in removed {
            tracing::info!("App {} no longer exists on disk", app.config.name);
            self.retire_removed_app(app);
        }

        // Before anything is started: take over what a previous proxy left
        // running. Done here, ahead of the listeners, so an adopted app is in
        // the routing table for the very first request after a restart.
        let mut was_running: HashSet<String> = HashSet::new();
        let mut outdated: Vec<String> = Vec::new();
        if auto_start && !apps_to_start.is_empty() {
            let report = self.adopt_running(&apps_to_start).await;
            apps_to_start.retain(|name| !report.adopted.contains(name));
            was_running = report.was_running;
            outdated = report.outdated;
        }

        // At startup, an app that is not running and may sleep is not started
        // either: it is left asleep, and its first request wakes it. A reboot
        // then costs nothing for the sites nobody visits, instead of starting
        // all of them at once. An app that *was* running — adopted, or found
        // up but not adoptable (changed launch, unhealthy, a leftover of an
        // older proxy) — is never put to sleep by a restart: the latter is
        // started again at once. So are apps that never sleep (`idle_timeout
        // = 0`, `_admin`): they may have work of their own. Sites added later
        // are started on discovery, as before.
        //
        // Under `--dev` nothing is started on its own, at startup or when a
        // site appears later: every app but `_admin` (which nothing would
        // wake) waits for its first request, whatever its `idle_timeout` —
        // so no app's workers, jobs or crons run on a developer's machine
        // until that app is actually used. An app found running is still
        // adopted, never stopped.
        let mut left_asleep: Vec<String> = Vec::new();
        let first_discovery = auto_start && !self.booted.swap(true, Ordering::SeqCst);
        if auto_start && (first_discovery || self.dev_mode) && !apps_to_start.is_empty() {
            let apps = self.apps.lock().await;
            apps_to_start.retain(|name| {
                let lazy = if self.dev_mode {
                    name != "_admin"
                } else {
                    !was_running.contains(name)
                        && apps
                            .get(name)
                            .is_some_and(|app| self.idle_timeout_for(app) > 0)
                };
                if lazy {
                    left_asleep.push(name.clone());
                }
                !lazy
            });
            drop(apps);
            if !left_asleep.is_empty() {
                left_asleep.sort();
                self.asleep.lock().extend(left_asleep.iter().cloned());
                tracing::info!(
                    "{} app(s) left asleep until their first request: {}",
                    left_asleep.len(),
                    left_asleep.join(", ")
                );
            }
        }

        // Auto-start discovered apps in parallel (locks are per-app) and
        // return WITHOUT awaiting the deploy task. The caller (main.rs) then
        // proceeds to bind the HTTP/HTTPS listeners immediately, so a single
        // broken app that hits its 30s wait_for_health timeout cannot hold
        // every other app's domain offline.
        //
        // Each app becomes reachable through the proxy as soon as its own
        // deploy finishes; failing apps retry/timeout in the background.
        // `sync_routes` runs inside the background task so stale static
        // rules and `.test`-domain TLS SANs are refreshed once all apps
        // settle, without blocking startup.
        if auto_start {
            let manager = self.clone();
            tokio::spawn(async move {
                manager.reclaim_sleeping_slots(&left_asleep).await;
                let mut handles = Vec::new();
                for app_name in apps_to_start {
                    let mgr = manager.clone();
                    handles.push(tokio::spawn(async move {
                        // The app's deploy mark, from before the ports are
                        // reclaimed until this start is done: a deploy asked
                        // for meanwhile (the admin API re-reads the sites, so
                        // it can see a new site as soon as the watcher does)
                        // has started a slot of its own, and reclaiming would
                        // kill it. Whoever marks first starts the app.
                        if !mgr.deployment_manager.mark_deploying(&app_name) {
                            tracing::info!(
                                "Not auto-starting {}: a deploy is already starting it",
                                app_name
                            );
                            return;
                        }
                        let dm = mgr.deployment_manager.clone();
                        let marked = app_name.clone();
                        let _mark = scopeguard::guard((), move |_| dm.unmark_deploying(&marked));
                        // Reclaim both slots' ports from a previous daemon's
                        // processes. Only processes this proxy recorded
                        // spawning are killed: a port can be held by anything
                        // (a database, another service, a squatter), and
                        // "listens on my port" is not "is mine".
                        if let Some(app) = mgr.get_app(&app_name).await {
                            for (slot_name, port) in
                                [("blue", app.blue.port), ("green", app.green.port)]
                            {
                                if is_port_in_use(port).await {
                                    mgr.deployment_manager
                                        .reclaim_port(&app, slot_name, port)
                                        .await;
                                }
                            }
                        }
                        tracing::info!("Auto-starting app: {}", app_name);
                        if let Err(e) = mgr.deploy_marked(&app_name, "blue").await {
                            tracing::error!("Failed to auto-start {}: {:#}", app_name, e);
                        }
                    }));
                }
                for handle in handles {
                    let _ = handle.await;
                }
                // Then the adopted apps still running an old binary (`soli` upgraded
                // since they started): a blue-green deploy onto the new one,
                // which keeps serving them meanwhile. A few at a time, so an
                // upgrade does not boot every app on the host at once.
                {
                    use futures::StreamExt;
                    futures::stream::iter(outdated.into_iter().map(|name| {
                        let mgr = manager.clone();
                        async move {
                            let Some(app) = mgr.get_app(&name).await else {
                                return;
                            };
                            let next = if app.current_slot == "blue" {
                                "green"
                            } else {
                                "blue"
                            };
                            match mgr.deploy(&name, next).await {
                                Ok(()) => tracing::info!("{} redeployed onto the new binary", name),
                                Err(e) => tracing::error!(
                                    "Could not redeploy {} onto the new binary: {:#}",
                                    name,
                                    e
                                ),
                            }
                        }
                    }))
                    .buffer_unordered(4)
                    .collect::<Vec<()>>()
                    .await;
                }
                manager.sync_routes().await;
            });
        }
        Ok(())
    }

    /// Adopt the instances a previous proxy left running for `names`, and
    /// return the apps adopted, then the apps that had something running
    /// (adopted or not). See [`Self::try_adopt`] for what qualifies.
    async fn adopt_running(&self, names: &[String]) -> AdoptionReport {
        use futures::StreamExt;

        // The slot each app was last promoted to. Discovery defaults every
        // app to blue; this is what says which slot was serving.
        let persisted = read_app_state_file().unwrap_or_default();
        let candidates: Vec<(AppInfo, String)> = {
            let apps = self.apps.lock().await;
            names
                .iter()
                .filter_map(|name| apps.get(name))
                .map(|app| {
                    let slot = persisted
                        .get(&app.config.name)
                        .and_then(|v| v.as_str())
                        .filter(|s| matches!(*s, "blue" | "green"))
                        .unwrap_or(app.current_slot.as_str())
                        .to_string();
                    (app.clone(), slot)
                })
                .collect()
        };
        // Bounded: each check is a `docker inspect` or a port lookup plus a
        // health probe, and a host can have hundreds of sites.
        let outcomes: Vec<(AppInfo, Adoption)> =
            futures::stream::iter(candidates.into_iter().map(|(app, slot)| {
                let manager = self.clone();
                async move {
                    let outcome = manager.try_adopt(&app, &slot).await;
                    (app, outcome)
                }
            }))
            .buffer_unordered(16)
            .collect()
            .await;

        let mut report = AdoptionReport {
            was_running: outcomes
                .iter()
                .filter(|(_, o)| o.was_running)
                .map(|(app, _)| app.config.name.clone())
                .collect(),
            outdated: outcomes
                .iter()
                .filter(|(_, o)| o.outdated && o.adopted.is_some())
                .map(|(app, _)| app.config.name.clone())
                .collect(),
            ..AdoptionReport::default()
        };
        let adopted: Vec<(AppInfo, String, u32)> = outcomes
            .into_iter()
            .filter_map(|(app, o)| o.adopted.map(|(slot, pid)| (app, slot, pid)))
            .collect();
        if adopted.is_empty() {
            return report;
        }
        {
            let mut apps = self.apps.lock().await;
            for (app, slot, pid) in &adopted {
                if let Some(entry) = apps.get_mut(&app.config.name) {
                    let instance = if slot == "blue" {
                        &mut entry.blue
                    } else {
                        &mut entry.green
                    };
                    instance.pid = Some(*pid);
                    instance.status = InstanceStatus::Running;
                    entry.current_slot = slot.clone();
                }
            }
            write_app_state_file(&apps);
            self.publish_routes(&apps);
        }
        let mut names = HashSet::new();
        for (app, slot, pid) in adopted {
            let name = app.config.name.clone();
            self.deployment_manager.watch_adopted(&app, &slot, pid);
            match crate::tui::runtime::started_at(pid) {
                // Its idle clock is its uptime until a request arrives.
                Some(started) => {
                    self.adopted_since.lock().insert(name.clone(), started);
                }
                None => self.touch(&name),
            }
            self.emit_event(AppEvent::StatusChanged {
                app_name: name.clone(),
                slot,
                status: "running".to_string(),
            });
            names.insert(name);
        }
        tracing::info!(
            "Adopted {} app(s) left running by the previous proxy",
            names.len()
        );
        report.adopted = names;
        report
    }

    /// Decide whether `app` can be taken over as it runs, trying the slot it
    /// was last promoted to (`preferred`) first. Returns the slot and PID
    /// adopted, after stopping whatever else of ours runs for the app.
    ///
    /// An instance is adopted only when [`DeploymentManager::verify_slot`]
    /// proves it is this proxy's, launched exactly as it would be now, *and*
    /// it answers its health check (a 2xx, or a 4xx — the app is up and only
    /// the path is wrong, as the health monitor reads it). Otherwise:
    ///
    /// * ours but stale or unhealthy — stopped, and the app starts afresh;
    /// * ours in the other slot (a deploy interrupted by the restart) —
    ///   stopped;
    /// * not provably ours — left alone, not adopted; the fresh start then
    ///   meets it as it always did (and refuses to kill it).
    ///
    /// The `bool` says whether anything of the app's was running at all,
    /// adopted or not: an app that was up is started again at once rather
    /// than left asleep.
    async fn try_adopt(&self, app: &AppInfo, preferred: &str) -> Adoption {
        let dm = &self.deployment_manager;
        let name = &app.config.name;
        let other = if preferred == "blue" { "green" } else { "blue" };
        let mut result = Adoption::default();
        for slot in [preferred, other] {
            let ownership = dm.verify_slot(app, slot).await;
            result.was_running |= !matches!(ownership, SlotOwnership::Absent);
            match ownership {
                SlotOwnership::Absent => {
                    // No record — but a proxy older than 1.0 kept none, and
                    // left its apps running. One found on this slot's port is
                    // stopped here, whichever slot starts next, so it neither
                    // blocks the start nor runs on unrouted.
                    let port = if slot == "blue" {
                        app.blue.port
                    } else {
                        app.green.port
                    };
                    result.was_running |= dm.stop_pre_registry_instance(app, slot, port).await;
                }
                SlotOwnership::Ours { pid } if result.adopted.is_none() => {
                    match self.probe_adoptable(app, slot).await {
                        Ok(()) => {
                            tracing::info!(
                                "Adopting {} slot {} (PID {}), left running by the previous proxy",
                                name,
                                slot,
                                pid
                            );
                            result.adopted = Some((slot.to_string(), pid));
                            if dm.runs_replaced_binary(app, slot, pid) {
                                tracing::info!(
                                    "{} runs a binary replaced since it started (soli upgraded?); \
                                     redeploying it onto the new one",
                                    name
                                );
                                result.outdated = true;
                            }
                        }
                        Err(reason) => {
                            tracing::warn!(
                                "Not adopting {} slot {} (PID {}): health check {}; stopping it \
                                 and starting afresh",
                                name,
                                slot,
                                pid,
                                reason
                            );
                            dm.terminate(app, slot, pid).await;
                        }
                    }
                }
                SlotOwnership::Ours { pid } => {
                    tracing::info!(
                        "Stopping {} slot {} (PID {}): a deploy the restart interrupted",
                        name,
                        slot,
                        pid
                    );
                    dm.terminate(app, slot, pid).await;
                }
                SlotOwnership::Stale { pid, reason } => {
                    tracing::warn!(
                        "Not adopting {} slot {}: {}; stopping it",
                        name,
                        slot,
                        reason
                    );
                    match pid {
                        Some(pid) => dm.terminate(app, slot, pid).await,
                        None => {
                            let _ = dm.stop_instance(app, slot).await;
                        }
                    }
                }
                SlotOwnership::Unverifiable(reason) => tracing::warn!(
                    "Not adopting {} slot {}: {}; leaving it alone",
                    name,
                    slot,
                    reason
                ),
            }
        }
        result
    }

    /// One health check for adoption: three tries, half a second apart, so a
    /// GC pause does not cost an app its restart-free takeover.
    async fn probe_adoptable(&self, app: &AppInfo, slot: &str) -> Result<(), String> {
        let port = if slot == "blue" {
            app.blue.port
        } else {
            app.green.port
        };
        let path = app.config.health_check.as_deref().unwrap_or("/health");
        let url = format!("http://127.0.0.1:{}{}", port, path);
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(2))
            .build()
            .map_err(|e| e.to_string())?;
        let mut last = String::new();
        for attempt in 0..3 {
            if attempt > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
            match client.get(&url).send().await {
                Ok(resp) => match health_verdict(resp.status().as_u16()) {
                    HealthVerdict::Healthy | HealthVerdict::Misconfigured(_) => return Ok(()),
                    HealthVerdict::Failed(reason) => last = reason,
                },
                Err(e) => last = e.to_string(),
            }
        }
        Err(format!("on {} failed: {}", url, last))
    }

    /// Names of the site directories under `sites_dir` — the domains the
    /// operator has provisioned, as opposed to whatever each `app.infos`
    /// declares.
    fn site_directory_names(&self) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(&self.sites_dir) else {
            return Vec::new();
        };
        entries
            .flatten()
            .filter(|entry| entry.path().is_dir())
            .filter_map(|entry| entry.file_name().to_str().map(str::to_string))
            .collect()
    }

    /// Synchronize proxy routes with discovered apps.
    ///
    /// Removes stale static rules from proxy.conf for domains now managed by
    /// the AppManager (which handles blue-green routing dynamically).
    async fn sync_routes(&self) {
        // The *set* of managed domains, which now includes ones the cluster
        // serves. A static rule left in place for a cluster-managed domain
        // would shadow the pushed route, and the symptom — one domain still
        // reaching the old backend after a migration — is the hardest kind to
        // spot because everything else works.
        let managed: std::collections::HashSet<String> =
            self.all_routable_domains().await.into_iter().collect();

        // Pruning a static rule is destructive (it rewrites proxy.conf), so
        // only domains chosen by the operator or the cluster may cause it: a
        // site directory name, an admin-set alias, or a pushed route. An
        // app's declared `domain` on its own does not qualify — in
        // multi_tenant mode that string is tenant input, and letting it
        // delete the operator's rule for someone else's domain is a hijack.
        let prunable: HashSet<String> = self
            .site_directory_names()
            .into_iter()
            .chain(self.aliases.lock().keys().cloned())
            .chain(self.external_routes.domains())
            .collect();

        // Remove static proxy.conf rules for app-managed domains so they
        // don't shadow the dynamic blue-green routing. Whole-domain rules
        // only — see `shadowing_domain` for why a path carve-out stays.
        let cfg = self.config_manager.get_config();
        let original_len = cfg.rules.len();
        let rules: Vec<_> = cfg
            .rules
            .iter()
            .filter(|rule| {
                if let Some(d) = shadowing_domain(&rule.matcher) {
                    if managed.contains(d) && prunable.contains(d) {
                        tracing::info!("Removing stale static rule for app-managed domain: {}", d);
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();
        if rules.len() < original_len {
            if let Err(e) = self
                .config_manager
                .update_rules(rules, cfg.global_scripts.clone())
            {
                tracing::error!("Failed to clean up stale proxy.conf rules: {}", e);
            }
        }

        // Certificates follow the same set: a domain the cluster serves through
        // this proxy still needs a certificate from it.
        let acme_eligible: Vec<String> = managed
            .iter()
            .filter(|d| is_acme_eligible(d))
            .cloned()
            .collect();

        if !acme_eligible.is_empty() {
            self.config_manager
                .register_app_acme_domains(acme_eligible.clone());
        }

        if let Some(ref acme) = *self.acme_service.lock().await {
            for domain in &managed {
                if is_acme_eligible(domain) {
                    let acme = acme.clone();
                    let domain = domain.clone();
                    tokio::spawn(async move {
                        if let Err(e) = acme.ensure_certificate(&domain).await {
                            tracing::error!("Failed to issue cert for {}: {}", domain, e);
                        }
                    });
                }
            }
        }
    }

    /// Watch the sites directory and rediscover apps when it changes.
    ///
    /// Outside dev mode only what discovery reads is watched: the sites
    /// directory itself (a site created, removed or renamed) and each site's
    /// own directory, non-recursively, for its `app.infos`. The tree used to
    /// be watched recursively, which hands every tenant a way to exhaust the
    /// host's inotify watches (one per directory it creates) and to trigger a
    /// full rediscovery with any write anywhere in its site. Dev mode keeps
    /// the recursive watch: restarting an app when its code changes is the
    /// point there, and the code is the developer's own.
    ///
    /// Events are coalesced until the tree has been quiet for 500 ms (at most
    /// 5 s), and two rediscoveries are at least 2 s apart, so a burst of
    /// writes costs one rediscovery rather than one per event.
    pub async fn start_watcher(&self) -> Result<(), anyhow::Error> {
        // Only "something changed" travels; the paths matter for the dev
        // restart. A full channel means a rediscovery is already due, so an
        // event that does not fit is dropped rather than queued.
        let (tx, mut rx) = mpsc::channel::<Vec<PathBuf>>(256);
        let sites_dir = self.sites_dir.clone();
        let manager = self.clone();
        let dev_mode = self.dev_mode;

        let watch_path = if sites_dir.is_symlink() {
            sites_dir.canonicalize()?
        } else {
            sites_dir.clone()
        };

        let roots = watch_roots(&sites_dir, &watch_path);
        let callback_sites_dir = sites_dir.clone();
        let mut watcher = RecommendedWatcher::new(
            move |res: notify::Result<notify::Event>| {
                let Ok(event) = res else {
                    return;
                };
                if !(event.kind.is_modify() || event.kind.is_create() || event.kind.is_remove()) {
                    return;
                }
                let paths: Vec<PathBuf> = event
                    .paths
                    .iter()
                    .filter_map(|path| {
                        let relative =
                            roots.iter().find_map(|root| path.strip_prefix(root).ok())?;
                        (dev_mode || watch_event_is_relevant(relative, &event.kind))
                            .then(|| callback_sites_dir.join(relative))
                    })
                    .collect();
                if !paths.is_empty() {
                    let _ = tx.try_send(paths);
                }
            },
            notify::Config::default(),
        )?;

        let mut watched_sites: HashSet<PathBuf> = HashSet::new();
        if dev_mode {
            watcher.watch(&watch_path, RecursiveMode::Recursive)?;
        } else {
            watcher.watch(&watch_path, RecursiveMode::NonRecursive)?;
            sync_site_watches(
                &mut watcher,
                &mut watched_sites,
                &self.site_directory_paths(),
            );
        }

        *self.watcher.lock().await = Some(watcher);

        tokio::spawn(async move {
            const QUIET: std::time::Duration = std::time::Duration::from_millis(500);
            const MAX_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
            const MIN_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);

            while let Some(first) = rx.recv().await {
                let mut changed_paths: HashSet<PathBuf> = first.into_iter().collect();
                let started = tokio::time::Instant::now();
                // Coalesce until quiet, or until MAX_WAIT under a steady stream.
                while started.elapsed() < MAX_WAIT {
                    match tokio::time::timeout(QUIET, rx.recv()).await {
                        Ok(Some(paths)) => changed_paths.extend(paths),
                        Ok(None) | Err(_) => break,
                    }
                }

                tracing::info!("Apps directory changed, rediscovering...");
                if let Err(e) = manager.discover_apps().await {
                    tracing::error!("Failed to rediscover apps: {}", e);
                }

                if !manager.dev_mode {
                    // Follow sites coming and going.
                    let sites = manager.site_directory_paths();
                    if let Some(watcher) = manager.watcher.lock().await.as_mut() {
                        sync_site_watches(watcher, &mut watched_sites, &sites);
                    }
                }

                // In dev mode, restart affected apps that are currently running
                if manager.dev_mode {
                    let app_names = affected_app_names(
                        &sites_dir,
                        &changed_paths,
                        &manager.restart_trigger_file,
                    );
                    if !app_names.is_empty() {
                        let running_apps: Vec<String> = {
                            let apps = manager.apps.lock().await;
                            app_names
                                .into_iter()
                                .filter(|name| {
                                    apps.get(name).is_some_and(|app| {
                                        let instance = if app.current_slot == "blue" {
                                            &app.blue
                                        } else {
                                            &app.green
                                        };
                                        instance.status == InstanceStatus::Running
                                    })
                                })
                                .collect()
                        };
                        for app_name in running_apps {
                            tracing::info!(
                                "Dev mode: restarting app '{}' due to file changes",
                                app_name
                            );
                            if let Err(e) = manager.restart(&app_name).await {
                                tracing::error!("Failed to restart app '{}': {}", app_name, e);
                            }
                        }
                    }
                }

                tokio::time::sleep(MIN_INTERVAL).await;
            }
        });

        Ok(())
    }

    /// Paths of the site directories under `sites_dir`, as discovery sees
    /// them (a symlinked site keeps its `sites/<name>` path).
    fn site_directory_paths(&self) -> Vec<PathBuf> {
        let Ok(entries) = std::fs::read_dir(&self.sites_dir) else {
            return Vec::new();
        };
        entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.is_dir()
                    && !path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with('.'))
            })
            .collect()
    }

    pub async fn list_apps(&self) -> Vec<AppInfo> {
        let quarantined = self.quarantined.lock().clone();
        self.apps
            .lock()
            .await
            .values()
            .filter(|&a| a.config.name != "_admin")
            .cloned()
            .map(|mut a| {
                a.quarantined = quarantined.contains(&a.config.name);
                a
            })
            .collect()
    }

    /// Synchronous version for use from non-async contexts (e.g. TUI).
    pub fn list_apps_sync(&self) -> Vec<AppInfo> {
        self.apps
            .blocking_lock()
            .values()
            .filter(|a| a.config.name != "_admin")
            .cloned()
            .collect()
    }

    /// Probe ports to detect which apps are actually running.
    /// Call after `discover_apps` in non-server contexts (e.g. TUI).
    pub fn probe_running_apps(&self) {
        let mut apps = self.apps.blocking_lock();
        for app in apps.values_mut() {
            for (inst, _slot) in [(&mut app.blue, "blue"), (&mut app.green, "green")] {
                if inst.port > 0 {
                    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], inst.port));
                    let is_up = std::net::TcpStream::connect_timeout(
                        &addr,
                        std::time::Duration::from_millis(200),
                    )
                    .is_ok();
                    if is_up {
                        inst.status = InstanceStatus::Running;
                        inst.pid = find_pid_by_port(inst.port);
                    } else {
                        inst.status = InstanceStatus::Stopped;
                        inst.pid = None;
                    }
                }
            }
        }
        self.publish_routes(&apps);
    }

    /// Lightweight refresh: validate existing PIDs, re-detect missing ones.
    /// Called on each TUI tick — avoids full probe overhead.
    pub fn refresh_pids(&self) {
        let mut apps = self.apps.blocking_lock();
        for app in apps.values_mut() {
            for (inst, _slot) in [(&mut app.blue, "blue"), (&mut app.green, "green")] {
                if inst.port == 0 {
                    continue;
                }

                // Check if existing PID is still alive
                if let Some(pid) = inst.pid {
                    let proc_path = format!("/proc/{}", pid);
                    if !std::path::Path::new(&proc_path).exists() {
                        inst.pid = None;
                    }
                }

                // Re-detect PID if missing
                if inst.pid.is_none() {
                    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], inst.port));
                    let is_up = std::net::TcpStream::connect_timeout(
                        &addr,
                        std::time::Duration::from_millis(100),
                    )
                    .is_ok();
                    if is_up {
                        inst.status = InstanceStatus::Running;
                        inst.pid = find_pid_by_port(inst.port);
                    } else if matches!(inst.status, InstanceStatus::Running) {
                        inst.status = InstanceStatus::Stopped;
                    }
                }
            }
        }
        self.publish_routes(&apps);
    }

    /// Load app state (current_slot) from disk so TUI can see deploys that happened
    /// while TUI was not running.
    pub fn load_app_state(&self) {
        if let Some(state) = read_app_state_file() {
            let mut apps = self.apps.blocking_lock();
            apply_app_state(&mut apps, &state);
            self.publish_routes(&apps);
        }
    }

    /// Async variant of [`Self::load_app_state`] for callers already inside a
    /// runtime, where `blocking_lock()` would panic.
    pub async fn load_app_state_async(&self) {
        if let Some(state) = read_app_state_file() {
            let mut apps = self.apps.lock().await;
            apply_app_state(&mut apps, &state);
            self.publish_routes(&apps);
        }
    }

    /// Save app state (current_slot) to disk so other processes (e.g. TUI) can see it.
    pub async fn save_app_state(&self) {
        write_app_state_file(&*self.apps.lock().await);
    }

    pub async fn get_app(&self, name: &str) -> Option<AppInfo> {
        self.apps.lock().await.get(name).cloned().map(|mut a| {
            a.quarantined = self.is_quarantined(name);
            a
        })
    }

    pub async fn get_app_name(&self, port: u16) -> Option<String> {
        self.port_allocator.get_app_name(port).await
    }

    /// The OS processes behind each app, by app name.
    ///
    /// Both slots when both are up: a blue/green deploy runs two, and an app's
    /// memory during that window is the pair. Slots with no pid are omitted
    /// rather than reported as absent processes.
    ///
    /// A Soli app's workers are **threads, not child processes** — measured on
    /// this host, `--workers 2` gives one pid with ten threads and no children
    /// — so a slot's pid accounts for the whole app and there is no tree to
    /// walk. That would stop being true for a container-backed app, where the
    /// real process is a child of the container daemon; none exist here today,
    /// and this comment is the marker for when one does.
    pub async fn running_pids(&self) -> HashMap<String, Vec<u32>> {
        let apps = self.apps.lock().await;
        apps.iter()
            .map(|(name, app)| {
                let pids = [&app.blue, &app.green]
                    .iter()
                    .filter_map(|instance| instance.pid)
                    .collect();
                (name.clone(), pids)
            })
            .collect()
    }

    pub async fn get_system_metrics(&self, metrics: &AppMetrics) -> serde_json::Value {
        let apps = self.apps.lock().await;
        let mut result = serde_json::Map::new();

        for (name, app) in apps.iter() {
            let mut app_metrics = serde_json::Map::new();

            if let Some(pid) = app.blue.pid {
                if let Some(stats) = metrics.get_process_stats(pid) {
                    app_metrics.insert(
                        "blue".to_string(),
                        serde_json::to_value(stats).unwrap_or_default(),
                    );
                }
            }

            if let Some(pid) = app.green.pid {
                if let Some(stats) = metrics.get_process_stats(pid) {
                    app_metrics.insert(
                        "green".to_string(),
                        serde_json::to_value(stats).unwrap_or_default(),
                    );
                }
            }

            result.insert(name.clone(), serde_json::Value::Object(app_metrics));
        }

        serde_json::Value::Object(result)
    }

    pub async fn allocate_ports(&self, app_name: &str) -> Result<(u16, u16), anyhow::Error> {
        let (start, end) = self.port_range;
        let blue_port = self
            .port_allocator
            .allocate_with_range(app_name, "blue", start, end)
            .await?;
        let green_port = self
            .port_allocator
            .allocate_with_range(app_name, "green", start, end)
            .await?;
        Ok((blue_port, green_port))
    }

    pub async fn deploy(&self, app_name: &str, slot: &str) -> Result<(), anyhow::Error> {
        if self
            .apps
            .lock()
            .await
            .get(app_name)
            .is_some_and(AppInfo::is_static)
        {
            return Err(StaticSiteError(format!(
                "{} is a static site served directly by the proxy (no process to deploy)",
                app_name
            ))
            .into());
        }
        tracing::info!("Starting deploy for {} to slot {}", app_name, slot);

        if !self.deployment_manager.mark_deploying(app_name) {
            anyhow::bail!("Deployment already in progress for {}", app_name);
        }
        let dm = self.deployment_manager.clone();
        let deploy_name = app_name.to_string();
        let _guard = scopeguard::guard((), move |_| {
            dm.unmark_deploying(&deploy_name);
        });
        self.deploy_marked(app_name, slot).await
    }

    /// [`Self::deploy`], for a caller already holding the app's deploy mark
    /// (`DeploymentManager::mark_deploying`), which it releases afterwards.
    async fn deploy_marked(&self, app_name: &str, slot: &str) -> Result<(), anyhow::Error> {
        // Every explicit deploy path (CLI, admin API, trigger file, auto-start,
        // restart, rollback) funnels through here, so this is the single place
        // that lifts a quarantine. `failover` is gated before it reaches this.
        self.clear_quarantine(app_name);
        // Likewise the single place an app stops being asleep: whoever starts
        // it — a held request or an operator — it is awake from here on, and
        // its idle clock restarts so the reaper does not stop it again at once.
        // Only the deploy holding the lock gets here, so it is said once.
        //
        // Until this deploy returns, the app is `waking`: it has no process,
        // or one that may not listen yet even though the route already
        // points at its port, and a request arriving now must be held until
        // the switch, not answered 421 or sent to a closed port.
        let was_asleep = {
            let mut asleep = self.asleep.lock();
            let was = asleep.remove(app_name);
            if was {
                // Under the same lock: never seen as neither asleep nor waking.
                self.waking.lock().insert(app_name.to_string());
            }
            was
        };
        let waking = self.waking.clone();
        let waking_name = app_name.to_string();
        let _waking_guard = scopeguard::guard((), move |_| {
            if was_asleep {
                waking.lock().remove(&waking_name);
            }
        });
        if was_asleep {
            self.emit_event(AppEvent::Waking {
                app_name: app_name.to_string(),
            });
        }
        self.touch(app_name);

        let app = self
            .apps
            .lock()
            .await
            .get(app_name)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("App not found: {}", app_name))?;
        if app.is_static() {
            return Err(StaticSiteError(format!(
                "{} is a static site served directly by the proxy (no process to deploy)",
                app_name
            ))
            .into());
        }

        let old_slot = app.current_slot.clone();

        // Stop existing process on target slot
        let target_pid = {
            let apps = self.apps.lock().await;
            let a = apps.get(app_name).unwrap();
            if slot == "blue" {
                a.blue.pid
            } else {
                a.green.pid
            }
        };
        if let Some(pid) = target_pid {
            self.deployment_manager.terminate(&app, slot, pid).await;
        }

        // Start new instance
        tracing::info!("Starting {} slot {}", app.config.name, slot);
        self.emit_stage(app_name, slot, &old_slot, "start", None);
        let pid = match self.deployment_manager.start_instance(&app, slot).await {
            Ok(pid) => pid,
            Err(e) => {
                // Spawn itself failed (bad start_script, port conflict, missing
                // binary...). Quarantine so the health loop does not retry it
                // every 30s; the previous slot, if any, keeps serving.
                {
                    let mut apps = self.apps.lock().await;
                    if let Some(app_entry) = apps.get_mut(app_name) {
                        let instance = if slot == "blue" {
                            &mut app_entry.blue
                        } else {
                            &mut app_entry.green
                        };
                        instance.pid = None;
                        instance.status = InstanceStatus::Failed;
                    }
                    self.publish_routes(&apps);
                }
                self.emit_event(AppEvent::StatusChanged {
                    app_name: app_name.to_string(),
                    slot: slot.to_string(),
                    status: "failed".to_string(),
                });
                self.emit_stage(
                    app_name,
                    slot,
                    &old_slot,
                    "failed",
                    Some(format!("could not be spawned: {e:#}")),
                );
                self.quarantine(
                    app_name,
                    &format!("slot {} could not be spawned: {:#}", slot, e),
                );
                return Err(e);
            }
        };
        tracing::info!("Started {} slot {} with PID {}", app.config.name, slot, pid);

        // Update state with new PID
        {
            let mut apps = self.apps.lock().await;
            let app_entry = match apps.get_mut(app_name) {
                Some(a) => a,
                None => {
                    tracing::error!("App {} removed during deploy, aborting", app_name);
                    return Err(anyhow::anyhow!("App {} no longer exists", app_name));
                }
            };
            let instance = if slot == "blue" {
                &mut app_entry.blue
            } else {
                &mut app_entry.green
            };
            instance.pid = Some(pid);
            instance.status = InstanceStatus::Running;
            instance.last_started = Some(jiff::Timestamp::now().to_string());
            self.publish_routes(&apps);
        }

        // Wait for health check. wait_for_health returns a descriptive error
        // (with the app's last health-response error and a pointer to the log
        // file) so we just propagate it.
        self.emit_stage(app_name, slot, &old_slot, "health", None);
        if let Err(e) = self
            .deployment_manager
            .wait_for_health(&app, slot, pid)
            .await
        {
            tracing::error!("{}", e);
            self.deployment_manager.terminate(&app, slot, pid).await;
            {
                let mut apps = self.apps.lock().await;
                if let Some(app_entry) = apps.get_mut(app_name) {
                    let instance = if slot == "blue" {
                        &mut app_entry.blue
                    } else {
                        &mut app_entry.green
                    };
                    instance.pid = None;
                    instance.status = InstanceStatus::Failed;
                }
                self.publish_routes(&apps);
            }
            self.emit_event(AppEvent::StatusChanged {
                app_name: app_name.to_string(),
                slot: slot.to_string(),
                status: "failed".to_string(),
            });
            self.emit_stage(
                app_name,
                slot,
                &old_slot,
                "failed",
                Some("health check never passed".to_string()),
            );
            // The app failed to start: stop here instead of letting the health
            // loop retry forever. The previous slot, if any, keeps serving.
            self.quarantine(
                app_name,
                &format!(
                    "slot {} failed to start (see run/logs/{}/{}.log)",
                    slot, app_name, slot
                ),
            );
            return Err(e);
        }
        tracing::info!("Health check passed for {} slot {}", app.config.name, slot);
        self.emit_stage(app_name, slot, &old_slot, "switch", None);

        // Switch traffic AND persist atomically
        {
            let mut apps = self.apps.lock().await;
            if let Some(app_entry) = apps.get_mut(app_name) {
                app_entry.current_slot = slot.to_string();
            }

            // Persist while still holding the lock to prevent load_app_state()
            // from reverting the switch with stale disk data
            write_app_state_file(&apps);
            self.publish_routes(&apps);
        }
        // Verify the routing state after switch
        {
            let apps = self.apps.lock().await;
            if let Some(a) = apps.get(app_name) {
                tracing::info!(
                    "Traffic switched {} → {}: domain={} current_slot={} blue(port={}, pid={:?}) green(port={}, pid={:?})",
                    old_slot, slot, a.config.domain, a.current_slot,
                    a.blue.port, a.blue.pid, a.green.port, a.green.pid
                );
            }
        }

        self.sync_routes().await;
        let _ = self.config_manager.reload().await;

        // Reset circuit breaker
        if let Some(ref cb) = self.circuit_breaker {
            let port = if slot == "blue" {
                app.blue.port
            } else {
                app.green.port
            };
            cb.reset_target(&format!("http://127.0.0.1:{}/", port));
        }

        // Stop old slot (skip if same slot)
        if old_slot != slot && old_slot != "unknown" {
            let old_pid = {
                let apps = self.apps.lock().await;
                match apps.get(app_name) {
                    Some(a) if old_slot == "blue" => a.blue.pid,
                    Some(a) => a.green.pid,
                    None => {
                        tracing::warn!("App {} removed during deploy drain phase", app_name);
                        None
                    }
                }
            };
            if let Some(pid) = old_pid {
                let drain = app.config.drain_delay as u64;
                self.emit_stage(app_name, slot, &old_slot, "drain", Some(drain.to_string()));
                if drain > 0 {
                    tracing::info!("Draining old slot {} for {}s", old_slot, drain);
                    tokio::time::sleep(std::time::Duration::from_secs(drain)).await;
                }
                self.deployment_manager
                    .terminate(&app, &old_slot, pid)
                    .await;
                {
                    let mut apps = self.apps.lock().await;
                    if let Some(app_entry) = apps.get_mut(app_name) {
                        let instance = if old_slot == "blue" {
                            &mut app_entry.blue
                        } else {
                            &mut app_entry.green
                        };
                        instance.pid = None;
                        instance.status = InstanceStatus::Stopped;
                    }
                    self.publish_routes(&apps);
                }
                tracing::info!("Stopped old slot {}", old_slot);
            }
        }

        tracing::info!("Deploy completed for {} to slot {}", app_name, slot);

        // Reset failure counts on successful deploy
        {
            let mut failure_count = self.failure_count.lock();
            failure_count.insert(app_name.to_string(), 0);
        }
        self.health_failures.lock().remove(app_name);

        self.emit_stage(app_name, slot, &old_slot, "done", None);
        self.emit_event(AppEvent::Deployed {
            app_name: app_name.to_string(),
            slot: slot.to_string(),
        });
        self.emit_event(AppEvent::StatusChanged {
            app_name: app_name.to_string(),
            slot: slot.to_string(),
            status: "running".to_string(),
        });
        Ok(())
    }

    pub async fn restart(&self, app_name: &str) -> Result<(), anyhow::Error> {
        let target_slot = {
            let apps = self.apps.lock().await;
            let app = apps
                .get(app_name)
                .ok_or_else(|| anyhow::anyhow!("App not found: {}", app_name))?;
            if app.is_static() {
                return Err(StaticSiteError(format!(
                    "{} is a static site served directly by the proxy (no process to restart)",
                    app_name
                ))
                .into());
            }
            // Deploy to the OTHER slot for zero-downtime restart:
            // new slot starts → health check → traffic switch → old slot stops
            if app.current_slot == "blue" {
                "green".to_string()
            } else {
                "blue".to_string()
            }
        };

        self.deploy(app_name, &target_slot).await
    }

    pub async fn failover(&self, app_name: &str) -> Result<(), anyhow::Error> {
        // A sleeping app is stopped on purpose. Failover is the proxy's
        // self-healing primitive — the health check and the process-exit
        // monitor both reach it — so gating it here is what stops scale-to-zero
        // from fighting them: without this the reaper stops the app, the
        // monitor sees the exit and redeploys it to the other slot, and the
        // next tick stops it again, forever. Only a request (through `wake`,
        // which clears `asleep`) or an explicit deploy brings it back.
        if self.is_asleep(app_name) {
            tracing::debug!(
                "Skipping failover for {} — asleep (scale to zero)",
                app_name
            );
            return Ok(());
        }
        // Quarantined apps are left alone: a failed start must not turn into an
        // endless restart loop. Only an explicit deploy clears this.
        if self.is_quarantined(app_name) {
            tracing::warn!(
                "Skipping failover for {} — app is quarantined after a failed start",
                app_name
            );
            return Ok(());
        }

        let target_slot = {
            let apps = self.apps.lock().await;
            let app = apps
                .get(app_name)
                .ok_or_else(|| anyhow::anyhow!("App not found: {}", app_name))?;
            if app.is_static() {
                tracing::debug!("Skipping failover for {} — static site", app_name);
                return Ok(());
            }
            if app.current_slot == "blue" {
                "green".to_string()
            } else {
                "blue".to_string()
            }
        };
        tracing::warn!(
            "Health check failed on current slot, failing over {} to slot {}",
            app_name,
            target_slot
        );
        self.deploy(app_name, &target_slot).await
    }

    pub async fn rollback(&self, app_name: &str) -> Result<(), anyhow::Error> {
        // Rollback = deploy to the opposite slot (same as restart)
        self.restart(app_name).await
    }

    pub async fn stop(&self, app_name: &str) -> Result<(), anyhow::Error> {
        let (app, slot) = {
            let apps = self.apps.lock().await;
            let app = apps
                .get(app_name)
                .ok_or_else(|| anyhow::anyhow!("App not found: {}", app_name))?
                .clone();
            if app.is_static() {
                return Err(StaticSiteError(format!(
                    "{} is a static site served directly by the proxy (no process to stop)",
                    app_name
                ))
                .into());
            }
            let slot = app.current_slot.clone();
            (app, slot)
        };
        let app = self.with_recorded_pids(app);

        self.stopping.lock().insert(app_name.to_string());
        let stopping = self.stopping.clone();
        let stopping_name = app_name.to_string();
        let _stopping = scopeguard::guard((), move |_| {
            stopping.lock().remove(&stopping_name);
        });

        self.deployment_manager.stop_instance(&app, &slot).await?;

        {
            let mut apps = self.apps.lock().await;
            if let Some(app_info) = apps.get_mut(app_name) {
                let instance = if slot == "blue" {
                    &mut app_info.blue
                } else {
                    &mut app_info.green
                };
                instance.status = InstanceStatus::Stopped;
                instance.pid = None;
            }
            self.publish_routes(&apps);
        }

        self.emit_event(AppEvent::Stopped {
            app_name: app_name.to_string(),
            slot: slot.clone(),
        });
        self.emit_event(AppEvent::StatusChanged {
            app_name: app_name.to_string(),
            slot,
            status: "stopped".to_string(),
        });

        Ok(())
    }

    /// Stop every app this proxy manages, both slots, and then every other
    /// process it recorded spawning.
    ///
    /// No longer what a proxy shutdown does by default (see `[apps]
    /// stop_on_shutdown`); it is what `soli-proxy stop --all` and `POST
    /// /api/v1/apps/stop-all` ask for. It works from a fresh process too:
    /// a slot's PID comes from the spawn registry when this proxy did not
    /// start it, and a container is stopped by its name. Apps stop in
    /// parallel, each within its own `graceful_timeout`.
    pub async fn stop_all(&self) {
        use futures::StreamExt;

        let apps: Vec<AppInfo> = {
            let apps_guard = self.apps.lock().await;
            apps_guard
                .values()
                .filter(|app| !app.is_static())
                .cloned()
                .collect()
        };
        let mut stops = futures::stream::iter(apps.into_iter().map(|app| {
            let manager = self.clone();
            async move {
                let app = manager.with_recorded_pids(app);
                for (slot, pid) in [("blue", app.blue.pid), ("green", app.green.pid)] {
                    if app.config.docker_image.is_none() && pid.is_none() {
                        continue;
                    }
                    // An intended stop, not a crash for the container
                    // monitor to report (a native stop marks itself).
                    if let (Some(pid), Some(_)) = (pid, &app.config.docker_image) {
                        manager.deployment_manager.mark_stopping(pid);
                    }
                    if let Err(e) = manager.deployment_manager.stop_instance(&app, slot).await {
                        tracing::error!(
                            "Failed to stop {} slot for {}: {}",
                            slot,
                            app.config.name,
                            e
                        );
                    }
                }
                let mut apps_guard = manager.apps.lock().await;
                if let Some(app_info) = apps_guard.get_mut(&app.config.name) {
                    app_info.blue.status = InstanceStatus::Stopped;
                    app_info.blue.pid = None;
                    app_info.green.status = InstanceStatus::Stopped;
                    app_info.green.pid = None;
                }
                manager.publish_routes(&apps_guard);
            }
        }))
        .buffer_unordered(16);
        while stops.next().await.is_some() {}
        drop(stops);

        // Whatever is left: processes of apps whose site directory is gone.
        self.deployment_manager
            .stop_all_recorded(std::time::Duration::from_secs(5))
            .await;
    }

    /// `app` with each slot's PID filled in from the spawn registry where the
    /// map has none — the case of a slot started by a proxy that has since
    /// exited, seen from a CLI that is not the daemon.
    fn with_recorded_pids(&self, mut app: AppInfo) -> AppInfo {
        if app.config.docker_image.is_none() {
            let name = app.config.name.clone();
            for instance in [&mut app.blue, &mut app.green] {
                if instance.pid.is_none() {
                    instance.pid = self.deployment_manager.recorded_pid(&name, &instance.slot);
                }
            }
        }
        app
    }

    /// Poll every running app's health check once; fail an app over after
    /// `[apps] health_failure_threshold` consecutive failures (default 3).
    ///
    /// A failure is what says the app cannot serve: no connection, a
    /// timeout, or a 5xx. A 4xx is not one — the app answered, so it is up;
    /// a 404 or 401 on a health path almost always means the path is wrong,
    /// and failing over would restart a working app every interval. It is
    /// logged as a warning instead. One failure on its own is not acted on
    /// either: a GC pause or a slow request during a deploy elsewhere used to
    /// cost a full blue/green restart.
    pub async fn check_health(&self) {
        let http_client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        let apps: Vec<(String, u16, String, Option<u32>)> = {
            let apps_guard = self.apps.lock().await;
            apps_guard
                .iter()
                .filter_map(|(name, app)| {
                    let (port, pid) = if app.current_slot == "blue" {
                        (app.blue.port, app.blue.pid)
                    } else {
                        (app.green.port, app.green.pid)
                    };
                    let health_path = app.config.health_check.as_deref().unwrap_or("/health");
                    if !app.is_static() && port > 0 && pid.is_some() {
                        Some((name.clone(), port, health_path.to_string(), pid))
                    } else {
                        None
                    }
                })
                .collect()
        };

        for (app_name, port, health_path, pid) in apps {
            if self.deployment_manager.is_deploying(&app_name) {
                continue;
            }
            if self.is_quarantined(&app_name) {
                continue;
            }
            if self.is_asleep(&app_name) {
                continue;
            }
            let url = format!("http://127.0.0.1:{}{}", port, health_path);
            let verdict = match http_client.get(&url).send().await {
                Ok(resp) => health_verdict(resp.status().as_u16()),
                // The whole chain: reqwest's own message is `error sending
                // request for url (…)` whether the app timed out, refused the
                // connection or reset it, and those point at different causes.
                Err(e) => HealthVerdict::Failed(crate::upstream::retry::error_chain(&e)),
            };
            match verdict {
                HealthVerdict::Healthy => {
                    tracing::debug!("Health check OK for {} on port {}", app_name, port);
                    self.health_failures.lock().remove(&app_name);
                }
                HealthVerdict::Misconfigured(status) => {
                    tracing::warn!(
                        "Health check {} for {} answered HTTP {}: the app is up, but its \
                         health_check path looks wrong. Not counted as a failure.",
                        url,
                        app_name,
                        status
                    );
                    self.health_failures.lock().remove(&app_name);
                }
                HealthVerdict::Failed(reason) => {
                    if self.stopped_since(&app_name, pid).await {
                        tracing::debug!(
                            "Health check for {} on port {} raced an intentional stop: ignored",
                            app_name,
                            port
                        );
                        continue;
                    }
                    let failures = {
                        let mut counts = self.health_failures.lock();
                        let count = counts.entry(app_name.clone()).or_insert(0);
                        *count += 1;
                        *count
                    };
                    if failures < self.health_failure_threshold {
                        tracing::warn!(
                            "Health check failed for {} on port {}: {} ({}/{} before failover)",
                            app_name,
                            port,
                            reason,
                            failures,
                            self.health_failure_threshold
                        );
                        continue;
                    }
                    tracing::warn!(
                        "Health check failed for {} on port {}: {} — {} consecutive failures, \
                         failing over",
                        app_name,
                        port,
                        reason,
                        failures
                    );
                    self.health_failures.lock().remove(&app_name);
                    if let Err(e) = self.failover(&app_name).await {
                        tracing::error!("Failed to failover {}: {}", app_name, e);
                    }
                }
            }
        }
    }

    /// Whether `app_name` was stopped on purpose after the health check took
    /// its snapshot (`pid`): a stop is under way, the reaper put it to sleep,
    /// or its live slot now runs another process or none. The probe then
    /// tested a process that was meant to go, and its failure means nothing.
    async fn stopped_since(&self, app_name: &str, pid: Option<u32>) -> bool {
        if self.stopping.lock().contains(app_name) || self.is_asleep(app_name) {
            return true;
        }
        let apps = self.apps.lock().await;
        apps.get(app_name).is_none_or(|app| {
            let current = if app.current_slot == "blue" {
                app.blue.pid
            } else {
                app.green.pid
            };
            current != pid
        })
    }

    /// True when automatic remediation is suspended for this app after a failed
    /// start. Cleared by any explicit deploy.
    pub fn is_quarantined(&self, app_name: &str) -> bool {
        self.quarantined.lock().contains(app_name)
    }

    fn quarantine(&self, app_name: &str, reason: &str) {
        let newly = self.quarantined.lock().insert(app_name.to_string());
        if newly {
            tracing::error!(
                "App '{}' quarantined: {}. Automatic restarts are suspended — \
                 fix the app and `touch {}/{}`, or run `soli-proxy restart {}`",
                app_name,
                reason,
                app_name,
                self.restart_trigger_file,
                app_name
            );
        }
        self.emit_event(AppEvent::StatusChanged {
            app_name: app_name.to_string(),
            slot: "-".to_string(),
            status: "quarantined".to_string(),
        });
    }

    fn clear_quarantine(&self, app_name: &str) {
        if self.quarantined.lock().remove(app_name) {
            tracing::info!(
                "App '{}' released from quarantine by an explicit deploy",
                app_name
            );
        }
    }

    /// Poll each site's trigger file and restart the apps whose file was touched
    /// since the last tick.
    ///
    /// This is a polling loop rather than an extension of the `notify` watcher
    /// on purpose: inotify does not traverse symlinks, and sites are typically
    /// symlinks into out-of-tree repositories, so no event is ever produced for
    /// a file inside them. `AppInfo.path` keeps the un-canonicalized
    /// `sites/<domain>` path and `fs::metadata` follows symlinks, so a single
    /// stat per site per tick is enough.
    pub async fn check_restart_triggers(&self) {
        let candidates: Vec<(String, PathBuf)> = {
            let apps = self.apps.lock().await;
            apps.iter()
                .filter(|(_, app)| app.config.start_script.is_some())
                .map(|(name, app)| (name.clone(), app.path.clone()))
                .collect()
        };

        let mut to_restart: Vec<String> = Vec::new();
        {
            let mut triggers = self.restart_triggers.lock();
            let live: HashSet<&String> = candidates.iter().map(|(name, _)| name).collect();
            triggers.retain(|name, _| live.contains(name));

            for (name, path) in &candidates {
                let current = std::fs::metadata(path.join(&self.restart_trigger_file))
                    .and_then(|m| m.modified())
                    .ok();
                let (fire, remember) = trigger_decision(triggers.get(name), current);
                // Record before restarting so a deploy that outlives several
                // ticks cannot re-trigger itself.
                triggers.insert(name.clone(), remember);
                if fire {
                    to_restart.push(name.clone());
                }
            }
        }

        for app_name in to_restart {
            if self.deployment_manager.is_deploying(&app_name) {
                tracing::info!(
                    "Restart trigger detected for {} — deploy already in progress, skipping",
                    app_name
                );
                continue;
            }
            tracing::info!(
                "Restart trigger detected for {} ({} touched), deploying",
                app_name,
                self.restart_trigger_file
            );
            // Detached: a deploy waits on the health check for up to 30s and
            // must not delay trigger detection for the other sites.
            let manager = self.clone();
            tokio::spawn(async move {
                if let Err(e) = manager.restart(&app_name).await {
                    tracing::error!("Triggered restart failed for {}: {:#}", app_name, e);
                }
            });
        }
    }

    // ---------------------------------------------------------------------
    // Scale to zero
    // ---------------------------------------------------------------------

    /// The domains a request for `config` may arrive on: the declared one, its
    /// `www.`-stripped twin, and the `.test` twin in dev — the same set
    /// `build_routes` claims for it (aliases aside).
    fn domains_of(&self, config: &AppConfig) -> Vec<String> {
        let mut out = Vec::with_capacity(3);
        if config.domain.is_empty() {
            return out;
        }
        for served in std::iter::once(&config.domain).chain(&config.domains) {
            out.push(served.clone());
            if let Some(non_www) = strip_www(served) {
                out.push(non_www);
            }
            if self.dev_mode {
                if let Some(dev) = dev_domain(served) {
                    out.push(dev);
                }
            }
        }
        out.extend(config.redirect_from.iter().cloned());
        out
    }

    /// Seconds of inactivity after which `app` is put to sleep; `0` never.
    ///
    /// `_admin` never sleeps whatever its manifest says: the admin listener
    /// reaches it directly, not through `resolve_app_target`, so nothing
    /// would ever wake it.
    fn idle_timeout_for(&self, app: &AppInfo) -> u64 {
        if app.config.name == "_admin" {
            return 0;
        }
        app.config.idle_timeout.unwrap_or(self.default_idle_timeout)
    }

    /// Record that a request just arrived for `host`.
    pub async fn note_activity(&self, host: &str) {
        if let Some(route) = self.routes().get(host) {
            route.activity.store(self.now_ms(), Ordering::Relaxed);
        }
    }

    /// Who is on each app right now: visitors in the last five minutes,
    /// WebSockets open and from how many clients, requests in flight.
    pub fn presence(&self) -> HashMap<String, PresenceCount> {
        let now = self.now_ms();
        self.activity
            .lock()
            .iter()
            .map(|(name, cell)| (name.clone(), cell.presence(now)))
            .collect()
    }

    /// Restart `app_name`'s idle clock.
    fn touch(&self, app_name: &str) {
        self.adopted_since.lock().remove(app_name);
        self.activity_cell(app_name)
            .store(self.now_ms(), Ordering::Relaxed);
    }

    /// Whether the reaper has stopped `app_name` for inactivity.
    /// Free the ports of apps left asleep at boot. A sleeping app's slots may
    /// still be held by a process a previous proxy spawned and could not
    /// adopt: freeing them now spares the first request the wait.
    ///
    /// A request may have woken the app since: the process on its port is
    /// then the wake's own, and reclaiming would kill it under the request.
    /// So each app's deploy mark is held while it is reclaimed — a wake takes
    /// it before leaving the asleep set, so with the mark held and the app
    /// still asleep no wake is running, and none can start (it waits for the
    /// mark). An app whose mark is taken, or that is awake, is skipped.
    pub async fn reclaim_sleeping_slots(&self, app_names: &[String]) {
        for app_name in app_names {
            if !self.deployment_manager.mark_deploying(app_name) {
                continue;
            }
            let dm = self.deployment_manager.clone();
            let marked = app_name.clone();
            let _unmark = scopeguard::guard((), move |_| dm.unmark_deploying(&marked));
            if !self.is_asleep(app_name) {
                continue;
            }
            let Some(app) = self.get_app(app_name).await else {
                continue;
            };
            for (slot_name, port) in [("blue", app.blue.port), ("green", app.green.port)] {
                if is_port_in_use(port).await {
                    self.deployment_manager
                        .reclaim_port(&app, slot_name, port)
                        .await;
                }
            }
        }
    }

    pub fn is_asleep(&self, app_name: &str) -> bool {
        self.asleep.lock().contains(app_name)
    }

    /// Whether `app_name` is being started out of sleep right now: its
    /// deploy has begun but has not switched traffic (or failed) yet.
    pub fn is_waking(&self, app_name: &str) -> bool {
        self.waking.lock().contains(app_name)
    }

    /// Every app the reaper has stopped for inactivity.
    pub fn asleep_apps(&self) -> Vec<String> {
        self.asleep.lock().iter().cloned().collect()
    }

    /// If `host` belongs to a sleeping app, start it and wait until it is
    /// healthy. `true` means the caller should resolve the target again.
    pub async fn wake_if_asleep(&self, host: &str) -> bool {
        let Some(name) = self.app_name_for_host(host).await else {
            return false;
        };
        if !self.is_asleep(&name) {
            return false;
        }
        match self.wake(&name).await {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!("Could not wake {} for {}: {}", name, host, e);
                false
            }
        }
    }

    /// Resolved managed app target for a static `proxy.conf` rule: the URL
    /// rewritten to the app's currently active slot port, plus an idle-tracking
    /// guard held for the lifetime of the request or WebSocket tunnel.
    pub async fn wake_and_resolve_target_url(&self, target_url: &str) -> Option<ManagedTarget> {
        let old_port = loopback_port(target_url)?;
        let name = self.routes().ports.get(&old_port).cloned()?;
        let activity = self.activity_cell(&name);
        activity.store(self.now_ms(), Ordering::Relaxed);
        let open = OpenRequest::new(activity, self.epoch);
        // Check both `is_waking` and `is_asleep`: `deploy()` moves the app
        // from `asleep` to `waking` before the socket listens, so concurrent
        // requests arriving during startup must also wait for `wake()`.
        if self.is_waking(&name) || self.is_asleep(&name) {
            if let Err(e) = self.wake(&name).await {
                tracing::warn!(
                    "Could not wake {} for route target {}: {}",
                    name,
                    target_url,
                    e
                );
                return Some(ManagedTarget {
                    url: target_url.to_owned(),
                    open,
                });
            }
        }
        let new_port = self.routes().active_ports.get(&name).copied()?;
        let url = if new_port == old_port {
            target_url.to_owned()
        } else {
            replace_loopback_port(target_url, new_port).unwrap_or_else(|| target_url.to_owned())
        };
        Some(ManagedTarget { url, open })
    }

    /// Start a sleeping app on its current slot and return once it answers its
    /// health check and traffic has switched to it.
    ///
    /// Concurrent wakes serialise on the deploy lock: the first caller runs
    /// the deploy, the others wait for that deploy to *finish* — not merely
    /// for a PID to appear, which happens before the health check passes and
    /// the route gets its target. Bounded, because a wake that cannot finish
    /// must fail the held requests rather than park them forever.
    pub async fn wake(&self, app_name: &str) -> Result<(), anyhow::Error> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(45);
        loop {
            // Someone else's deploy is in flight: wait for it to end, then
            // look at what it left.
            if self.is_waking(app_name) || self.deployment_manager.is_deploying(app_name) {
                if std::time::Instant::now() >= deadline {
                    anyhow::bail!("timed out waiting for {} to wake", app_name);
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                continue;
            }
            let (running, slot) = {
                let apps = self.apps.lock().await;
                let app = apps
                    .get(app_name)
                    .ok_or_else(|| anyhow::anyhow!("App not found: {}", app_name))?;
                if app.is_static() {
                    return Err(StaticSiteError(format!(
                        "{} is a static site (always served, never sleeps)",
                        app_name
                    ))
                    .into());
                }
                let pid = if app.current_slot == "blue" {
                    app.blue.pid
                } else {
                    app.green.pid
                };
                (pid.is_some(), app.current_slot.clone())
            };
            if running {
                self.asleep.lock().remove(app_name);
                self.touch(app_name);
                return Ok(());
            }
            // Not running and not asleep: a wake that already ran and failed.
            // Report it rather than start another deploy per held request.
            if !self.is_asleep(app_name) {
                anyhow::bail!("{} did not come up", app_name);
            }
            match self.deploy(app_name, &slot).await {
                Ok(()) => {
                    tracing::info!("{} woke up on slot {}", app_name, slot);
                    return Ok(());
                }
                // Lost the race for the deploy lock: wait for the winner.
                Err(e) if e.to_string().contains("already in progress") => {}
                Err(e) => return Err(e),
            }
        }
    }

    /// Stop every app that has been idle past its threshold. Run by
    /// [`spawn_idle_reaper`](Self::spawn_idle_reaper).
    pub async fn reap_idle(&self) {
        let now = self.now_ms();
        let candidates: Vec<(String, u64)> = {
            let apps = self.apps.lock().await;
            apps.values()
                .filter_map(|app| {
                    let timeout = self.idle_timeout_for(app);
                    let pid = if app.current_slot == "blue" {
                        app.blue.pid
                    } else {
                        app.green.pid
                    };
                    (!app.is_static() && timeout > 0 && pid.is_some())
                        .then(|| (app.config.name.clone(), timeout))
                })
                .collect()
        };
        for (name, timeout) in candidates {
            let cell = self.activity_cell(&name);
            let last = cell.load(Ordering::Relaxed);
            // A request still streaming, or a WebSocket still up: busy,
            // however long ago it began.
            if cell.open() > 0 {
                continue;
            }
            let idle_for = if last == 0 {
                // No request since this proxy started. An adopted app has
                // been idle since it came up (its uptime); anything else is
                // seen for the first time, and its clock starts now.
                let up =
                    self.adopted_since.lock().get(&name).and_then(|started| {
                        std::time::SystemTime::now().duration_since(*started).ok()
                    });
                match up {
                    Some(up) => up,
                    None => {
                        cell.store(now, Ordering::Relaxed);
                        continue;
                    }
                }
            } else {
                std::time::Duration::from_millis(now.saturating_sub(last))
            };
            if idle_for.as_secs() < timeout {
                continue;
            }
            if self.deployment_manager.is_deploying(&name) || self.is_quarantined(&name) {
                continue;
            }
            match self.stop(&name).await {
                Ok(()) => {
                    self.mark_asleep(&name, idle_for.as_secs());
                    tracing::info!(
                        "{} put to sleep after {}s without a request (idle_timeout = {}s)",
                        name,
                        idle_for.as_secs(),
                        timeout
                    );
                }
                Err(e) => tracing::warn!("Could not put {} to sleep: {}", name, e),
            }
        }
    }

    fn mark_asleep(&self, name: &str, idle_secs: u64) {
        self.asleep.lock().insert(name.to_string());
        self.emit_event(AppEvent::Asleep {
            app_name: name.to_string(),
            idle_secs,
        });
    }

    /// Put `app_name` to sleep now, whatever its idle clock says (`soli-proxy
    /// sleep`, `POST /api/v1/apps/{name}/sleep`, `Z` in the TUI): stopped as
    /// the reaper stops it, and started again by its next request. An app
    /// already stopped is only marked asleep, so its next request starts it.
    /// Works on an app that never sleeps by itself (`idle_timeout = 0`) too:
    /// asked for, it sleeps until its next request.
    pub async fn put_to_sleep(&self, app_name: &str) -> Result<(), anyhow::Error> {
        let running = {
            let apps = self.apps.lock().await;
            let app = apps
                .get(app_name)
                .ok_or_else(|| anyhow::anyhow!("App not found: {}", app_name))?;
            if app.is_static() {
                return Err(StaticSiteError(format!(
                    "{} is a static site and does not sleep",
                    app_name
                ))
                .into());
            }
            app.blue.pid.is_some() || app.green.pid.is_some()
        };
        if app_name == "_admin" {
            anyhow::bail!("_admin does not sleep");
        }
        if self.deployment_manager.is_deploying(app_name) {
            anyhow::bail!("{} is being deployed; try again when it is done", app_name);
        }
        if self.is_asleep(app_name) {
            return Ok(());
        }
        if running {
            self.stop(app_name).await?;
        }
        self.mark_asleep(app_name, 0);
        tracing::info!("{} put to sleep on request", app_name);
        Ok(())
    }

    /// Remove from soli's interpreter cache every version no app needs: see
    /// [`soli_cache`]. Each native app's cache is pruned keeping the exact
    /// pins of the apps that share it, the versions running processes were
    /// started from, and the last week's downloads.
    pub async fn prune_soli_cache(&self) -> Vec<soli_cache::Removed> {
        let mut caches: HashMap<PathBuf, HashSet<String>> = HashMap::new();
        for app in self.list_apps().await {
            if app.is_static() {
                continue;
            }
            let Some(runtimes) = self.deployment_manager.soli_runtimes_dir(&app) else {
                continue;
            };
            let keep = caches.entry(runtimes).or_default();
            // Canonical, as soli sees it: a site is often a symlink to the
            // release it serves, whose own soli.toml decides.
            let dir = app.path.canonicalize().unwrap_or_else(|_| app.path.clone());
            if let Some(version) = soli_cache::pin_for(&dir) {
                keep.insert(version);
            }
        }
        tokio::task::spawn_blocking(move || {
            let keep_newer_than = SystemTime::now() - soli_cache::KEEP_DOWNLOADS_FOR;
            let mut removed = Vec::new();
            for (runtimes, mut keep) in caches {
                if !runtimes.is_dir() {
                    continue;
                }
                keep.extend(soli_cache::versions_in_use(&runtimes));
                removed.extend(soli_cache::prune_runtimes(
                    &runtimes,
                    &keep,
                    keep_newer_than,
                ));
            }
            removed
        })
        .await
        .unwrap_or_default()
    }

    /// Prune soli's interpreter cache once a week. The last prune is
    /// stamped in `run/`, so restarting the proxy keeps the pace instead of
    /// pruning at every start; the stamp is checked hourly.
    pub fn spawn_soli_cache_pruner(&self) {
        if !self.prune_soli_cache {
            tracing::info!("Soli cache pruning disabled ([apps] prune_soli_cache = false)");
            return;
        }
        let manager = self.clone();
        tokio::spawn(async move {
            // Out of the way of startup, which spawns every app.
            tokio::time::sleep(std::time::Duration::from_secs(600)).await;
            let stamp = Path::new(soli_cache::STAMP_FILE);
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(3600));
            loop {
                interval.tick().await;
                if !soli_cache::prune_due(stamp, SystemTime::now()) {
                    continue;
                }
                let removed = manager.prune_soli_cache().await;
                for r in &removed {
                    tracing::info!(
                        "Soli cache: removed {} from {} ({} MB), pinned by no app",
                        r.version,
                        r.dir.display(),
                        r.bytes / (1024 * 1024)
                    );
                }
                if !removed.is_empty() {
                    let total: u64 = removed.iter().map(|r| r.bytes).sum();
                    tracing::info!(
                        "Soli cache: {} version(s) removed, {} MB freed",
                        removed.len(),
                        total / (1024 * 1024)
                    );
                }
                if let Err(e) = soli_cache::mark_pruned(stamp) {
                    tracing::warn!("Could not record the soli cache prune: {}", e);
                }
            }
        });
    }

    /// Check for idle apps every 30 seconds. A no-op unless some app opted
    /// in, so a fleet with no `idle_timeout` anywhere pays only the scan.
    pub fn spawn_idle_reaper(&self) {
        let manager = self.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
            loop {
                interval.tick().await;
                manager.reap_idle().await;
            }
        });
    }

    /// Spawn the trigger-file poller. No-op when the poll interval is 0.
    pub fn spawn_restart_trigger_watcher(&self) {
        let interval_secs = self.restart_trigger_poll_secs;
        if interval_secs == 0 {
            tracing::info!("Restart trigger file polling disabled (poll interval is 0)");
            return;
        }
        tracing::info!(
            "Watching for '<site>/{}' every {}s to trigger deploys",
            self.restart_trigger_file,
            interval_secs
        );
        let manager = self.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(interval_secs));
            loop {
                interval.tick().await;
                manager.check_restart_triggers().await;
            }
        });
    }

    pub fn spawn_health_check(&self) {
        let manager = self.clone();
        let interval_secs = self.health_check_interval_secs;
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(interval_secs));
            loop {
                interval.tick().await;
                tracing::debug!("Running scheduled health check...");
                manager.check_health().await;
            }
        });
    }

    /// Listens for unexpected process exits and triggers immediate failover.
    /// This eliminates the delay between process death and the next scheduled
    /// health check, achieving near-zero downtime on unexpected crashes.
    pub fn spawn_process_exit_monitor(&self) {
        let mut rx = self
            .process_exit_rx
            .lock()
            .take()
            .expect("monitor already spawned");
        let manager = self.clone();
        tokio::spawn(async move {
            while let Some(exit) = rx.recv().await {
                // An app the reaper put to sleep exits on purpose; its stop is
                // not a crash to heal from.
                if manager.is_asleep(&exit.app_name) {
                    tracing::debug!(
                        "Ignoring exit of {} — asleep (scale to zero)",
                        exit.app_name
                    );
                    continue;
                }
                tracing::warn!(
                    "Detected unexpected exit of {} slot {} (PID {}), triggering immediate failover",
                    exit.app_name,
                    exit.slot,
                    exit.pid
                );

                // Check failure count - stop after 3 consecutive failures
                let exhausted = {
                    let mut failure_count = manager.failure_count.lock();
                    let count = failure_count.entry(exit.app_name.clone()).or_insert(0);
                    *count += 1;
                    if *count > 3 {
                        Some(*count)
                    } else {
                        None
                    }
                };
                if let Some(count) = exhausted {
                    manager.quarantine(
                        &exit.app_name,
                        &format!("{} consecutive unexpected exits, giving up", count),
                    );
                    continue;
                }

                // Verify the PID still matches the current slot — if it was
                // already replaced by a concurrent deploy, skip failover.
                let failover_app = {
                    let apps = manager.apps.lock().await;
                    apps.get(&exit.app_name)
                        .filter(|app| {
                            let current_pid = if app.current_slot == "blue" {
                                app.blue.pid
                            } else {
                                app.green.pid
                            };
                            // Only failover if the dead PID is still the active one
                            current_pid == Some(exit.pid) && app.current_slot == exit.slot
                        })
                        .cloned()
                };

                if let Some(app) = failover_app {
                    // Kill the dead process's entire group to clean up
                    // any surviving worker processes. The main process is
                    // dead but workers (started via --workers N) may still
                    // be running and could interfere with the replacement.
                    // (A container is stopped by name, which also removes
                    // it before docker's own restart policy can act.)
                    manager
                        .deployment_manager
                        .terminate(&app, &exit.slot, exit.pid)
                        .await;

                    // Clear the dead PID so health checks and routing
                    // know this slot is gone
                    {
                        let mut apps = manager.apps.lock().await;
                        if let Some(app) = apps.get_mut(&exit.app_name) {
                            let instance = if exit.slot == "blue" {
                                &mut app.blue
                            } else {
                                &mut app.green
                            };
                            instance.pid = None;
                            instance.status = InstanceStatus::Failed;
                        }
                        manager.publish_routes(&apps);
                    }

                    // Record failover time for cooldown
                    {
                        let mut last_failover = manager.last_failover.lock();
                        last_failover.insert(exit.app_name.clone(), std::time::Instant::now());
                    }

                    if let Err(e) = manager.failover(&exit.app_name).await {
                        tracing::error!("Immediate failover failed for {}: {}", exit.app_name, e);
                    }
                } else {
                    tracing::debug!(
                        "Skipping failover for {} — PID {} is no longer the active slot",
                        exit.app_name,
                        exit.pid
                    );
                }
            }
        });
    }
}

/// Read `run/aliases.json` (domain -> app name). A missing or malformed file
/// yields an empty table: aliases are additive routing, so losing them degrades
/// to site-domain-only routing rather than preventing startup.
fn read_aliases_file() -> HashMap<String, String> {
    read_aliases_from(std::path::Path::new(ALIASES_FILE))
}

/// The same read, against an explicit path.
///
/// Split out so a test can point at a temp file instead of moving the *process*
/// working directory to make a relative constant resolve. Two tests doing that in
/// parallel raced: one restored the previous directory while the other was still
/// writing, and the write landed somewhere that no longer existed. A test that has
/// to mutate global state to reach the code under test is telling you the code
/// wants a parameter.
fn read_aliases_from(path: &std::path::Path) -> HashMap<String, String> {
    let Ok(content) = std::fs::read_to_string(path) else {
        return HashMap::new();
    };
    match serde_json::from_str::<HashMap<String, String>>(&content) {
        Ok(aliases) => {
            tracing::info!("Loaded {} alias(es) from {}", aliases.len(), path.display());
            aliases
        }
        Err(e) => {
            tracing::error!("Ignoring malformed {}: {}", path.display(), e);
            HashMap::new()
        }
    }
}

/// Read `run/app_state.json` (app name -> current_slot), written on every
/// promotion so other processes can recover the live slot.
fn read_app_state_file() -> Option<serde_json::Map<String, serde_json::Value>> {
    let state_file = PathBuf::from("./run/app_state.json");
    let content = std::fs::read_to_string(&state_file).ok()?;
    let state = serde_json::from_str::<serde_json::Value>(&content).ok()?;
    let apps = state.as_object().cloned();
    if apps.is_some() {
        tracing::debug!("Loaded app state from {:?}", state_file);
    }
    apps
}

/// Write `run/app_state.json` (app name -> current_slot), atomically: the
/// TUI and the next start both read it, and a torn file reverts every app to
/// its default slot.
fn write_app_state_file(apps: &HashMap<String, AppInfo>) {
    let state_file = PathBuf::from("./run/app_state.json");
    if let Some(parent) = state_file.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let map: serde_json::Map<String, serde_json::Value> = apps
        .iter()
        .map(|(name, app)| {
            (
                name.clone(),
                serde_json::Value::String(app.current_slot.clone()),
            )
        })
        .collect();
    match serde_json::to_string_pretty(&serde_json::Value::Object(map)) {
        Ok(content) => {
            if let Err(e) = crate::config::write_atomic(&state_file, content.as_bytes()) {
                tracing::error!("Failed to write {}: {}", state_file.display(), e);
            } else {
                tracing::debug!("Saved app state to {:?}", state_file);
            }
        }
        Err(e) => tracing::error!("Failed to serialize app state: {}", e),
    }
}

fn apply_app_state(
    apps: &mut HashMap<String, AppInfo>,
    state: &serde_json::Map<String, serde_json::Value>,
) {
    for (name, slot) in state {
        if let Some(slot_str) = slot.as_str() {
            if let Some(app_info) = apps.get_mut(name) {
                app_info.current_slot = slot_str.to_string();
            }
        }
    }
}

/// Try to find the PID of a process listening on a given port.
/// Uses `ss` first, falls back to scanning /proc/net/tcp + /proc/*/fd.
pub(crate) fn find_pid_by_port(port: u16) -> Option<u32> {
    // Try ss first (fast, but may not show PIDs without root)
    if let Some(pid) = find_pid_by_ss(port) {
        return Some(pid);
    }
    // Fallback: /proc/net/tcp inode scan
    find_pid_by_proc_net(port)
}

fn find_pid_by_ss(port: u16) -> Option<u32> {
    let output = std::process::Command::new("ss")
        .args(["-tlnp", &format!("sport = :{}", port)])
        .output()
        .ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        if let Some(pid_start) = line.find("pid=") {
            let rest = &line[pid_start + 4..];
            let pid_str: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            let pid: u32 = pid_str.parse().ok()?;
            if pid < 2 {
                return None;
            }
            return Some(pid);
        }
    }
    None
}

fn find_pid_by_proc_net(port: u16) -> Option<u32> {
    // 1. Find the socket inode for the port in /proc/net/tcp
    let hex_port = format!("{:04X}", port);
    let tcp_content = std::fs::read_to_string("/proc/net/tcp").ok()?;
    let mut target_inode: Option<u64> = None;

    for line in tcp_content.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        // fields[1] = local_address (hex_ip:hex_port)
        // fields[3] = state (0A = LISTEN)
        // fields[9] = inode
        if fields[3] != "0A" {
            continue; // Not LISTEN
        }
        if let Some(colon) = fields[1].rfind(':') {
            if fields[1][colon + 1..] == hex_port {
                target_inode = fields[9].parse().ok();
                break;
            }
        }
    }

    let inode = target_inode?;

    // 2. Scan /proc/*/fd/ for a socket with that inode
    let expected = format!("socket:[{}]", inode);
    let proc_dir = std::fs::read_dir("/proc").ok()?;
    for entry in proc_dir.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if !name_str.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let fd_dir = entry.path().join("fd");
        if let Ok(fds) = std::fs::read_dir(&fd_dir) {
            for fd in fds.flatten() {
                if let Ok(link) = std::fs::read_link(fd.path()) {
                    if link.to_string_lossy() == expected {
                        let pid: u32 = name_str.parse().ok()?;
                        if pid < 2 {
                            return None;
                        }
                        return Some(pid);
                    }
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    /// The alias file is best-effort state: a corrupt or absent one must not
    /// stop the proxy booting, because aliases are additive routing and losing
    /// them degrades to site-domain-only rather than to no service.
    #[test]
    fn malformed_alias_file_is_ignored() {
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("aliases.json");

        std::fs::write(&path, "{ this is not json").unwrap();
        assert!(read_aliases_from(&path).is_empty());

        std::fs::write(&path, r#"{"a.example.com":"app-one"}"#).unwrap();
        let aliases = read_aliases_from(&path);
        assert_eq!(
            aliases.get("a.example.com").map(String::as_str),
            Some("app-one")
        );
    }

    /// A path carve-out on an app-managed domain must survive `sync_routes`.
    ///
    /// This is a regression with a face: `eui.solisoft.net/_eui/* ->
    /// https://eui-data.solisoft.net/_eui/` is how a page on one site opens an
    /// EUI session served by another, and it is written by hand because no
    /// deployment can write it. Pruning DomainPath deleted it on every restart
    /// and every traffic switch, rewriting proxy.conf without it — so it went
    /// missing during a deploy, which is both the likeliest moment and the
    /// hardest one to attribute.
    #[test]
    fn a_path_carve_out_on_an_app_domain_is_not_pruned() {
        use crate::config::RuleMatcher;

        let whole = RuleMatcher::Domain("eui.solisoft.net".to_string());
        assert_eq!(shadowing_domain(&whole), Some("eui.solisoft.net"));

        let carve_out =
            RuleMatcher::DomainPath("eui.solisoft.net".to_string(), "/_eui/".to_string());
        assert_eq!(
            shadowing_domain(&carve_out),
            None,
            "a path carve-out claims one prefix, not the domain, so it shadows no app"
        );
    }

    /// The other matchers were never pruned and must stay that way: a bare
    /// path rule carries no domain to match an app against, and `default`
    /// exists to catch what nothing else did.
    #[test]
    fn rules_without_a_domain_are_never_pruned() {
        use crate::config::RuleMatcher;

        assert_eq!(
            shadowing_domain(&RuleMatcher::Prefix("/_eui/".to_string())),
            None
        );
        assert_eq!(
            shadowing_domain(&RuleMatcher::Exact("/health".to_string())),
            None
        );
        assert_eq!(shadowing_domain(&RuleMatcher::Default), None);
    }

    #[test]
    fn missing_alias_file_yields_an_empty_table() {
        let temp_dir = TempDir::new().unwrap();
        assert!(read_aliases_from(&temp_dir.path().join("absent.json")).is_empty());
    }

    /// The constant the running proxy reads, so the split above cannot drift into
    /// testing a path production never uses.
    #[test]
    fn the_default_alias_path_is_the_one_the_proxy_reads() {
        assert_eq!(ALIASES_FILE, "./run/aliases.json");
    }

    #[test]
    fn idle_timeout_is_absent_zero_or_seconds() {
        // Three distinct states, and the difference between the first two is
        // the whole point: `None` inherits the fleet default from config.toml,
        // `Some(0)` pins the app awake even under such a default.
        let dir = TempDir::new().unwrap();
        let inherit = write_app(&dir, "inherit.example.com", "");
        assert_eq!(
            AppInfo::from_path(&inherit, false, false)
                .unwrap()
                .config
                .idle_timeout,
            None
        );
        let pinned = write_app(&dir, "pinned.example.com", "idle_timeout = 0\n");
        assert_eq!(
            AppInfo::from_path(&pinned, false, false)
                .unwrap()
                .config
                .idle_timeout,
            Some(0)
        );
        let sleepy = write_app(&dir, "sleepy.example.com", "idle_timeout = 900\n");
        assert_eq!(
            AppInfo::from_path(&sleepy, false, false)
                .unwrap()
                .config
                .idle_timeout,
            Some(900)
        );
    }

    /// A tenant's `app.infos` used to be read with `read_to_string` on an
    /// async worker under the global apps lock: a FIFO hung all routing, and
    /// a symlink to `/dev/zero` grew the proxy until it was OOM-killed — at
    /// every boot. Every one of those must now fail fast, as a load error.
    #[test]
    fn hostile_app_infos_fail_fast() {
        let dir = TempDir::new().unwrap();
        let site = |name: &str| {
            let path = dir.path().join(name);
            std::fs::create_dir_all(&path).unwrap();
            path
        };

        let fifo = site("fifo.example.com");
        let c_path =
            std::ffi::CString::new(fifo.join("app.infos").to_str().unwrap().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o644) }, 0);
        // On a thread, so a regression shows up as a failure, not a hang.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(AppInfo::from_path(&fifo, false, false).is_err());
        });
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_secs(5)),
            Ok(true),
            "a FIFO app.infos must be refused without blocking"
        );

        let zero = site("zero.example.com");
        std::os::unix::fs::symlink("/dev/zero", zero.join("app.infos")).unwrap();
        for multi_tenant in [false, true] {
            let err = AppInfo::from_path(&zero, false, multi_tenant).unwrap_err();
            let err = format!("{err:#}");
            assert!(
                err.contains("not a regular file") || err.contains("symlink"),
                "{err}"
            );
        }

        let huge = site("huge.example.com");
        std::fs::write(
            huge.join("app.infos"),
            format!("# {}\n", "x".repeat(MAX_TENANT_FILE_BYTES as usize)),
        )
        .unwrap();
        assert!(AppInfo::from_path(&huge, false, false).is_err());

        // A symlink to a real manifest: followed for the operator, refused
        // for a tenant (it could name another tenant's file, or a host file
        // a TOML error would quote into the log).
        let linked = site("linked.example.com");
        let real = dir.path().join("shared.infos");
        std::fs::write(&real, "workers = 3\n").unwrap();
        std::os::unix::fs::symlink(&real, linked.join("app.infos")).unwrap();
        assert_eq!(
            AppInfo::from_path(&linked, false, false)
                .unwrap()
                .config
                .workers,
            3
        );
        assert!(AppInfo::from_path(&linked, false, true).is_err());
    }

    /// Year-long timeouts would pin a draining slot (and its memory) for as
    /// long as the tenant likes.
    #[test]
    fn timeouts_are_bounded() {
        let dir = TempDir::new().unwrap();
        let path = write_app(
            &dir,
            "slow.example.com",
            "graceful_timeout = 4000000000\ndrain_delay = 4000000000\n",
        );
        let config = AppInfo::from_path(&path, false, true).unwrap().config;
        assert_eq!(config.graceful_timeout, MAX_APP_TIMEOUT_SECS);
        assert!(config.drain_delay < config.graceful_timeout);
    }

    /// A tenant (or a typo) must not point slots at a privileged port, the
    /// proxy's own listeners, or an unbounded range.
    #[test]
    fn port_ranges_are_validated() {
        let reserved = [80, 443, 9090];
        assert_eq!(port_range_problem(20000, 30000, &reserved), None);
        assert!(port_range_problem(5432, 5432, &reserved).is_some());
        assert!(port_range_problem(80, 2000, &reserved).is_some());
        assert!(port_range_problem(9000, 9100, &reserved)
            .unwrap()
            .contains("9090"));
        assert!(port_range_problem(30000, 20000, &reserved).is_some());
        assert!(port_range_problem(1024, 65535, &reserved).is_some());

        let dir = TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("config.toml"),
            "[server]\nbind = \"0.0.0.0:8080\"\nhttps_port = 8443\n\n\
             [admin]\nbind = \"127.0.0.1:9091\"\n",
        )
        .unwrap();
        let cfg =
            crate::config::ConfigManager::new(dir.path().join("proxy.conf").to_str().unwrap())
                .unwrap()
                .get_config();
        let mut ports = proxy_listener_ports(&cfg);
        ports.sort_unstable();
        assert_eq!(ports, vec![8080, 8443, 9091]);
    }

    /// Multi-tenant: the tenant's range is ignored for the platform's.
    /// Single-tenant: the app's own range, unless it is unusable.
    #[tokio::test]
    async fn tenant_port_ranges_are_platform_owned() {
        for multi_tenant in [true, false] {
            let temp_dir = TempDir::new().unwrap();
            let sites = temp_dir.path().join("sites");
            std::fs::create_dir_all(&sites).unwrap();
            std::fs::write(
                temp_dir.path().join("config.toml"),
                format!(
                    "[apps]\nmulti_tenant = {multi_tenant}\nport_range_start = 34000\n\
                     port_range_end = 34099\n"
                ),
            )
            .unwrap();
            let manager = test_manager(&temp_dir, &sites);
            let mut config = AppConfig {
                name: "app.example.com".to_string(),
                port_range_start: 35000,
                port_range_end: 35099,
                ..AppConfig::default()
            };
            let expected = if multi_tenant {
                (34000, 34099)
            } else {
                (35000, 35099)
            };
            assert_eq!(manager.port_range_for(&config), expected);
            // Privileged ports: never, in either mode.
            config.port_range_start = 80;
            config.port_range_end = 81;
            assert_eq!(manager.port_range_for(&config), (34000, 34099));
        }
    }

    fn write_app(dir: &TempDir, name: &str, manifest: &str) -> std::path::PathBuf {
        let app_path = dir.path().join(name);
        std::fs::create_dir_all(&app_path).unwrap();
        std::fs::write(app_path.join("app.infos"), manifest).unwrap();
        app_path
    }

    #[test]
    fn app_infos_parses_the_auth_section() {
        let dir = TempDir::new().unwrap();
        let path = write_app(
            &dir,
            "shop.example.com",
            r#"
name = "shop.example.com"
domain = "shop.example.com"

[auth]
noauth = ["/webhooks/stripe", "/hooks/*"]

[auth.users]
admin = "$2b$12$adminhashadminhashadminhashadminhashadminhashadminhas"
qa = "$2b$12$qahashqahashqahashqahashqahashqahashqahashqahashqahas"
"#,
        );

        let info = AppInfo::from_path(&path, false, false).unwrap();
        let auth = &info.config.auth;
        // Table order is normalised, so the list is stable across runs.
        assert_eq!(
            auth.users
                .iter()
                .map(|u| u.username.as_str())
                .collect::<Vec<_>>(),
            vec!["admin", "qa"]
        );
        assert_eq!(
            auth.users[0].hash,
            "$2b$12$adminhashadminhashadminhashadminhashadminhashadminhas"
        );
        assert_eq!(auth.noauth, vec!["/webhooks/stripe", "/hooks/*"]);
    }

    /// An app with no `[auth]` section is unprotected, exactly as before.
    #[test]
    fn app_infos_without_auth_requires_no_credentials() {
        let dir = TempDir::new().unwrap();
        let path = write_app(
            &dir,
            "open.example.com",
            "name = \"open.example.com\"\ndomain = \"open.example.com\"\n",
        );
        let info = AppInfo::from_path(&path, false, false).unwrap();
        assert!(info.config.auth.users.is_empty());
        assert!(!info.config.auth.requires_auth("/"));
    }

    #[test]
    fn app_auth_exempts_noauth_paths_and_fails_closed() {
        let auth = AppAuth {
            users: vec![crate::auth::BasicAuth {
                username: "admin".to_string(),
                hash: "$2b$12$hash".to_string(),
            }],
            noauth: vec!["/webhooks/stripe".to_string(), "/hooks/*".to_string()],
            forward: None,
        };

        assert!(!auth.requires_auth("/webhooks/stripe"));
        assert!(!auth.requires_auth("/hooks/github"));
        assert!(!auth.requires_auth("/hooks"));
        // Everything else on the app stays protected.
        assert!(auth.requires_auth("/"));
        assert!(auth.requires_auth("/admin"));
        assert!(auth.requires_auth("/webhooks/stripe/inner"));
        // Same fail-closed rule as the route directive: a path that does not
        // compare literally is never exempt.
        assert!(auth.requires_auth("/hooks/../admin"));
        assert!(auth.requires_auth("/hooks/%2e%2e/admin"));
    }

    /// A manifest whose auth cannot be enforced as written must fail to load:
    /// the app is skipped and logged, rather than served wide open while the
    /// operator believes a password is in place.
    #[test]
    fn app_infos_with_unusable_auth_is_rejected() {
        let dir = TempDir::new().unwrap();

        for (case, section) in [
            ("empty hash", "[auth.users]\nadmin = \"\"\n"),
            // Un locataire ne choisit pas le facteur de cout du proxy :
            // `$2b$31$` coute des jours de CPU par requete.
            (
                "tenant-chosen cost",
                "[auth.users]\nadmin = \"$2b$31$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n",
            ),
            ("malformed hash", "[auth.users]\nadmin = \"$2b$12$short\"\n"),
            (
                "traversing noauth",
                "noauth = [\"/a/../b\"]\n\n[auth.users]\nadmin = \"$2b$12$hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh\"\n",
            ),
            (
                "relative noauth",
                "noauth = [\"hooks\"]\n\n[auth.users]\nadmin = \"$2b$12$hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh\"\n",
            ),
            (
                "encoded noauth",
                "noauth = [\"/c%2f\"]\n\n[auth.users]\nadmin = \"$2b$12$hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh\"\n",
            ),
        ] {
            let path = write_app(
                &dir,
                "bad.example.com",
                &format!(
                    "name = \"bad.example.com\"\ndomain = \"bad.example.com\"\n\n[auth]\n{}",
                    section
                ),
            );
            assert!(
                AppInfo::from_path(&path, false, false).is_err(),
                "{case} must be rejected"
            );
        }
    }

    #[test]
    fn app_infos_parses_forward_auth() {
        let dir = TempDir::new().unwrap();
        let path = write_app(
            &dir,
            "sso.example.com",
            r#"
name = "sso.example.com"
domain = "sso.example.com"

[auth]
noauth = ["/up"]
forward = "http://auth.internal:4180/oauth2/auth"
forward_headers = ["X-Auth-Request-User", "X-Auth-Request-Email"]
"#,
        );
        let info = AppInfo::from_path(&path, false, false).unwrap();
        let auth = &info.config.auth;
        assert!(auth.users.is_empty());
        assert!(auth.is_active());
        // No accounts: Basic Auth is off, forward-auth gates the app.
        assert!(!auth.requires_auth("/"));
        assert!(auth.is_exempt("/up"));
        let forward = auth.forward.as_ref().unwrap();
        assert_eq!(forward.url(), "http://auth.internal:4180/oauth2/auth");
        assert_eq!(forward.copy_headers().len(), 2);

        let json = serde_json::to_value(auth).unwrap();
        assert_eq!(json["forward"], "http://auth.internal:4180/oauth2/auth");
        assert_eq!(
            json["forward_headers"],
            serde_json::json!(["x-auth-request-user", "x-auth-request-email"])
        );

        for (case, section) in [
            ("headers without a URL", "forward_headers = [\"X-User\"]\n"),
            ("not http", "forward = \"file:///etc/passwd\"\n"),
            ("no host", "forward = \"http://\"\n"),
            ("credentials", "forward = \"http://u:p@auth/verify\"\n"),
            (
                "a managed header",
                "forward = \"http://auth/verify\"\nforward_headers = [\"Host\"]\n",
            ),
            ("unknown key", "forward_url = \"http://auth/verify\"\n"),
        ] {
            let path = write_app(
                &dir,
                "bad.example.com",
                &format!(
                    "name = \"bad.example.com\"\ndomain = \"bad.example.com\"\n\n[auth]\n{}",
                    section
                ),
            );
            assert!(
                AppInfo::from_path(&path, false, false).is_err(),
                "{case} must be rejected"
            );
        }
    }

    /// The admin API must never hand back password hashes — the route-auth
    /// endpoints have the same contract.
    #[test]
    fn serialized_app_auth_carries_usernames_but_no_hashes() {
        let auth = AppAuth {
            users: vec![crate::auth::BasicAuth {
                username: "admin".to_string(),
                hash: "$2b$12$supersecret".to_string(),
            }],
            noauth: vec!["/hooks/*".to_string()],
            forward: None,
        };
        let json = serde_json::to_string(&auth).unwrap();
        assert!(json.contains("admin"), "{json}");
        assert!(json.contains("/hooks/*"), "{json}");
        assert!(!json.contains("supersecret"), "{json}");
        assert!(!json.contains("$2b$12$"), "{json}");
    }

    #[tokio::test]
    async fn test_app_info_parsing() {
        let temp_dir = TempDir::new().unwrap();
        let app_path = temp_dir.path().join("test.solisoft.net");
        std::fs::create_dir_all(&app_path).unwrap();

        let app_infos = r#"
name = "test.solisoft.net"
domain = "test.solisoft.net"
start_script = "./start.sh"
stop_script = "./stop.sh"
health_check = "/health"
graceful_timeout = 30
port_range_start = 20000
port_range_end = 30000
"#;
        std::fs::write(app_path.join("app.infos"), app_infos).unwrap();

        let app_info = AppInfo::from_path(&app_path, false, false).unwrap();
        assert_eq!(app_info.config.name, "test.solisoft.net");
        assert_eq!(app_info.config.domain, "test.solisoft.net");
        assert_eq!(app_info.config.start_script, Some("./start.sh".to_string()));
    }

    #[test]
    fn test_dev_domain() {
        assert_eq!(
            dev_domain("soli.solisoft.net"),
            Some("soli.solisoft.test".to_string())
        );
        assert_eq!(
            dev_domain("app.example.com"),
            Some("app.example.test".to_string())
        );
        assert_eq!(dev_domain("example.org"), Some("example.test".to_string()));
        // Already .test — skip
        assert_eq!(dev_domain("app.example.test"), None);
        // .localhost — skip
        assert_eq!(dev_domain("app.localhost"), None);
        // No dot at all
        assert_eq!(dev_domain("localhost"), None);
    }

    #[test]
    fn test_is_valid_domain() {
        assert!(is_valid_domain("www.solisoft.net"));
        assert!(is_valid_domain("solisoft.net"));
        assert!(is_valid_domain("sub.example.com"));
        assert!(is_valid_domain("_admin"));
        assert!(!is_valid_domain(""));
        assert!(!is_valid_domain("myapp"));
        assert!(!is_valid_domain(".claude"));
        assert!(!is_valid_domain(".hidden"));
    }

    #[test]
    fn test_strip_www() {
        assert_eq!(
            strip_www("www.solisoft.net"),
            Some("solisoft.net".to_string())
        );
        assert_eq!(
            strip_www("www.example.com"),
            Some("example.com".to_string())
        );
        assert_eq!(strip_www("solisoft.net"), None);
        assert_eq!(strip_www("www."), None);
        assert_eq!(strip_www("wwww.solisoft.net"), None);
    }

    #[test]
    fn test_is_acme_eligible_excludes_dev() {
        assert!(!is_acme_eligible("app.example.test"));
        assert!(!is_acme_eligible("localhost"));
        assert!(!is_acme_eligible("app.localhost"));
        assert!(is_acme_eligible("app.example.com"));
    }

    #[test]
    fn test_luaonbeans_auto_detected_no_app_infos() {
        let temp_dir = TempDir::new().unwrap();
        let app_path = temp_dir.path().join("myapp.example.com");
        std::fs::create_dir_all(&app_path).unwrap();
        std::fs::write(app_path.join("luaonbeans.org"), b"").unwrap();

        let app_info = AppInfo::from_path(&app_path, false, false).unwrap();
        assert_eq!(app_info.config.name, "myapp.example.com");
        assert_eq!(app_info.config.domain, "myapp.example.com");
        assert_eq!(
            app_info.config.start_script,
            Some("./luaonbeans.org -D . -p $PORT -s".to_string())
        );
        assert_eq!(app_info.config.health_check, Some("/".to_string()));
    }

    /// Single-tenant: the operator wrote `app.infos`, so `domain` may differ
    /// from the directory name. (Multi-tenant binds it — see
    /// `multi_tenant_rejects_domain_not_bound_to_directory`.)
    #[test]
    fn test_luaonbeans_auto_detected_with_partial_app_infos() {
        let temp_dir = TempDir::new().unwrap();
        let app_path = temp_dir.path().join("myapp.example.com");
        std::fs::create_dir_all(&app_path).unwrap();
        std::fs::write(app_path.join("luaonbeans.org"), b"").unwrap();

        let app_infos = r#"
name = "myapp.example.com"
domain = "custom.example.com"
graceful_timeout = 30
port_range_start = 20000
port_range_end = 30000
"#;
        std::fs::write(app_path.join("app.infos"), app_infos).unwrap();

        let app_info = AppInfo::from_path(&app_path, false, false).unwrap();
        assert_eq!(app_info.config.name, "myapp.example.com");
        assert_eq!(app_info.config.domain, "custom.example.com");
        assert_eq!(
            app_info.config.start_script,
            Some("./luaonbeans.org -D . -p $PORT -s".to_string())
        );
        assert_eq!(app_info.config.health_check, Some("/".to_string()));
    }

    fn site_with_app_infos(sites: &Path, dir: &str, app_infos: &str) -> PathBuf {
        let app_path = sites.join(dir);
        std::fs::create_dir_all(&app_path).unwrap();
        std::fs::write(app_path.join("app.infos"), app_infos).unwrap();
        app_path
    }

    /// `domains` and `redirect_from`: lowercased, and refused when they
    /// overlap, are not hostnames, have no `domain` to send redirects to,
    /// in multi-tenant mode, or with a redirect status that is not one.
    #[test]
    fn extra_domains_are_checked() {
        let dir = TempDir::new().unwrap();
        let load = |name: &str, body: &str, multi_tenant: bool| {
            let path = site_with_app_infos(dir.path(), name, body);
            AppInfo::from_path(&path, false, multi_tenant)
        };
        let ok = load(
            "shop.example.com",
            "domain = \"shop.example.com\"\nstart_script = \"true\"\n\
             domains = [\"Preprod.Example.com\"]\nredirect_from = [\"old.example.com\"]\n",
            false,
        )
        .unwrap();
        assert_eq!(ok.config.domains, vec!["preprod.example.com"]);
        assert_eq!(ok.config.redirect_status(), 301);

        let bad = |name: &str, body: &str, multi_tenant: bool| {
            let full = format!("domain = \"{name}\"\nstart_script = \"true\"\n{body}");
            let err = load(name, &full, multi_tenant).unwrap_err().to_string();
            assert!(!err.is_empty());
            err
        };
        assert!(bad("a.example.com", "domains = [\"a.example.com\"]\n", false).contains("twice"));
        assert!(bad(
            "b.example.com",
            "domains = [\"x.example.com\"]\nredirect_from = [\"x.example.com\"]\n",
            false
        )
        .contains("twice"));
        assert!(bad("c.example.com", "domains = [\"bad host\"]\n", false).contains("hostname"));
        assert!(bad("d.example.com", "redirect_status = 303\n", false).contains("303"));
        assert!(
            bad("e.example.com", "domains = [\"x.example.net\"]\n", true).contains("multi_tenant")
        );
        let no_domain = load(
            "f.example.com",
            "start_script = \"true\"\nredirect_from = [\"old.example.com\"]\n",
            false,
        )
        .unwrap_err()
        .to_string();
        assert!(no_domain.contains("need a domain"), "{no_domain}");

        // An environment overlay may set them, like any key.
        let overlay = load(
            "g.example.com",
            "domain = \"g.example.com\"\nstart_script = \"true\"\n\
             [production]\ndomains = [\"g-preprod.example.com\"]\n",
            false,
        )
        .unwrap();
        assert_eq!(overlay.config.domains, vec!["g-preprod.example.com"]);
    }

    /// Hosts of `domains` serve the app; hosts of `redirect_from` redirect to
    /// its domain; a host another app already declares stays the other's; an
    /// alias cannot take any of them; a sleeping app keeps all of them.
    #[tokio::test]
    async fn extra_domains_serve_and_redirect_from_redirects() {
        let temp_dir = TempDir::new().unwrap();
        let sites = temp_dir.path().join("sites");
        site_with_app_infos(
            &sites,
            "a.example.com",
            "name = \"a.example.com\"\ndomain = \"a.example.com\"\n\
             domains = [\"pre.example.com\", \"www.new.example.com\"]\n\
             redirect_from = [\"old.example.com\", \"taken.example.com\"]\nredirect_status = 302\n",
        );
        site_with_app_infos(
            &sites,
            "b.example.com",
            "name = \"b.example.com\"\ndomain = \"taken.example.com\"\n",
        );
        let manager = test_manager(&temp_dir, &sites);
        manager.discover_apps_readonly().await.unwrap();
        let routes = manager.routes();

        let pre = routes.get("pre.example.com").unwrap();
        assert_eq!(&*pre.app, "a.example.com");
        assert!(pre.redirect_to.is_none());
        let apex = routes.get("new.example.com").unwrap();
        assert_eq!((&*apex.app, apex.claim), ("a.example.com", Claim::Derived));

        let old = routes.get("old.example.com").unwrap();
        assert_eq!(
            old.redirect_to,
            Some(AppRedirect {
                host: Arc::from("a.example.com"),
                status: 302
            })
        );
        // `a` sorts first, so it keeps taken.example.com as a redirect.
        assert_eq!(
            &*routes.get("taken.example.com").unwrap().app,
            "a.example.com"
        );

        assert!(manager
            .set_alias("pre.example.com", "b.example.com")
            .await
            .is_err());
        assert!(manager
            .set_alias("old.example.com", "b.example.com")
            .await
            .is_err());

        let a = manager.get_app("a.example.com").await.unwrap();
        let hosts = manager.domains_of(&a.config);
        for host in [
            "a.example.com",
            "pre.example.com",
            "new.example.com",
            "old.example.com",
        ] {
            assert!(hosts.iter().any(|h| h == host), "{host} in {hosts:?}");
        }
    }

    /// One manifest, two environments: `--dev` takes `[development]` and
    /// everything else takes `[production]`.
    #[test]
    fn env_overlay_follows_dev_mode() {
        let manifest = r#"
name = "app.example.com"
workers = 4
idle_timeout = 1800

[development]
workers = 1
idle_timeout = 0

[production]
workers = 8
"#;

        let dev = parse_app_infos(manifest, true, "app.example.com").unwrap();
        assert_eq!(dev.workers, 1);
        assert_eq!(dev.idle_timeout, Some(0));

        let prod = parse_app_infos(manifest, false, "app.example.com").unwrap();
        assert_eq!(prod.workers, 8);
        // Untouched by `[production]`, so the top-level value stands.
        assert_eq!(prod.idle_timeout, Some(1800));
        // And neither section leaks into the other.
        assert_eq!(prod.name, "app.example.com");
    }

    /// Every manifest written before the sections existed must parse to
    /// exactly what it parsed to before — the overlay is opt-in or it is a
    /// migration.
    #[test]
    fn manifest_without_env_sections_is_unchanged() {
        let manifest = r#"
name = "app.example.com"
domain = "app.example.com"
start_script = "soli serve . --port $PORT --workers $WORKERS"
workers = 2
health_check = "/health"
graceful_timeout = 30
port_range_start = 20000
port_range_end = 30000
"#;

        for dev_mode in [true, false] {
            let config = parse_app_infos(manifest, dev_mode, "app.example.com").unwrap();
            assert_eq!(config.workers, 2);
            assert_eq!(config.graceful_timeout, 30);
            assert_eq!(config.health_check.as_deref(), Some("/health"));
            assert_eq!(config.port_range_start, 20000);
            assert_eq!(config.idle_timeout, None);
        }
    }

    /// A section merges into its top-level counterpart key by key. Replacing
    /// it wholesale would mean `[production.auth.users]` silently dropping the
    /// `noauth` list — an app's webhook path losing its exemption because
    /// somebody added a password.
    #[test]
    fn env_overlay_merges_nested_sections() {
        let manifest = r#"
name = "app.example.com"

[auth]
noauth = ["/webhooks/stripe"]

[production.auth.users]
admin = "$2b$12$hash"
"#;

        let prod = parse_app_infos(manifest, false, "app.example.com").unwrap();
        assert_eq!(prod.auth.noauth, vec!["/webhooks/stripe".to_string()]);
        assert_eq!(prod.auth.users.len(), 1);
        assert_eq!(prod.auth.users[0].username, "admin");

        // In dev the section is not applied, so the app has no accounts.
        let dev = parse_app_infos(manifest, true, "app.example.com").unwrap();
        assert_eq!(dev.auth.noauth, vec!["/webhooks/stripe".to_string()]);
        assert!(dev.auth.users.is_empty());
    }

    /// The inactive section is dropped unread, so a `[production]` written for
    /// a newer proxy does not stop a developer's machine from starting the
    /// app.
    #[test]
    fn inactive_env_section_is_not_validated() {
        let manifest = r#"
name = "app.example.com"

[production]
some_setting_from_the_future = { nested = true }
"#;
        assert!(parse_app_infos(manifest, true, "app.example.com").is_ok());
    }

    /// `development = 1` is a typo with a plausible shape; saying so beats
    /// serde's "invalid type" on a key the operator thinks is a section.
    #[test]
    fn env_section_must_be_a_table() {
        let err = parse_app_infos("development = 1\n", true, "app.example.com").unwrap_err();
        assert!(err.to_string().contains("must be a section"), "{}", err);
    }

    /// An unrecognised key has always been ignored. It still is — the app
    /// loads — and the warning is what is new.
    #[test]
    fn unknown_keys_are_ignored_not_fatal() {
        let manifest = r#"
name = "app.example.com"
worker = 4

[development]
typo_here = true
"#;
        let config = parse_app_infos(manifest, true, "app.example.com").unwrap();
        assert_eq!(config.workers, 1);
    }

    /// `KNOWN_ROOT_KEYS` drives the warning, so a field added to `AppConfig`
    /// without being listed would make that field itself look unknown.
    #[test]
    fn known_root_keys_match_app_config() {
        // Every `Option` set, so nothing is skipped on the way out. Written as
        // a full literal on purpose: adding a field to `AppConfig` breaks this
        // line until the list below is updated too.
        let config = AppConfig {
            name: "app.example.com".to_string(),
            domain: "app.example.com".to_string(),
            start_script: Some("soli serve .".to_string()),
            stop_script: Some("true".to_string()),
            health_check: Some("/up".to_string()),
            graceful_timeout: 30,
            drain_delay: 5,
            port_range_start: 20000,
            port_range_end: 30000,
            workers: 1,
            user: Some("rocky".to_string()),
            group: Some("rocky".to_string()),
            docker_image: Some("alpine".to_string()),
            docker_options: Some("--rm".to_string()),
            docker_network: Some("soli-apps".to_string()),
            auth: AppAuth::default(),
            idle_timeout: Some(0),
            compress: Some(false),
            display_name: Some("The Shop".to_string()),
            bots: crate::response::bots::AppBots {
                enabled: Some(true),
                traps: Some(false),
                block_agents: Some(vec!["ai-training".to_string()]),
            },
            domains: vec!["preprod.example.com".to_string()],
            redirect_from: vec!["old.example.com".to_string()],
            redirect_status: Some(302),
            memory: Some("512M".to_string()),
            cpus: Some(1.5),
            tasks_max: Some(256),
            env: [("STATE_DIR".to_string(), "/var/lib/app".to_string())].into(),
            static_site: Some(crate::response::static_files::StaticSiteConfig {
                root: "public".to_string(),
                markdown: true,
                layout: Some("layout.html".to_string()),
            }),
        };

        let toml::Value::Table(table) = toml::Value::try_from(config).unwrap() else {
            panic!("AppConfig serializes to a table");
        };
        let mut serialized: Vec<&str> = table.keys().map(String::as_str).collect();
        serialized.sort_unstable();
        let mut known = KNOWN_ROOT_KEYS.to_vec();
        known.sort_unstable();
        assert_eq!(serialized, known);
    }

    #[test]
    fn memory_sizes_are_read_in_bytes() {
        assert_eq!(super::parse_memory("512M").unwrap(), 512 << 20);
        assert_eq!(super::parse_memory("2g").unwrap(), 2 << 30);
        assert_eq!(super::parse_memory("1048576").unwrap(), 1 << 20);
        for bad in ["", "M", "12X", "1.5G", "-1G", "100K", "99999999999T"] {
            assert!(super::parse_memory(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn runtime_settings_are_checked_at_load() {
        let temp_dir = TempDir::new().unwrap();
        let load = |infos: &str| {
            let path = site_with_app_infos(temp_dir.path(), "app.example.com", infos);
            AppInfo::from_path(&path, false, false).map(|a| a.config)
        };
        let ok = load(
            "memory = \"512M\"\ncpus = 1.5\ntasks_max = 128\n\n[env]\nMODE = \"prod\"\n\n[production.env]\nMODE = \"live\"\n",
        )
        .unwrap();
        assert_eq!(ok.memory.as_deref(), Some("512M"));
        assert_eq!(ok.cpus, Some(1.5));
        assert_eq!(ok.env["MODE"], "live", "the overlay merges into [env]");

        for (infos, needle) in [
            ("memory = \"lots\"\n", "memory ="),
            ("cpus = 0\n", "cpus = 0"),
            ("tasks_max = 0\n", "tasks_max = 0"),
            ("[env]\nPORT = \"80\"\n", "cannot set PORT"),
            ("[env]\n\"1BAD\" = \"x\"\n", "not a variable name"),
        ] {
            let error = load(infos).unwrap_err().to_string();
            assert!(error.contains(needle), "{infos:?}: {error}");
        }
    }

    /// The overlay reaches apps through discovery, not only through the
    /// parser — `from_path` passes the mode it was given.
    #[test]
    fn from_path_applies_the_env_overlay() {
        let temp_dir = TempDir::new().unwrap();
        let path = site_with_app_infos(
            temp_dir.path(),
            "app.example.com",
            "name = \"app.example.com\"\nworkers = 4\n\n[development]\nworkers = 1\n",
        );

        assert_eq!(
            AppInfo::from_path(&path, true, false)
                .unwrap()
                .config
                .workers,
            1
        );
        assert_eq!(
            AppInfo::from_path(&path, false, false)
                .unwrap()
                .config
                .workers,
            4
        );
    }

    /// Multi-tenant: `domain` is tenant input. A tenant in `evil.example.com/`
    /// declaring `domain = "victim.example.com"` would otherwise be routed
    /// the victim's `Host` and prune the victim's static rule.
    #[test]
    fn multi_tenant_rejects_domain_not_bound_to_directory() {
        let temp_dir = TempDir::new().unwrap();
        let sites = temp_dir.path();

        let hijack = site_with_app_infos(
            sites,
            "evil.example.com",
            "domain = \"victim.example.com\"\n",
        );
        let err = AppInfo::from_path(&hijack, false, true).unwrap_err();
        assert!(err.to_string().contains("domain"), "{}", err);
        // ...but the same manifest is still accepted single-tenant.
        assert!(AppInfo::from_path(&hijack, false, false).is_ok());

        // Own domain, its www. twin and no domain at all are fine.
        for domain in ["evil.example.com", "www.evil.example.com", ""] {
            let ok = site_with_app_infos(
                sites,
                "evil.example.com",
                &format!("domain = \"{}\"\n", domain),
            );
            assert!(
                AppInfo::from_path(&ok, false, true).is_ok(),
                "domain {:?} should be accepted",
                domain
            );
        }
    }

    /// Multi-tenant: `name` keys the apps map, so a tenant naming itself after
    /// another directory would merge into (and take over) that app's entry.
    #[test]
    fn multi_tenant_rejects_name_not_bound_to_directory() {
        let temp_dir = TempDir::new().unwrap();
        let path = site_with_app_infos(
            temp_dir.path(),
            "evil.example.com",
            "name = \"victim.example.com\"\n",
        );
        let err = AppInfo::from_path(&path, false, true).unwrap_err();
        assert!(err.to_string().contains("name"), "{}", err);
        assert!(AppInfo::from_path(&path, false, false).is_ok());

        let own = site_with_app_infos(
            temp_dir.path(),
            "evil.example.com",
            "name = \"evil.example.com\"\n",
        );
        assert!(AppInfo::from_path(&own, false, true).is_ok());
    }

    /// `_`-prefixed names are the bundled apps' namespace (`_admin`). Only a
    /// directory that itself starts with `_` may use one, in either mode.
    #[test]
    fn underscore_names_are_reserved_for_bundled_directories() {
        let temp_dir = TempDir::new().unwrap();
        let sites = temp_dir.path();

        let impostor = site_with_app_infos(sites, "evil.example.com", "name = \"_admin\"\n");
        assert!(AppInfo::from_path(&impostor, false, false).is_err());
        assert!(AppInfo::from_path(&impostor, false, true).is_err());

        let bundled = site_with_app_infos(sites, "_admin", "name = \"_admin\"\ndomain = \"\"\n");
        let app = AppInfo::from_path(&bundled, false, true).unwrap();
        assert_eq!(app.config.name, "_admin");
        assert_eq!(app.config.domain, "");
    }

    /// `name`/`domain` reach container names, log paths and the admin UI:
    /// hostname charset only, in both modes.
    #[test]
    fn name_and_domain_must_be_hostnames() {
        let temp_dir = TempDir::new().unwrap();
        let sites = temp_dir.path();
        for manifest in [
            "name = \"<script>alert(1)</script>\"\n",
            "name = \"a b.example.com\"\n",
            "name = \"a/b.example.com\"\n",
            "domain = \"<img src=x onerror=alert(1)>\"\n",
            "domain = \"evil.example.com;rm\"\n",
            "domain = \"пример.example.com\"\n",
        ] {
            let path = site_with_app_infos(sites, "app.example.com", manifest);
            assert!(
                AppInfo::from_path(&path, false, false).is_err(),
                "should reject {:?}",
                manifest
            );
        }
        let path = site_with_app_infos(
            sites,
            "app.example.com",
            "name = \"App-1.example.com\"\ndomain = \"www.app.example.com\"\n",
        );
        assert!(AppInfo::from_path(&path, false, false).is_ok());

        // Underscores were accepted before this check existed (only a dot was
        // required) and existing `sites/my_app.example.com` directories must
        // keep loading after an upgrade.
        let path = site_with_app_infos(
            sites,
            "my_app.example.com",
            "name = \"my_app.example.com\"\ndomain = \"my_app.example.com\"\n",
        );
        assert!(AppInfo::from_path(&path, false, false).is_ok());
        assert!(AppInfo::from_path(&path, false, true).is_ok());
    }

    /// `health_check` is interpolated into a URL and exported as an env var.
    #[test]
    fn health_check_must_be_a_url_path() {
        let temp_dir = TempDir::new().unwrap();
        let sites = temp_dir.path();
        for health_check in [
            "health",
            "",
            "/health\"><script>",
            "/health <b>",
            "/health\n",
            "http://evil.example.com/",
        ] {
            let path = site_with_app_infos(
                sites,
                "app.example.com",
                &format!("health_check = {:?}\n", health_check),
            );
            assert!(
                AppInfo::from_path(&path, false, false).is_err(),
                "should reject {:?}",
                health_check
            );
        }
        for health_check in ["/", "/up", "/health?deep=1&x=a%20b", "/v1/_status.json"] {
            let path = site_with_app_infos(
                sites,
                "app.example.com",
                &format!("health_check = {:?}\n", health_check),
            );
            assert!(
                AppInfo::from_path(&path, false, false).is_ok(),
                "should accept {:?}",
                health_check
            );
        }
    }

    fn running_app(name: &str, domain: &str, port: u16) -> AppInfo {
        let instance = |slot: &str, port: u16, pid: Option<u32>| AppInstance {
            name: name.to_string(),
            slot: slot.to_string(),
            port,
            pid,
            status: InstanceStatus::Running,
            last_started: None,
        };
        AppInfo {
            config: AppConfig {
                name: name.to_string(),
                domain: domain.to_string(),
                ..AppConfig::default()
            },
            path: PathBuf::from(format!("/srv/sites/{}", name)),
            blue: instance("blue", port, Some(4242)),
            green: instance("green", port + 1, None),
            current_slot: "blue".to_string(),
            quarantined: false,
            maintenance: false,
            error_pages: None,
            static_site: None,
        }
    }

    /// Two apps claiming one domain: the first (by name) keeps it; the second
    /// must not overwrite the routing entry, whatever the map's iteration
    /// order.
    #[test]
    fn duplicate_domain_keeps_first_app() {
        let mut apps = HashMap::new();
        apps.insert(
            "victim.example.com".to_string(),
            running_app("victim.example.com", "victim.example.com", 20000),
        );
        apps.insert(
            "zzz-evil.example.com".to_string(),
            running_app("zzz-evil.example.com", "victim.example.com", 21000),
        );

        let port_of = |routes: &AppRoutes, host: &str| routes.get(host).map(|r| r.port);
        for _ in 0..8 {
            let routes = build_routes(&apps, &HashMap::new(), false, &mut HashMap::new());
            assert_eq!(port_of(&routes, "victim.example.com"), Some(20000));
        }

        // A derived domain (www-stripped) cannot displace an app's own one either.
        apps.insert(
            "www.victim.example.com".to_string(),
            running_app("www.victim.example.com", "www.victim.example.com", 22000),
        );
        let routes = build_routes(&apps, &HashMap::new(), false, &mut HashMap::new());
        assert_eq!(port_of(&routes, "victim.example.com"), Some(20000));
        assert_eq!(port_of(&routes, "www.victim.example.com"), Some(22000));
    }

    /// The `www.` hijack: `www.victim.example.com/` derives the apex
    /// `victim.example.com`. While the victim app ran, the declared claim
    /// won; the moment it stopped, routing (running apps only) handed the
    /// apex to the `www.` app while the auth lookup (all apps) still answered
    /// with the victim's `[auth]` — or the reverse, none. Ownership no longer
    /// depends on running state, and everything comes from the one entry.
    #[test]
    fn a_stopped_app_keeps_its_domain_from_a_www_twin() {
        let mut victim = running_app("victim.example.com", "victim.example.com", 20000);
        victim.blue.pid = None;
        victim.config.auth.users = vec![crate::auth::BasicAuth {
            username: "admin".to_string(),
            hash: "$2b$12$hash".to_string(),
        }];
        let mut apps = HashMap::new();
        apps.insert("victim.example.com".to_string(), victim);
        apps.insert(
            "www.victim.example.com".to_string(),
            running_app("www.victim.example.com", "www.victim.example.com", 22000),
        );

        let routes = build_routes(&apps, &HashMap::new(), false, &mut HashMap::new());
        let apex = routes.get("victim.example.com").unwrap();
        assert_eq!(&*apex.app, "victim.example.com");
        assert_eq!(apex.claim, Claim::Declared);
        assert!(apex.target.is_none(), "stopped: owned, but not served");
        let www = routes.get("www.victim.example.com").unwrap();
        assert_eq!(&*www.app, "www.victim.example.com");
        assert!(www.auth.is_none());
    }

    /// Declared beats alias beats derived, and an alias resolves to its own
    /// app even when that app's declared domain went to someone else.
    #[test]
    fn claims_are_ranked_declared_alias_derived() {
        let mut apps = HashMap::new();
        apps.insert(
            "aaa.example.com".to_string(),
            running_app("aaa.example.com", "www.shop.example.com", 20000),
        );
        apps.insert(
            "zzz.example.com".to_string(),
            running_app("zzz.example.com", "zzz.example.com", 21000),
        );
        let aliases: HashMap<String, String> = [
            (
                "shop.example.com".to_string(),
                "zzz.example.com".to_string(),
            ),
            ("zzz.example.com".to_string(), "aaa.example.com".to_string()),
        ]
        .into_iter()
        .collect();

        let routes = build_routes(&apps, &aliases, false, &mut HashMap::new());
        // The alias outranks aaa's derived apex...
        let shop = routes.get("shop.example.com").unwrap();
        assert_eq!((&*shop.app, shop.claim), ("zzz.example.com", Claim::Alias));
        assert_eq!(shop.port, 21000);
        // ...and cannot shadow a declared domain.
        let zzz = routes.get("zzz.example.com").unwrap();
        assert_eq!((&*zzz.app, zzz.claim), ("zzz.example.com", Claim::Declared));
        // Slot ports attribute requests to their app.
        assert_eq!(
            routes.ports.get(&20001).map(|a| &**a),
            Some("aaa.example.com")
        );
    }

    #[test]
    fn loopback_port_reads_only_local_targets() {
        assert_eq!(loopback_port("http://127.0.0.1:20001/x?y"), Some(20001));
        assert_eq!(loopback_port("http://localhost:20001"), Some(20001));
        assert_eq!(loopback_port("http://10.0.0.5:20001/"), None);
        assert_eq!(loopback_port("http://127.0.0.1/"), None);
        assert_eq!(loopback_port("garbage"), None);
    }

    /// Multi-tenant: a claim derived from tenant input (`www.example.com/`'s
    /// apex) does not take an operator's static rule for that apex, while a
    /// declared domain still does. Single-tenant keeps both.
    #[tokio::test]
    async fn multi_tenant_derived_claim_does_not_override_a_static_rule() {
        for multi_tenant in [true, false] {
            let temp_dir = TempDir::new().unwrap();
            let sites = temp_dir.path().join("sites");
            site_with_app_infos(
                &sites,
                "www.example.com",
                "name = \"www.example.com\"\ndomain = \"www.example.com\"\n",
            );
            std::fs::write(
                temp_dir.path().join("config.toml"),
                format!("[apps]\nmulti_tenant = {multi_tenant}\n"),
            )
            .unwrap();
            let manager = test_manager(&temp_dir, &sites);
            manager.discover_apps_readonly().await.unwrap();

            assert!(manager.overrides_domain_rule("www.example.com").await);
            assert_eq!(
                manager.overrides_domain_rule("example.com").await,
                !multi_tenant,
                "multi_tenant = {multi_tenant}"
            );
            // The derived host is still the app's when no rule claims it.
            assert_eq!(
                manager.app_name_for_host("example.com").await.as_deref(),
                Some("www.example.com")
            );
        }
    }

    /// Multi-tenant: a tenant's `www.victim.com/` derives a claim on
    /// `victim.com`, which the operator's rule (or a cluster push) serves.
    /// Routing already lets the claim yield; the tenant's error pages and its
    /// `maintenance.flag` must not apply to that apex either — they used to,
    /// by a plain hostname lookup (tenant HTML on the victim's origin).
    #[tokio::test]
    async fn multi_tenant_derived_claim_does_not_lend_its_pages_or_flag() {
        use crate::response::maintenance::{check, Maintenance};
        for multi_tenant in [true, false] {
            let temp_dir = TempDir::new().unwrap();
            let sites = temp_dir.path().join("sites");
            let site = site_with_app_infos(
                &sites,
                "www.victim.com",
                "name = \"www.victim.com\"\ndomain = \"www.victim.com\"\n",
            );
            std::fs::create_dir(site.join("error_pages")).unwrap();
            std::fs::write(site.join("error_pages/404.html"), "<script>x()</script>").unwrap();
            std::fs::write(site.join(MAINTENANCE_FLAG), "").unwrap();
            std::fs::write(
                temp_dir.path().join("config.toml"),
                format!("[apps]\nmulti_tenant = {multi_tenant}\n"),
            )
            .unwrap();
            std::fs::write(
                temp_dir.path().join("proxy.conf"),
                "victim.com -> http://127.0.0.1:9000\n",
            )
            .unwrap();
            let manager = test_manager(&temp_dir, &sites);
            manager.discover_apps_readonly().await.unwrap();
            let config = crate::config::ConfigManager::new(
                temp_dir.path().join("proxy.conf").to_str().unwrap(),
            )
            .unwrap()
            .get_config();
            let req = |host: &str| {
                http::Request::builder()
                    .uri("/missing")
                    .header("host", host)
                    .header("accept", "text/html")
                    .body(())
                    .unwrap()
            };

            // The precedence routing applies, in one place.
            let rule = crate::server::static_route(&req("victim.com"), &config.rules);
            assert_eq!(rule, StaticRoute::WholeDomain);
            assert_eq!(
                manager.serving_route("victim.com", rule).is_some(),
                !multi_tenant,
                "multi_tenant = {multi_tenant}"
            );
            assert!(manager
                .serving_route("victim.com", StaticRoute::Other)
                .is_none());
            assert!(manager
                .serving_route("www.victim.com", StaticRoute::None)
                .is_some());

            // Error pages: the tenant's 404 only where the tenant serves.
            let pages = |host: &str| {
                let rule = crate::server::static_route(&req(host), &config.rules);
                crate::response::error_pages::app_pages(&manager, host, rule)
            };
            assert_eq!(pages("victim.com").is_some(), !multi_tenant);
            assert!(pages("www.victim.com").is_some());

            // maintenance.flag: same.
            let peer: std::net::SocketAddr = "198.51.100.1:5000".parse().unwrap();
            let closed = |host: &str| {
                check(
                    &req(host),
                    &config,
                    &Maintenance::default(),
                    Some(&manager),
                    Some(peer),
                )
                .is_some()
            };
            assert_eq!(closed("victim.com"), !multi_tenant);
            assert!(closed("www.victim.com"));
        }
    }

    /// In multi_tenant mode `[auth] forward` is a URL the tenant makes the
    /// proxy fetch: only the operator's `[forward_auth] allowed_urls` load.
    #[tokio::test]
    async fn multi_tenant_forward_auth_must_be_allowlisted() {
        for multi_tenant in [true, false] {
            let temp_dir = TempDir::new().unwrap();
            let sites = temp_dir.path().join("sites");
            site_with_app_infos(
                &sites,
                "allowed.example.com",
                "name = \"allowed.example.com\"\ndomain = \"allowed.example.com\"\n\n\
                 [auth]\nforward = \"http://auth.internal:4180/oauth2/auth\"\n",
            );
            site_with_app_infos(
                &sites,
                "ssrf.example.com",
                "name = \"ssrf.example.com\"\ndomain = \"ssrf.example.com\"\n\n\
                 [auth]\nforward = \"http://169.254.169.254/latest/meta-data/\"\n",
            );
            std::fs::write(
                temp_dir.path().join("config.toml"),
                format!(
                    "[apps]\nmulti_tenant = {multi_tenant}\n\n[forward_auth]\n\
                     allowed_urls = [\"http://auth.internal:4180/oauth2/\"]\n"
                ),
            )
            .unwrap();
            let manager = test_manager(&temp_dir, &sites);
            manager.discover_apps_readonly().await.unwrap();
            mark_running(&manager, "allowed.example.com").await;

            assert!(manager
                .auth_for_host("allowed.example.com")
                .await
                .is_some_and(|auth| auth.forward.is_some()));
            // Refused in multi_tenant mode; the operator's own manifest
            // (single-tenant) may name any auth service.
            assert_eq!(
                manager
                    .app_name_for_host("ssrf.example.com")
                    .await
                    .is_some(),
                !multi_tenant,
                "multi_tenant = {multi_tenant}"
            );
        }
    }

    /// Two site directories that resolve to one app name (single-tenant, where
    /// `name` is free-form): the second is skipped, and the first entry keeps
    /// The seam the proxy relies on: the `Host` it routes on must resolve to
    /// the same app whose `[auth]` it then enforces — including the derived
    /// `www.`-stripped form and admin-managed aliases, which are routed but
    /// are not the app's declared domain.
    #[tokio::test]
    async fn auth_for_host_resolves_declared_derived_and_aliased_domains() {
        let temp_dir = TempDir::new().unwrap();
        let sites = temp_dir.path().join("sites");
        site_with_app_infos(
            &sites,
            "shop.example.com",
            r#"
name = "shop.example.com"
domain = "www.shop.example.com"

[auth]
noauth = ["/webhooks/stripe"]

[auth.users]
admin = "$2b$12$adminhashadminhashadminhashadminhashadminhashadminhas"
"#,
        );
        site_with_app_infos(
            &sites,
            "open.example.com",
            "name = \"open.example.com\"\ndomain = \"open.example.com\"\n",
        );

        let manager = test_manager(&temp_dir, &sites);
        manager.discover_apps_readonly().await.unwrap();

        // Not running: the hosts are the app's, but nothing is served on
        // them, so there is nothing to protect yet.
        assert!(manager.auth_for_host("shop.example.com").await.is_none());
        mark_running(&manager, "shop.example.com").await;
        mark_running(&manager, "open.example.com").await;

        // Declared domain and its www-stripped twin both carry the auth.
        for host in ["www.shop.example.com", "shop.example.com"] {
            let auth = manager
                .auth_for_host(host)
                .await
                .unwrap_or_else(|| panic!("{host} should be protected"));
            assert_eq!(auth.users[0].username, "admin");
            assert!(auth.requires_auth("/"));
            assert!(!auth.requires_auth("/webhooks/stripe"));
        }

        // An alias is routed to the app, so it inherits the app's auth.
        manager
            .set_alias("alias.example.com", "shop.example.com")
            .await
            .unwrap();
        assert!(manager.auth_for_host("alias.example.com").await.is_some());

        // An app with no [auth] costs nothing and stays open, and an unknown
        // host resolves to no app at all.
        assert!(manager.auth_for_host("open.example.com").await.is_none());
        assert!(manager.auth_for_host("nobody.example.com").await.is_none());
    }

    /// The published table follows the app's state: a slot coming up gives
    /// its hosts a target, stopping it takes the target away (the app keeps
    /// the host), and a routed request restarts the idle clock with a store.
    #[tokio::test]
    async fn the_routing_table_follows_app_state() {
        let temp_dir = TempDir::new().unwrap();
        let sites = temp_dir.path().join("sites");
        site_with_app_infos(
            &sites,
            "live.example.com",
            "name = \"live.example.com\"\ndomain = \"live.example.com\"\n",
        );
        let manager = test_manager(&temp_dir, &sites);
        manager.discover_apps_readonly().await.unwrap();

        let route = manager.routes().get("live.example.com").cloned().unwrap();
        assert!(route.target.is_none());
        assert!(manager
            .resolve_app_request("live.example.com", &|_| true)
            .await
            .is_none());

        mark_running(&manager, "live.example.com").await;
        let resolved = manager
            .resolve_app_request("live.example.com", &|_| true)
            .await
            .unwrap();
        assert_eq!(resolved.app.as_deref(), Some("live.example.com"));
        assert_eq!(resolved.target.url.host_str(), Some("127.0.0.1"));
        let port = resolved.target.url.port().unwrap();
        assert_eq!(
            manager
                .app_for_target_url(&format!("http://127.0.0.1:{port}/x"))
                .await
                .as_deref(),
            Some("live.example.com")
        );
        assert_ne!(
            manager
                .activity_cell("live.example.com")
                .load(Ordering::Relaxed),
            0,
            "a routed request is recorded for scale to zero"
        );

        // PID 4242 was never spawned by this proxy, so stopping the slot
        // signals nothing — but the slot is gone from routing.
        manager.stop("live.example.com").await.unwrap();
        let route = manager.routes().get("live.example.com").cloned().unwrap();
        assert!(route.target.is_none());
        assert_eq!(&*route.app, "live.example.com");
    }

    /// Who is on an app: distinct clients of the last five minutes, open
    /// WebSockets and their clients, requests still streaming.
    #[test]
    fn presence_counts_visitors_websockets_and_open_requests() {
        let cell = Arc::new(AppActivity::default());
        let epoch = std::time::Instant::now();
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        let now = || epoch.elapsed().as_millis() as u64 + 1;

        let page = OpenRequest::new(cell.clone(), epoch);
        page.note_visitor(ip("203.0.113.1"));
        page.note_visitor(ip("203.0.113.1"));
        page.note_visitor(ip("::ffff:203.0.113.2"));
        let socket = OpenRequest::new(cell.clone(), epoch);
        socket.note_visitor(ip("203.0.113.2"));
        let socket = socket.websocket(Some(ip("203.0.113.2")));
        let other = OpenRequest::new(cell.clone(), epoch).websocket(Some(ip("203.0.113.2")));

        let p = cell.presence(now());
        assert_eq!(
            p.visitors, 2,
            "same address twice, and v4-mapped v6, count once"
        );
        assert_eq!(p.websockets, 2);
        assert_eq!(p.websocket_visitors, 1);
        assert_eq!(p.open_requests, 1, "the page still streaming");

        drop(other);
        drop(page);
        let p = cell.presence(now());
        assert_eq!(
            (p.websockets, p.websocket_visitors, p.open_requests),
            (1, 1, 0)
        );
        drop(socket);
        assert_eq!(cell.presence(now()).websocket_visitors, 0);

        // Five minutes on, nobody is counted any more.
        assert_eq!(cell.presence(now() + VISITOR_WINDOW_MS + 1).visitors, 0);
    }

    /// `soli-proxy sleep`: a running app is stopped and marked asleep, so
    /// its next request starts it; a stopped one is only marked.
    #[tokio::test]
    async fn an_app_can_be_put_to_sleep_on_request() {
        let temp_dir = TempDir::new().unwrap();
        let sites = temp_dir.path().join("sites");
        for name in ["up.example.com", "down.example.com"] {
            site_with_app_infos(
                &sites,
                name,
                &format!("name = \"{name}\"\ndomain = \"{name}\"\nidle_timeout = 0\n"),
            );
        }
        let manager = test_manager(&temp_dir, &sites);
        manager.discover_apps_readonly().await.unwrap();
        mark_running(&manager, "up.example.com").await;

        manager.put_to_sleep("up.example.com").await.unwrap();
        assert!(manager.is_asleep("up.example.com"));
        let app = manager.get_app("up.example.com").await.unwrap();
        assert!(app.blue.pid.is_none() && app.green.pid.is_none());

        manager.put_to_sleep("down.example.com").await.unwrap();
        assert!(manager.is_asleep("down.example.com"));
        // Asleep already: nothing to do, no error.
        manager.put_to_sleep("down.example.com").await.unwrap();
        assert!(manager.put_to_sleep("nope.example.com").await.is_err());
    }

    /// After a proxy restart, an adopted app with no request since has been
    /// idle since its process started (its uptime), not since the restart:
    /// one up and unvisited for longer than `idle_timeout` sleeps at once.
    /// An app with no known start keeps the old rule: the clock starts now.
    #[tokio::test]
    async fn an_adopted_app_is_idle_since_it_came_up() {
        let temp_dir = TempDir::new().unwrap();
        let sites = temp_dir.path().join("sites");
        for name in ["old.example.com", "new.example.com"] {
            site_with_app_infos(
                &sites,
                name,
                &format!("name = \"{name}\"\ndomain = \"{name}\"\nidle_timeout = 60\n"),
            );
        }
        let manager = test_manager(&temp_dir, &sites);
        manager.discover_apps_readonly().await.unwrap();
        mark_running(&manager, "old.example.com").await;
        mark_running(&manager, "new.example.com").await;
        manager.adopted_since.lock().insert(
            "old.example.com".into(),
            std::time::SystemTime::now() - std::time::Duration::from_secs(600),
        );

        manager.reap_idle().await;
        assert!(manager.is_asleep("old.example.com"), "up 10 min, unvisited");
        assert!(
            !manager.is_asleep("new.example.com"),
            "no start known: clock starts now"
        );

        // A request is what counts once there is one.
        manager.adopted_since.lock().insert(
            "new.example.com".into(),
            std::time::SystemTime::now() - std::time::Duration::from_secs(600),
        );
        manager.note_activity("new.example.com").await;
        manager.reap_idle().await;
        assert!(!manager.is_asleep("new.example.com"), "just had a request");
    }

    /// A request still open — a streaming response, a WebSocket — keeps its
    /// app awake past `idle_timeout`; the idle clock restarts when it ends.
    #[tokio::test]
    async fn an_open_request_keeps_the_app_awake() {
        let temp_dir = TempDir::new().unwrap();
        let sites = temp_dir.path().join("sites");
        site_with_app_infos(
            &sites,
            "chat.example.com",
            "name = \"chat.example.com\"\ndomain = \"chat.example.com\"\nidle_timeout = 1\n",
        );
        let manager = test_manager(&temp_dir, &sites);
        manager.discover_apps_readonly().await.unwrap();
        mark_running(&manager, "chat.example.com").await;

        let target = manager
            .resolve_app_request("chat.example.com", &|_| true)
            .await
            .unwrap();
        let open = target.open.clone();
        drop(target);
        let cell = manager.activity_cell("chat.example.com");
        assert_eq!(
            cell.open(),
            1,
            "the clone counts, the dropped original does not"
        );

        // Well past the threshold, but the request is still open.
        cell.store(1, Ordering::Relaxed);
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        manager.reap_idle().await;
        assert!(!manager.is_asleep("chat.example.com"));

        // It ends: the clock restarts now, so the app is not idle yet...
        drop(open);
        assert_eq!(cell.open(), 0);
        manager.reap_idle().await;
        assert!(!manager.is_asleep("chat.example.com"));

        // ...and sleeps once the threshold passes with nothing open.
        cell.store(1, Ordering::Relaxed);
        manager.reap_idle().await;
        assert!(manager.is_asleep("chat.example.com"));
    }

    /// A probe that fails because the app was stopped on purpose meanwhile —
    /// the reaper putting it to sleep, a stop in progress, a new process in
    /// the slot — is not a health failure. It logged `Health check failed
    /// (1/3 before failover)` after every sleep in production.
    #[tokio::test]
    async fn a_probe_that_raced_a_stop_does_not_count() {
        let temp_dir = TempDir::new().unwrap();
        let sites = temp_dir.path().join("sites");
        site_with_app_infos(
            &sites,
            "nap.example.com",
            "name = \"nap.example.com\"\ndomain = \"nap.example.com\"\n",
        );
        let manager = test_manager(&temp_dir, &sites);
        manager.discover_apps_readonly().await.unwrap();
        mark_running(&manager, "nap.example.com").await;

        // Same process, nobody stopping it: the failure is real.
        assert!(!manager.stopped_since("nap.example.com", Some(4242)).await);

        manager.stopping.lock().insert("nap.example.com".into());
        assert!(manager.stopped_since("nap.example.com", Some(4242)).await);
        manager.stopping.lock().clear();

        manager.asleep.lock().insert("nap.example.com".into());
        assert!(manager.stopped_since("nap.example.com", Some(4242)).await);
        assert_eq!(manager.asleep_apps(), vec!["nap.example.com".to_string()]);
        manager.asleep.lock().clear();

        // The stop has finished: the slot no longer holds the probed process.
        manager.stop("nap.example.com").await.unwrap();
        assert!(manager.stopping.lock().is_empty(), "stop clears its marker");
        assert!(manager.stopped_since("nap.example.com", Some(4242)).await);
    }

    #[test]
    fn health_verdicts() {
        assert_eq!(health_verdict(200), HealthVerdict::Healthy);
        assert_eq!(health_verdict(204), HealthVerdict::Healthy);
        // Up, but the path is wrong: never a reason to restart the app.
        assert_eq!(health_verdict(404), HealthVerdict::Misconfigured(404));
        assert_eq!(health_verdict(401), HealthVerdict::Misconfigured(401));
        assert!(matches!(health_verdict(500), HealthVerdict::Failed(_)));
        assert!(matches!(health_verdict(503), HealthVerdict::Failed(_)));
    }

    /// One bad answer is not a dead app: failover waits for
    /// `health_failure_threshold` (3) consecutive failures.
    #[tokio::test]
    async fn health_failover_waits_for_consecutive_failures() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\n\
                              connection: close\r\n\r\n",
                        )
                        .await;
                });
            }
        });

        let temp_dir = TempDir::new().unwrap();
        let sites = temp_dir.path().join("sites");
        site_with_app_infos(
            &sites,
            "sick.example.com",
            "name = \"sick.example.com\"\nhealth_check = \"/health\"\n",
        );
        let manager = test_manager(&temp_dir, &sites);
        manager.discover_apps_readonly().await.unwrap();
        {
            let mut apps = manager.apps.lock().await;
            let app = apps.get_mut("sick.example.com").unwrap();
            app.blue.port = port;
            app.blue.pid = Some(4242);
            app.current_slot = "blue".to_string();
            manager.publish_routes(&apps);
        }

        for _ in 0..2 {
            manager.check_health().await;
            assert!(!manager.is_quarantined("sick.example.com"));
        }
        // The third failure fails over. This app has no start script, so the
        // failover's deploy fails and quarantines it — the observable sign
        // that it ran.
        manager.check_health().await;
        assert!(manager.is_quarantined("sick.example.com"));
    }

    /// An AppManager over `sites`, with its proxy.conf, config.toml and run
    /// directory inside `temp_dir`.
    fn test_manager(temp_dir: &TempDir, sites: &Path) -> AppManager {
        let config_manager = Arc::new(
            crate::config::ConfigManager::new(temp_dir.path().join("proxy.conf").to_str().unwrap())
                .unwrap(),
        );
        let port_manager =
            Arc::new(PortManager::new(temp_dir.path().join("run").to_str().unwrap()).unwrap());
        AppManager::new(sites.to_str().unwrap(), port_manager, config_manager, false).unwrap()
    }

    /// At startup, an app that is not running and may sleep is left asleep
    /// for its first request to wake, instead of being started with all the
    /// others; the next discovery does not put anything to sleep.
    #[tokio::test]
    async fn the_first_discovery_leaves_sleepy_apps_asleep() {
        let temp_dir = TempDir::new().unwrap();
        let sites = temp_dir.path().join("sites");
        for name in ["blog.example.com", "shop.example.com"] {
            site_with_app_infos(
                &sites,
                name,
                &format!("name = \"{name}\"\ndomain = \"{name}\"\nstart_script = \"sleep 60\"\n"),
            );
        }
        let manager = test_manager(&temp_dir, &sites);
        manager.discover_apps().await.unwrap();
        let mut asleep = manager.asleep_apps();
        asleep.sort();
        assert_eq!(asleep, vec!["blog.example.com", "shop.example.com"]);
        for name in ["blog.example.com", "shop.example.com"] {
            let app = manager.get_app(name).await.unwrap();
            assert!(
                app.blue.pid.is_none() && app.green.pid.is_none(),
                "{name} was started"
            );
        }
        // The routing table still claims their hosts, for the wake.
        let mut hosts = manager.app_hosts();
        hosts.sort();
        assert!(hosts.contains(&"shop.example.com".to_string()));

        // A rediscovery (a site edited) leaves the state alone.
        manager.asleep.lock().remove("blog.example.com");
        manager.discover_apps().await.unwrap();
        assert_eq!(manager.asleep_apps(), vec!["shop.example.com".to_string()]);
    }

    /// Under `--dev` nothing starts on its own: an app that never sleeps
    /// (`idle_timeout = 0`, the usual sign of jobs or crons) waits for its
    /// first request like the others, and so does a site added later.
    #[tokio::test]
    async fn dev_mode_starts_no_app_on_its_own() {
        let temp_dir = TempDir::new().unwrap();
        let sites = temp_dir.path().join("sites");
        site_with_app_infos(
            &sites,
            "blog.example.com",
            "name = \"blog.example.com\"\ndomain = \"blog.example.com\"\nstart_script = \"sleep 60\"\n",
        );
        site_with_app_infos(
            &sites,
            "jobs.example.com",
            "name = \"jobs.example.com\"\ndomain = \"jobs.example.com\"\n\
             start_script = \"sleep 60\"\nidle_timeout = 0\n",
        );
        let config_manager = Arc::new(
            crate::config::ConfigManager::new(temp_dir.path().join("proxy.conf").to_str().unwrap())
                .unwrap(),
        );
        let port_manager =
            Arc::new(PortManager::new(temp_dir.path().join("run").to_str().unwrap()).unwrap());
        let manager =
            AppManager::new(sites.to_str().unwrap(), port_manager, config_manager, true).unwrap();

        manager.discover_apps().await.unwrap();
        let mut asleep = manager.asleep_apps();
        asleep.sort();
        assert_eq!(asleep, vec!["blog.example.com", "jobs.example.com"]);

        // A site added after startup is not started either.
        site_with_app_infos(
            &sites,
            "new.example.com",
            "name = \"new.example.com\"\ndomain = \"new.example.com\"\nstart_script = \"sleep 60\"\n",
        );
        manager.discover_apps().await.unwrap();
        assert!(manager.is_asleep("new.example.com"));
        for name in ["blog.example.com", "jobs.example.com", "new.example.com"] {
            let app = manager.get_app(name).await.unwrap();
            assert!(
                app.blue.pid.is_none() && app.green.pid.is_none(),
                "{name} was started"
            );
        }
    }

    /// `maintenance.flag`, `error_pages/` and `compress` reach the routing
    /// table, and a rediscovery after the flag goes away clears it.
    #[tokio::test]
    async fn site_response_settings_reach_the_routing_table() {
        let temp_dir = TempDir::new().unwrap();
        let sites = temp_dir.path().join("sites");
        let site = site_with_app_infos(
            &sites,
            "shop.example.com",
            "name = \"shop.example.com\"\ndomain = \"shop.example.com\"\ncompress = false\n",
        );
        std::fs::create_dir(site.join("error_pages")).unwrap();
        std::fs::write(site.join("error_pages/502.html"), "shop 502").unwrap();
        std::fs::write(site.join(MAINTENANCE_FLAG), "").unwrap();
        site_with_app_infos(
            &sites,
            "plain.example.com",
            "name = \"plain.example.com\"\ndomain = \"plain.example.com\"\n",
        );

        let manager = test_manager(&temp_dir, &sites);
        manager.discover_apps_readonly().await.unwrap();
        assert!(manager.any_maintenance_flag());
        assert!(manager.any_error_pages());
        let routes = manager.routes();
        let shop = routes.get("shop.example.com").unwrap();
        assert!(shop.maintenance);
        assert_eq!(shop.compress, Some(false));
        assert_eq!(
            shop.error_pages.as_ref().unwrap().for_status(502),
            Some("shop 502")
        );
        let plain = routes.get("plain.example.com").unwrap();
        assert!(!plain.maintenance && plain.error_pages.is_none() && plain.compress.is_none());

        mark_running(&manager, "shop.example.com").await;
        let resolved = manager
            .resolve_app_request("shop.example.com", &|_| true)
            .await
            .unwrap();
        assert_eq!(resolved.compress, Some(false));

        std::fs::remove_file(site.join(MAINTENANCE_FLAG)).unwrap();
        manager.discover_apps_readonly().await.unwrap();
        assert!(!manager.any_maintenance_flag());
        assert!(
            !manager
                .routes()
                .get("shop.example.com")
                .unwrap()
                .maintenance
        );
    }

    /// A tenant may opt its app out of compression, never into it.
    #[test]
    fn multi_tenant_compress_opt_in_is_ignored() {
        let temp_dir = TempDir::new().unwrap();
        let on = site_with_app_infos(temp_dir.path(), "on.example.com", "compress = true\n");
        let off = site_with_app_infos(temp_dir.path(), "off.example.com", "compress = false\n");
        let load = |p: &Path, mt| AppInfo::from_path(p, false, mt).unwrap().config.compress;
        assert_eq!(load(&on, true), None);
        assert_eq!(load(&on, false), Some(true));
        assert_eq!(load(&off, true), Some(false));
    }

    /// Give `name` a live blue slot, as a deploy would.
    /// A request arriving while another one's wake is in flight — asleep
    /// already cleared, process up or not, health check pending — is held
    /// until the deploy has switched traffic, never answered 421. Neither a
    /// PID alone nor "not asleep" means the app serves.
    #[tokio::test]
    async fn a_request_during_a_wake_waits_for_the_switch() {
        let temp_dir = TempDir::new().unwrap();
        let sites = temp_dir.path().join("sites");
        let name = "nap.example.com";
        site_with_app_infos(
            &sites,
            name,
            &format!("name = \"{name}\"\ndomain = \"{name}\"\n"),
        );
        let manager = Arc::new(test_manager(&temp_dir, &sites));
        manager.discover_apps_readonly().await.unwrap();

        // The state deploy() leaves while it waits for the health check.
        assert!(manager.deployment_manager.mark_deploying(name));
        manager.waking.lock().insert(name.to_string());

        let held = {
            let manager = manager.clone();
            tokio::spawn(async move { manager.resolve_app_target(name).await })
        };
        // The process exists, but its health check has not passed.
        {
            let mut apps = manager.apps.lock().await;
            apps.get_mut(name).unwrap().blue.pid = Some(4242);
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(!held.is_finished(), "answered before the switch");

        // Health check passed, traffic switched, deploy returns.
        mark_running(&manager, name).await;
        manager.waking.lock().remove(name);
        manager.deployment_manager.unmark_deploying(name);

        let target = tokio::time::timeout(std::time::Duration::from_secs(2), held)
            .await
            .expect("still held after the switch")
            .unwrap();
        assert!(target.is_some(), "421 for a request held during a wake");
    }

    async fn mark_running(manager: &AppManager, name: &str) {
        let mut apps = manager.apps.lock().await;
        let app = apps.get_mut(name).unwrap();
        app.blue.pid = Some(4242);
        app.blue.status = InstanceStatus::Running;
        app.current_slot = "blue".to_string();
        manager.publish_routes(&apps);
    }

    /// its own path and start command instead of inheriting the second's.
    #[tokio::test]
    async fn duplicate_app_name_keeps_first_directory() {
        let temp_dir = TempDir::new().unwrap();
        let sites = temp_dir.path().join("sites");
        let first = site_with_app_infos(
            &sites,
            "aaa.example.com",
            "name = \"shared.example.com\"\nstart_script = \"./first\"\n",
        );
        site_with_app_infos(
            &sites,
            "zzz.example.com",
            "name = \"shared.example.com\"\nstart_script = \"./second\"\n",
        );

        let config_manager = Arc::new(
            crate::config::ConfigManager::new(temp_dir.path().join("proxy.conf").to_str().unwrap())
                .unwrap(),
        );
        let port_manager =
            Arc::new(PortManager::new(temp_dir.path().join("run").to_str().unwrap()).unwrap());
        let manager =
            AppManager::new(sites.to_str().unwrap(), port_manager, config_manager, false).unwrap();

        // Twice: a rescan must not let the second directory in either.
        for _ in 0..2 {
            manager.discover_apps_readonly().await.unwrap();
            let app = manager.get_app("shared.example.com").await.unwrap();
            assert_eq!(app.path, first);
            assert_eq!(app.config.start_script.as_deref(), Some("./first"));
            assert_eq!(manager.list_apps().await.len(), 1);
        }
    }

    #[test]
    fn test_no_override_when_start_script_set() {
        let temp_dir = TempDir::new().unwrap();
        let app_path = temp_dir.path().join("myapp.example.com");
        std::fs::create_dir_all(&app_path).unwrap();
        std::fs::write(app_path.join("luaonbeans.org"), b"").unwrap();

        let app_infos = r#"
name = "myapp.example.com"
domain = "myapp.example.com"
start_script = "./custom-start.sh"
health_check = "/health"
graceful_timeout = 30
port_range_start = 20000
port_range_end = 30000
"#;
        std::fs::write(app_path.join("app.infos"), app_infos).unwrap();

        let app_info = AppInfo::from_path(&app_path, false, false).unwrap();
        assert_eq!(
            app_info.config.start_script,
            Some("./custom-start.sh".to_string())
        );
        assert_eq!(app_info.config.health_check, Some("/health".to_string()));
    }

    #[test]
    fn test_soli_auto_detected_uses_readiness_probe() {
        // An auto-detected Soli app (app/ + app/models/, no explicit
        // start_script) must gate promotion on the built-in `/up` readiness
        // probe, not a bare liveness check — otherwise blue/green switches
        // traffic into the cold session-connection window.
        let temp_dir = TempDir::new().unwrap();
        let app_path = temp_dir.path().join("myapp.example.com");
        std::fs::create_dir_all(app_path.join("app/models")).unwrap();

        let app_info = AppInfo::from_path(&app_path, false, false).unwrap();
        assert_eq!(
            app_info.config.start_script,
            Some("soli serve . --port $PORT --workers $WORKERS".to_string())
        );
        assert_eq!(app_info.config.health_check, Some("/up".to_string()));
    }

    #[test]
    fn test_no_detection_without_luaonbeans_or_app_infos() {
        let temp_dir = TempDir::new().unwrap();
        let app_path = temp_dir.path().join("emptyapp.example.com");
        std::fs::create_dir_all(&app_path).unwrap();

        let app_info = AppInfo::from_path(&app_path, false, false).unwrap();
        assert_eq!(app_info.config.name, "emptyapp.example.com");
        assert!(app_info.config.start_script.is_none());
        assert_eq!(app_info.config.health_check, Some("/health".to_string()));
    }

    #[test]
    fn test_health_check_default_path() {
        let temp_dir = TempDir::new().unwrap();
        let app_path = temp_dir.path().join("myapp.example.com");
        std::fs::create_dir_all(&app_path).unwrap();

        let app_info = AppInfo::from_path(&app_path, false, false).unwrap();
        assert_eq!(app_info.config.health_check, Some("/health".to_string()));
    }

    #[test]
    fn test_health_check_custom_path() {
        let temp_dir = TempDir::new().unwrap();
        let app_path = temp_dir.path().join("myapp.example.com");
        std::fs::create_dir_all(&app_path).unwrap();

        let app_infos = r#"
name = "myapp.example.com"
domain = "myapp.example.com"
health_check = "/status"
"#;
        std::fs::write(app_path.join("app.infos"), app_infos).unwrap();

        let app_info = AppInfo::from_path(&app_path, false, false).unwrap();
        assert_eq!(app_info.config.health_check, Some("/status".to_string()));
    }

    // --- restart trigger file ---

    fn at(secs: u64) -> Option<SystemTime> {
        Some(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(secs))
    }

    #[test]
    fn test_trigger_first_poll_records_baseline_without_firing() {
        // A daemon restart must not redeploy every site that already has a
        // trigger file sitting on disk.
        let (fire, remember) = trigger_decision(None, at(1000));
        assert!(!fire);
        assert_eq!(remember, at(1000));

        // Same when the file is absent.
        let (fire, remember) = trigger_decision(None, None);
        assert!(!fire);
        assert_eq!(remember, None);
    }

    #[test]
    fn test_trigger_fires_when_file_appears() {
        let baseline = None;
        let (fire, remember) = trigger_decision(Some(&baseline), at(1000));
        assert!(fire);
        assert_eq!(remember, at(1000));
    }

    #[test]
    fn test_trigger_fires_when_mtime_changes() {
        let baseline = at(1000);
        let (fire, _) = trigger_decision(Some(&baseline), at(1001));
        assert!(fire);
    }

    #[test]
    fn test_trigger_quiet_when_mtime_unchanged() {
        let baseline = at(1000);
        let (fire, remember) = trigger_decision(Some(&baseline), at(1000));
        assert!(!fire);
        assert_eq!(remember, at(1000));
    }

    #[test]
    fn test_trigger_quiet_when_file_removed() {
        let baseline = at(1000);
        let (fire, remember) = trigger_decision(Some(&baseline), None);
        assert!(!fire, "removing the trigger file must not deploy");
        assert_eq!(remember, None);
    }

    #[test]
    fn test_trigger_fires_again_after_file_removed_and_recreated() {
        let baseline = None; // recorded after the removal above
        let (fire, _) = trigger_decision(Some(&baseline), at(2000));
        assert!(fire);
    }

    // --- affected_app_names ---

    /// Outside dev mode the watcher reacts to sites appearing, disappearing
    /// or being renamed, and to `app.infos` — not to a tenant's other writes.
    #[test]
    fn watcher_reacts_only_to_what_discovery_reads() {
        use notify::event::{CreateKind, DataChange, MetadataKind, ModifyKind, RemoveKind};
        use notify::EventKind;
        let create = EventKind::Create(CreateKind::Any);
        let write = EventKind::Modify(ModifyKind::Data(DataChange::Any));
        let rename = EventKind::Modify(ModifyKind::Name(notify::event::RenameMode::Any));

        assert!(watch_event_is_relevant(
            Path::new("new.example.com"),
            &create
        ));
        assert!(watch_event_is_relevant(
            Path::new("old.example.com"),
            &EventKind::Remove(RemoveKind::Any)
        ));
        assert!(watch_event_is_relevant(
            Path::new("moved.example.com"),
            &rename
        ));
        assert!(!watch_event_is_relevant(
            Path::new("app.example.com"),
            &EventKind::Modify(ModifyKind::Metadata(MetadataKind::Any))
        ));

        assert!(watch_event_is_relevant(
            Path::new("app.example.com/app.infos"),
            &write
        ));
        assert!(watch_event_is_relevant(
            Path::new("app.example.com/app.infos"),
            &rename
        ));
        assert!(!watch_event_is_relevant(
            Path::new("app.example.com/index.html"),
            &write
        ));
        assert!(!watch_event_is_relevant(
            Path::new("app.example.com/restart.txt"),
            &create
        ));
        assert!(watch_event_is_relevant(
            Path::new("app.example.com/maintenance.flag"),
            &create
        ));
        assert!(watch_event_is_relevant(
            Path::new("app.example.com/maintenance.flag"),
            &EventKind::Remove(RemoveKind::Any)
        ));
        assert!(!watch_event_is_relevant(
            Path::new("app.example.com/deep/app.infos"),
            &create
        ));
    }

    #[test]
    fn test_watch_roots_match_absolute_event_paths_for_a_relative_sites_dir() {
        let relative = PathBuf::from("./sites");
        let roots = watch_roots(&relative, &relative);
        let event_path = std::env::current_dir()
            .unwrap()
            .join("sites/new.example.test");
        let stripped = roots
            .iter()
            .find_map(|root| event_path.strip_prefix(root).ok());
        assert_eq!(stripped, Some(Path::new("new.example.test")));
    }

    #[test]
    fn test_affected_app_names_skips_top_level_trigger_file() {
        let sites_dir = PathBuf::from("/srv/sites");
        let paths: HashSet<PathBuf> = [sites_dir.join("foo.example.com/restart.txt")]
            .into_iter()
            .collect();
        // The poller owns the trigger file; the dev watcher must not also
        // restart real-directory sites like _admin.
        assert!(affected_app_names(&sites_dir, &paths, "restart.txt").is_empty());
    }

    #[test]
    fn test_affected_app_names_still_detects_code_changes() {
        let sites_dir = PathBuf::from("/srv/sites");
        let paths: HashSet<PathBuf> = [
            sites_dir.join("foo.example.com/app/models/user.lua"),
            sites_dir.join("foo.example.com/restart.txt"),
        ]
        .into_iter()
        .collect();
        let names = affected_app_names(&sites_dir, &paths, "restart.txt");
        assert_eq!(names.len(), 1);
        assert!(names.contains("foo.example.com"));
    }

    #[test]
    fn test_affected_app_names_skips_sqlite_databases() {
        let sites_dir = PathBuf::from("/sites");
        for file in [
            "db/development.sqlite3",
            "db/development.sqlite3-wal",
            "db/development.sqlite3-shm",
            "db/development.sqlite3-journal",
            "storage/app.sqlite",
            "data.db",
            "data.db-wal",
            "data.db3",
        ] {
            let paths = HashSet::from([sites_dir.join("shop").join(file)]);
            assert!(
                affected_app_names(&sites_dir, &paths, "restart.txt").is_empty(),
                "{file} must not restart the app"
            );
        }
    }

    #[test]
    fn test_affected_app_names_keeps_code_next_to_a_database() {
        let sites_dir = PathBuf::from("/sites");
        for file in [
            "db/migrations/001_create_posts.sl",
            "db/seeds.sl",
            "app/models/sqlite.sl",
            "config/db",
            "public/js/draft-journal",
        ] {
            let paths = HashSet::from([
                sites_dir.join("shop/db/development.sqlite3-wal"),
                sites_dir.join("shop").join(file),
            ]);
            assert_eq!(
                affected_app_names(&sites_dir, &paths, "restart.txt"),
                HashSet::from(["shop".to_string()]),
                "{file} must restart the app"
            );
        }
    }

    #[test]
    fn test_affected_app_names_skips_what_a_running_app_writes() {
        let sites_dir = PathBuf::from("/sites");
        let paths: HashSet<PathBuf> = [
            sites_dir.join("desk/var"),
            sites_dir.join("desk/var/worker.lock"),
            sites_dir.join("desk/var/2/checkout/app/models/post.sl"),
            sites_dir.join("shop/storage/attachments/ab/photo.png"),
            sites_dir.join("desk/bin/__pycache__/desk.cpython-314.pyc"),
        ]
        .into_iter()
        .collect();
        let names = affected_app_names(&sites_dir, &paths, "restart.txt");
        assert!(names.is_empty(), "restarted: {names:?}");
    }

    #[test]
    fn test_affected_app_names_keeps_code_in_a_directory_named_storage() {
        let sites_dir = PathBuf::from("/sites");
        for file in [
            "app/services/storage/upload.sl",
            "app/views/var/index.html.slv",
            "storage.sl",
        ] {
            let paths = HashSet::from([sites_dir.join("shop").join(file)]);
            assert_eq!(
                affected_app_names(&sites_dir, &paths, "restart.txt"),
                HashSet::from(["shop".to_string()]),
                "{file} must restart the app"
            );
        }
    }

    #[test]
    fn test_affected_app_names_trigger_file_name_is_configurable() {
        let sites_dir = PathBuf::from("/srv/sites");
        let paths: HashSet<PathBuf> = [sites_dir.join("foo.example.com/.deploy")]
            .into_iter()
            .collect();
        assert!(affected_app_names(&sites_dir, &paths, ".deploy").is_empty());
        // ...and is not skipped under a different configured name.
        assert!(!affected_app_names(&sites_dir, &paths, "restart.txt").is_empty());
    }

    // --- process lookup, probing and state ---

    /// The PID behind a listening port is found both through `ss` and by
    /// the `/proc/net/tcp` inode scan; a port nobody listens on has none.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_pid_listening_on_a_port_is_this_process() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let me = std::process::id();
        assert_eq!(find_pid_by_proc_net(port), Some(me));
        assert_eq!(find_pid_by_port(port), Some(me));
        drop(listener);
        assert_eq!(find_pid_by_proc_net(port), None);
    }

    /// `run/app_state.json` restores the live slot of the apps it names and
    /// ignores the ones this proxy does not know and values that are not
    /// slot names.
    #[test]
    fn app_state_restores_the_live_slot_of_known_apps() {
        let temp_dir = TempDir::new().unwrap();
        let mut apps = HashMap::new();
        for name in ["a.example.com", "b.example.com"] {
            let path = site_with_app_infos(temp_dir.path(), name, "");
            apps.insert(
                name.to_string(),
                AppInfo::from_path(&path, false, false).unwrap(),
            );
        }
        let state: serde_json::Map<String, serde_json::Value> = serde_json::from_str(
            r#"{"a.example.com": "green", "b.example.com": 7, "ghost.example.com": "green"}"#,
        )
        .unwrap();
        apply_app_state(&mut apps, &state);
        assert_eq!(apps["a.example.com"].current_slot, "green");
        assert_eq!(apps["b.example.com"].current_slot, "blue");
        assert_eq!(apps.len(), 2, "no entry made up for an unknown app");
    }

    /// Probing (the TUI's view of a daemon it did not start): a slot whose
    /// port answers is running, with the PID listening on it, and becomes
    /// routable; one whose port is closed is stopped. `refresh_pids` drops a
    /// PID that no longer exists and finds the listener again.
    #[tokio::test]
    async fn probing_marks_the_slots_that_answer() {
        let temp_dir = TempDir::new().unwrap();
        let sites = temp_dir.path().join("sites");
        let name = "probe.example.com";
        site_with_app_infos(
            &sites,
            name,
            &format!("name = \"{name}\"\ndomain = \"{name}\"\n"),
        );
        let manager = test_manager(&temp_dir, &sites);
        manager.discover_apps_readonly().await.unwrap();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let up = listener.local_addr().unwrap().port();
        let down = portpicker::pick_unused_port().unwrap();
        let me = std::process::id();
        {
            let mut apps = manager.apps.lock().await;
            let app = apps.get_mut(name).unwrap();
            app.blue.port = up;
            app.green.port = down;
            app.green.pid = Some(4_000_000);
            app.green.status = InstanceStatus::Running;
        }

        let m = manager.clone();
        tokio::task::spawn_blocking(move || m.probe_running_apps())
            .await
            .unwrap();
        let app = manager.get_app(name).await.unwrap();
        assert_eq!(app.blue.status, InstanceStatus::Running);
        assert_eq!(app.blue.pid, Some(me));
        assert_eq!(app.green.status, InstanceStatus::Stopped);
        assert_eq!(app.green.pid, None);
        let routed = manager.resolve_app_request(name, &|_| true).await.unwrap();
        assert_eq!(routed.target.url.port(), Some(up));

        // A PID that is gone is dropped and the listener found again; a slot
        // believed running with nothing on its port is stopped.
        {
            let mut apps = manager.apps.lock().await;
            let app = apps.get_mut(name).unwrap();
            app.blue.pid = Some(4_000_000);
            app.green.status = InstanceStatus::Running;
        }
        let m = manager.clone();
        let listed = tokio::task::spawn_blocking(move || {
            m.refresh_pids();
            m.list_apps_sync()
        })
        .await
        .unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].blue.pid, Some(me));
        assert_eq!(listed[0].green.status, InstanceStatus::Stopped);
        drop(listener);
    }

    /// Per-app system metrics cover each slot with a live PID, and only
    /// those; `running_pids` lists them by app.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn system_metrics_cover_the_slots_with_a_process() {
        let temp_dir = TempDir::new().unwrap();
        let sites = temp_dir.path().join("sites");
        let name = "metrics.example.com";
        site_with_app_infos(&sites, name, &format!("name = \"{name}\"\n"));
        let manager = test_manager(&temp_dir, &sites);
        manager.discover_apps_readonly().await.unwrap();
        let me = std::process::id();
        manager.apps.lock().await.get_mut(name).unwrap().blue.pid = Some(me);

        let metrics = AppMetrics::new();
        let report = manager.get_system_metrics(&metrics).await;
        let slots = report[name].as_object().unwrap();
        assert!(slots.contains_key("blue"));
        assert!(!slots.contains_key("green"));
        assert!(slots["blue"]["memory_rss_bytes"].as_u64().unwrap() > 0);
        assert_eq!(manager.running_pids().await[name], vec![me]);
    }

    /// `allocate_ports` hands an app two distinct ports from the configured
    /// range, the same two on every call, and remembers whose they are.
    #[tokio::test]
    async fn allocated_ports_are_stable_and_attributed() {
        let temp_dir = TempDir::new().unwrap();
        let sites = temp_dir.path().join("sites");
        let manager = test_manager(&temp_dir, &sites);
        let (blue, green) = manager.allocate_ports("ports.example.com").await.unwrap();
        assert_ne!(blue, green);
        let (start, end) = manager.port_range;
        assert!((start..=end).contains(&blue) && (start..=end).contains(&green));
        assert_eq!(
            manager.allocate_ports("ports.example.com").await.unwrap(),
            (blue, green)
        );
        assert_eq!(
            manager.get_app_name(green).await.as_deref(),
            Some("ports.example.com")
        );
        assert_eq!(manager.get_app_name(1).await, None);
    }

    // --- wake, failover, triggers ---

    /// `wake` refuses an unknown app, reports an app that is neither asleep
    /// nor running (a wake that already failed) instead of deploying it
    /// again, clears the flag of an asleep app that is in fact running, and
    /// returns the deploy's error when the start fails.
    #[tokio::test]
    async fn wake_reports_what_it_cannot_do() {
        let temp_dir = TempDir::new().unwrap();
        let sites = temp_dir.path().join("sites");
        for name in ["up.example.com", "down.example.com"] {
            site_with_app_infos(
                &sites,
                name,
                &format!("name = \"{name}\"\ndomain = \"{name}\"\n"),
            );
        }
        let manager = test_manager(&temp_dir, &sites);
        manager.discover_apps_readonly().await.unwrap();

        let err = manager.wake("nope.example.com").await.unwrap_err();
        assert!(err.to_string().contains("App not found"), "{err}");

        let err = manager.wake("down.example.com").await.unwrap_err();
        assert!(err.to_string().contains("did not come up"), "{err}");
        assert!(!manager.is_quarantined("down.example.com"), "no deploy ran");

        mark_running(&manager, "up.example.com").await;
        manager.asleep.lock().insert("up.example.com".into());
        manager.wake("up.example.com").await.unwrap();
        assert!(!manager.is_asleep("up.example.com"));

        // Asleep, not running, nothing to start it with.
        manager.asleep.lock().insert("down.example.com".into());
        assert!(!manager.wake_if_asleep("down.example.com").await);
        assert!(!manager.is_asleep("down.example.com"));
        assert!(!manager.is_waking("down.example.com"));
        assert!(manager.is_quarantined("down.example.com"));
    }

    /// A request during a wake waits for its end, even once the route points
    /// at the slot: the wake starts the app on its current slot, which has a
    /// PID (and so a target) before it listens. Forwarded at once, such a
    /// request met a closed port and was answered 502.
    #[tokio::test]
    async fn a_request_during_a_wake_waits_for_it_to_finish() {
        let temp_dir = TempDir::new().unwrap();
        let sites = temp_dir.path().join("sites");
        let name = "waking.example.com";
        site_with_app_infos(
            &sites,
            name,
            &format!("name = \"{name}\"\ndomain = \"{name}\"\n"),
        );
        let manager = test_manager(&temp_dir, &sites);
        manager.discover_apps_readonly().await.unwrap();

        // Mid-wake: the process is started, its port published, not healthy.
        manager.waking.lock().insert(name.into());
        mark_running(&manager, name).await;
        assert!(manager
            .serving_route(name, StaticRoute::None)
            .unwrap()
            .target
            .is_some());

        let m = manager.clone();
        let held = tokio::spawn(async move { m.resolve_app_request(name, &|_| true).await });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(!held.is_finished(), "forwarded before the wake finished");

        manager.waking.lock().remove(name);
        let routed = tokio::time::timeout(std::time::Duration::from_secs(5), held)
            .await
            .expect("still held after the wake")
            .unwrap()
            .expect("no target once awake");
        assert_eq!(routed.app.as_deref(), Some(name));
    }

    /// Failover, restart and rollback of an app the manager does not know
    /// are errors, not silent successes.
    #[tokio::test]
    async fn slot_moves_of_an_unknown_app_are_errors() {
        let temp_dir = TempDir::new().unwrap();
        let sites = temp_dir.path().join("sites");
        let manager = test_manager(&temp_dir, &sites);
        for result in [
            manager.failover("nope.example.com").await,
            manager.restart("nope.example.com").await,
            manager.rollback("nope.example.com").await,
            manager.deploy("nope.example.com", "blue").await,
        ] {
            let err = result.unwrap_err().to_string();
            assert!(err.contains("App not found: nope.example.com"), "{err}");
        }
    }

    /// A request-triggered failover is skipped while a deploy is in progress
    /// and while the app is quarantined; otherwise it deploys the other
    /// slot — here, an app with no start script, which the failed start
    /// quarantines.
    #[tokio::test]
    async fn a_request_triggered_failover_respects_deploys_and_quarantine() {
        let temp_dir = TempDir::new().unwrap();
        let sites = temp_dir.path().join("sites");
        let name = "flaky.example.com";
        site_with_app_infos(
            &sites,
            name,
            &format!("name = \"{name}\"\ndomain = \"{name}\"\n"),
        );
        let manager = test_manager(&temp_dir, &sites);
        manager.discover_apps_readonly().await.unwrap();
        mark_running(&manager, name).await;
        let mut events = manager.subscribe();

        // A current-thread runtime: each spawned failover runs during the
        // sleep that follows it, while its condition still holds.
        assert!(manager.deployment_manager.mark_deploying(name));
        manager.trigger_async_failover(name.to_string());
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        manager.deployment_manager.unmark_deploying(name);
        manager.quarantined.lock().insert(name.to_string());
        manager.trigger_async_failover(name.to_string());
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(
            events.try_recv().is_err(),
            "no deploy started while deploying or quarantined"
        );

        manager.quarantined.lock().clear();
        manager.trigger_async_failover(name.to_string());
        let event = tokio::time::timeout(std::time::Duration::from_secs(5), events.recv())
            .await
            .expect("a failover deploy")
            .unwrap();
        assert!(
            matches!(&event, AppEvent::DeployStage { slot, from, stage, .. }
                if slot == "green" && from == "blue" && stage == "start"),
            "{event:?}"
        );
        for _ in 0..100 {
            if manager.is_quarantined(name) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(manager.is_quarantined(name));
        let app = manager.get_app(name).await.unwrap();
        assert_eq!(app.current_slot, "blue", "the live slot keeps serving");
        assert_eq!(app.green.status, InstanceStatus::Failed);
    }

    /// The trigger poller watches only apps with a start script, forgets
    /// apps that are gone, and consumes a touch that lands while a deploy is
    /// running — it is not replayed once the deploy finishes.
    #[tokio::test]
    async fn a_trigger_during_a_deploy_is_not_replayed() {
        let temp_dir = TempDir::new().unwrap();
        let sites = temp_dir.path().join("sites");
        let name = "busy.example.com";
        let site = site_with_app_infos(
            &sites,
            name,
            &format!("name = \"{name}\"\nstart_script = \"./never\"\n"),
        );
        site_with_app_infos(
            &sites,
            "static.example.com",
            "name = \"static.example.com\"\n",
        );
        let manager = test_manager(&temp_dir, &sites);
        manager.discover_apps_readonly().await.unwrap();
        let mut events = manager.subscribe();

        manager.check_restart_triggers().await;
        assert_eq!(
            manager.restart_triggers.lock().keys().collect::<Vec<_>>(),
            vec![name],
            "only apps with a start script are polled"
        );

        std::fs::write(site.join("restart.txt"), "").unwrap();
        assert!(manager.deployment_manager.mark_deploying(name));
        manager.check_restart_triggers().await;
        manager.deployment_manager.unmark_deploying(name);
        manager.check_restart_triggers().await;
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(events.try_recv().is_err(), "no deploy was started");
        assert!(manager.restart_triggers.lock()[name].is_some());

        std::fs::remove_dir_all(&site).unwrap();
        manager.discover_apps_readonly().await.unwrap();
        manager.check_restart_triggers().await;
        assert!(manager.restart_triggers.lock().is_empty());
    }

    // --- routable domains and presence ---

    /// A sleeping app has no process, but its hosts stay routable — every
    /// one a request may arrive on, `www.`-less and `.test` twins included —
    /// so its certificate is kept and the first request can wake it. Awake
    /// and stopped, only its redirect hosts remain.
    #[tokio::test]
    async fn a_sleeping_app_keeps_its_hosts_routable() {
        let temp_dir = TempDir::new().unwrap();
        let sites = temp_dir.path().join("sites");
        site_with_app_infos(
            &sites,
            "shop.example.com",
            "name = \"shop.example.com\"\ndomain = \"www.shop.example.com\"\n\
             domains = [\"shop.example.net\"]\nredirect_from = [\"old-shop.example.com\"]\n",
        );
        let config_manager = Arc::new(
            crate::config::ConfigManager::new(temp_dir.path().join("proxy.conf").to_str().unwrap())
                .unwrap(),
        );
        let port_manager =
            Arc::new(PortManager::new(temp_dir.path().join("run").to_str().unwrap()).unwrap());
        let manager =
            AppManager::new(sites.to_str().unwrap(), port_manager, config_manager, true).unwrap();
        manager.discover_apps_readonly().await.unwrap();

        assert_eq!(
            manager.all_routable_domains().await,
            vec!["old-shop.example.com".to_string()]
        );

        manager.asleep.lock().insert("shop.example.com".into());
        let domains = manager.all_routable_domains().await;
        for host in [
            "www.shop.example.com",
            "shop.example.com",
            "www.shop.example.test",
            "shop.example.net",
            "shop.example.test",
            "old-shop.example.com",
        ] {
            assert!(domains.contains(&host.to_string()), "{host} in {domains:?}");
        }
    }

    /// `presence` reports, per app, the visitors and open requests of the
    /// requests routed to it.
    #[tokio::test]
    async fn presence_follows_routed_requests() {
        let temp_dir = TempDir::new().unwrap();
        let sites = temp_dir.path().join("sites");
        let name = "busy.example.com";
        site_with_app_infos(
            &sites,
            name,
            &format!("name = \"{name}\"\ndomain = \"{name}\"\n"),
        );
        let manager = test_manager(&temp_dir, &sites);
        manager.discover_apps_readonly().await.unwrap();
        mark_running(&manager, name).await;

        let target = manager.resolve_app_request(name, &|_| true).await.unwrap();
        let open = target.open.unwrap();
        open.note_visitor("203.0.113.9".parse().unwrap());
        let presence = manager.presence();
        assert_eq!(presence[name].visitors, 1);
        assert_eq!(presence[name].open_requests, 1);
        drop(open);
        assert_eq!(manager.presence()[name].open_requests, 0);
    }

    /// A health check that passes, or answers 4xx (the app is up, its
    /// health path is wrong), clears the failure count; an app being
    /// deployed, quarantined or asleep is not probed at all.
    #[tokio::test]
    async fn health_checks_reset_failures_and_skip_apps_not_to_probe() {
        use std::sync::atomic::AtomicU16;
        let status = Arc::new(AtomicU16::new(200));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let answer = status.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let code = answer.load(Ordering::Relaxed);
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock
                        .write_all(
                            format!(
                                "HTTP/1.1 {code} X\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                            )
                            .as_bytes(),
                        )
                        .await;
                });
            }
        });

        let temp_dir = TempDir::new().unwrap();
        let sites = temp_dir.path().join("sites");
        let name = "probed.example.com";
        site_with_app_infos(
            &sites,
            name,
            &format!("name = \"{name}\"\nhealth_check = \"/health\"\n"),
        );
        let manager = test_manager(&temp_dir, &sites);
        manager.discover_apps_readonly().await.unwrap();
        {
            let mut apps = manager.apps.lock().await;
            let app = apps.get_mut(name).unwrap();
            app.blue.port = port;
            app.blue.pid = Some(4242);
            manager.publish_routes(&apps);
        }
        let failures = |m: &AppManager| m.health_failures.lock().get(name).copied();

        manager.health_failures.lock().insert(name.into(), 2);
        manager.check_health().await;
        assert_eq!(failures(&manager), None, "healthy clears the count");

        status.store(404, Ordering::Relaxed);
        manager.health_failures.lock().insert(name.into(), 2);
        manager.check_health().await;
        assert_eq!(failures(&manager), None, "a 4xx is not a failure");
        assert!(!manager.is_quarantined(name));

        // Failing now, but in no state to be probed.
        status.store(503, Ordering::Relaxed);
        manager.health_failures.lock().insert(name.into(), 2);
        assert!(manager.deployment_manager.mark_deploying(name));
        manager.check_health().await;
        manager.deployment_manager.unmark_deploying(name);
        manager.asleep.lock().insert(name.into());
        manager.check_health().await;
        manager.asleep.lock().clear();
        manager.quarantined.lock().insert(name.into());
        manager.check_health().await;
        assert_eq!(failures(&manager), Some(2), "never probed");
    }

    /// The dev-mode watcher restarts apps for changes to their code, not for
    /// paths outside the sites directory, in dependency or VCS directories,
    /// or to the top-level files discovery and the trigger poller handle.
    #[test]
    fn affected_app_names_ignores_what_is_not_app_code() {
        let sites_dir = PathBuf::from("/srv/sites");
        let paths: HashSet<PathBuf> = [
            PathBuf::from("/elsewhere/app.example.com/main.lua"),
            sites_dir.join("a.example.com/node_modules/x/index.js"),
            sites_dir.join("a.example.com/.git/HEAD"),
            sites_dir.join("b.example.com/tmp/cache"),
            sites_dir.join("b.example.com/app.infos"),
            sites_dir.join("b.example.com/maintenance.flag"),
            sites_dir.join("c.example.com/app/controllers/home.sl"),
        ]
        .into_iter()
        .collect();
        let names = affected_app_names(&sites_dir, &paths, "restart.txt");
        assert_eq!(names, HashSet::from(["c.example.com".to_string()]));
    }

    /// `[static]` manifests default `domain` to the folder name, clear
    /// `health_check`, skip Soli/LuaOnBeans auto-detection, and reject
    /// combining `[static]` with `start_script` or `docker_image`.
    #[test]
    fn static_site_manifest_validation_and_defaults() {
        let temp_dir = TempDir::new().unwrap();
        let sites = temp_dir.path().join("sites");
        let name = "docs.example.com";
        let path = site_with_app_infos(
            &sites,
            name,
            "[static]\nroot = \"public\"\nmarkdown = true\n",
        );
        std::fs::create_dir_all(path.join("public")).unwrap();
        std::fs::create_dir_all(path.join("app/models")).unwrap();
        std::fs::write(path.join("luaonbeans.org"), "").unwrap();

        let app = AppInfo::from_path(&path, true, false).unwrap();
        assert!(app.is_static());
        assert_eq!(app.config.domain, name);
        assert!(
            app.config.start_script.is_none(),
            "no auto-detection for [static]"
        );
        assert!(app.config.health_check.is_none());
        assert!(app.static_site.is_some());

        let conflict = site_with_app_infos(
            &sites,
            "both.example.com",
            "start_script = \"./run\"\n[static]\nroot = \"public\"\n",
        );
        std::fs::create_dir_all(conflict.join("public")).unwrap();
        assert!(AppInfo::from_path(&conflict, false, false).is_err());

        let docker_conflict = site_with_app_infos(
            &sites,
            "docker.example.com",
            "docker_image = \"nginx\"\n[static]\nroot = \"public\"\n",
        );
        std::fs::create_dir_all(docker_conflict.join("public")).unwrap();
        assert!(AppInfo::from_path(&docker_conflict, false, false).is_err());
    }

    /// Pitfalls 1 & 2: a `[static]` site has no `target`, yet `auth_for_host`
    /// returns its `[auth]`, `resolve_app_or_static_via` returns
    /// `ResolvedApp::Static` (never falling through to pushed routes), and
    /// `all_routable_domains` includes its domains for ACME and rule pruning.
    #[tokio::test]
    async fn static_site_auth_routing_and_routable_domains() {
        let temp_dir = TempDir::new().unwrap();
        let sites = temp_dir.path().join("sites");
        let hash = crate::auth::hash_password("secret", 4);

        let locked_dir = site_with_app_infos(
            &sites,
            "locked.example.com",
            &format!(
                "domains = [\"alt.example.com\"]\n\
                 redirect_from = [\"old.example.com\"]\n\
                 [static]\nroot = \"public\"\n\
                 [auth.users]\nadmin = \"{hash}\"\n"
            ),
        );
        std::fs::create_dir_all(locked_dir.join("public")).unwrap();

        let open_dir =
            site_with_app_infos(&sites, "open.example.com", "[static]\nroot = \"public\"\n");
        std::fs::create_dir_all(open_dir.join("public")).unwrap();

        let manager = test_manager(&temp_dir, &sites);
        // Push cluster routes for the same hosts with different auth to verify
        // local static sites win over cluster pushes (both open and locked).
        let pushed = crate::app::external::parse_table(
            &serde_json::json!({
                "index": 1,
                "routes": {
                    "locked.example.com": [{ "url": "http://10.0.0.1:8080" }],
                    "open.example.com": [{ "url": "http://10.0.0.2:8080" }]
                },
                "auth": {
                    "open.example.com": { "users": { "other": hash } }
                }
            })
            .to_string(),
        )
        .unwrap();
        assert!(manager.external_routes.push(pushed));

        manager.discover_apps_readonly().await.unwrap();

        // No ports allocated.
        let locked_app = manager.get_app("locked.example.com").await.unwrap();
        assert_eq!(locked_app.blue.port, 0);
        assert_eq!(locked_app.green.port, 0);

        // auth_for_host enforces static site's auth and shields open static site
        // from pushed route auth.
        assert!(manager.auth_for_host("locked.example.com").await.is_some());
        assert!(manager.auth_for_host("alt.example.com").await.is_some());
        assert!(manager.auth_for_host("open.example.com").await.is_none());

        // resolve_app_or_static_via returns Static; resolve_app_request_via returns None.
        match manager
            .resolve_app_or_static_via("locked.example.com", &|_| true, true)
            .await
        {
            Some(ResolvedApp::Static { app, auth, .. }) => {
                assert_eq!(&*app, "locked.example.com");
                assert!(auth.is_some());
            }
            other => panic!("expected Static, got {other:?}"),
        }
        assert!(manager
            .resolve_app_request_via("locked.example.com", &|_| true, true)
            .await
            .is_none());
        assert!(manager
            .resolve_app_request_via("open.example.com", &|_| true, true)
            .await
            .is_none());

        // all_routable_domains covers domain, domains, and redirect_from.
        let domains = manager.all_routable_domains().await;
        for host in [
            "locked.example.com",
            "alt.example.com",
            "old.example.com",
            "open.example.com",
        ] {
            assert!(
                domains.iter().any(|d| d == host),
                "{host} missing in {domains:?}"
            );
        }
    }

    /// Pitfall 3: lifecycle actions reject `[static]` sites clearly, and
    /// transitioning dynamic -> static stops the old process and drops its
    /// ports; static -> dynamic allocates ports again.
    #[tokio::test]
    async fn static_site_lifecycle_and_transitions() {
        let temp_dir = TempDir::new().unwrap();
        let sites = temp_dir.path().join("sites");
        let name = "flip.example.com";
        let app_dir = site_with_app_infos(
            &sites,
            name,
            &format!("name = \"{name}\"\n[static]\nroot = \"public\"\n"),
        );
        std::fs::create_dir_all(app_dir.join("public")).unwrap();

        let manager = test_manager(&temp_dir, &sites);
        manager.discover_apps_readonly().await.unwrap();

        // All mutating lifecycle actions return StaticSiteError.
        for err in [
            manager.deploy(name, "blue").await.unwrap_err(),
            manager.restart(name).await.unwrap_err(),
            manager.rollback(name).await.unwrap_err(),
            manager.stop(name).await.unwrap_err(),
            manager.wake(name).await.unwrap_err(),
            manager.put_to_sleep(name).await.unwrap_err(),
        ] {
            assert!(
                err.is::<StaticSiteError>(),
                "expected StaticSiteError, got {err:#}"
            );
        }
        assert!(manager.failover(name).await.is_ok());

        // Transition: static -> dynamic allocates blue/green ports.
        std::fs::write(
            app_dir.join("app.infos"),
            format!("name = \"{name}\"\ndomain = \"{name}\"\nstart_script = \"sleep 60\"\ngraceful_timeout = 2\n"),
        )
        .unwrap();
        manager.discover_apps_readonly().await.unwrap();
        let dynamic = manager.get_app(name).await.unwrap();
        assert!(!dynamic.is_static());
        assert!(dynamic.blue.port > 0);
        assert!(dynamic.green.port > 0);

        // Start a real process via DeploymentManager so it is recorded in the
        // spawn registry (terminate_native refuses to signal unrecorded PIDs).
        let pid = manager
            .deployment_manager
            .start_instance(&dynamic, "blue")
            .await
            .expect("start sleep via deployment manager");
        {
            let mut apps = manager.apps.lock().await;
            let entry = apps.get_mut(name).unwrap();
            entry.blue.pid = Some(pid);
            entry.blue.status = InstanceStatus::Running;
            manager.publish_routes(&apps);
        }
        manager.asleep.lock().insert(name.to_string());
        manager.quarantined.lock().insert(name.to_string());

        // Transition: dynamic -> static drops PID/ports, clears flags, stops old process.
        std::fs::write(
            app_dir.join("app.infos"),
            format!("name = \"{name}\"\n[static]\nroot = \"public\"\n"),
        )
        .unwrap();
        manager.discover_apps_readonly().await.unwrap();
        let back = manager.get_app(name).await.unwrap();
        assert!(back.is_static());
        assert_eq!(back.blue.port, 0);
        assert_eq!(back.green.port, 0);
        assert!(back.blue.pid.is_none());
        assert!(back.green.pid.is_none());
        assert!(!manager.is_asleep(name));
        assert!(!manager.is_quarantined(name));

        // Wait briefly for the background retirement task to terminate the old process.
        let stat_path = PathBuf::from(format!("/proc/{pid}/stat"));
        let mut exited = false;
        for _ in 0..50 {
            match std::fs::read_to_string(&stat_path) {
                Err(_) => {
                    exited = true;
                    break;
                }
                Ok(stat)
                    if stat
                        .rsplit_once(") ")
                        .is_some_and(|(_, rest)| rest.starts_with('Z')) =>
                {
                    exited = true;
                    break;
                }
                Ok(_) => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
            }
        }
        assert!(
            exited,
            "old dynamic process (pid {pid}) was not stopped on switch to [static]"
        );
        // Wait for port release which runs right after stop_instance returns.
        for _ in 0..20 {
            if manager
                .port_allocator
                .get_port(name, "blue")
                .await
                .is_none()
                && manager
                    .port_allocator
                    .get_port(name, "green")
                    .await
                    .is_none()
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(manager.port_allocator.get_port(name, "blue").await, None);
        assert_eq!(manager.port_allocator.get_port(name, "green").await, None);
    }
}
