//! Configuration validation without side effects: `soli-proxy check` and
//! `POST /api/v1/config/validate`.
//!
//! Everything here runs the loaders a start would — the strict `proxy.conf`
//! parser, `config.toml` deserialisation and assembly, `AppInfo::from_path`
//! for every site, the `docker run` / native launch builders — and then the
//! checks a start would only make later, or only log: listener and admin
//! addresses, port ranges, Lua script files, the multi-tenant rules. Nothing
//! is started, no port is bound, no file is written.

use crate::app::{AppInfo, DeploymentManager};
use crate::config::{ConfigManager, ProxyRule, TomlConfig};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

/// How bad a [`Problem`] is: an error stops a start (or a part of it — an
/// app, the admin API, scripting); a warning is something the proxy works
/// around, usually not the way the file's author meant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
}

/// One finding, located as precisely as the loader allows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Problem {
    pub file: String,
    pub line: Option<usize>,
    pub severity: Severity,
    pub message: String,
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let level = match self.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        match self.line {
            Some(line) => write!(f, "{}:{}: {}: {}", self.file, line, level, self.message),
            None => write!(f, "{}: {}: {}", self.file, level, self.message),
        }
    }
}

/// Everything a check found.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Report {
    pub problems: Vec<Problem>,
    /// Site directories examined.
    pub sites_checked: usize,
}

impl Report {
    pub fn has_errors(&self) -> bool {
        self.problems.iter().any(|p| p.severity == Severity::Error)
    }

    pub fn errors(&self) -> usize {
        self.count(Severity::Error)
    }

    pub fn warnings(&self) -> usize {
        self.count(Severity::Warning)
    }

    fn count(&self, severity: Severity) -> usize {
        self.problems
            .iter()
            .filter(|p| p.severity == severity)
            .count()
    }

    fn push(
        &mut self,
        severity: Severity,
        file: &str,
        line: Option<usize>,
        message: impl Into<String>,
    ) {
        self.problems.push(Problem {
            file: file.to_string(),
            line,
            severity,
            message: message.into(),
        });
    }

    fn error(&mut self, file: &str, line: Option<usize>, message: impl Into<String>) {
        self.push(Severity::Error, file, line, message);
    }

    fn warn(&mut self, file: &str, line: Option<usize>, message: impl Into<String>) {
        self.push(Severity::Warning, file, line, message);
    }
}

/// Most errors a single `proxy.conf` holds. Past that, the file is not worth
/// reading line by line.
const MAX_PROXY_CONF_ERRORS: usize = 100;

/// Parse `proxy.conf` with the real (strict) parser and report every line it
/// refuses, not only the first: after each error the offending logical line
/// — continuation lines and, for a `headers {` line, its whole block
/// included — is commented out and the file parsed again. Returns the parsed
/// rules when the file is clean.
pub fn check_proxy_conf(
    file: &str,
    content: &str,
    report: &mut Report,
) -> Option<(Vec<ProxyRule>, Vec<String>)> {
    let mut lines: Vec<String> = content.lines().map(str::to_string).collect();
    let mut clean = true;
    for _ in 0..MAX_PROXY_CONF_ERRORS {
        let attempt = lines.join("\n");
        match crate::config::parse_proxy_config(&attempt) {
            Ok(parsed) => return clean.then_some(parsed),
            Err(e) => {
                clean = false;
                let message = format!("{:#}", e);
                let Some((line, rest)) = split_line_prefix(&message) else {
                    report.error(file, None, message);
                    return None;
                };
                report.error(file, Some(line), rest);
                if !blank_logical_line(&mut lines, line) {
                    return None;
                }
            }
        }
    }
    report.error(
        file,
        None,
        format!("more than {MAX_PROXY_CONF_ERRORS} errors; stopped"),
    );
    None
}

/// `"line 12: message"` → `(12, "message")`.
fn split_line_prefix(message: &str) -> Option<(usize, String)> {
    let rest = message.strip_prefix("line ")?;
    let (number, rest) = rest.split_once(": ")?;
    Some((number.parse().ok()?, rest.to_string()))
}

/// Comment out the logical line starting at 1-based `line`, so the next
/// parse moves past it. Returns false when there is nothing to blank (the
/// parser would report the same line again).
fn blank_logical_line(lines: &mut [String], line: usize) -> bool {
    let Some(start) = line.checked_sub(1).filter(|i| *i < lines.len()) else {
        return false;
    };
    if lines[start].trim_start().starts_with('#') {
        return false;
    }
    let opens_block = lines[start]
        .trim()
        .strip_prefix("headers")
        .is_some_and(|rest| rest.trim() == "{");
    let mut i = start;
    loop {
        let continues = lines[i].trim_end().ends_with('\\');
        let closes = lines[i].trim() == "}";
        lines[i] = "#".to_string();
        i += 1;
        if i >= lines.len() || (opens_block && closes) || (!opens_block && !continues) {
            break;
        }
    }
    true
}

/// Parse `config.toml`. A TOML or type error is reported at its line.
pub fn check_config_toml(file: &str, content: &str, report: &mut Report) -> Option<TomlConfig> {
    match toml::from_str::<TomlConfig>(content) {
        Ok(cfg) => Some(cfg),
        Err(e) => {
            let (line, message) = toml_error_location(&e);
            report.error(file, line, message);
            None
        }
    }
}

/// `(line, message)` of a TOML error: the line from its rendered position
/// (`"TOML parse error at line 3, column 7"`), the message without the
/// source excerpt that follows it.
fn toml_error_location(e: &toml::de::Error) -> (Option<usize>, String) {
    let rendered = e.to_string();
    let line = rendered
        .lines()
        .next()
        .and_then(|first| first.split("at line ").nth(1))
        .and_then(|rest| {
            rest.split(|c: char| !c.is_ascii_digit())
                .next()
                .and_then(|n| n.parse().ok())
        });
    (line, e.message().trim().to_string())
}

/// The checks on an assembled configuration that a start makes after
/// loading it, or only logs.
fn check_config(
    file: &str,
    toml: &TomlConfig,
    cfg: &crate::config::Config,
    config_dir: &Path,
    report: &mut Report,
) {
    if let Err(e) = cfg.server.https_addr() {
        report.error(file, None, format!("{:#}", e));
    }
    if let Some(grace) = cfg.server.shutdown_grace_period {
        if grace > crate::config::MAX_SHUTDOWN_GRACE_SECS {
            report.warn(
                file,
                None,
                format!(
                    "[server] shutdown_grace_period = {} is above the {} s ceiling and will be \
                     clamped",
                    grace,
                    crate::config::MAX_SHUTDOWN_GRACE_SECS
                ),
            );
        }
    }

    if let Err(e) = cfg.tls.min_version() {
        report.error(file, None, format!("{:#}", e));
    }
    if cfg.tls.mode == "letsencrypt" && cfg.letsencrypt.is_none() {
        report.warn(
            file,
            None,
            "[tls] mode is \"letsencrypt\" but there is no [letsencrypt] section: no \
             certificate will be ordered",
        );
    }

    if let Err(e) = crate::logging::validate(&cfg.logging) {
        report.error(file, None, format!("{:#}", e));
    }

    if let Some(size) = toml
        .limits
        .as_ref()
        .and_then(|l| l.max_request_size.as_deref())
    {
        if crate::config::parse_size(size).is_none() {
            report.warn(
                file,
                None,
                format!("[limits] max_request_size {size:?} is not a size; it is ignored"),
            );
        }
    }

    if cfg.admin.enabled.unwrap_or(true) {
        match cfg.admin.bind.parse::<std::net::SocketAddr>() {
            Err(e) => report.error(
                file,
                None,
                format!(
                    "[admin] bind {:?}: {} — the admin API will not start",
                    cfg.admin.bind, e
                ),
            ),
            Ok(addr)
                if !addr.ip().is_loopback()
                    && !crate::admin::admin_auth_configured(
                        &cfg.admin.api_key,
                        &cfg.admin.username,
                        &cfg.admin.password_hash,
                    ) =>
            {
                report.error(
                    file,
                    None,
                    format!(
                        "[admin] bind {} is not loopback and no credential is configured \
                         (api_key, or ADMIN_USER + ADMIN_PASSWORD_HASH): the admin API refuses \
                         to start",
                        addr
                    ),
                )
            }
            Ok(_) => {}
        }
        if let Some(ref hash) = cfg.admin.password_hash {
            if let Err(e) = crate::auth::validate_hash(hash) {
                report.error(
                    file,
                    None,
                    format!("admin password hash (ADMIN_PASSWORD_HASH): {}", e),
                );
            }
        }
    }

    if cfg.apps.multi_tenant() {
        let reachable = cfg.server.edge.trusted_proxies.tenant_reachable();
        if !reachable.is_empty() {
            report.warn(
                file,
                None,
                format!(
                    "[server] trusted_proxies {} cover(s) addresses tenants connect from in                      multi_tenant mode (loopback for a native app, Docker's 172.16.0.0/12 and                      192.168.0.0/16 pools for a container): a tenant could send forwarding                      headers the proxy believes and pose as any client — to rate limits,                      [maintenance] allow_ips and backends. List the balancer's own addresses                      instead",
                    reachable.join(", ")
                ),
            );
        }
    }

    // A scope default that does not parse is dropped at startup, so the
    // fleet runs with no ceiling where one was written: an error here.
    if let Some(memory) = &cfg.apps.default_memory {
        if let Err(e) = crate::app::parse_memory(memory) {
            report.error(
                file,
                None,
                format!("[apps] default_memory = {e}; apps would get no memory ceiling"),
            );
        }
    }
    if let Some(cpus) = cfg.apps.default_cpus {
        if !cpus.is_finite() || cpus <= 0.0 || cpus > 1024.0 {
            report.error(
                file,
                None,
                format!("[apps] default_cpus = {cpus}: expected cores above 0, at most 1024"),
            );
        }
    }
    if cfg.apps.default_tasks_max == Some(0) {
        report.error(
            file,
            None,
            "[apps] default_tasks_max = 0 would let no app start",
        );
    }
    let scoped = cfg.apps.systemd_scope();
    let limited = cfg.apps.default_memory.is_some()
        || cfg.apps.default_cpus.is_some()
        || cfg.apps.default_tasks_max.is_some();
    if limited && !scoped {
        report.warn(
            file,
            None,
            "[apps] default_memory, default_cpus and default_tasks_max apply only with \
             systemd_scope = true: apps run without these ceilings",
        );
    }
    if scoped && which_systemd_run().is_none() {
        report.error(
            file,
            None,
            "[apps] systemd_scope = true, but systemd-run is not on PATH: no native app \
             would start",
        );
    }

    let (start, end) = cfg.apps.app_port_range();
    let reserved = crate::app::proxy_listener_ports(cfg);
    if let Some(problem) = crate::app::port_range_problem(start, end, &reserved) {
        report.error(
            file,
            None,
            format!("[apps] port range unusable ({problem}); the default would be used"),
        );
    }

    if cfg.scripting.enabled {
        let scripts_dir = cfg
            .scripting
            .scripts_dir
            .as_deref()
            .unwrap_or("./scripts/lua");
        // Relative to the working directory, as at runtime; the config
        // directory is the better guess when the two differ.
        let dir = if Path::new(scripts_dir).is_absolute() || Path::new(scripts_dir).is_dir() {
            PathBuf::from(scripts_dir)
        } else {
            config_dir.join(scripts_dir)
        };
        if !dir.is_dir() {
            report.error(
                file,
                None,
                format!(
                    "[scripting] scripts_dir {} is not a directory: scripting would be disabled",
                    scripts_dir
                ),
            );
        } else {
            let mut named: Vec<&String> = cfg.global_scripts.iter().collect();
            named.extend(cfg.rules.iter().flat_map(|r| r.scripts.iter()));
            let mut seen = HashSet::new();
            for script in named {
                if seen.insert(script) && !dir.join(script).is_file() {
                    report.error(
                        file,
                        None,
                        format!(
                            "Lua script {} (named in proxy.conf) is not in {}",
                            script,
                            dir.display()
                        ),
                    );
                }
            }
        }
    }
}

/// Parse and check `proxy.conf` + `config.toml` given as text. `config_dir`
/// is where `.env` (admin credentials) and relative script paths are read
/// from. Returns the assembled configuration when both parse.
pub fn check_sources(
    proxy_conf: (&str, &str),
    config_toml: (&str, &str),
    config_dir: &Path,
    report: &mut Report,
) -> Option<crate::config::Config> {
    let (conf_file, conf_text) = proxy_conf;
    let (toml_file, toml_text) = config_toml;
    let parsed = check_proxy_conf(conf_file, conf_text, report);
    let toml = check_config_toml(toml_file, toml_text, report)?;
    let (rules, global_scripts) = parsed?;
    match ConfigManager::assemble(toml.clone(), rules, global_scripts, config_dir) {
        Ok(cfg) => {
            check_config(toml_file, &toml, &cfg, config_dir, report);
            Some(cfg)
        }
        Err(e) => {
            // Assembly reads three sources; name the one at fault. Every
            // error used to be filed under `.env` — a route's unreadable
            // `@tls_ca` included.
            let dotenv = config_dir.join(".env").display().to_string();
            let message = format!("{:#}", e);
            let file = if message.starts_with("route #") {
                conf_file.to_string()
            } else if message.contains(&dotenv) {
                dotenv
            } else {
                toml_file.to_string()
            };
            report.error(&file, None, message);
            None
        }
    }
}

/// Check every site under `sites_dir` the way discovery loads it.
pub fn check_sites(
    sites_dir: &Path,
    cfg: &crate::config::Config,
    dev_mode: bool,
    report: &mut Report,
) {
    let shown = sites_dir.display().to_string();
    if !sites_dir.is_dir() {
        report.warn(
            &shown,
            None,
            "not a directory (it is created empty at startup)",
        );
        return;
    }
    let multi_tenant = cfg.apps.multi_tenant();
    let scanned = match crate::app::scan_sites(sites_dir, dev_mode, multi_tenant) {
        Ok(scanned) => scanned,
        Err(e) => {
            report.error(&shown, None, format!("cannot read: {}", e));
            return;
        }
    };

    let (exit_tx, _exit_rx) = tokio::sync::mpsc::unbounded_channel();
    let launcher = DeploymentManager::new(
        dev_mode,
        cfg.apps.default_user.clone(),
        cfg.apps.default_group.clone(),
        exit_tx,
    )
    .with_tenant_isolation(multi_tenant, cfg.apps.mandatory_docker_args())
    .with_tenant_env(
        cfg.apps.tenant_proxy_env(),
        cfg.apps.tenant_proxy_env_credentials(),
    )
    .with_systemd_scope(crate::app::scope_defaults(&cfg.apps));
    let reserved = crate::app::proxy_listener_ports(cfg);
    let platform_range = cfg.apps.app_port_range();

    let mut names: HashMap<String, PathBuf> = HashMap::new();
    let mut domains: HashMap<String, String> = HashMap::new();
    for (path, result) in scanned {
        report.sites_checked += 1;
        let manifest = path.join("app.infos").display().to_string();
        let app: AppInfo = match result {
            Ok(app) => app,
            Err(e) => {
                let line = e
                    .chain()
                    .find_map(|c| c.downcast_ref::<toml::de::Error>())
                    .and_then(|t| toml_error_location(t).0);
                report.error(
                    &manifest,
                    line,
                    format!("{:#} — the site is skipped", e)
                        .lines()
                        .next()
                        .unwrap_or_default()
                        .to_string(),
                );
                continue;
            }
        };
        let name = app.config.name.clone();
        if let Some(first) = names.get(&name) {
            report.error(
                &manifest,
                None,
                format!(
                    "app name {:?} is already taken by {}; this site is skipped",
                    name,
                    first.display()
                ),
            );
            continue;
        }
        names.insert(name.clone(), path.clone());
        // `domain`, `domains` and `redirect_from` are all the app's own
        // hosts: a second app listing one of them loses it.
        let own_hosts = std::iter::once(&app.config.domain)
            .filter(|d| !d.is_empty())
            .chain(&app.config.domains)
            .chain(&app.config.redirect_from);
        for host in own_hosts {
            if let Some(owner) = domains.get(host) {
                report.warn(
                    &manifest,
                    None,
                    format!(
                        "domain {} is also declared by {}, which keeps it",
                        host, owner
                    ),
                );
            } else {
                domains.insert(host.clone(), name.clone());
            }
        }

        let declared = (app.config.port_range_start, app.config.port_range_end);
        if !multi_tenant && declared != platform_range {
            if let Some(problem) = crate::app::port_range_problem(declared.0, declared.1, &reserved)
            {
                report.warn(
                    &manifest,
                    None,
                    format!(
                        "port range unusable ({problem}); the [apps] range {}-{} is used",
                        platform_range.0, platform_range.1
                    ),
                );
            }
        }

        // Only apps the proxy starts: the same test discovery applies.
        if app.config.start_script.is_some() {
            if let Err(e) = launcher.check_launch(&app) {
                report.error(&manifest, None, format!("cannot be started: {:#}", e));
            }
        }
    }
}

/// `soli-proxy check`: `proxy.conf` at `conf_path`, the `config.toml` (and
/// `.env`) beside it, and every site under `sites_dir`.
pub fn check_installation(conf_path: &Path, sites_dir: &Path, dev_mode: bool) -> Report {
    let mut report = Report::default();
    let conf_file = conf_path.display().to_string();
    let conf_text = match std::fs::read_to_string(conf_path) {
        Ok(text) => text,
        Err(e) => {
            report.error(&conf_file, None, format!("cannot read: {}", e));
            String::new()
        }
    };
    let config_dir = conf_path.parent().unwrap_or(Path::new("."));
    let config_dir = if config_dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        config_dir
    };
    let toml_path = config_dir.join("config.toml");
    let toml_file = toml_path.display().to_string();
    let toml_text = match std::fs::read_to_string(&toml_path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            report.warn(
                &toml_file,
                None,
                "missing: a default one is written at first start (checked as empty here)",
            );
            String::new()
        }
        Err(e) => {
            report.error(&toml_file, None, format!("cannot read: {}", e));
            return report;
        }
    };

    if let Some(cfg) = check_sources(
        (&conf_file, &conf_text),
        (&toml_file, &toml_text),
        config_dir,
        &mut report,
    ) {
        check_sites(sites_dir, &cfg, dev_mode, &mut report);
    }
    report
}

/// `systemd-run` on `PATH`, as the spawn will look it up.
fn which_systemd_run() -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|dir| dir.join("systemd-run"))
            .find(|candidate| candidate.is_file())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    const HASH: &str = "$2b$04$C6UzMDM.H6dfI/f/IKcEeO5yXJlWmEYoc/CzGu8NHSHFCiLq8dE/2";

    fn check_conf(text: &str) -> Report {
        let mut report = Report::default();
        check_proxy_conf("proxy.conf", text, &mut report);
        report
    }

    #[test]
    fn every_bad_proxy_conf_line_is_reported_with_its_number() {
        let report = check_conf(
            "# rules\n\
             example.com -> http://127.0.0.1:3000\n\
             this line has no arrow\n\
             api.example.com -> http://127.0.0.1:3001 @frobnicate\n\
             ok.example.com -> http://127.0.0.1:3002\n",
        );
        let lines: Vec<Option<usize>> = report.problems.iter().map(|p| p.line).collect();
        assert_eq!(lines, vec![Some(3), Some(4)], "{:#?}", report.problems);
        assert!(report.has_errors());
        assert!(report.problems[0]
            .to_string()
            .starts_with("proxy.conf:3: error: "));
    }

    #[test]
    fn a_clean_proxy_conf_has_no_problems() {
        let mut report = Report::default();
        let parsed = check_proxy_conf(
            "proxy.conf",
            &format!("example.com -> http://127.0.0.1:3000 @auth:admin:{HASH}\n"),
            &mut report,
        );
        assert!(report.problems.is_empty(), "{:#?}", report.problems);
        assert_eq!(parsed.unwrap().0.len(), 1);
    }

    #[test]
    fn an_auth_hash_bcrypt_would_choke_on_is_an_error() {
        // Cost 31: every login would run for days.
        let report = check_conf(
            "example.com -> http://127.0.0.1:3000 \
             @auth:admin:$2b$31$C6UzMDM.H6dfI/f/IKcEeO5yXJlWmEYoc/CzGu8NHSHFCiLq8dE/2\n",
        );
        assert_eq!(report.errors(), 1, "{:#?}", report.problems);
        assert_eq!(report.problems[0].line, Some(1));
    }

    #[test]
    fn a_continued_line_is_skipped_whole_after_its_error() {
        // Line 1 is bad and continues onto line 2: one error, not two.
        let report = check_conf(
            "example.com -> http://127.0.0.1:3000 @nope \\\n  @lb:round-robin\n\
             good.example.com -> http://127.0.0.1:3001\n",
        );
        assert_eq!(report.errors(), 1, "{:#?}", report.problems);
    }

    #[test]
    fn config_toml_errors_carry_their_line() {
        let mut report = Report::default();
        let parsed = check_config_toml(
            "config.toml",
            "[server]\nbind = \"0.0.0.0:80\"\nhttps_port = \"not a port\"\n",
            &mut report,
        );
        assert!(parsed.is_none());
        assert_eq!(report.problems[0].line, Some(3), "{:#?}", report.problems);
    }

    #[test]
    fn scope_settings_are_checked() {
        let dir = TempDir::new().unwrap();
        let mut report = Report::default();
        check_sources(
            ("proxy.conf", "example.com -> http://127.0.0.1:3000\n"),
            (
                "config.toml",
                "[server]\nbind = \"127.0.0.1:8080\"\nhttps_port = 8443\n\
                 [apps]\ndefault_memory = \"lots\"\ndefault_cpus = 0.0\ndefault_tasks_max = 0\n",
            ),
            dir.path(),
            &mut report,
        );
        let text: Vec<String> = report.problems.iter().map(|p| p.to_string()).collect();
        let has = |needle: &str| text.iter().any(|t| t.contains(needle));
        assert!(has("default_memory = \"lots\""), "{text:#?}");
        assert!(has("default_cpus = 0"), "{text:#?}");
        assert!(has("default_tasks_max = 0"), "{text:#?}");
        assert!(has("apply only with systemd_scope = true"), "{text:#?}");
    }

    #[test]
    fn semantic_config_errors_are_found_without_binding_anything() {
        let dir = TempDir::new().unwrap();
        let mut report = Report::default();
        let cfg = check_sources(
            ("proxy.conf", "example.com -> http://127.0.0.1:3000\n"),
            (
                "config.toml",
                "[server]\nbind = \"nonsense\"\nhttps_port = 443\n\
                 [admin]\nbind = \"0.0.0.0:9090\"\n\
                 [apps]\nport_range_start = 80\nport_range_end = 90\n\
                 [logging]\nlevel = \"verbose\"\n",
            ),
            dir.path(),
            &mut report,
        );
        assert!(cfg.is_some());
        let text: Vec<String> = report.problems.iter().map(|p| p.to_string()).collect();
        let has = |needle: &str| text.iter().any(|t| t.contains(needle));
        assert!(has("invalid [server] bind"), "{text:#?}");
        assert!(has("admin API refuses to start"), "{text:#?}");
        assert!(has("[apps] port range unusable"), "{text:#?}");
        assert!(has("[logging] level"), "{text:#?}");
    }

    /// In multi_tenant mode a `trusted_proxies` entry covering loopback or
    /// Docker's pools trusts the tenants' own forwarding headers: a warning
    /// naming it. A single-tenant install, or a balancer's own range, is fine.
    #[test]
    fn multi_tenant_trust_of_tenant_networks_is_a_warning() {
        let warned = |toml: &str| {
            let dir = TempDir::new().unwrap();
            let mut report = Report::default();
            check_sources(
                ("proxy.conf", ""),
                ("config.toml", toml),
                dir.path(),
                &mut report,
            )
            .unwrap();
            report
                .problems
                .iter()
                .find(|p| p.message.contains("trusted_proxies"))
                .map(|p| (p.severity, p.message.clone()))
        };
        let (severity, message) = warned(
            "[server]\nbind = \"127.0.0.1:80\"\nhttps_port = 443\ntrusted_proxies = [\"private\", \"10.0.0.0/8\"]\n\
             [apps]\nmulti_tenant = true\n",
        )
        .expect("warned");
        assert_eq!(severity, Severity::Warning);
        assert!(
            message.contains("private") && !message.contains("10.0.0.0/8"),
            "{message}"
        );
        assert!(warned(
            "[server]\nbind = \"127.0.0.1:80\"\nhttps_port = 443\ntrusted_proxies = [\"loopback\"]\n[apps]\nmulti_tenant = true\n"
        )
        .is_some());
        assert!(warned("[server]\nbind = \"127.0.0.1:80\"\nhttps_port = 443\ntrusted_proxies = [\"private\"]\n").is_none());
        assert!(warned(
            "[server]\nbind = \"127.0.0.1:80\"\nhttps_port = 443\ntrusted_proxies = [\"cloudflare\", \"10.0.0.0/8\"]\n\
             [apps]\nmulti_tenant = true\n"
        )
        .is_none());
    }

    /// A route's TLS file that cannot be loaded is a `proxy.conf` problem,
    /// not a `.env` one.
    #[test]
    fn assembly_errors_name_the_file_at_fault() {
        let dir = TempDir::new().unwrap();
        let mut report = Report::default();
        let cfg = check_sources(
            (
                "proxy.conf",
                "/a/* -> https://127.0.0.1:1/ @tls_ca:/nonexistent/soli-proxy-check-ca.pem\n",
            ),
            ("config.toml", ""),
            dir.path(),
            &mut report,
        );
        assert!(cfg.is_none());
        let problem = report
            .problems
            .iter()
            .find(|p| p.message.contains("soli-proxy-check-ca.pem"))
            .expect("reported");
        assert_eq!(problem.file, "proxy.conf", "{problem}");
    }

    fn site(sites: &Path, name: &str, manifest: &str) {
        let dir = sites.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("app.infos"), manifest).unwrap();
    }

    fn sites_report(sites: &Path, config_toml: &str) -> Report {
        let dir = TempDir::new().unwrap();
        let mut report = Report::default();
        let cfg = check_sources(
            ("proxy.conf", ""),
            ("config.toml", config_toml),
            dir.path(),
            &mut report,
        )
        .unwrap();
        check_sites(sites, &cfg, false, &mut report);
        report
    }

    #[test]
    fn site_manifests_are_checked_with_the_discovery_rules() {
        let sites = TempDir::new().unwrap();
        site(
            sites.path(),
            "good.example.com",
            "start_script = \"./server --port $PORT\"\n",
        );
        site(
            sites.path(),
            "broken.example.com",
            "name = \"x\"\nworkers = \"many\"\n",
        );
        site(
            sites.path(),
            "auth.example.com",
            "[auth.users]\nadmin = \"$2b$31$C6UzMDM.H6dfI/f/IKcEeO5yXJlWmEYoc/CzGu8NHSHFCiLq8dE/2\"\n",
        );
        let report = sites_report(sites.path(), "");
        assert_eq!(report.sites_checked, 3);
        let broken: Vec<&Problem> = report
            .problems
            .iter()
            .filter(|p| p.file.contains("broken.example.com"))
            .collect();
        assert_eq!(broken.len(), 1, "{:#?}", report.problems);
        assert_eq!(broken[0].line, Some(2), "{:#?}", broken);
        assert!(report
            .problems
            .iter()
            .any(|p| p.file.contains("auth.example.com") && p.severity == Severity::Error));
        assert!(!report
            .problems
            .iter()
            .any(|p| p.file.contains("good.example.com")));
    }

    #[test]
    fn static_site_manifests_are_validated_by_check_sites() {
        let sites = TempDir::new().unwrap();
        site(
            sites.path(),
            "static-ok.example.com",
            "[static]\nroot = \"public\"\nmarkdown = true\n",
        );
        std::fs::create_dir_all(sites.path().join("static-ok.example.com/public")).unwrap();
        site(
            sites.path(),
            "static-missing-root.example.com",
            "[static]\nroot = \"missing\"\n",
        );
        site(
            sites.path(),
            "static-conflict.example.com",
            "start_script = \"./run\"\n[static]\nroot = \"public\"\n",
        );
        std::fs::create_dir_all(sites.path().join("static-conflict.example.com/public")).unwrap();

        let report = sites_report(sites.path(), "");
        assert!(!report
            .problems
            .iter()
            .any(|p| p.file.contains("static-ok.example.com")));
        for bad in ["static-missing-root", "static-conflict"] {
            assert!(
                report
                    .problems
                    .iter()
                    .any(|p| p.file.contains(bad) && p.severity == Severity::Error),
                "{bad}: {:#?}",
                report.problems
            );
        }
    }

    #[test]
    fn multi_tenant_rules_apply_to_site_manifests() {
        let sites = TempDir::new().unwrap();
        // Native in multi-tenant mode: refused.
        site(
            sites.path(),
            "native.example.com",
            "start_script = \"./server\"\n",
        );
        // A domain the directory does not own.
        site(
            sites.path(),
            "tenant.example.com",
            "domain = \"bank.example.com\"\ndocker_image = \"nginx:1.27\"\n\
             start_script = \"nginx\"\n",
        );
        // A tenant docker option outside the allowlist.
        site(
            sites.path(),
            "priv.example.com",
            "docker_image = \"nginx:1.27\"\nstart_script = \"nginx\"\n\
             docker_options = \"--privileged\"\n",
        );
        let report = sites_report(sites.path(), "[apps]\nmulti_tenant = true\n");
        for site in ["native", "tenant", "priv"] {
            assert!(
                report
                    .problems
                    .iter()
                    .any(|p| p.file.contains(&format!("{site}.example.com"))
                        && p.severity == Severity::Error),
                "{site}: {:#?}",
                report.problems
            );
        }
    }

    #[test]
    fn check_installation_reads_nothing_but_its_inputs() {
        let dir = TempDir::new().unwrap();
        let conf = dir.path().join("proxy.conf");
        std::fs::write(&conf, "example.com -> http://127.0.0.1:3000\n").unwrap();
        let report = check_installation(&conf, &dir.path().join("sites"), false);
        // config.toml is missing: a warning, and — unlike a start — not
        // written.
        assert!(!report.has_errors(), "{:#?}", report.problems);
        assert_eq!(report.warnings(), 2, "{:#?}", report.problems);
        assert!(!dir.path().join("config.toml").exists());
        assert!(!dir.path().join("sites").exists());
    }

    /// The problems `check_sources` finds in `proxy_conf` + `config_toml`
    /// read from `dir`, rendered as `file: level: message`.
    fn source_problems(dir: &Path, proxy_conf: &str, config_toml: &str) -> Vec<String> {
        let mut report = Report::default();
        check_sources(
            ("proxy.conf", proxy_conf),
            ("config.toml", config_toml),
            dir,
            &mut report,
        );
        report.problems.iter().map(|p| p.to_string()).collect()
    }

    fn has(problems: &[String], needle: &str) -> bool {
        problems.iter().any(|p| p.contains(needle))
    }

    /// A problem without a line renders as `file: level: message`, and a
    /// warning says so.
    #[test]
    fn problems_render_with_and_without_a_line() {
        let mut report = Report::default();
        report.warn("config.toml", None, "careful");
        report.error("proxy.conf", Some(7), "broken");
        assert_eq!(
            report.problems[0].to_string(),
            "config.toml: warning: careful"
        );
        assert_eq!(
            report.problems[1].to_string(),
            "proxy.conf:7: error: broken"
        );
        assert_eq!((report.errors(), report.warnings()), (1, 1));
    }

    /// Past 100 bad lines the check gives up with one closing error instead
    /// of reporting every line of a file that is not a proxy.conf at all.
    #[test]
    fn a_hopeless_proxy_conf_stops_after_a_hundred_errors() {
        let text = "no arrow here\n".repeat(150);
        let report = check_conf(&text);
        assert_eq!(report.errors(), 101, "{}", report.problems.len());
        let last = report.problems.last().unwrap();
        assert_eq!(last.line, None);
        assert_eq!(last.message, "more than 100 errors; stopped");
        assert_eq!(report.problems[99].line, Some(100));
    }

    /// A bad header inside a `headers { }` block is reported at its own
    /// line; an unclosed block at the line opening it, and the check goes on
    /// past it without reporting its contents again.
    #[test]
    fn header_block_errors_are_located_and_skipped() {
        let report = check_conf(
            "example.com -> http://127.0.0.1:3000\n\
             headers {\n\
             \x20 X-Ok: yes\n\
             \x20 not a header\n\
             }\n\
             other.com -> http://127.0.0.1:3001\n\
             headers {\n\
             \x20 X-Never: closed\n",
        );
        let lines: Vec<Option<usize>> = report.problems.iter().map(|p| p.line).collect();
        assert_eq!(lines, vec![Some(4), Some(7)], "{:#?}", report.problems);
        assert!(report.problems[1].message.contains("never closed"));
    }

    /// `split_line_prefix` takes only a well-formed `line N: ` prefix.
    #[test]
    fn line_prefixes_are_split_only_when_well_formed() {
        assert_eq!(
            split_line_prefix("line 12: bad thing"),
            Some((12, "bad thing".to_string()))
        );
        assert_eq!(split_line_prefix("line twelve: bad"), None);
        assert_eq!(split_line_prefix("line 12 bad"), None);
        assert_eq!(split_line_prefix("bad thing"), None);
    }

    /// Blanking comments out a whole logical line (continuations, or a
    /// headers block through its `}`) and refuses a line out of range or
    /// already a comment, which would loop on the same error.
    #[test]
    fn blanking_covers_the_logical_line_and_refuses_no_ops() {
        let mut lines: Vec<String> = [
            "a -> b \\",
            "  @lb:round-robin",
            "headers {",
            "  X-A: 1",
            "}",
            "c -> d",
        ]
        .iter()
        .map(|l| l.to_string())
        .collect();
        assert!(!blank_logical_line(&mut lines, 0));
        assert!(!blank_logical_line(&mut lines, 7));

        assert!(blank_logical_line(&mut lines, 1));
        assert_eq!(lines[..3], ["#", "#", "headers {"]);
        assert!(!blank_logical_line(&mut lines, 1), "already a comment");

        assert!(blank_logical_line(&mut lines, 3));
        assert_eq!(lines, ["#", "#", "#", "#", "#", "c -> d"]);
    }

    /// The `[server]`, `[tls]`, `[limits]` and `[admin]` mistakes a start
    /// would only log, or trip on later, are reported up front.
    #[test]
    fn server_tls_limits_and_admin_mistakes_are_reported() {
        let dir = TempDir::new().unwrap();
        let problems = source_problems(
            dir.path(),
            "",
            "[server]\nbind = \"127.0.0.1:8080\"\nhttps_port = 8443\nshutdown_grace_period = 7200\n\
             [tls]\nmode = \"letsencrypt\"\ncache_dir = \"certs\"\nmin_version = \"1.1\"\n\
             [limits]\nmax_request_size = \"lots\"\n\
             [admin]\nbind = \"nowhere\"\n",
        );
        assert!(
            has(&problems, "config.toml: warning: [server] shutdown_grace_period = 7200 is above the 3600 s ceiling"),
            "{problems:#?}"
        );
        assert!(
            has(&problems, "config.toml: error: ") && has(&problems, "1.1"),
            "{problems:#?}"
        );
        assert!(
            has(
                &problems,
                "warning: [tls] mode is \"letsencrypt\" but there is no [letsencrypt] section"
            ),
            "{problems:#?}"
        );
        assert!(
            has(
                &problems,
                "warning: [limits] max_request_size \"lots\" is not a size"
            ),
            "{problems:#?}"
        );
        assert!(
            has(&problems, "error: [admin] bind \"nowhere\": ")
                && has(&problems, "the admin API will not start"),
            "{problems:#?}"
        );
    }

    /// A `[letsencrypt]` section, a valid size and a loopback admin leave
    /// nothing to report.
    #[test]
    fn a_complete_configuration_reports_nothing() {
        let dir = TempDir::new().unwrap();
        let problems = source_problems(
            dir.path(),
            "example.com -> http://127.0.0.1:3000\n",
            "[server]\nbind = \"127.0.0.1:8080\"\nhttps_port = 8443\nshutdown_grace_period = 30\n\
             [tls]\nmode = \"letsencrypt\"\ncache_dir = \"certs\"\nmin_version = \"1.3\"\n\
             [letsencrypt]\nstaging = true\nemail = \"ops@example.test\"\nterms_agreed = true\n\
             [limits]\nmax_request_size = \"10MB\"\n\
             [admin]\nbind = \"127.0.0.1:9090\"\n",
        );
        assert!(problems.is_empty(), "{problems:#?}");
    }

    /// An admin password hash from `.env` that bcrypt would choke on is an
    /// error naming the variable.
    #[test]
    fn an_unusable_admin_hash_from_dotenv_is_an_error() {
        let dir = TempDir::new().unwrap();
        std::fs::write(
            dir.path().join(".env"),
            "ADMIN_USER=admin\n\
             ADMIN_PASSWORD_HASH='$2b$31$C6UzMDM.H6dfI/f/IKcEeO5yXJlWmEYoc/CzGu8NHSHFCiLq8dE/2'\n",
        )
        .unwrap();
        let problems = source_problems(dir.path(), "", "[admin]\nbind = \"127.0.0.1:9090\"\n");
        assert!(
            has(
                &problems,
                "config.toml: error: admin password hash (ADMIN_PASSWORD_HASH): "
            ),
            "{problems:#?}"
        );
    }

    /// A `.env` that does not parse is filed under the `.env` path, not
    /// under config.toml.
    #[test]
    fn a_broken_dotenv_is_filed_under_its_own_path() {
        let dir = TempDir::new().unwrap();
        let dotenv = dir.path().join(".env");
        std::fs::write(&dotenv, "ADMIN_USER='never closed\n").unwrap();
        let mut report = Report::default();
        let cfg = check_sources(
            ("proxy.conf", ""),
            ("config.toml", ""),
            dir.path(),
            &mut report,
        );
        assert!(cfg.is_none());
        assert_eq!(report.problems.len(), 1, "{:#?}", report.problems);
        assert_eq!(report.problems[0].file, dotenv.display().to_string());
    }

    /// With scripting on, a missing scripts directory is an error; with it
    /// present, each Lua file named in proxy.conf (globally or per route)
    /// must exist there, and each missing one is reported once.
    #[test]
    fn lua_scripts_named_in_proxy_conf_must_exist() {
        let dir = TempDir::new().unwrap();
        let conf = "[global] @script:global.lua\n\
                    a.example.com -> http://127.0.0.1:3000 @script:present.lua,missing.lua\n\
                    b.example.com -> http://127.0.0.1:3001 @script:missing.lua\n";
        let toml = "[scripting]\nenabled = true\nscripts_dir = \"soli-check-test-scripts\"\n";

        let problems = source_problems(dir.path(), conf, toml);
        assert_eq!(problems.len(), 1, "{problems:#?}");
        assert!(
            has(
                &problems,
                "error: [scripting] scripts_dir soli-check-test-scripts is not a directory"
            ),
            "{problems:#?}"
        );

        // Relative to the config directory when the working directory has
        // no such directory.
        let scripts = dir.path().join("soli-check-test-scripts");
        std::fs::create_dir(&scripts).unwrap();
        std::fs::write(scripts.join("present.lua"), "").unwrap();
        let problems = source_problems(dir.path(), conf, toml);
        let missing: Vec<&String> = problems
            .iter()
            .filter(|p| p.contains("Lua script"))
            .collect();
        assert_eq!(missing.len(), 2, "{problems:#?}");
        assert!(has(
            &problems,
            "Lua script global.lua (named in proxy.conf) is not in"
        ));
        assert!(has(
            &problems,
            "Lua script missing.lua (named in proxy.conf) is not in"
        ));
        assert!(!has(&problems, "present.lua"));
    }

    /// Two sites claiming one app name: the second is skipped with an
    /// error. Two sites claiming one domain: the second loses it, a warning.
    /// A site's own unusable port range is a warning (the platform's range
    /// is used).
    #[test]
    fn sites_clashing_on_names_domains_or_ports_are_reported() {
        let sites = TempDir::new().unwrap();
        site(
            sites.path(),
            "one.example.com",
            "name = \"shop.example.com\"\n",
        );
        site(
            sites.path(),
            "two.example.com",
            "name = \"shop.example.com\"\n",
        );
        site(
            sites.path(),
            "a.example.com",
            "domain = \"shared.example.com\"\n",
        );
        site(
            sites.path(),
            "b.example.com",
            "domain = \"shared.example.com\"\n",
        );
        site(
            sites.path(),
            "range.example.com",
            "port_range_start = 100\nport_range_end = 200\n",
        );
        let report = sites_report(sites.path(), "");
        assert_eq!(report.sites_checked, 5);
        let find = |needle: &str| {
            report
                .problems
                .iter()
                .filter(|p| p.message.contains(needle))
                .collect::<Vec<_>>()
        };

        let taken = find("app name \"shop.example.com\" is already taken by");
        assert_eq!(taken.len(), 1, "{:#?}", report.problems);
        assert_eq!(taken[0].severity, Severity::Error);

        let shared = find("domain shared.example.com is also declared by");
        assert_eq!(shared.len(), 1, "{:#?}", report.problems);
        assert_eq!(shared[0].severity, Severity::Warning);

        let range = find("port range unusable (starts at 100, below 1024)");
        assert_eq!(range.len(), 1, "{:#?}", report.problems);
        assert_eq!(range[0].severity, Severity::Warning);
        assert!(range[0].file.contains("range.example.com"));
    }

    /// A sites directory that cannot be listed is an error, not an empty
    /// installation.
    #[cfg(unix)]
    #[test]
    fn an_unreadable_sites_directory_is_an_error() {
        use std::os::unix::fs::PermissionsExt;
        let sites = TempDir::new().unwrap();
        let locked = sites.path().join("sites");
        std::fs::create_dir(&locked).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let readable = std::fs::read_dir(&locked).is_ok(); // root ignores modes
        let report = sites_report(&locked, "");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        if readable {
            return;
        }
        assert_eq!(report.errors(), 1, "{:#?}", report.problems);
        assert!(report.problems[0].message.starts_with("cannot read: "));
    }

    /// An unreadable proxy.conf is an error and checked as empty; an
    /// unreadable (not merely missing) config.toml stops the check.
    #[test]
    fn unreadable_inputs_are_errors() {
        let dir = TempDir::new().unwrap();
        // A directory where proxy.conf should be.
        let conf = dir.path().join("proxy.conf");
        std::fs::create_dir(&conf).unwrap();
        let report = check_installation(&conf, &dir.path().join("sites"), false);
        assert!(
            report
                .problems
                .iter()
                .any(|p| p.file == conf.display().to_string()
                    && p.severity == Severity::Error
                    && p.message.starts_with("cannot read: ")),
            "{:#?}",
            report.problems
        );

        let dir = TempDir::new().unwrap();
        let conf = dir.path().join("proxy.conf");
        std::fs::write(&conf, "example.com -> http://127.0.0.1:3000\n").unwrap();
        std::fs::create_dir(dir.path().join("config.toml")).unwrap();
        let report = check_installation(&conf, &dir.path().join("sites"), false);
        assert_eq!(report.problems.len(), 1, "{:#?}", report.problems);
        assert!(report.problems[0].file.ends_with("config.toml"));
        assert!(report.problems[0].message.starts_with("cannot read: "));
    }
}
