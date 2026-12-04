use std::collections::HashMap;
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use instant_acme::{
    Account, AccountCredentials, ChallengeType, Identifier, LetsEncrypt, NewAccount, NewOrder,
    OrderStatus,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use std::sync::RwLock;
use tokio_rustls::rustls::server::ResolvesServerCert;
use tokio_rustls::rustls::sign::CertifiedKey;
use tokio_rustls::rustls::ServerConfig;
use x509_parser::prelude::GeneralName;

use crate::config::{ConfigManagerTrait, LetsEncryptConfig};

/// Shared store for ACME HTTP-01 challenge tokens.
/// Maps token -> key_authorization.
pub type ChallengeStore = Arc<RwLock<HashMap<String, String>>>;

pub fn new_challenge_store() -> ChallengeStore {
    Arc::new(RwLock::new(HashMap::new()))
}

/// Dynamic certificate resolver that supports per-domain ACME certs
/// with a self-signed fallback. Also supports wildcard certs keyed by
/// parent domain (e.g. a cert with `*.solisoft.test` SAN registered under
/// `"solisoft.test"` matches any single-label child like `crm.solisoft.test`).
pub struct AcmeCertResolver {
    certs: RwLock<HashMap<String, Arc<CertifiedKey>>>,
    /// Wildcard certs keyed by the parent domain. Only matches one label
    /// deep, per RFC 6125.
    wildcard_certs: RwLock<HashMap<String, Arc<CertifiedKey>>>,
    fallback: RwLock<Option<Arc<CertifiedKey>>>,
}

impl fmt::Debug for AcmeCertResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let domain_count = self.certs.read().map(|c| c.len()).unwrap_or(0);
        let wildcard_count = self.wildcard_certs.read().map(|c| c.len()).unwrap_or(0);
        let has_fallback = self.fallback.read().map(|f| f.is_some()).unwrap_or(false);
        f.debug_struct("AcmeCertResolver")
            .field("domains", &domain_count)
            .field("wildcards", &wildcard_count)
            .field("has_fallback", &has_fallback)
            .finish()
    }
}

impl Default for AcmeCertResolver {
    fn default() -> Self {
        Self {
            certs: RwLock::new(HashMap::new()),
            wildcard_certs: RwLock::new(HashMap::new()),
            fallback: RwLock::new(None),
        }
    }
}

impl AcmeCertResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_fallback(&self, key: Arc<CertifiedKey>) {
        if let Ok(mut fallback) = self.fallback.write() {
            *fallback = Some(key);
        }
    }

    pub fn set_cert(&self, domain: &str, key: Arc<CertifiedKey>) {
        if let Ok(mut certs) = self.certs.write() {
            certs.insert(domain.to_string(), key);
        }
    }

    /// Register a wildcard cert under its parent domain (the part after `*.`).
    /// Subsequent SNI lookups match `<anything>.<parent>` exactly one label
    /// deep, e.g. `crm.solisoft.test` matches a wildcard registered under
    /// `solisoft.test` but `a.b.solisoft.test` does not.
    pub fn set_wildcard_cert(&self, parent: &str, key: Arc<CertifiedKey>) {
        if let Ok(mut wildcards) = self.wildcard_certs.write() {
            wildcards.insert(parent.to_string(), key);
        }
    }
}

impl ResolvesServerCert for AcmeCertResolver {
    fn resolve(
        &self,
        client_hello: tokio_rustls::rustls::server::ClientHello<'_>,
    ) -> Option<Arc<CertifiedKey>> {
        if let Some(sni) = client_hello.server_name() {
            if let Ok(certs) = self.certs.read() {
                if let Some(key) = certs.get(sni) {
                    return Some(key.clone());
                }
            }
            // RFC 6125 wildcard match: split off the leftmost label and look
            // up the parent in the wildcard map. Only one label deep, so
            // `crm.solisoft.test` → parent `solisoft.test` matches a cert
            // registered with `*.solisoft.test`, but `a.b.solisoft.test`
            // does not (we don't recurse).
            if let Some(dot) = sni.find('.') {
                let parent = &sni[dot + 1..];
                if !parent.is_empty() {
                    if let Ok(wildcards) = self.wildcard_certs.read() {
                        if let Some(key) = wildcards.get(parent) {
                            return Some(key.clone());
                        }
                    }
                }
            }
            // No per-domain or wildcard match — fall through to the
            // self-signed fallback so the handshake completes (producing a
            // browser cert warning) rather than aborting with the opaque
            // `access_denied` TLS alert.
        }

        if let Ok(fallback) = self.fallback.read() {
            return fallback.clone();
        }

        None
    }
}

/// Service that encapsulates ACME cert issuance logic, shareable across components.
pub struct AcmeService {
    account: Arc<Account>,
    challenge_store: ChallengeStore,
    resolver: Arc<AcmeCertResolver>,
    cache_dir: PathBuf,
}

impl AcmeService {
    pub fn new(
        account: Arc<Account>,
        challenge_store: ChallengeStore,
        resolver: Arc<AcmeCertResolver>,
        cache_dir: PathBuf,
    ) -> Self {
        Self {
            account,
            challenge_store,
            resolver,
            cache_dir,
        }
    }

    /// Issue a cert for `domain` if one doesn't exist or is expiring.
    pub async fn ensure_certificate(&self, domain: &str) -> Result<()> {
        if !cert_expires_soon(&self.cache_dir, domain) {
            return Ok(());
        }
        tracing::info!("Issuing certificate for new domain: {}", domain);
        let (cert_pem, key_pem) =
            issue_certificate(&self.account, &[domain.to_string()], &self.challenge_store).await?;
        save_certificate(&self.cache_dir, domain, &cert_pem, &key_pem)?;
        let ck = certified_key_from_pem(cert_pem.as_bytes(), key_pem.as_bytes())?;
        self.resolver.set_cert(domain, Arc::new(ck));
        Ok(())
    }
}

/// Lowest TLS protocol version the HTTPS listener accepts (`[tls] min_version`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TlsMinVersion {
    #[default]
    Tls12,
    Tls13,
}

/// Sessions remembered for TLS 1.2 resumption by session ID. rustls' default
/// is 256, which a busy proxy cycles through in well under a second, so
/// nearly every returning client paid a full handshake. Each entry is a few
/// hundred bytes; 32k of them is ~10 MB.
const SESSION_CACHE_SIZE: usize = 32 * 1024;

/// Build a ServerConfig using the AcmeCertResolver, accepting TLS 1.2 and 1.3.
pub fn build_server_config(resolver: Arc<AcmeCertResolver>) -> Result<Arc<ServerConfig>> {
    build_server_config_with(resolver, TlsMinVersion::default())
}

/// Build a ServerConfig using the AcmeCertResolver.
///
/// Session resumption is switched on explicitly: rustls' defaults have no
/// ticketer (so TLS 1.3 clients cannot resume statelessly) and a 256-entry
/// session cache. With both, a returning client skips the certificate and
/// key exchange — one round trip and a fraction of the CPU of a full
/// handshake. Ticket keys rotate every 6 hours and live only in memory: a
/// restart (or a rebuild of this config) simply means one full handshake per
/// client.
pub fn build_server_config_with(
    resolver: Arc<AcmeCertResolver>,
    min_version: TlsMinVersion,
) -> Result<Arc<ServerConfig>> {
    use tokio_rustls::rustls::version::{TLS12, TLS13};
    let versions: &[&tokio_rustls::rustls::SupportedProtocolVersion] = match min_version {
        TlsMinVersion::Tls12 => &[&TLS13, &TLS12],
        TlsMinVersion::Tls13 => &[&TLS13],
    };
    let mut config = ServerConfig::builder_with_protocol_versions(versions)
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    config.session_storage =
        tokio_rustls::rustls::server::ServerSessionMemoryCache::new(SESSION_CACHE_SIZE);
    config.ticketer = tokio_rustls::rustls::crypto::aws_lc_rs::Ticketer::new()
        .map_err(|e| anyhow::anyhow!("Failed to create TLS session ticketer: {}", e))?;
    Ok(Arc::new(config))
}

/// Get or create an ACME account, persisting credentials to disk.
pub async fn get_or_create_account(
    le_config: &LetsEncryptConfig,
    cache_dir: &Path,
) -> Result<Account> {
    let creds_path = cache_dir.join("account_credentials.json");

    if creds_path.exists() {
        let json = std::fs::read_to_string(&creds_path)
            .context("Failed to read ACME account credentials")?;
        let credentials: AccountCredentials =
            serde_json::from_str(&json).context("Failed to parse ACME account credentials")?;
        let account = Account::builder()
            .map_err(|e| anyhow::anyhow!("Failed to create account builder: {:?}", e))?
            .from_credentials(credentials)
            .await
            .map_err(|e| anyhow::anyhow!("Failed to restore ACME account: {:?}", e))?;
        tracing::info!("Restored ACME account from {}", creds_path.display());
        return Ok(account);
    }

    let directory_url = if le_config.staging {
        LetsEncrypt::Staging.url().to_string()
    } else {
        LetsEncrypt::Production.url().to_string()
    };

    let contact = format!("mailto:{}", le_config.email);
    let (account, credentials) = Account::builder()
        .map_err(|e| anyhow::anyhow!("Failed to create account builder: {:?}", e))?
        .create(
            &NewAccount {
                contact: &[&contact],
                terms_of_service_agreed: le_config.terms_agreed,
                only_return_existing: false,
            },
            directory_url,
            None,
        )
        .await
        .map_err(|e| anyhow::anyhow!("Failed to create ACME account: {:?}", e))?;

    std::fs::create_dir_all(cache_dir)?;
    let json = serde_json::to_string_pretty(&credentials)?;
    std::fs::write(&creds_path, &json)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&creds_path, std::fs::Permissions::from_mode(0o600))?;
    }

    tracing::info!(
        "Created new ACME account, credentials saved to {}",
        creds_path.display()
    );
    Ok(account)
}

/// Issue a certificate for the given domains using HTTP-01 challenges.
pub async fn issue_certificate(
    account: &Account,
    domains: &[String],
    challenge_store: &ChallengeStore,
) -> Result<(String, String)> {
    let identifiers: Vec<Identifier> = domains.iter().map(|d| Identifier::Dns(d.clone())).collect();

    let mut order = account
        .new_order(&NewOrder::new(&identifiers))
        .await
        .map_err(|e| anyhow::anyhow!("Failed to create ACME order: {:?}", e))?;

    // Collect challenge tokens to clean up later
    struct CleanupGuard {
        store: ChallengeStore,
        tokens: Vec<String>,
    }
    impl Drop for CleanupGuard {
        fn drop(&mut self) {
            let mut store = self.store.write().unwrap();
            for token in self.tokens.drain(..) {
                store.remove(&token);
            }
        }
    }
    let mut guard = CleanupGuard {
        store: challenge_store.clone(),
        tokens: Vec::new(),
    };

    // Process authorizations using the stream-like API
    {
        let mut authorizations = order.authorizations();
        while let Some(result) = authorizations.next().await {
            let mut authz =
                result.map_err(|e| anyhow::anyhow!("Failed to get authorization: {:?}", e))?;

            if authz.status == instant_acme::AuthorizationStatus::Valid {
                continue;
            }

            let mut challenge = authz
                .challenge(ChallengeType::Http01)
                .ok_or_else(|| anyhow::anyhow!("No HTTP-01 challenge found"))?;

            let key_auth = challenge.key_authorization();
            let key_auth_str = key_auth.as_str().to_string();
            let token = challenge.token.clone();

            // Store challenge for the HTTP server to serve
            {
                let mut store = challenge_store
                    .write()
                    .map_err(|_| anyhow::anyhow!("Challenge store poisoned"))?;
                store.insert(token.clone(), key_auth_str);
            }

            guard.tokens.push(token.clone());
            tracing::info!("ACME challenge set for token: {}", token);

            // Signal that we're ready for validation
            challenge
                .set_ready()
                .await
                .map_err(|e| anyhow::anyhow!("Failed to set challenge ready: {:?}", e))?;
        }
    }

    // Poll until order is ready
    let status = order
        .poll_ready(&instant_acme::RetryPolicy::default())
        .await
        .map_err(|e| anyhow::anyhow!("ACME order failed to become ready: {:?}", e))?;

    if status != OrderStatus::Ready {
        anyhow::bail!("ACME order not ready, status: {:?}", status);
    }

    // Finalize order — generates private key and CSR automatically
    let private_key_pem = order
        .finalize()
        .await
        .map_err(|e| anyhow::anyhow!("Failed to finalize ACME order: {:?}", e))?;

    // Get cert chain
    let cert_chain_pem = order
        .certificate()
        .await
        .map_err(|e| anyhow::anyhow!("Failed to retrieve certificate: {:?}", e))?
        .ok_or_else(|| anyhow::anyhow!("No certificate returned"))?;

    Ok((cert_chain_pem, private_key_pem))
}

fn is_valid_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 {
        return false;
    }
    if domain.starts_with('.') || domain.ends_with('.') {
        return false;
    }
    if domain.contains("..") {
        return false;
    }
    if domain.contains('/') || domain.contains('\\') || domain.contains('\0') {
        return false;
    }
    domain
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

fn safe_cert_path(cache_dir: &Path, domain: &str, suffix: &str) -> Option<PathBuf> {
    if !is_valid_domain(domain) {
        tracing::warn!("Invalid domain name rejected: {}", domain);
        return None;
    }
    // Canonicalize the parent directory only — the leaf file may not exist yet
    // on first issuance, and `Path::canonicalize` would error in that case.
    // `is_valid_domain` already rejects `/`, `\`, `\0`, and `..`, so the join
    // cannot escape `canonical_dir` by construction; the prefix check below
    // is belt-and-braces.
    let canonical_dir = cache_dir.canonicalize().ok()?;
    let path = canonical_dir.join(format!("{}{}", domain, suffix));
    if path.starts_with(&canonical_dir) {
        Some(path)
    } else {
        tracing::warn!("Certificate path escapes cache_dir: {}", path.display());
        None
    }
}

/// Save certificate and key PEM files to disk.
pub fn save_certificate(
    cache_dir: &Path,
    domain: &str,
    cert_pem: &str,
    key_pem: &str,
) -> Result<()> {
    std::fs::create_dir_all(cache_dir)?;

    let cert_path = safe_cert_path(cache_dir, domain, ".cert.pem").context("invalid domain")?;
    let key_path = safe_cert_path(cache_dir, domain, ".key.pem").context("invalid domain")?;

    let mut key_file = tempfile::NamedTempFile::new_in(cache_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600))?;
    }
    key_file.write_all(key_pem.as_bytes())?;
    // Use `persist` (not `persist_noclobber`) so renewal can replace the prior
    // key file. The temp file is created in `cache_dir`, so the rename is
    // atomic on the same filesystem.
    key_file
        .persist(&key_path)
        .context("Failed to persist private key")?;

    std::fs::write(&cert_path, cert_pem)?;

    tracing::info!(
        "Saved certificate for {} to {}",
        domain,
        cert_path.display()
    );
    Ok(())
}

/// Load certificate and key from PEM files on disk.
pub fn load_certificate(cache_dir: &Path, domain: &str) -> Result<Option<Arc<CertifiedKey>>> {
    let cert_path = match safe_cert_path(cache_dir, domain, ".cert.pem") {
        Some(p) => p,
        None => return Ok(None),
    };
    let key_path = match safe_cert_path(cache_dir, domain, ".key.pem") {
        Some(p) => p,
        None => return Ok(None),
    };

    if !cert_path.exists() || !key_path.exists() {
        return Ok(None);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
    }

    let ck = certified_key_from_pem(&std::fs::read(&cert_path)?, &std::fs::read(&key_path)?)?;

    if !cert_contains_domain(&std::fs::read(&cert_path).unwrap_or_default(), domain) {
        tracing::warn!(
            "Certificate for {} does not contain domain in its SANs, skipping",
            domain
        );
        return Ok(None);
    }

    Ok(Some(Arc::new(ck)))
}

/// Every certificate in a PEM blob, in order.
///
/// `rustls-pki-types`' own PEM reader, which replaces the unmaintained
/// `rustls-pemfile` (RUSTSEC-2025-0134). Non-certificate sections are skipped,
/// as `rustls_pemfile::certs` did.
fn parse_cert_chain(
    pem: &[u8],
) -> std::result::Result<Vec<CertificateDer<'static>>, rustls_pki_types::pem::Error> {
    CertificateDer::pem_slice_iter(pem).collect()
}

/// Parse PEM-encoded cert chain and private key into a CertifiedKey.
pub fn certified_key_from_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<CertifiedKey> {
    let certs = parse_cert_chain(cert_pem).context("Failed to parse certificate PEM")?;

    let key = match PrivateKeyDer::from_pem_slice(key_pem) {
        Ok(key) => key,
        Err(rustls_pki_types::pem::Error::NoItemsFound) => {
            anyhow::bail!("No private key found in PEM")
        }
        Err(e) => return Err(e).context("Failed to parse private key PEM"),
    };

    let provider = tokio_rustls::rustls::crypto::CryptoProvider::get_default()
        .ok_or_else(|| anyhow::anyhow!("No default CryptoProvider installed"))?;

    let certified_key = CertifiedKey::from_der(certs, key, provider)
        .map_err(|e| anyhow::anyhow!("Failed to build CertifiedKey: {:?}", e))?;

    Ok(certified_key)
}

/// Check if the certificate's SANs contain the wildcard `*.<parent>`.
/// Used to validate a wildcard cert at load time before it's registered
/// under the parent in the resolver's wildcard map.
fn cert_contains_wildcard(cert_pem: &[u8], parent: &str) -> bool {
    let want = format!("*.{}", parent);
    let certs: Vec<CertificateDer<'static>> = match parse_cert_chain(cert_pem) {
        Ok(c) if !c.is_empty() => c,
        _ => return false,
    };
    match x509_parser::parse_x509_certificate(&certs[0]) {
        Ok((_, cert)) => {
            if let Ok(Some(sans)) = cert.subject_alternative_name() {
                for san_value in &sans.value.general_names {
                    if let GeneralName::DNSName(dns) = san_value {
                        if let Ok(dns_str) = std::str::from_utf8(dns.as_ref()) {
                            if dns_str == want {
                                return true;
                            }
                        }
                    }
                }
            }
            false
        }
        Err(_) => false,
    }
}

/// Build a safe path for a wildcard cert/key file in `cache_dir`. The leaf
/// is `_wildcard.<parent>.<suffix>`. `parent` is validated as a normal
/// domain (`is_valid_domain`) so it cannot escape `cache_dir`.
fn safe_wildcard_path(cache_dir: &Path, parent: &str, suffix: &str) -> Option<PathBuf> {
    if !is_valid_domain(parent) {
        tracing::warn!("Invalid wildcard parent rejected: {}", parent);
        return None;
    }
    let canonical_dir = cache_dir.canonicalize().ok()?;
    let path = canonical_dir.join(format!("_wildcard.{}{}", parent, suffix));
    if path.starts_with(&canonical_dir) {
        Some(path)
    } else {
        tracing::warn!("Wildcard cert path escapes cache_dir: {}", path.display());
        None
    }
}

/// Load a wildcard cert/key pair for `*.<parent>` from `cache_dir`. Returns
/// `Ok(None)` when the files are missing or the cert lacks the expected
/// `*.<parent>` SAN — both are non-fatal, the caller logs and moves on.
pub fn load_wildcard_certificate(
    cache_dir: &Path,
    parent: &str,
) -> Result<Option<Arc<CertifiedKey>>> {
    let cert_path = match safe_wildcard_path(cache_dir, parent, ".cert.pem") {
        Some(p) => p,
        None => return Ok(None),
    };
    let key_path = match safe_wildcard_path(cache_dir, parent, ".key.pem") {
        Some(p) => p,
        None => return Ok(None),
    };
    if !cert_path.exists() || !key_path.exists() {
        return Ok(None);
    }
    let cert_bytes = std::fs::read(&cert_path)?;
    let key_bytes = std::fs::read(&key_path)?;
    if !cert_contains_wildcard(&cert_bytes, parent) {
        tracing::warn!(
            "Wildcard cert at {} does not contain *.{} in its SANs, skipping",
            cert_path.display(),
            parent
        );
        return Ok(None);
    }
    let ck = certified_key_from_pem(&cert_bytes, &key_bytes)?;
    Ok(Some(Arc::new(ck)))
}

/// Check if the certificate's SANs contain the expected domain.
fn cert_contains_domain(cert_pem: &[u8], domain: &str) -> bool {
    let certs: Vec<CertificateDer<'static>> = match parse_cert_chain(cert_pem) {
        Ok(c) if !c.is_empty() => c,
        _ => return false,
    };
    match x509_parser::parse_x509_certificate(&certs[0]) {
        Ok((_, cert)) => {
            if let Ok(Some(sans)) = cert.subject_alternative_name() {
                for san_value in &sans.value.general_names {
                    match san_value {
                        GeneralName::DNSName(dns) => {
                            if let Ok(dns_str) = std::str::from_utf8(dns.as_ref()) {
                                if dns_str == domain {
                                    return true;
                                }
                            }
                        }
                        // An IP SAN is the address's raw bytes (4 or 16), not
                        // text: compare addresses. Read as UTF-8 it matched
                        // nothing but loopback, and a "127.0.0.1" special case
                        // then let any IP certificate load for 127.0.0.1.
                        GeneralName::IPAddress(bytes) => {
                            let san = match bytes.len() {
                                4 => <[u8; 4]>::try_from(*bytes).ok().map(std::net::IpAddr::from),
                                16 => <[u8; 16]>::try_from(*bytes)
                                    .ok()
                                    .map(std::net::IpAddr::from),
                                _ => None,
                            };
                            if san.is_some() && san == domain.parse::<std::net::IpAddr>().ok() {
                                return true;
                            }
                        }
                        _ => {}
                    }
                }
            }
            false
        }
        Err(_) => false,
    }
}

/// Check if a certificate for the given domain expires within 30 days.
pub fn cert_expires_soon(cache_dir: &Path, domain: &str) -> bool {
    let cert_path = match safe_cert_path(cache_dir, domain, ".cert.pem") {
        Some(p) => p,
        None => return true,
    };

    if !cert_path.exists() {
        return true;
    }

    let cert_pem = match std::fs::read(&cert_path) {
        Ok(data) => data,
        Err(_) => return true,
    };

    let certs: Vec<CertificateDer<'static>> = match parse_cert_chain(&cert_pem) {
        Ok(c) if !c.is_empty() => c,
        _ => return true,
    };

    match x509_parser::parse_x509_certificate(&certs[0]) {
        Ok((_, cert)) => {
            let not_after = cert.validity().not_after.timestamp();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let thirty_days = 30 * 24 * 3600;
            not_after - now < thirty_days
        }
        Err(_) => true,
    }
}

/// Spawn a background task that checks and renews certificates every 12 hours.
/// Reads the current domain list from config each cycle to pick up dynamically added domains.
pub fn spawn_renewal_task(
    account: Arc<Account>,
    config_manager: Arc<dyn ConfigManagerTrait + Send + Sync>,
    cache_dir: PathBuf,
    challenge_store: ChallengeStore,
    resolver: Arc<AcmeCertResolver>,
) {
    tokio::spawn(async move {
        let interval = tokio::time::Duration::from_secs(12 * 3600);

        loop {
            tokio::time::sleep(interval).await;

            // Re-read domains from config each cycle to include dynamically added ones
            let domains = config_manager.get_all_acme_domains();
            tracing::info!("ACME renewal check: examining {} domain(s)", domains.len());

            for domain in &domains {
                if !cert_expires_soon(&cache_dir, domain) {
                    tracing::debug!("Certificate for {} is still valid", domain);
                    continue;
                }

                tracing::info!("Certificate for {} needs renewal, issuing...", domain);

                match issue_certificate(&account, std::slice::from_ref(domain), &challenge_store)
                    .await
                {
                    Ok((cert_pem, key_pem)) => {
                        if let Err(e) = save_certificate(&cache_dir, domain, &cert_pem, &key_pem) {
                            tracing::error!("Failed to save renewed cert for {}: {}", domain, e);
                            continue;
                        }

                        match certified_key_from_pem(cert_pem.as_bytes(), key_pem.as_bytes()) {
                            Ok(ck) => {
                                resolver.set_cert(domain, Arc::new(ck));
                                tracing::info!("Successfully renewed certificate for {}", domain);
                            }
                            Err(e) => {
                                tracing::error!(
                                    "Failed to parse renewed cert for {}: {}",
                                    domain,
                                    e
                                );
                            }
                        }
                    }
                    Err(e) => {
                        tracing::error!("Failed to renew certificate for {}: {}", domain, e);
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIBhTCCASugAwIBAgIQAAAAAAAAAAAAAAAAAAAAATAKBggqhkjOPQQDAjAS\n-----END CERTIFICATE-----\n";
    const KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg\n-----END PRIVATE KEY-----\n";

    #[test]
    fn safe_cert_path_resolves_for_nonexistent_leaf() {
        // Regression: Path::canonicalize errors for non-existent paths, so the
        // previous implementation rejected every brand-new domain. The leaf
        // does not exist here; the function must still return a path.
        let dir = tempfile::tempdir().unwrap();
        let p = safe_cert_path(dir.path(), "example.com", ".cert.pem")
            .expect("must resolve when leaf does not exist yet");
        assert!(p.starts_with(dir.path().canonicalize().unwrap()));
        assert!(p.file_name().unwrap().to_str().unwrap() == "example.com.cert.pem");
    }

    #[test]
    fn save_certificate_round_trip() {
        // Lock in the regression fix: a fresh save followed by a path-resolution
        // attempt must succeed and produce both files on disk. (We can't go
        // through load_certificate here without a real cert/key pair signed by
        // a CA the system trusts, so we assert on the filesystem directly.)
        let dir = tempfile::tempdir().unwrap();
        save_certificate(dir.path(), "example.com", CERT_PEM, KEY_PEM)
            .expect("save_certificate must succeed for a valid new domain");
        let cert_path = dir.path().join("example.com.cert.pem");
        let key_path = dir.path().join("example.com.key.pem");
        assert!(cert_path.exists(), "cert file should be written");
        assert!(key_path.exists(), "key file should be written");
        assert_eq!(std::fs::read_to_string(&cert_path).unwrap(), CERT_PEM);
    }

    #[test]
    fn save_certificate_overwrites_on_renewal() {
        // Regression: persist_noclobber refused to overwrite, so ACME renewal
        // silently failed and operators were stuck on a soon-to-expire cert.
        // A second save with new contents must replace the old files.
        let dir = tempfile::tempdir().unwrap();
        save_certificate(dir.path(), "example.com", CERT_PEM, KEY_PEM).unwrap();
        let renewed_cert = "-----BEGIN CERTIFICATE-----\nRENEWED-CERT\n-----END CERTIFICATE-----\n";
        let renewed_key = "-----BEGIN PRIVATE KEY-----\nRENEWED-KEY\n-----END PRIVATE KEY-----\n";
        save_certificate(dir.path(), "example.com", renewed_cert, renewed_key)
            .expect("renewal save must overwrite the prior cert/key");
        let cert_path = dir.path().join("example.com.cert.pem");
        let key_path = dir.path().join("example.com.key.pem");
        assert_eq!(std::fs::read_to_string(&cert_path).unwrap(), renewed_cert);
        assert_eq!(std::fs::read_to_string(&key_path).unwrap(), renewed_key);
    }

    #[test]
    fn safe_cert_path_rejects_traversal() {
        let dir = tempfile::tempdir().unwrap();
        assert!(safe_cert_path(dir.path(), "../escape", ".cert.pem").is_none());
        assert!(safe_cert_path(dir.path(), "..", ".cert.pem").is_none());
        assert!(safe_cert_path(dir.path(), "a/b", ".cert.pem").is_none());
        assert!(safe_cert_path(dir.path(), "a\\b", ".cert.pem").is_none());
    }

    #[test]
    fn safe_cert_path_rejects_nul_byte() {
        let dir = tempfile::tempdir().unwrap();
        assert!(safe_cert_path(dir.path(), "evil\0.com", ".cert.pem").is_none());
    }

    #[test]
    fn safe_cert_path_rejects_empty_and_oversized() {
        let dir = tempfile::tempdir().unwrap();
        assert!(safe_cert_path(dir.path(), "", ".cert.pem").is_none());
        let too_long = "a".repeat(254);
        assert!(safe_cert_path(dir.path(), &too_long, ".cert.pem").is_none());
    }

    #[test]
    fn safe_wildcard_path_resolves_for_nonexistent_leaf() {
        let dir = tempfile::tempdir().unwrap();
        let p = safe_wildcard_path(dir.path(), "solisoft.test", ".cert.pem")
            .expect("wildcard path must resolve when leaf does not exist yet");
        assert!(p.starts_with(dir.path().canonicalize().unwrap()));
        assert_eq!(
            p.file_name().unwrap().to_str().unwrap(),
            "_wildcard.solisoft.test.cert.pem"
        );
    }

    #[test]
    fn safe_wildcard_path_rejects_traversal_in_parent() {
        let dir = tempfile::tempdir().unwrap();
        assert!(safe_wildcard_path(dir.path(), "../escape", ".cert.pem").is_none());
        assert!(safe_wildcard_path(dir.path(), "a/b", ".cert.pem").is_none());
        assert!(safe_wildcard_path(dir.path(), "evil\0.com", ".cert.pem").is_none());
    }

    #[test]
    fn resolver_matches_one_label_wildcard() {
        // Build a fake CertifiedKey via the existing helpers — we don't
        // actually do TLS here, just exercise the lookup logic. Use the
        // self-signed cert generated via tls::generate_self_signed_cert
        // shape: any valid CertifiedKey will do.
        // Easier: skip the full key construction and just test the lookup
        // by calling set_wildcard_cert with a sentinel and asserting the
        // resolver returns that same Arc for SNIs at the right depth.
        //
        // We can't call resolve() directly without a ClientHello, but the
        // wildcard split logic is exposed through this in-line check that
        // mirrors what resolve() does. The test asserts the split + lookup.
        let resolver = AcmeCertResolver::new();
        // Need a real CertifiedKey; reuse a tiny round-trip.
        // Use rcgen here to keep the test self-contained.
        let mut params = rcgen::CertificateParams::default();
        params.subject_alt_names = vec![rcgen::SanType::DnsName("*.solisoft.test".to_string())];
        let cert = rcgen::Certificate::from_params(params).unwrap();
        let cert_pem = cert.serialize_pem().unwrap();
        let key_pem = cert.serialize_private_key_pem();
        let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
        let ck = certified_key_from_pem(cert_pem.as_bytes(), key_pem.as_bytes()).unwrap();
        let arc = Arc::new(ck);
        resolver.set_wildcard_cert("solisoft.test", arc.clone());

        // Replicate resolver's wildcard-lookup logic — one label deep only.
        fn wildcard_lookup(resolver: &AcmeCertResolver, sni: &str) -> Option<Arc<CertifiedKey>> {
            let dot = sni.find('.')?;
            let parent = &sni[dot + 1..];
            if parent.is_empty() {
                return None;
            }
            resolver.wildcard_certs.read().ok()?.get(parent).cloned()
        }

        assert!(wildcard_lookup(&resolver, "crm.solisoft.test").is_some());
        assert!(wildcard_lookup(&resolver, "anything.solisoft.test").is_some());
        // One label deep only — parent of `a.b.solisoft.test` is `b.solisoft.test`,
        // which is NOT registered.
        assert!(wildcard_lookup(&resolver, "a.b.solisoft.test").is_none());
        // Wrong parent.
        assert!(wildcard_lookup(&resolver, "crm.example.test").is_none());
        // Bare label, no dot.
        assert!(wildcard_lookup(&resolver, "solisoft").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn safe_cert_path_resolves_through_symlink_dir() {
        // Cache dir provided as a symlink should canonicalize to the real
        // directory; the resolved leaf path must live inside the real dir.
        let real = tempfile::tempdir().unwrap();
        let link_parent = tempfile::tempdir().unwrap();
        let link = link_parent.path().join("link");
        std::os::unix::fs::symlink(real.path(), &link).unwrap();
        let p = safe_cert_path(&link, "example.com", ".cert.pem")
            .expect("must resolve when cache_dir is a symlink");
        assert!(p.starts_with(real.path().canonicalize().unwrap()));
    }

    // ---- Certificates, resolver and TLS handshakes, all offline ----

    use tokio_rustls::rustls;

    fn install_provider() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }

    /// A self-signed certificate and its key, as PEM, for `sans` (IP
    /// addresses become IP SANs), valid until `not_after` (rcgen's far-future
    /// default when `None`).
    fn self_signed(sans: &[&str], not_after: Option<(i32, u8, u8)>) -> (String, String) {
        let mut params = rcgen::CertificateParams::default();
        params.subject_alt_names = sans
            .iter()
            .map(|s| match s.parse::<std::net::IpAddr>() {
                Ok(ip) => rcgen::SanType::IpAddress(ip),
                Err(_) => rcgen::SanType::DnsName(s.to_string()),
            })
            .collect();
        if let Some((y, m, d)) = not_after {
            params.not_after = rcgen::date_time_ymd(y, m, d);
        }
        let cert = rcgen::Certificate::from_params(params).unwrap();
        (
            cert.serialize_pem().unwrap(),
            cert.serialize_private_key_pem(),
        )
    }

    fn certified(sans: &[&str]) -> Arc<CertifiedKey> {
        install_provider();
        let (cert, key) = self_signed(sans, None);
        Arc::new(certified_key_from_pem(cert.as_bytes(), key.as_bytes()).unwrap())
    }

    /// The UTC calendar date `days` from now.
    fn date_in(days: i64) -> (i32, u8, u8) {
        let d = (jiff::Timestamp::now() + jiff::SignedDuration::from_hours(days * 24))
            .to_zoned_datetime(jiff::tz::TimeZone::UTC)
            .date();
        (d.year() as i32, d.month() as u8, d.day() as u8)
    }

    fn write_pair(dir: &Path, stem: &str, cert: &str, key: &str) {
        std::fs::write(dir.join(format!("{stem}.cert.pem")), cert).unwrap();
        std::fs::write(dir.join(format!("{stem}.key.pem")), key).unwrap();
    }

    /// Accepts whatever the server presents: these tests look at *which*
    /// certificate it picks, not at its validity.
    #[derive(Debug)]
    struct AnyServerCert;

    impl rustls::client::danger::ServerCertVerifier for AnyServerCert {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &rustls::pki_types::ServerName<'_>,
            _: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error>
        {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
        {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
        {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    /// Run a TLS handshake in memory between `server` and a client asking for
    /// `server_name` (a DNS name is sent as SNI, an IP address sends none)
    /// with `versions`; the leaf certificate the server presented, or the
    /// error that ended the handshake.
    fn presented_cert(
        server: Arc<ServerConfig>,
        server_name: &str,
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> std::result::Result<CertificateDer<'static>, rustls::Error> {
        let client_config = rustls::ClientConfig::builder_with_protocol_versions(versions)
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyServerCert))
            .with_no_client_auth();
        let name = rustls::pki_types::ServerName::try_from(server_name.to_string()).unwrap();
        let mut client = rustls::ClientConnection::new(Arc::new(client_config), name).unwrap();
        let mut server = rustls::ServerConnection::new(server).unwrap();
        let mut buf = Vec::new();
        for _ in 0..16 {
            buf.clear();
            while client.wants_write() {
                client.write_tls(&mut buf).unwrap();
            }
            let mut rd = &buf[..];
            while !rd.is_empty() {
                server.read_tls(&mut rd).unwrap();
                server.process_new_packets()?;
            }
            buf.clear();
            while server.wants_write() {
                server.write_tls(&mut buf).unwrap();
            }
            let mut rd = &buf[..];
            while !rd.is_empty() {
                client.read_tls(&mut rd).unwrap();
                client.process_new_packets()?;
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
        }
        assert!(!client.is_handshaking(), "handshake did not finish");
        Ok(client.peer_certificates().expect("server certificate")[0]
            .clone()
            .into_owned())
    }

    const BOTH: &[&rustls::SupportedProtocolVersion] =
        &[&rustls::version::TLS13, &rustls::version::TLS12];

    fn served(resolver: &Arc<AcmeCertResolver>, name: &str) -> Option<CertificateDer<'static>> {
        install_provider();
        presented_cert(build_server_config(resolver.clone()).unwrap(), name, BOTH).ok()
    }

    /// The resolver picks the exact-SNI certificate first, then a wildcard
    /// registered under the parent one label up, then the fallback; an exact
    /// entry wins over a wildcard covering the same name.
    #[test]
    fn resolver_picks_exact_then_wildcard_then_fallback_by_sni() {
        let resolver = Arc::new(AcmeCertResolver::new());
        let exact = certified(&["example.test"]);
        let shadowing = certified(&["crm.solisoft.test"]);
        let wildcard = certified(&["*.solisoft.test"]);
        let fallback = certified(&["localhost"]);
        resolver.set_cert("example.test", exact.clone());
        resolver.set_cert("crm.solisoft.test", shadowing.clone());
        resolver.set_wildcard_cert("solisoft.test", wildcard.clone());
        resolver.set_fallback(fallback.clone());

        assert_eq!(
            served(&resolver, "example.test"),
            Some(exact.cert[0].clone())
        );
        assert_eq!(
            served(&resolver, "crm.solisoft.test"),
            Some(shadowing.cert[0].clone())
        );
        assert_eq!(
            served(&resolver, "shop.solisoft.test"),
            Some(wildcard.cert[0].clone())
        );
        // One label deep only, and the bare parent is not covered either.
        for name in ["a.b.solisoft.test", "solisoft.test", "other.test"] {
            assert_eq!(
                served(&resolver, name),
                Some(fallback.cert[0].clone()),
                "{name}"
            );
        }
    }

    /// A client sending no SNI (it connected by IP address) gets the
    /// fallback certificate.
    #[test]
    fn resolver_serves_the_fallback_without_sni() {
        let resolver = Arc::new(AcmeCertResolver::new());
        resolver.set_cert("example.test", certified(&["example.test"]));
        let fallback = certified(&["localhost", "127.0.0.1"]);
        resolver.set_fallback(fallback.clone());
        assert_eq!(
            served(&resolver, "127.0.0.1"),
            Some(fallback.cert[0].clone())
        );
    }

    /// With no matching certificate and no fallback the resolver returns
    /// nothing and the handshake fails rather than presenting some other
    /// domain's certificate.
    #[test]
    fn resolver_without_match_or_fallback_fails_the_handshake() {
        let resolver = Arc::new(AcmeCertResolver::new());
        resolver.set_cert("example.test", certified(&["example.test"]));
        assert_eq!(served(&resolver, "other.test"), None);
        assert_eq!(served(&resolver, "127.0.0.1"), None);
        assert!(served(&resolver, "example.test").is_some());
    }

    /// `Debug` reports how many certificates are loaded, not the keys.
    #[test]
    fn resolver_debug_reports_counts() {
        let resolver = AcmeCertResolver::new();
        assert_eq!(
            format!("{resolver:?}"),
            "AcmeCertResolver { domains: 0, wildcards: 0, has_fallback: false }"
        );
        let ck = certified(&["a.test"]);
        resolver.set_cert("a.test", ck.clone());
        resolver.set_cert("b.test", ck.clone());
        resolver.set_wildcard_cert("c.test", ck.clone());
        resolver.set_fallback(ck);
        assert_eq!(
            format!("{resolver:?}"),
            "AcmeCertResolver { domains: 2, wildcards: 1, has_fallback: true }"
        );
    }

    /// `build_server_config` accepts TLS 1.2 clients; `min_version = 1.3`
    /// refuses them and still serves TLS 1.3.
    #[test]
    fn min_tls_version_is_enforced_in_the_handshake() {
        install_provider();
        let resolver = Arc::new(AcmeCertResolver::new());
        resolver.set_fallback(certified(&["localhost"]));
        let tls12_only: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];
        let tls13_only: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

        let default = build_server_config(resolver.clone()).unwrap();
        assert!(presented_cert(default.clone(), "localhost", tls12_only).is_ok());
        assert!(presented_cert(default, "localhost", tls13_only).is_ok());

        let strict = build_server_config_with(resolver, TlsMinVersion::Tls13).unwrap();
        assert!(presented_cert(strict.clone(), "localhost", tls12_only).is_err());
        assert!(presented_cert(strict, "localhost", tls13_only).is_ok());
    }

    /// A saved certificate loads back as the same certificate, and loading
    /// tightens a key file left world-readable to 0600.
    #[cfg(unix)]
    #[test]
    fn load_certificate_round_trips_and_tightens_key_permissions() {
        use std::os::unix::fs::PermissionsExt;
        install_provider();
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = self_signed(&["example.test"], None);
        save_certificate(dir.path(), "example.test", &cert, &key).unwrap();
        let key_path = dir.path().join("example.test.key.pem");
        assert_eq!(
            std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let loaded = load_certificate(dir.path(), "example.test")
            .unwrap()
            .expect("certificate loads");
        let expected = parse_cert_chain(cert.as_bytes()).unwrap();
        assert_eq!(loaded.cert, expected);
        assert_eq!(
            std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    /// Missing files and invalid domain names are "no certificate", not an
    /// error; so is a certificate whose SANs do not name the domain.
    #[test]
    fn load_certificate_skips_missing_invalid_and_foreign_certs() {
        install_provider();
        let dir = tempfile::tempdir().unwrap();
        assert!(load_certificate(dir.path(), "example.test")
            .unwrap()
            .is_none());
        assert!(load_certificate(dir.path(), "../etc").unwrap().is_none());

        // Only the cert half present.
        let (cert, key) = self_signed(&["half.test"], None);
        std::fs::write(dir.path().join("half.test.cert.pem"), &cert).unwrap();
        assert!(load_certificate(dir.path(), "half.test").unwrap().is_none());

        // A valid pair, but issued for another name.
        write_pair(dir.path(), "victim.test", &cert, &key);
        assert!(load_certificate(dir.path(), "victim.test")
            .unwrap()
            .is_none());
    }

    /// A certificate with the loopback IP SAN loads for `127.0.0.1`.
    #[test]
    fn load_certificate_accepts_the_loopback_ip_san() {
        install_provider();
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = self_signed(&["127.0.0.1"], None);
        write_pair(dir.path(), "127.0.0.1", &cert, &key);
        assert!(load_certificate(dir.path(), "127.0.0.1").unwrap().is_some());
    }

    /// An IP certificate loads under its own address and no other: IP SANs
    /// are compared as addresses. They used to be compared as text, so a
    /// certificate for 10.0.0.1 never loaded, and any IP certificate whose
    /// bytes were valid UTF-8 loaded for 127.0.0.1.
    #[test]
    fn ip_sans_match_by_address() {
        install_provider();
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = self_signed(&["10.0.0.1"], None);
        write_pair(dir.path(), "10.0.0.1", &cert, &key);
        write_pair(dir.path(), "127.0.0.1", &cert, &key);
        assert!(load_certificate(dir.path(), "10.0.0.1").unwrap().is_some());
        assert!(load_certificate(dir.path(), "127.0.0.1").unwrap().is_none());

        let (cert, _) = self_signed(&["2001:db8::5", "a.test"], None);
        assert!(cert_contains_domain(cert.as_bytes(), "2001:db8::5"));
        assert!(cert_contains_domain(cert.as_bytes(), "2001:DB8:0::5"));
        assert!(!cert_contains_domain(cert.as_bytes(), "2001:db8::6"));
        assert!(!cert_contains_domain(cert.as_bytes(), "127.0.0.1"));
        assert!(cert_contains_domain(cert.as_bytes(), "a.test"));
    }

    /// Unparseable files on disk are an error, so the caller can log it,
    /// rather than a silent skip.
    #[test]
    fn load_certificate_reports_corrupt_files() {
        install_provider();
        let dir = tempfile::tempdir().unwrap();
        let (cert, _) = self_signed(&["example.test"], None);
        write_pair(dir.path(), "example.test", &cert, "not a key\n");
        let err = load_certificate(dir.path(), "example.test").unwrap_err();
        assert!(err.to_string().contains("No private key"), "{err:#}");
    }

    /// `certified_key_from_pem` refuses a PEM without a key, a key that does
    /// not belong to the certificate, and a certificate that is not DER.
    #[test]
    fn certified_key_from_pem_rejects_bad_input() {
        install_provider();
        let (cert, key) = self_signed(&["a.test"], None);
        let (_, other_key) = self_signed(&["b.test"], None);

        let err = certified_key_from_pem(cert.as_bytes(), cert.as_bytes()).unwrap_err();
        assert_eq!(err.to_string(), "No private key found in PEM");

        let err = certified_key_from_pem(cert.as_bytes(), other_key.as_bytes()).unwrap_err();
        assert!(
            err.to_string().contains("Failed to build CertifiedKey"),
            "{err:#}"
        );

        let bad_base64 = "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";
        let err = certified_key_from_pem(bad_base64.as_bytes(), key.as_bytes()).unwrap_err();
        assert!(
            err.to_string().contains("Failed to parse certificate PEM"),
            "{err:#}"
        );
    }

    /// A wildcard pair stored as `_wildcard.<parent>` loads when its SAN is
    /// `*.<parent>`; a missing pair, an invalid parent, or a certificate for
    /// other names is skipped.
    #[test]
    fn load_wildcard_certificate_requires_the_matching_wildcard_san() {
        install_provider();
        let dir = tempfile::tempdir().unwrap();
        assert!(load_wildcard_certificate(dir.path(), "solisoft.test")
            .unwrap()
            .is_none());
        assert!(load_wildcard_certificate(dir.path(), "../x")
            .unwrap()
            .is_none());

        let (cert, key) = self_signed(&["*.solisoft.test"], None);
        write_pair(dir.path(), "_wildcard.solisoft.test", &cert, &key);
        let ck = load_wildcard_certificate(dir.path(), "solisoft.test")
            .unwrap()
            .expect("wildcard loads");
        assert_eq!(ck.cert, parse_cert_chain(cert.as_bytes()).unwrap());

        // The apex alone, or another parent's wildcard, is not `*.other.test`.
        let (apex, apex_key) = self_signed(&["other.test", "*.solisoft.test"], None);
        write_pair(dir.path(), "_wildcard.other.test", &apex, &apex_key);
        assert!(load_wildcard_certificate(dir.path(), "other.test")
            .unwrap()
            .is_none());

        // Right SAN, unusable key: an error.
        write_pair(dir.path(), "_wildcard.solisoft.test", &cert, "garbage");
        assert!(load_wildcard_certificate(dir.path(), "solisoft.test").is_err());
    }

    /// The SAN checks treat anything that is not a parseable certificate as
    /// "does not match".
    #[test]
    fn san_checks_reject_unparseable_certificates() {
        for pem in ["", "garbage", CERT_PEM] {
            assert!(
                !cert_contains_domain(pem.as_bytes(), "example.com"),
                "{pem}"
            );
            assert!(
                !cert_contains_wildcard(pem.as_bytes(), "example.com"),
                "{pem}"
            );
        }
    }

    /// Renewal is due when there is no usable certificate or it expires
    /// within 30 days; a certificate with months left is kept.
    #[test]
    fn cert_expires_soon_uses_a_thirty_day_window() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        assert!(cert_expires_soon(path, "missing.test"));
        assert!(cert_expires_soon(path, "bad/name"));

        std::fs::write(path.join("garbage.test.cert.pem"), "garbage").unwrap();
        assert!(cert_expires_soon(path, "garbage.test"));
        std::fs::write(path.join("truncated.test.cert.pem"), CERT_PEM).unwrap();
        assert!(cert_expires_soon(path, "truncated.test"));

        for (name, not_after, due) in [
            ("expired.test", Some((2000, 1, 1)), true),
            ("ten-days.test", Some(date_in(10)), true),
            ("sixty-days.test", Some(date_in(60)), false),
            ("far.test", None, false),
        ] {
            let (cert, _) = self_signed(&[name], not_after);
            std::fs::write(path.join(format!("{name}.cert.pem")), cert).unwrap();
            assert_eq!(cert_expires_soon(path, name), due, "{name}");
        }
    }

    // ---- ACME, against a scripted CA on 127.0.0.1 ----

    type Route = dyn Fn(&str, &str, &str) -> (u16, Option<String>, String) + Send + Sync;

    /// A scripted ACME server on 127.0.0.1: `route(method, path, base_url)`
    /// gives each answer as (status, Location, body). Returns the base URL
    /// and the requests it saw, as `"POST /new-order"`.
    async fn mock_acme(route: Box<Route>) -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let route: Arc<Route> = Arc::from(route);
        let (b, l) = (base.clone(), log.clone());
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (route, base, log) = (route.clone(), b.clone(), l.clone());
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(
                        move |req: hyper::Request<hyper::body::Incoming>| {
                            let method = req.method().to_string();
                            let path = req.uri().path().to_string();
                            log.lock().unwrap().push(format!("{method} {path}"));
                            let (status, location, body) = route(&method, &path, &base);
                            let mut rsp = hyper::Response::builder()
                                .status(status)
                                .header("Replay-Nonce", "mock-nonce")
                                .header("Content-Type", "application/json");
                            if let Some(location) = location {
                                rsp = rsp.header("Location", location);
                            }
                            let rsp = rsp
                                .body(http_body_util::Full::new(bytes::Bytes::from(body)))
                                .unwrap();
                            async move { Ok::<_, std::convert::Infallible>(rsp) }
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        (base, log)
    }

    /// Stored account credentials naming the scripted CA's endpoints, so
    /// restoring the account fetches no directory.
    fn credentials_json(base: &str) -> serde_json::Value {
        use base64::Engine;
        let key = rcgen::KeyPair::generate(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        serde_json::json!({
            "id": format!("{base}/acct/1"),
            "key_pkcs8": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key.serialize_der()),
            "directory": null,
            "urls": {
                "newNonce": format!("{base}/nonce"),
                "newAccount": format!("{base}/new-acct"),
                "newOrder": format!("{base}/new-order"),
            },
        })
    }

    /// An account on the scripted CA, over plain HTTP.
    async fn mock_account(base: &str) -> Account {
        let creds: AccountCredentials = serde_json::from_value(credentials_json(base)).unwrap();
        let http =
            hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
                .build_http::<instant_acme::BodyWrapper<bytes::Bytes>>();
        Account::builder_with_http(Box::new(http))
            .from_credentials(creds)
            .await
            .unwrap()
    }

    fn pending_http01(base: &str) -> serde_json::Value {
        serde_json::json!({
            "identifier": {"type": "dns", "value": "example.test"},
            "status": "pending",
            "challenges": [
                {"type": "dns-01", "url": format!("{base}/chall/2"), "token": "tok-2", "status": "pending"},
                {"type": "http-01", "url": format!("{base}/chall/1"), "token": "tok-1", "status": "pending"},
            ],
        })
    }

    fn dns01_only(base: &str) -> serde_json::Value {
        serde_json::json!({
            "identifier": {"type": "dns", "value": "example.test"},
            "status": "pending",
            "challenges": [
                {"type": "dns-01", "url": format!("{base}/chall/2"), "token": "tok-2", "status": "pending"},
            ],
        })
    }

    fn already_valid(base: &str) -> serde_json::Value {
        serde_json::json!({
            "identifier": {"type": "dns", "value": "example.test"},
            "status": "valid",
            "challenges": [
                {"type": "http-01", "url": format!("{base}/chall/1"), "token": "tok-1", "status": "valid"},
            ],
        })
    }

    /// A CA scripted for one order: its authorization reads `authz`, a poll
    /// of the order reports `polled`, finalisation issues `issued`, and
    /// `on_challenge` runs when the client says the HTTP-01 answer is ready.
    fn order_route(
        authz: fn(&str) -> serde_json::Value,
        polled: &'static str,
        issued: String,
        on_challenge: impl Fn() + Send + Sync + 'static,
    ) -> Box<Route> {
        Box::new(move |method, path, base| {
            let order = |status: &str| {
                serde_json::json!({
                    "status": status,
                    "authorizations": [format!("{base}/authz/1")],
                    "finalize": format!("{base}/finalize/1"),
                    "certificate": format!("{base}/cert/1"),
                })
                .to_string()
            };
            match (method, path) {
                ("HEAD", "/nonce") => (200, None, String::new()),
                ("POST", "/new-order") => (201, Some(format!("{base}/order/1")), order("pending")),
                ("POST", "/authz/1") => (200, None, authz(base).to_string()),
                ("POST", "/chall/1") => {
                    on_challenge();
                    let challenge = serde_json::json!({
                        "type": "http-01",
                        "url": format!("{base}/chall/1"),
                        "token": "tok-1",
                        "status": "processing",
                    });
                    (200, None, challenge.to_string())
                }
                ("POST", "/order/1") => (200, None, order(polled)),
                ("POST", "/finalize/1") => (200, None, order("valid")),
                ("POST", "/cert/1") => (200, None, issued.clone()),
                _ => (
                    404,
                    None,
                    r#"{"type":"urn:ietf:params:acme:error:malformed","detail":"no such resource"}"#
                        .to_string(),
                ),
            }
        })
    }

    /// The order flow publishes the HTTP-01 key authorization in the
    /// challenge store while the CA validates, returns the CA's chain with
    /// the freshly generated key, and leaves the store empty afterwards.
    #[tokio::test]
    async fn issue_certificate_answers_http01_and_returns_the_chain() {
        install_provider();
        let store = new_challenge_store();
        let seen = Arc::new(std::sync::Mutex::new(None));
        let (issued, _) = self_signed(&["example.test"], None);
        let (s, sn) = (store.clone(), seen.clone());
        let route = order_route(pending_http01, "ready", issued.clone(), move || {
            *sn.lock().unwrap() = s.read().unwrap().get("tok-1").cloned();
        });
        let (base, log) = mock_acme(route).await;
        let account = mock_account(&base).await;

        let (chain, key) = issue_certificate(&account, &["example.test".to_string()], &store)
            .await
            .unwrap();

        assert_eq!(chain, issued);
        assert!(key.starts_with("-----BEGIN PRIVATE KEY-----"), "{key}");
        let expected = format!("tok-1.{}", account.key_thumbprint());
        assert_eq!(seen.lock().unwrap().as_deref(), Some(expected.as_str()));
        assert!(store.read().unwrap().is_empty(), "token left behind");
        let log = log.lock().unwrap();
        for step in [
            "POST /new-order",
            "POST /chall/1",
            "POST /finalize/1",
            "POST /cert/1",
        ] {
            assert!(log.iter().any(|l| l == step), "{step} missing: {log:?}");
        }
        assert!(!log.iter().any(|l| l == "POST /chall/2"), "{log:?}");
    }

    /// An authorization that is already valid needs no challenge.
    #[tokio::test]
    async fn issue_certificate_skips_already_valid_authorizations() {
        install_provider();
        let store = new_challenge_store();
        let (issued, _) = self_signed(&["example.test"], None);
        let (base, log) =
            mock_acme(order_route(already_valid, "ready", issued.clone(), || {})).await;
        let account = mock_account(&base).await;
        let (chain, _) = issue_certificate(&account, &["example.test".to_string()], &store)
            .await
            .unwrap();
        assert_eq!(chain, issued);
        assert!(!log.lock().unwrap().iter().any(|l| l.contains("/chall/")));
    }

    /// An order the CA marks invalid fails the issuance, and the challenge
    /// token it published is still removed from the store.
    #[tokio::test]
    async fn issue_certificate_cleans_up_tokens_when_the_order_fails() {
        install_provider();
        let store = new_challenge_store();
        let published = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (s, p) = (store.clone(), published.clone());
        let route = order_route(pending_http01, "invalid", String::new(), move || {
            let present = s.read().unwrap().contains_key("tok-1");
            p.store(present, std::sync::atomic::Ordering::SeqCst);
        });
        let (base, log) = mock_acme(route).await;
        let account = mock_account(&base).await;

        let err = issue_certificate(&account, &["example.test".to_string()], &store)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("ACME order not ready"), "{err:#}");
        assert!(published.load(std::sync::atomic::Ordering::SeqCst));
        assert!(store.read().unwrap().is_empty(), "token left behind");
        assert!(!log.lock().unwrap().iter().any(|l| l.contains("/finalize/")));
    }

    /// Without an HTTP-01 challenge on offer the proxy cannot validate:
    /// an error naming that, and nothing published.
    #[tokio::test]
    async fn issue_certificate_requires_an_http01_challenge() {
        install_provider();
        let store = new_challenge_store();
        let (base, log) = mock_acme(order_route(dns01_only, "ready", String::new(), || {})).await;
        let account = mock_account(&base).await;
        let err = issue_certificate(&account, &["example.test".to_string()], &store)
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), "No HTTP-01 challenge found");
        assert!(store.read().unwrap().is_empty());
        assert!(!log.lock().unwrap().iter().any(|l| l.contains("/chall/")));
    }

    /// `ensure_certificate` leaves a certificate with time left alone and
    /// does not contact the CA.
    #[tokio::test]
    async fn ensure_certificate_keeps_a_valid_cached_certificate() {
        install_provider();
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = self_signed(&["example.test"], Some(date_in(90)));
        write_pair(dir.path(), "example.test", &cert, &key);
        let (base, log) = mock_acme(Box::new(|_, _, _| (500, None, String::new()))).await;
        let resolver = Arc::new(AcmeCertResolver::new());
        let service = AcmeService::new(
            Arc::new(mock_account(&base).await),
            new_challenge_store(),
            resolver.clone(),
            dir.path().to_path_buf(),
        );
        service.ensure_certificate("example.test").await.unwrap();
        assert!(log.lock().unwrap().is_empty(), "{:?}", log.lock().unwrap());
        assert_eq!(
            std::fs::read_to_string(dir.path().join("example.test.cert.pem")).unwrap(),
            cert
        );
    }

    /// When the CA refuses the order, `ensure_certificate` returns the error
    /// and neither writes files nor registers a certificate.
    #[tokio::test]
    async fn ensure_certificate_propagates_a_refused_order() {
        install_provider();
        let dir = tempfile::tempdir().unwrap();
        let (base, log) = mock_acme(Box::new(|method, path, _| match (method, path) {
            ("HEAD", "/nonce") => (200, None, String::new()),
            _ => (
                403,
                None,
                r#"{"type":"urn:ietf:params:acme:error:rejectedIdentifier","detail":"policy forbids"}"#
                    .to_string(),
            ),
        }))
        .await;
        let resolver = Arc::new(AcmeCertResolver::new());
        let service = AcmeService::new(
            Arc::new(mock_account(&base).await),
            new_challenge_store(),
            resolver.clone(),
            dir.path().to_path_buf(),
        );
        let err = service.ensure_certificate("new.test").await.unwrap_err();
        let message = format!("{err:#}");
        assert!(message.contains("Failed to create ACME order"), "{message}");
        assert!(message.contains("policy forbids"), "{message}");
        assert!(log.lock().unwrap().iter().any(|l| l == "POST /new-order"));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        assert!(resolver.certs.read().unwrap().is_empty());
    }

    fn le_config() -> LetsEncryptConfig {
        LetsEncryptConfig {
            staging: true,
            email: "ops@example.test".into(),
            terms_agreed: true,
        }
    }

    /// Stored credentials are restored as the same account (same key, same
    /// ID) without creating a new one.
    #[tokio::test]
    async fn get_or_create_account_restores_stored_credentials() {
        install_provider();
        let dir = tempfile::tempdir().unwrap();
        let creds = credentials_json("http://127.0.0.1:9");
        std::fs::write(
            dir.path().join("account_credentials.json"),
            creds.to_string(),
        )
        .unwrap();
        let account = get_or_create_account(&le_config(), dir.path())
            .await
            .unwrap();
        assert_eq!(account.id(), "http://127.0.0.1:9/acct/1");
        let again: AccountCredentials = serde_json::from_value(creds).unwrap();
        let again = Account::builder()
            .unwrap()
            .from_credentials(again)
            .await
            .unwrap();
        assert_eq!(account.key_thumbprint(), again.key_thumbprint());
    }

    /// Corrupt stored credentials are an error naming the file's role, not
    /// a silent new registration.
    #[tokio::test]
    async fn get_or_create_account_rejects_corrupt_credentials() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("account_credentials.json"), "{not json").unwrap();
        let err = get_or_create_account(&le_config(), dir.path())
            .await
            .err()
            .expect("corrupt credentials must fail");
        assert!(
            err.to_string()
                .contains("Failed to parse ACME account credentials"),
            "{err:#}"
        );
    }

    /// Hands the renewal task a fixed domain list.
    struct Domains(Vec<String>);

    #[async_trait::async_trait]
    impl ConfigManagerTrait for Domains {
        async fn reload(&self) -> Result<()> {
            Ok(())
        }
        fn get_config(&self) -> Arc<crate::config::Config> {
            unimplemented!("the renewal task only reads the domain list")
        }
        fn update_rules(&self, _: Vec<crate::config::ProxyRule>, _: Vec<String>) -> Result<()> {
            Ok(())
        }
        fn add_route(&self, _: crate::config::ProxyRule) -> Result<()> {
            Ok(())
        }
        fn remove_route(&self, _: usize) -> Result<()> {
            Ok(())
        }
        fn register_app_acme_domains(&self, _: Vec<String>) {}
        fn unregister_app_acme_domain(&self, _: &str) {}
        fn get_all_acme_domains(&self) -> Vec<String> {
            self.0.clone()
        }
    }

    /// Twelve hours in, the renewal task orders a certificate for the domain
    /// whose certificate is due, writes the CA's chain to the cache, leaves
    /// the domain with time left alone, and does not register a chain that
    /// does not match its key (the scripted CA cannot sign for the CSR).
    #[tokio::test(start_paused = true)]
    async fn renewal_task_renews_only_due_certificates() {
        install_provider();
        let dir = tempfile::tempdir().unwrap();
        let (fresh, fresh_key) = self_signed(&["fresh.test"], Some(date_in(90)));
        write_pair(dir.path(), "fresh.test", &fresh, &fresh_key);
        let (due, due_key) = self_signed(&["due.test"], Some(date_in(10)));
        write_pair(dir.path(), "due.test", &due, &due_key);
        let (issued, _) = self_signed(&["due.test"], None);

        let store = new_challenge_store();
        let (base, log) =
            mock_acme(order_route(pending_http01, "ready", issued.clone(), || {})).await;
        let resolver = Arc::new(AcmeCertResolver::new());
        spawn_renewal_task(
            Arc::new(mock_account(&base).await),
            Arc::new(Domains(vec!["fresh.test".into(), "due.test".into()])),
            dir.path().to_path_buf(),
            store.clone(),
            resolver.clone(),
        );

        // Let the task start its 12-hour timer; nothing happens before it
        // fires.
        tokio::task::yield_now().await;
        tokio::time::advance(std::time::Duration::from_secs(11 * 3600)).await;
        assert!(log.lock().unwrap().is_empty());
        tokio::time::advance(std::time::Duration::from_secs(3600)).await;

        let due_path = dir.path().join("due.test.cert.pem");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while std::fs::read_to_string(&due_path).unwrap() != issued {
            assert!(
                std::time::Instant::now() < deadline,
                "no renewal: {:?}",
                log
            );
            // Small steps: enough for the order poll's back-off, far from
            // the next 12-hour cycle.
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }

        let log = log.lock().unwrap();
        assert_eq!(
            log.iter().filter(|l| *l == "POST /new-order").count(),
            1,
            "{log:?}"
        );
        assert_eq!(
            std::fs::read_to_string(dir.path().join("fresh.test.cert.pem")).unwrap(),
            fresh
        );
        assert!(store.read().unwrap().is_empty());
        assert!(resolver.certs.read().unwrap().get("due.test").is_none());
    }
}
