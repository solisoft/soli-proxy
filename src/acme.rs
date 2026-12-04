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
                        GeneralName::IPAddress(ip) => {
                            if let Ok(ip_str) = std::str::from_utf8(ip) {
                                if domain == ip_str || "127.0.0.1" == domain {
                                    return true;
                                }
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
}
