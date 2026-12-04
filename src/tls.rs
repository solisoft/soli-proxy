use anyhow::{Context, Result};
use rcgen::{Certificate, CertificateParams};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use tokio_rustls::rustls::ServerConfig;

use crate::acme::{
    build_server_config_with, certified_key_from_pem, load_certificate, load_wildcard_certificate,
    AcmeCertResolver, TlsMinVersion,
};
use crate::config::TlsConfig;

#[derive(Clone)]
pub struct TlsManager {
    server_config: Option<Arc<ServerConfig>>,
    resolver: Arc<AcmeCertResolver>,
    cache_dir: PathBuf,
    min_version: TlsMinVersion,
}

impl TlsManager {
    pub fn new(tls_config: &TlsConfig) -> Result<Self> {
        let cache_dir = PathBuf::from(&tls_config.cache_dir);
        std::fs::create_dir_all(&cache_dir).ok();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(metadata) = std::fs::metadata(&cache_dir) {
                let mut perms = metadata.permissions();
                perms.set_mode(0o700);
                std::fs::set_permissions(&cache_dir, perms).ok();
            }
        }

        let resolver = Arc::new(AcmeCertResolver::new());

        Ok(Self {
            server_config: None,
            resolver,
            cache_dir,
            min_version: tls_config.min_version()?,
        })
    }

    /// Load self-signed fallback cert. Always called to ensure TLS works.
    pub fn load_self_signed_fallback(&self) -> Result<()> {
        self.load_self_signed_fallback_with_extra_sans(&[])
    }

    /// Load self-signed fallback cert with additional SANs for dev mode.
    pub fn load_self_signed_fallback_with_extra_sans(&self, extra_sans: &[String]) -> Result<()> {
        let cert_path = self.cache_dir.join("self-signed.cert.pem");
        let key_path = self.cache_dir.join("self-signed.key.pem");

        if cert_path.exists() && key_path.exists() && extra_sans.is_empty() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                // Tighten key permissions if an earlier install left them open.
                let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
            }
            let cert_pem = std::fs::read(&cert_path)?;
            let key_pem = std::fs::read(&key_path)?;
            let ck = certified_key_from_pem(&cert_pem, &key_pem)?;
            self.resolver.set_fallback(Arc::new(ck));
            tracing::info!("Loaded existing self-signed fallback certificate");
            return Ok(());
        }

        tracing::info!("Generating self-signed TLS certificate...");
        let (cert_pem, key_pem) = generate_self_signed_cert(extra_sans)?;

        std::fs::create_dir_all(&self.cache_dir)?;

        let mut key_file = tempfile::NamedTempFile::new_in(&self.cache_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600))
                .context("Failed to set restrictive permissions on private key")?;
        }
        key_file.as_file_mut().write_all(key_pem.as_bytes())?;
        // Use `persist` (not `persist_noclobber`) so regeneration can replace
        // the prior key. The temp file lives in `cache_dir`, so the underlying
        // rename is atomic on the same filesystem.
        key_file
            .persist(&key_path)
            .context("Failed to persist private key")?;

        std::fs::write(&cert_path, &cert_pem).context("Failed to write self-signed certificate")?;

        let ck = certified_key_from_pem(cert_pem.as_bytes(), key_pem.as_bytes())?;
        self.resolver.set_fallback(Arc::new(ck));

        tracing::info!(
            "Generated self-signed certificate at {}",
            cert_path.display()
        );
        Ok(())
    }

    /// Regenerate fallback certificate with additional SANs (for dev mode .test domains).
    pub fn regenerate_fallback_with_sans(&self, extra_sans: &[String]) -> Result<()> {
        tracing::info!("Regenerating self-signed fallback certificate with extra SANs...");
        self.load_self_signed_fallback_with_extra_sans(extra_sans)
    }

    /// Load cached ACME certs from disk into the resolver.
    pub fn load_cached_certs(&self, domains: &[String]) -> Result<()> {
        for domain in domains {
            match load_certificate(&self.cache_dir, domain) {
                Ok(Some(ck)) => {
                    self.resolver.set_cert(domain, ck);
                    tracing::info!("Loaded cached certificate for {}", domain);
                }
                Ok(None) => {
                    tracing::debug!("No cached certificate for {}", domain);
                }
                Err(e) => {
                    tracing::warn!("Failed to load cached cert for {}: {}", domain, e);
                }
            }
        }
        Ok(())
    }

    /// Load ALL cached ACME certs from disk by scanning the certs directory.
    /// This ensures certs for app domains are loaded even if not in proxy.conf.
    /// Files named `_wildcard.<parent>.cert.pem` (paired with `_wildcard.<parent>.key.pem`)
    /// are loaded as wildcard certs covering `*.<parent>` instead of an exact match.
    pub fn load_all_cached_certs(&self) -> Result<()> {
        let cert_dir = &self.cache_dir;
        if !cert_dir.exists() {
            return Ok(());
        }
        for dir_entry in std::fs::read_dir(cert_dir)? {
            let entry = dir_entry?;
            let filename = entry.file_name();
            let name = filename.to_str().unwrap_or("");
            let Some(stem) = name.strip_suffix(".cert.pem") else {
                continue;
            };
            if stem == "self-signed" {
                continue;
            }
            if let Some(parent) = stem.strip_prefix("_wildcard.") {
                match load_wildcard_certificate(cert_dir, parent) {
                    Ok(Some(ck)) => {
                        self.resolver.set_wildcard_cert(parent, ck);
                        tracing::info!("Loaded wildcard certificate for *.{}", parent);
                    }
                    Ok(None) => {}
                    Err(e) => {
                        tracing::warn!("Failed to load wildcard cert for *.{}: {}", parent, e);
                    }
                }
                continue;
            }
            let domain = stem;
            match load_certificate(cert_dir, domain) {
                Ok(Some(ck)) => {
                    self.resolver.set_cert(domain, ck);
                    tracing::info!("Loaded cached certificate for {}", domain);
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!("Failed to load cached cert for {}: {}", domain, e);
                }
            }
        }
        Ok(())
    }

    /// Build the ServerConfig using the cert resolver. Call after loading certs.
    /// Session resumption (tickets + a 32k-entry session cache) is on; see
    /// `build_server_config_with`.
    pub fn build(&mut self) -> Result<()> {
        let config = build_server_config_with(self.resolver.clone(), self.min_version)?;
        self.server_config = Some(config);
        Ok(())
    }

    pub fn server_config(&self) -> Option<&Arc<ServerConfig>> {
        self.server_config.as_ref()
    }

    pub fn cert_resolver(&self) -> Arc<AcmeCertResolver> {
        self.resolver.clone()
    }

    pub fn cache_dir(&self) -> &PathBuf {
        &self.cache_dir
    }
}

fn generate_self_signed_cert(extra_sans: &[String]) -> Result<(String, String)> {
    let mut params = CertificateParams::default();

    let mut sans = vec![
        rcgen::SanType::DnsName("localhost".to_string()),
        rcgen::SanType::IpAddress([127, 0, 0, 1].into()),
    ];
    for san in extra_sans {
        if let Ok(ip) = san.parse::<std::net::IpAddr>() {
            sans.push(rcgen::SanType::IpAddress(ip));
        } else {
            sans.push(rcgen::SanType::DnsName(san.clone()));
        }
    }

    params.subject_alt_names = sans;

    let cert = Certificate::from_params(params).context("Failed to generate certificate")?;
    let cert_pem = cert
        .serialize_pem()
        .context("Failed to serialize certificate")?;
    let key_pem = cert.serialize_private_key_pem();

    Ok((cert_pem, key_pem))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manager(min_version: Option<&str>) -> (tempfile::TempDir, TlsManager) {
        let dir = tempfile::tempdir().unwrap();
        let cfg = TlsConfig {
            mode: "auto".into(),
            cache_dir: dir.path().join("certs").to_string_lossy().into_owned(),
            min_version: min_version.map(String::from),
            ..Default::default()
        };
        let mut m = TlsManager::new(&cfg).unwrap();
        m.build().unwrap();
        (dir, m)
    }

    /// rustls' defaults resume nothing for TLS 1.3 (no ticketer) and keep
    /// only 256 TLS 1.2 sessions.
    #[test]
    fn server_config_enables_session_resumption() {
        let (_dir, m) = manager(None);
        let config = m.server_config().unwrap();
        assert!(config.ticketer.enabled(), "no session ticketer");
        assert!(config.session_storage.can_cache());
        assert_eq!(
            config.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
    }

    #[test]
    fn min_version_is_validated() {
        let (_dir, _m) = manager(Some("1.3"));
        let dir = tempfile::tempdir().unwrap();
        let cfg = TlsConfig {
            cache_dir: dir.path().to_string_lossy().into_owned(),
            min_version: Some("1.1".into()),
            ..Default::default()
        };
        assert!(TlsManager::new(&cfg).is_err());
    }

    fn install_provider() {
        let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
    }

    fn resolver_counts(m: &TlsManager) -> String {
        format!("{:?}", m.cert_resolver())
    }

    /// A certificate/key pair for `sans`, as PEM.
    fn pair(sans: &[&str]) -> (String, String) {
        let mut params = CertificateParams::default();
        params.subject_alt_names = sans
            .iter()
            .map(|s| rcgen::SanType::DnsName(s.to_string()))
            .collect();
        let cert = Certificate::from_params(params).unwrap();
        (
            cert.serialize_pem().unwrap(),
            cert.serialize_private_key_pem(),
        )
    }

    fn write_pair(dir: &std::path::Path, stem: &str, (cert, key): &(String, String)) {
        std::fs::write(dir.join(format!("{stem}.cert.pem")), cert).unwrap();
        std::fs::write(dir.join(format!("{stem}.key.pem")), key).unwrap();
    }

    /// DNS names and IP addresses in a PEM certificate's SANs.
    fn sans_of(cert_pem: &[u8]) -> Vec<String> {
        use x509_parser::prelude::GeneralName;
        let der = rustls_pki_types::CertificateDer::from_pem_slice(cert_pem).unwrap();
        let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
        let sans = cert.subject_alternative_name().unwrap().unwrap();
        sans.value
            .general_names
            .iter()
            .map(|n| match n {
                GeneralName::DNSName(d) => d.to_string(),
                GeneralName::IPAddress(ip) => match ip.len() {
                    4 => std::net::IpAddr::from(<[u8; 4]>::try_from(*ip).unwrap()).to_string(),
                    _ => std::net::IpAddr::from(<[u8; 16]>::try_from(*ip).unwrap()).to_string(),
                },
                other => format!("{other:?}"),
            })
            .collect()
    }

    use rustls_pki_types::pem::PemObject;

    /// The cache directory is created 0700, the first start generates a
    /// self-signed fallback for localhost and 127.0.0.1 with a 0600 key, and
    /// later starts reuse it rather than minting a new one.
    #[cfg(unix)]
    #[test]
    fn self_signed_fallback_is_generated_once_then_reused() {
        use std::os::unix::fs::PermissionsExt;
        install_provider();
        let (_dir, m) = manager(None);
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(m.cache_dir()), 0o700);

        m.load_self_signed_fallback().unwrap();
        let cert_path = m.cache_dir().join("self-signed.cert.pem");
        let key_path = m.cache_dir().join("self-signed.key.pem");
        let first = std::fs::read(&cert_path).unwrap();
        assert_eq!(sans_of(&first), vec!["localhost", "127.0.0.1"]);
        assert_eq!(mode(&key_path), 0o600);
        assert!(resolver_counts(&m).contains("has_fallback: true"));

        // A key left readable by an older install is tightened on reuse.
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let again = TlsManager::new(&TlsConfig {
            cache_dir: m.cache_dir().to_string_lossy().into_owned(),
            ..Default::default()
        })
        .unwrap();
        again.load_self_signed_fallback().unwrap();
        assert_eq!(std::fs::read(&cert_path).unwrap(), first);
        assert_eq!(mode(&key_path), 0o600);
        assert!(resolver_counts(&again).contains("has_fallback: true"));
    }

    /// Dev mode's extra names (DNS names and IP addresses) are added to a
    /// regenerated fallback, replacing the cached one.
    #[test]
    fn regenerated_fallback_carries_the_extra_sans() {
        install_provider();
        let (_dir, m) = manager(None);
        m.load_self_signed_fallback().unwrap();
        let cert_path = m.cache_dir().join("self-signed.cert.pem");
        let before = std::fs::read(&cert_path).unwrap();

        m.regenerate_fallback_with_sans(&["app.test".into(), "10.1.2.3".into(), "::1".into()])
            .unwrap();
        let after = std::fs::read(&cert_path).unwrap();
        assert_ne!(after, before);
        assert_eq!(
            sans_of(&after),
            vec!["localhost", "127.0.0.1", "app.test", "10.1.2.3", "::1"]
        );
        // The key on disk belongs to the new certificate.
        let key = std::fs::read(m.cache_dir().join("self-signed.key.pem")).unwrap();
        assert!(certified_key_from_pem(&after, &key).is_ok());
    }

    /// `load_cached_certs` registers each named domain whose files load and
    /// skips the rest (missing, foreign or corrupt) without failing.
    #[test]
    fn load_cached_certs_registers_only_loadable_domains() {
        install_provider();
        let (_dir, m) = manager(None);
        let dir = m.cache_dir();
        write_pair(dir, "a.test", &pair(&["a.test"]));
        write_pair(dir, "foreign.test", &pair(&["elsewhere.test"]));
        let (cert, _) = pair(&["corrupt.test"]);
        write_pair(dir, "corrupt.test", &(cert, "not a key".into()));

        let domains: Vec<String> = ["a.test", "missing.test", "foreign.test", "corrupt.test"]
            .iter()
            .map(|d| d.to_string())
            .collect();
        m.load_cached_certs(&domains).unwrap();
        assert_eq!(
            resolver_counts(&m),
            "AcmeCertResolver { domains: 1, wildcards: 0, has_fallback: false }"
        );
    }

    /// Scanning the cache picks up every `<domain>.cert.pem` pair and every
    /// `_wildcard.<parent>` pair, and ignores the self-signed fallback,
    /// unrelated files and pairs that do not load.
    #[test]
    fn load_all_cached_certs_scans_domains_and_wildcards() {
        install_provider();
        let (_dir, m) = manager(None);
        let dir = m.cache_dir();
        write_pair(dir, "a.test", &pair(&["a.test"]));
        write_pair(dir, "b.test", &pair(&["b.test"]));
        write_pair(dir, "_wildcard.solisoft.test", &pair(&["*.solisoft.test"]));
        write_pair(dir, "_wildcard.wrong.test", &pair(&["wrong.test"]));
        write_pair(dir, "self-signed", &pair(&["localhost"]));
        write_pair(dir, "foreign.test", &pair(&["elsewhere.test"]));
        let (cert, _) = pair(&["corrupt.test"]);
        write_pair(dir, "corrupt.test", &(cert.clone(), "not a key".into()));
        let (wild, _) = pair(&["*.corrupt.test"]);
        write_pair(dir, "_wildcard.corrupt.test", &(wild, "not a key".into()));
        std::fs::write(dir.join("account_credentials.json"), "{}").unwrap();
        std::fs::write(dir.join("notes.txt"), "hello").unwrap();

        m.load_all_cached_certs().unwrap();
        assert_eq!(
            resolver_counts(&m),
            "AcmeCertResolver { domains: 2, wildcards: 1, has_fallback: false }"
        );
    }

    /// A cache directory removed after startup is "nothing cached", not an
    /// error.
    #[test]
    fn load_all_cached_certs_tolerates_a_missing_directory() {
        let (_dir, m) = manager(None);
        std::fs::remove_dir_all(m.cache_dir()).unwrap();
        m.load_all_cached_certs().unwrap();
        assert!(resolver_counts(&m).contains("domains: 0"));
    }
}
