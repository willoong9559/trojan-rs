use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use instant_acme::{
    Account, AuthorizationStatus, ChallengeType, Identifier, Key, LetsEncrypt, NewAccount,
    NewOrder, OrderStatus, RetryPolicy,
};
use rustls::{
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use sha2::{Digest, Sha256};
use tokio::{
    sync::watch,
    time::{sleep_until, timeout, Instant},
};
use x509_parser::{prelude::parse_x509_certificate, time::ASN1Time};

use super::cloudflare::Cloudflare;
use crate::{
    config::{AcmeSettings, CloudflareSettings},
    logger::log,
};

const RETRY: Duration = Duration::from_secs(60);
const MAX_RETRY: Duration = Duration::from_secs(6 * 3600);

/// The receiver is held by the inbounds. The worker exits once they all go away.
#[derive(Debug)]
struct Resolver(watch::Receiver<Option<Arc<CertifiedKey>>>);

impl ResolvesServerCert for Resolver {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.0.borrow().clone()
    }
}

pub(super) fn start(
    settings: &AcmeSettings,
    cf: &CloudflareSettings,
) -> Result<Arc<dyn ResolvesServerCert>> {
    let directory = if settings.staging {
        LetsEncrypt::Staging
    } else {
        LetsEncrypt::Production
    }
    .url();
    let issuer = Issuer::new(settings, cf, directory, Cloudflare::new(cf)?);
    // A second worker must not delete the TXT record while the first is validating it.
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(issuer.cert_file.with_extension("dns-lock"))?;
    lock.try_lock()
        .context("DNS-01 cache is already in use or could not be locked")?;
    let cached = match read_optional(&issuer.cert_file)? {
        Some(pem) => match parse_certificate(&pem, &issuer.domain) {
            Ok(cert) => {
                log::info!("Loaded cached ACME certificate for DNS-01");
                Some(cert)
            }
            Err(error) => {
                log::warn!(%error, "Cached ACME certificate needs replacement");
                None
            }
        },
        None => None,
    };
    let (key, wait) = cached.map_or((None, Duration::ZERO), |(key, wait)| (Some(key), wait));
    let (tx, rx) = watch::channel(key);
    tokio::spawn(async move {
        let _lock = lock;
        issuer.run(tx, wait).await;
    });
    Ok(Arc::new(Resolver(rx)))
}

struct Issuer {
    domain: String,
    contact: String,
    directory: String,
    account_file: PathBuf,
    cert_file: PathBuf,
    pending_txt: PathBuf,
    dns: Cloudflare,
}

impl Issuer {
    fn new(
        settings: &AcmeSettings,
        cf: &CloudflareSettings,
        directory: &str,
        dns: Cloudflare,
    ) -> Self {
        let dir = Path::new(&settings.cache_dir);
        let contact = format!("mailto:{}", settings.email);
        let account_file = cache_path(dir, "account", &contact, directory);
        let cert_file = cache_path(dir, "cert", &settings.domain, directory);
        Self {
            pending_txt: cert_file.with_extension(format!("{}.txt-id", cf.zone_id)),
            domain: settings.domain.clone(),
            contact,
            directory: directory.into(),
            account_file,
            cert_file,
            dns,
        }
    }

    async fn run(self, keys: watch::Sender<Option<Arc<CertifiedKey>>>, wait: Duration) {
        let mut next_order = Instant::now() + wait;
        let mut backoff = RETRY;
        let mut unsaved: Option<Vec<u8>> = None;
        loop {
            if let Some(ref pem) = unsaved {
                match write_atomic(&self.cert_file, pem) {
                    Ok(()) => unsaved = None,
                    Err(error) => {
                        log::error!(%error, "ACME certificate cache write will be retried")
                    }
                }
            }
            // Finish cleanup even when validation failed or a restart interrupted an order.
            let cleanup_failed = match self.cleanup().await {
                Ok(()) => false,
                Err(error) => {
                    log::warn!(%error, "ACME TXT cleanup will be retried");
                    true
                }
            };
            let retry_at = Instant::now() + RETRY;
            let wake_at = if cleanup_failed {
                retry_at
            } else if unsaved.is_some() {
                next_order.min(retry_at)
            } else {
                next_order
            };
            tokio::select! {
                biased;
                _ = keys.closed() => return,
                _ = sleep_until(wake_at) => {}
            }
            if cleanup_failed || Instant::now() < next_order {
                continue;
            }

            match timeout(Duration::from_secs(20 * 60), self.renew())
                .await
                .context("DNS-01 order timed out")
                .and_then(|result| result)
            {
                Ok((pem, cert, delay)) => {
                    keys.send_replace(Some(cert));
                    unsaved = Some(pem);
                    next_order = Instant::now() + delay;
                    backoff = RETRY;
                    log::info!("Installed new ACME certificate from DNS-01");
                }
                Err(error) => {
                    log::error!(error = %format!("{error:#}"), retry_secs = backoff.as_secs(), "ACME DNS-01 issuance failed");
                    next_order = Instant::now() + backoff;
                    backoff = (backoff * 2).min(MAX_RETRY);
                }
            }
        }
    }

    async fn renew(&self) -> Result<(Vec<u8>, Arc<CertifiedKey>, Duration)> {
        let account = self.account().await?;
        let pem = self.issue(&account).await?;
        let (cert, wait) = parse_certificate(&pem, &self.domain)?;
        ensure!(
            !wait.is_zero(),
            "issued certificate is already due for renewal"
        );
        Ok((pem, cert, wait))
    }

    async fn account(&self) -> Result<Account> {
        let builder = Account::builder()?;
        if let Some(der) = read_optional(&self.account_file)? {
            let der = rustls::pki_types::PrivatePkcs8KeyDer::from(der);
            let key = Key::from_pkcs8_der(der.clone_key())?;
            let (account, _) = builder
                .create_from_key((key, der.into()), self.directory.clone())
                .await?;
            return Ok(account);
        }
        let (account, creds) = builder
            .create(
                &NewAccount {
                    contact: &[&self.contact],
                    terms_of_service_agreed: true,
                    only_return_existing: false,
                },
                self.directory.clone(),
                None,
            )
            .await?;
        write_atomic(&self.account_file, creds.private_key().secret_pkcs8_der())?;
        Ok(account)
    }

    async fn issue(&self, account: &Account) -> Result<Vec<u8>> {
        let mut order = account
            .new_order(&NewOrder::new(&[Identifier::Dns(self.domain.clone())]))
            .await?;
        let mut authorizations = order.authorizations();
        while let Some(auth) = authorizations.next().await {
            let mut auth = auth?;
            if auth.status == AuthorizationStatus::Valid {
                continue;
            }
            ensure!(
                auth.status == AuthorizationStatus::Pending,
                "unexpected ACME authorization status {:?}",
                auth.status
            );
            let mut challenge = auth
                .challenge(ChallengeType::Dns01)
                .context("CA did not offer DNS-01")?;
            ensure!(
                challenge
                    .identifier()
                    .to_string()
                    .eq_ignore_ascii_case(&self.domain),
                "unexpected ACME identifier"
            );
            let name = format!(
                "_acme-challenge.{}",
                self.domain.strip_prefix("*.").unwrap_or(&self.domain)
            );
            let value = challenge.key_authorization().dns_value();
            ensure!(
                !self.pending_txt.try_exists()?,
                "a previous ACME TXT record is still pending cleanup"
            );
            let id = self.dns.publish(&name, &value).await?;
            if let Err(error) = write_atomic(&self.pending_txt, id.as_bytes()) {
                self.dns.delete(&id).await?;
                return Err(error);
            }
            self.dns.wait_visible(&name, &value).await?;
            challenge.set_ready().await?;
        }
        let retry = RetryPolicy::new().timeout(Duration::from_secs(180));
        ensure!(
            order.poll_ready(&retry).await? == OrderStatus::Ready,
            "ACME order was not authorized"
        );
        // Use the same P-256 leaf key as the TLS-ALPN-01 issuer.
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let mut params = rcgen::CertificateParams::new(vec![self.domain.clone()])?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        order
            .finalize_csr(params.serialize_request(&key)?.der())
            .await?;
        let chain = order.poll_certificate(&retry).await?;
        Ok(format!("{}\n{chain}", key.serialize_pem()).into_bytes())
    }

    async fn cleanup(&self) -> Result<()> {
        if let Some(id) = read_optional(&self.pending_txt)? {
            self.dns.delete(std::str::from_utf8(&id)?).await?;
            fs::remove_file(&self.pending_txt)?;
        }
        Ok(())
    }
}

// Match tokio-rustls-acme's DirCache so both challenge types can use the same
// account key and certificate. Its cache key for one item is SHA256(item || NUL || directory).
fn cache_path(dir: &Path, kind: &str, item: &str, directory: &str) -> PathBuf {
    let hash = Sha256::new()
        .chain_update(item)
        .chain_update([0])
        .chain_update(directory)
        .finalize();
    dir.join(format!("cached_{kind}_{}", URL_SAFE_NO_PAD.encode(hash)))
}

fn read_optional(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

fn write_atomic(path: &Path, contents: &[u8]) -> Result<()> {
    let mut file =
        tempfile::NamedTempFile::new_in(path.parent().context("missing ACME cache directory")?)?;
    file.write_all(contents)?;
    file.as_file().sync_all()?;
    file.persist(path)
        .with_context(|| format!("saving {}", path.display()))?;
    Ok(())
}

fn parse_certificate(pem: &[u8], domain: &str) -> Result<(Arc<CertifiedKey>, Duration)> {
    let key = rustls_pemfile::private_key(&mut &*pem)?.context("missing ACME private key")?;
    let chain = rustls_pemfile::certs(&mut &*pem).collect::<io::Result<Vec<_>>>()?;
    let leaf = chain.first().context("missing ACME certificate")?;
    let (_, cert) = parse_x509_certificate(leaf.as_ref())
        .map_err(|_| anyhow::anyhow!("invalid ACME certificate"))?;
    let names = cert
        .subject_alternative_name()?
        .context("missing ACME certificate SAN")?;
    ensure!(
        names.value.general_names.iter().any(|name| matches!(name,
        x509_parser::extensions::GeneralName::DNSName(dns) if dns.eq_ignore_ascii_case(domain))),
        "ACME certificate does not cover configured name"
    );
    let validity = cert.validity();
    let now = ASN1Time::now();
    ensure!(
        validity.is_valid_at(now),
        "ACME certificate is outside its validity period"
    );
    let end = validity.not_after.timestamp();
    let renew_at = end - (end - validity.not_before.timestamp()) / 3;
    let wait = Duration::from_secs((renew_at - now.timestamp()).max(0) as u64);
    let cert = CertifiedKey::from_der(chain, key, &rustls::crypto::aws_lc_rs::default_provider())?;
    Ok((Arc::new(cert), wait))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_rustls_acme::{caches::DirCache, AccountCache, CertCache};

    #[tokio::test]
    async fn cache_is_interchangeable_with_tls_alpn_and_separates_staging() {
        let dir = tempfile::tempdir().unwrap();
        let cache = DirCache::new(dir.path());
        let production = LetsEncrypt::Production.url();
        let staging = LetsEncrypt::Staging.url();
        let domain = String::from("demo.example");
        let contact = String::from("mailto:admin@demo.example");
        let account_file = cache_path(dir.path(), "account", &contact, production);
        cache
            .store_account(std::slice::from_ref(&contact), production, b"account")
            .await
            .unwrap();
        assert_eq!(fs::read(account_file).unwrap(), b"account");
        let key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec![domain.clone()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let cert_file = cache_path(dir.path(), "cert", &domain, production);
        let pem = format!("{}\n{}", key.serialize_pem(), leaf.pem());
        write_atomic(&cert_file, pem.as_bytes()).unwrap();
        let domains = std::slice::from_ref(&domain);
        let bytes = cache.load_cert(domains, production).await.unwrap().unwrap();
        let (cert, wait) = parse_certificate(&bytes, &domain).unwrap();
        assert_eq!(cert.cert[0], *leaf.der());
        assert!(!wait.is_zero());
        assert!(parse_certificate(&bytes, "other.example").is_err());
        assert!(parse_certificate(
            format!(
                "{}\n{}",
                rcgen::KeyPair::generate().unwrap().serialize_pem(),
                leaf.pem()
            )
            .as_bytes(),
            &domain
        )
        .is_err());
        assert!(cache.load_cert(domains, staging).await.unwrap().is_none());
    }
}
