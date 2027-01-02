// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! TLS for garmr's own listeners (the `[tls]` section), on rustls with the `ring`
//! provider the HTTP client side already uses. No OpenSSL.
//!
//! Two rules shape this module. A configuration that cannot give the protection it
//! describes stops the start: a missing file, a key that belongs to another
//! certificate or an empty CA file is an error and never "plain HTTP then". And once
//! running, a bad renewal keeps the certificate that works: [`Tls`] checks the files
//! again every [`RELOAD_EVERY`] and swaps only after the new ones have loaded
//! completely, because a listener that stops answering collects no logs at all.

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock, Weak};
use std::time::{Duration, SystemTime};

use garmr_core::{Error, Result, TlsConfig};
use tokio::net::TcpStream;
use tokio_rustls::rustls::{
    self,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    server::WebPkiClientVerifier,
    RootCertStore, ServerConfig,
};
use tokio_rustls::{server::TlsStream, TlsAcceptor};

/// How often the certificate files are checked for a change.
const RELOAD_EVERY: Duration = Duration::from_secs(30);

/// A peer that has not finished the handshake by now is not going to. Without a limit
/// an open TCP connection that never speaks holds its slot for ever.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Which listener a [`Tls`] is for. They differ in what they negotiate and in whether
/// they ask the client for a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Listener {
    /// The query API and web console. Never asks for a client certificate.
    Api,
    /// `POST /ingest/v1/events`.
    Ingest,
    /// Syslog over TLS (RFC 5425).
    Syslog,
}

impl Listener {
    fn name(self) -> &'static str {
        match self {
            Listener::Api => "api",
            Listener::Ingest => "ingest",
            Listener::Syslog => "syslog",
        }
    }

    fn alpn(self) -> Vec<Vec<u8>> {
        match self {
            Listener::Api | Listener::Ingest => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            // RFC 5425 registers no protocol name, and offering one would refuse a
            // client that offers another.
            Listener::Syslog => Vec::new(),
        }
    }
}

/// The TLS side of one listener: the current configuration, kept fresh from disk.
pub struct Tls {
    cfg: TlsConfig,
    listener: Listener,
    current: RwLock<Arc<ServerConfig>>,
}

impl Tls {
    /// Load the certificate, key and client CA, and keep watching them for as long as
    /// the returned value is alive. Any problem with them is an error that names the
    /// file. Must be called inside a Tokio runtime.
    pub fn load(cfg: &TlsConfig, listener: Listener) -> Result<Arc<Self>> {
        // Taken before the files are read: a renewal that lands in between is then
        // seen as a change, not mistaken for what was loaded.
        let seen = fingerprint(cfg);
        let tls = Arc::new(Self {
            current: RwLock::new(Arc::new(server_config(cfg, listener)?)),
            cfg: cfg.clone(),
            listener,
        });
        tokio::spawn(watch(Arc::downgrade(&tls), seen, RELOAD_EVERY));
        Ok(tls)
    }

    /// Does this listener refuse a client without a certificate?
    pub fn requires_client_cert(&self) -> bool {
        self.listener != Listener::Api && self.cfg.client_ca_file.is_some()
    }

    /// Complete the handshake on an accepted connection, within the time limit.
    pub async fn accept(&self, stream: TcpStream) -> std::io::Result<TlsStream<TcpStream>> {
        let config = self
            .current
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        tokio::time::timeout(HANDSHAKE_TIMEOUT, TlsAcceptor::from(config).accept(stream))
            .await
            .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()))
    }

    fn reload(&self) -> Result<()> {
        let next = Arc::new(server_config(&self.cfg, self.listener)?);
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = next;
        Ok(())
    }
}

/// Reload when a file changes, until the listener is gone.
async fn watch(tls: Weak<Tls>, mut seen: Vec<Option<Seen>>, every: Duration) {
    let mut last_error = String::new();
    loop {
        tokio::time::sleep(every).await;
        let Some(tls) = tls.upgrade() else { return };
        let now = fingerprint(&tls.cfg);
        if now == seen {
            continue;
        }
        let listener = tls.listener.name();
        match tls.reload() {
            Ok(()) => {
                seen = now;
                last_error.clear();
                tracing::info!(listener, cert = %tls.cfg.cert_file.display(), "TLS certificate reloaded");
            }
            // `seen` stays as it was, so the next round tries again even if no file
            // changes any more: renewal tools write the certificate and the key one
            // after the other, and between the two writes they do not match.
            Err(e) => {
                let e = e.to_string();
                if e != last_error {
                    tracing::error!(listener, error = %e, "TLS certificate reload failed; still serving the previous one");
                    last_error = e;
                }
            }
        }
    }
}

/// What tells two versions of a file apart. The path is resolved, so the symlink swap
/// certbot and Kubernetes do counts as a change.
type Seen = (PathBuf, SystemTime, u64);

fn fingerprint(cfg: &TlsConfig) -> Vec<Option<Seen>> {
    [
        Some(&cfg.cert_file),
        Some(&cfg.key_file),
        cfg.client_ca_file.as_ref(),
    ]
    .into_iter()
    .flatten()
    .map(|p| {
        let p = std::fs::canonicalize(p).ok()?;
        let m = std::fs::metadata(&p).ok()?;
        Some((p, m.modified().ok()?, m.len()))
    })
    .collect()
}

/// The provider is named rather than taken from the process default: that default is set
/// by whichever library gets there first, and a build with two providers linked in has
/// none at all and panics.
///
/// rustls marks the `ring` one deprecated because it has no post-quantum key exchange.
/// The other one, aws-lc-rs, would be a second C and assembly crypto library beside the
/// one the whole HTTP client side uses. They should move together, not one listener.
#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn server_config(cfg: &TlsConfig, listener: Listener) -> Result<ServerConfig> {
    let certs = certificates(&cfg.cert_file, "tls.cert_file")?;
    let key = private_key(&cfg.key_file)?;
    let provider = provider();
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::Config(format!("TLS setup: {e}")))?;
    let builder = match &cfg.client_ca_file {
        Some(path) if listener != Listener::Api => {
            let mut roots = RootCertStore::empty();
            for ca in certificates(path, "tls.client_ca_file")? {
                roots.add(ca).map_err(|e| {
                    Error::Config(format!("tls.client_ca_file {}: {e}", path.display()))
                })?;
            }
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .map_err(|e| {
                    Error::Config(format!("tls.client_ca_file {}: {e}", path.display()))
                })?;
            builder.with_client_cert_verifier(verifier)
        }
        _ => builder.with_no_client_auth(),
    };
    let mut config = builder.with_single_cert(certs, key).map_err(|e| {
        let what = match e {
            rustls::Error::InconsistentKeys(_) => {
                "the private key does not belong to the certificate".to_string()
            }
            e => e.to_string(),
        };
        Error::Config(format!(
            "tls.cert_file {} with tls.key_file {}: {what}",
            cfg.cert_file.display(),
            cfg.key_file.display()
        ))
    })?;
    config.alpn_protocols = listener.alpn();
    Ok(config)
}

fn read(path: &Path, key: &str) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|e| Error::Config(format!("{key} {}: {e}", path.display())))
}

fn certificates(path: &Path, key: &str) -> Result<Vec<CertificateDer<'static>>> {
    let pem = read(path, key)?;
    let certs = CertificateDer::pem_slice_iter(&pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| Error::Config(format!("{key} {}: {e}", path.display())))?;
    if certs.is_empty() {
        return Err(Error::Config(format!(
            "{key} {}: no PEM certificate in the file",
            path.display()
        )));
    }
    Ok(certs)
}

/// When the first certificate in `path` stops being valid: the day on which every log
/// source that checks it stops sending. `None` if that cannot be read from the file.
pub fn expires(path: &Path) -> Option<chrono::DateTime<chrono::Utc>> {
    not_after(certificates(path, "tls.cert_file").ok()?.first()?)
}

/// `Certificate.tbsCertificate.validity.notAfter` (RFC 5280, section 4.1).
fn not_after(cert: &[u8]) -> Option<chrono::DateTime<chrono::Utc>> {
    /// One DER element: its tag, its contents, and what comes after it.
    fn element(der: &[u8]) -> Option<(u8, &[u8], &[u8])> {
        let (&tag, rest) = der.split_first()?;
        let (&first, rest) = rest.split_first()?;
        let (len, rest) = match first {
            0..=0x7f => (usize::from(first), rest),
            0x81..=0x84 => {
                let (len, rest) = rest.split_at_checked(usize::from(first & 0x7f))?;
                let len = len.iter().fold(0, |n, b| n << 8 | usize::from(*b));
                (len, rest)
            }
            _ => return None,
        };
        let (contents, rest) = rest.split_at_checked(len)?;
        Some((tag, contents, rest))
    }
    let (_, cert, _) = element(cert)?;
    let (_, mut tbs, _) = element(cert)?;
    // The version has a tag of its own and may be left out.
    if let Some((0xa0, _, rest)) = element(tbs) {
        tbs = rest;
    }
    // Serial number, signature algorithm, issuer.
    for _ in 0..3 {
        tbs = element(tbs)?.2;
    }
    let (_, validity, _) = element(tbs)?;
    let (_, _, rest) = element(validity)?;
    let (tag, text, _) = element(rest)?;
    let text = std::str::from_utf8(text).ok()?;
    let full = match tag {
        // UTCTime has two digits for the year, and 50 is where the century turns.
        0x17 if text.get(..2)? < "50" => format!("20{text}"),
        0x17 => format!("19{text}"),
        0x18 => text.to_string(),
        _ => return None,
    };
    let t = chrono::NaiveDateTime::parse_from_str(&full, "%Y%m%d%H%M%SZ").ok()?;
    Some(t.and_utc())
}

fn private_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    let pem = read(path, "tls.key_file")?;
    // Once: every listener loads the key, and loads it again at each renewal.
    static WARNED: std::sync::Once = std::sync::Once::new();
    if readable_by_others(path) {
        WARNED.call_once(|| {
            tracing::warn!(
                key_file = %path.display(),
                "the TLS private key is readable by every user on this host; anyone who copies it \
                 can impersonate this server. Run: chmod o-rwx on the file"
            );
        });
    }
    PrivateKeyDer::from_pem_slice(&pem).map_err(|e| {
        Error::Config(format!(
            "tls.key_file {}: no usable private key ({e}); an encrypted key has to be decrypted first",
            path.display()
        ))
    })
}

/// TLS for the CLI when it talks to the daemon on the same host. The daemon is reached at
/// its bind address, `127.0.0.1` or even `0.0.0.0`, which no certificate names, and may
/// have a certificate from a CA this host does not know. What the CLI does know is the
/// file the certificate is in, so it accepts that certificate and no other.
pub fn local_client(cfg: &TlsConfig) -> Result<rustls::ClientConfig> {
    let provider = provider();
    let cert = certificates(&cfg.cert_file, "tls.cert_file")?.swap_remove(0);
    let pinned = Arc::new(Pinned {
        cert,
        provider: provider.clone(),
    });
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::Config(format!("TLS setup: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(pinned)
        .with_no_client_auth())
}

#[derive(Debug)]
struct Pinned {
    cert: CertificateDer<'static>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if *end_entity == self.cert {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::CertificateError::ApplicationVerificationFailure.into())
        }
    }

    // A certificate is public. These two are what shows that the daemon has its key.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        rustls::crypto::verify_tls12_signature(message, cert, signature, algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        rustls::crypto::verify_tls13_signature(message, cert, signature, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Group access is left alone: `root:ssl-cert 0640` is how distributions hand a key
/// to a service that does not run as root.
#[cfg(unix)]
fn readable_by_others(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o007 != 0)
}

#[cfg(not(unix))]
fn readable_by_others(_path: &Path) -> bool {
    false
}

#[cfg(test)]
pub(crate) mod testcert {
    //! Certificates for the tests, made on the spot: a private key committed to the
    //! repository trips every secret scanner that reads it, and expires.

    use ed25519_dalek::{Signer, SigningKey};

    pub struct Identity {
        key: SigningKey,
        name: &'static str,
        pub cert: Vec<u8>,
    }

    /// One DER element.
    fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
        let body = parts.concat();
        let mut out = vec![tag];
        match body.len() {
            n if n < 0x80 => out.push(n as u8),
            n if n < 0x100 => out.extend([0x81, n as u8]),
            n => out.extend([0x82, (n >> 8) as u8, n as u8]),
        }
        out.extend(body);
        out
    }

    const ED25519: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];

    fn name(cn: &str) -> Vec<u8> {
        let attr = der(
            0x30,
            &[
                &[0x06, 0x03, 0x55, 0x04, 0x03],
                &der(0x0c, &[cn.as_bytes()]),
            ],
        );
        der(0x30, &[&der(0x31, &[&attr])])
    }

    fn pem(label: &str, der: &[u8]) -> String {
        const ABC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut b64 = String::new();
        for c in der.chunks(3) {
            let n = c.iter().fold(0u32, |a, b| a << 8 | u32::from(*b)) << (8 * (3 - c.len()));
            for i in 0..4 {
                b64.push(if i <= c.len() {
                    ABC[(n >> (18 - 6 * i) & 63) as usize] as char
                } else {
                    '='
                });
            }
        }
        // The label is put together here so that no source line reads like a key.
        format!("-----BEGIN {label}-----\n{b64}\n-----END {label}-----\n")
    }

    impl Identity {
        /// A certificate for `name` (also its DNS name), signed by `issuer` or by
        /// itself.
        pub fn new(cn: &'static str, seed: u8, issuer: Option<&Identity>) -> Self {
            let key = SigningKey::from_bytes(&[seed; 32]);
            let signer = issuer.map_or(&key, |i| &i.key);
            let issuer_name = issuer.map_or(cn, |i| i.name);
            let alg = der(0x30, &[ED25519]);
            let public = der(0x03, &[&[0], key.verifying_key().as_bytes()]);
            let san = der(0x30, &[&der(0x82, &[cn.as_bytes()])]);
            let extensions = der(
                0x30,
                &[&[0x06, 0x03, 0x55, 0x1d, 0x11], &der(0x04, &[&san])],
            );
            let tbs = der(
                0x30,
                &[
                    &der(0xa0, &[&[0x02, 0x01, 0x02]]),
                    &der(0x02, &[&[seed.max(1) & 0x7f]]),
                    &alg,
                    &name(issuer_name),
                    &der(
                        0x30,
                        &[
                            &der(0x17, &[b"200101000000Z"]),
                            &der(0x18, &[b"21200101000000Z"]),
                        ],
                    ),
                    &name(cn),
                    &der(0x30, &[&alg, &public]),
                    &der(0xa3, &[&der(0x30, &[&extensions])]),
                ],
            );
            let signature = signer.sign(&tbs).to_bytes();
            let cert = der(0x30, &[&tbs, &alg, &der(0x03, &[&[0], &signature])]);
            Self {
                key,
                name: cn,
                cert,
            }
        }

        pub fn cert_pem(&self) -> String {
            pem("CERTIFICATE", &self.cert)
        }

        pub fn key_pem(&self) -> String {
            pem(&["PRIVATE", "KEY"].join(" "), &self.key_der())
        }

        pub fn key_der(&self) -> Vec<u8> {
            der(
                0x30,
                &[
                    &[0x02, 0x01, 0x00],
                    &der(0x30, &[ED25519]),
                    &der(0x04, &[&der(0x04, &[&self.key.to_bytes()])]),
                ],
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testcert::Identity;
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::rustls::{pki_types::ServerName, ClientConfig};

    fn write(dir: &Path, name: &str, body: &str) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, body).unwrap();
        p
    }

    fn files(dir: &Path, id: &Identity, client_ca: Option<&Identity>) -> TlsConfig {
        TlsConfig {
            cert_file: write(dir, "cert.pem", &id.cert_pem()),
            key_file: write(dir, "key.pem", &id.key_pem()),
            client_ca_file: client_ca.map(|ca| write(dir, "ca.pem", &ca.cert_pem())),
            api: true,
        }
    }

    fn client(trust: &Identity, identity: Option<&Identity>) -> ClientConfig {
        let mut roots = RootCertStore::empty();
        roots.add(trust.cert.clone().into()).unwrap();
        let b = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots);
        match identity {
            Some(id) => b
                .with_client_auth_cert(
                    vec![id.cert.clone().into()],
                    PrivateKeyDer::Pkcs8(id.key_der().into()),
                )
                .unwrap(),
            None => b.with_no_client_auth(),
        }
    }

    #[test]
    fn the_end_of_a_certificate_is_read_from_it() {
        let dir = tempfile::tempdir().unwrap();
        let id = Identity::new("garmr.test", 1, None);
        let path = write(dir.path(), "cert.pem", &id.cert_pem());
        assert_eq!(
            expires(&path).unwrap().to_rfc3339(),
            "2120-01-01T00:00:00+00:00"
        );
        // Whatever is in the file, the answer is a date or nothing.
        for cut in 0..id.cert.len() {
            let _ = not_after(&id.cert[..cut]);
        }
        assert_eq!(not_after(b"\x30\x84\xff\xff\xff\xff"), None);
    }

    /// One round trip over `tls`; the error is the client's or the server's.
    async fn round_trip(tls: &Arc<Tls>, client: ClientConfig) -> std::io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let tls = tls.clone();
        let server = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let mut s = tls.accept(s).await?;
            s.write_all(b"ok").await?;
            s.shutdown().await
        });
        let stream = TcpStream::connect(addr).await.unwrap();
        let name = ServerName::try_from("garmr.test").unwrap();
        let said = async {
            let mut s = tokio_rustls::TlsConnector::from(Arc::new(client))
                .connect(name, stream)
                .await?;
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await?;
            assert_eq!(buf, b"ok");
            Ok(())
        }
        .await;
        server.await.unwrap().and(said)
    }

    #[tokio::test]
    async fn serves_the_configured_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let id = Identity::new("garmr.test", 1, None);
        let tls = Tls::load(&files(dir.path(), &id, None), Listener::Api).unwrap();
        round_trip(&tls, client(&id, None)).await.unwrap();
        // A client that trusts someone else must not get through, or the test above
        // proves nothing about which certificate was served.
        let other = Identity::new("garmr.test", 2, None);
        round_trip(&tls, client(&other, None)).await.unwrap_err();
    }

    #[tokio::test]
    async fn the_cli_trusts_the_configured_certificate_under_any_name_and_no_other() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Identity::new("ca.test", 3, None);
        let daemon = Identity::new("siem.test", 1, Some(&ca));
        let cfg = files(dir.path(), &daemon, None);
        let tls = Tls::load(&cfg, Listener::Api).unwrap();
        let cli = local_client(&cfg).unwrap();
        // `round_trip` connects to another name than the certificate's.
        round_trip(&tls, cli.clone()).await.unwrap();

        // Same name, same CA, another key: something else has taken the port.
        let other = tempfile::tempdir().unwrap();
        let impostor = Identity::new("siem.test", 2, Some(&ca));
        let tls = Tls::load(&files(other.path(), &impostor, None), Listener::Api).unwrap();
        round_trip(&tls, cli).await.unwrap_err();
    }

    #[tokio::test]
    async fn mutual_tls_refuses_strangers_on_ingest_and_asks_nothing_of_browsers() {
        let dir = tempfile::tempdir().unwrap();
        let id = Identity::new("garmr.test", 1, None);
        let ca = Identity::new("fleet-ca.test", 3, None);
        let device = Identity::new("fw.test", 4, Some(&ca));
        let stranger = Identity::new("fw.test", 5, None);
        let cfg = files(dir.path(), &id, Some(&ca));
        for listener in [Listener::Ingest, Listener::Syslog] {
            let tls = Tls::load(&cfg, listener).unwrap();
            assert!(tls.requires_client_cert());
            round_trip(&tls, client(&id, Some(&device))).await.unwrap();
            round_trip(&tls, client(&id, Some(&stranger)))
                .await
                .expect_err("a certificate from another CA");
            round_trip(&tls, client(&id, None))
                .await
                .expect_err("no certificate at all");
        }
        // The same [tls] section serves the console, and nobody has a client
        // certificate in their browser: asking for one would lock everyone out.
        let api = Tls::load(&cfg, Listener::Api).unwrap();
        assert!(!api.requires_client_cert());
        round_trip(&api, client(&id, None)).await.unwrap();
    }

    #[tokio::test]
    async fn a_broken_configuration_is_an_error_that_names_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let id = Identity::new("garmr.test", 1, None);
        let other = Identity::new("garmr.test", 2, None);
        let good = files(dir.path(), &id, None);
        let error = |cfg: &TlsConfig| match Tls::load(cfg, Listener::Ingest) {
            Ok(_) => panic!("accepted {cfg:?}"),
            Err(e) => e.to_string(),
        };

        let missing = TlsConfig {
            cert_file: dir.path().join("gone.pem"),
            ..good.clone()
        };
        assert!(error(&missing).contains("gone.pem"), "{}", error(&missing));

        let foreign_key = TlsConfig {
            key_file: write(dir.path(), "other.pem", &other.key_pem()),
            ..good.clone()
        };
        let e = error(&foreign_key);
        assert!(e.contains("does not belong to the certificate"), "{e}");

        // The two files swapped, the usual mistake.
        let swapped = TlsConfig {
            cert_file: good.key_file.clone(),
            key_file: good.cert_file.clone(),
            ..good.clone()
        };
        assert!(error(&swapped).contains("no PEM certificate"));

        // An empty CA file must not end up as "no client certificate needed".
        let no_ca = TlsConfig {
            client_ca_file: Some(write(dir.path(), "empty.pem", "")),
            ..good.clone()
        };
        assert!(error(&no_ca).contains("empty.pem"));
    }

    #[tokio::test]
    async fn a_renewed_certificate_is_picked_up_and_a_half_written_one_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let old = Identity::new("garmr.test", 1, None);
        let new = Identity::new("garmr.test", 2, None);
        let cfg = files(dir.path(), &old, None);
        let tls = Arc::new(Tls {
            current: RwLock::new(Arc::new(server_config(&cfg, Listener::Api).unwrap())),
            cfg: cfg.clone(),
            listener: Listener::Api,
        });
        let seen = fingerprint(&cfg);
        let task = tokio::spawn(watch(Arc::downgrade(&tls), seen, Duration::from_millis(20)));

        // The certificate is replaced first; until the key follows they do not match.
        write(dir.path(), "cert.pem", &format!("{}\n", new.cert_pem()));
        tokio::time::sleep(Duration::from_millis(200)).await;
        round_trip(&tls, client(&old, None))
            .await
            .expect("the old certificate keeps serving");

        write(dir.path(), "key.pem", &format!("{}\n", new.key_pem()));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while round_trip(&tls, client(&new, None)).await.is_err() {
            assert!(tokio::time::Instant::now() < deadline, "never reloaded");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // An HA follower makes a new listener per snapshot; a watcher that outlives
        // its listener would pile up one task each time.
        drop(tls);
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("the watcher stops with its listener")
            .unwrap();
    }
}
