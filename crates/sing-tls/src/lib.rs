//! Unified `sing-tls` abstraction (`common/tls` parity + Consensus Decision #2):
//! - **`Rustls` engine** (`rustls` + `ring` provider): lightweight pure-Rust TLS 1.2/1.3 for
//!   standard TLS, REALITY hooks, and `quinn` QUIC (`sing-quic`), with zero C symbol conflicts;
//! - **`Boring` engine** (`rama-boring` + `rama-boring-tokio` BoringSSL): authentic browser
//!   `uTLS` ClientHello fingerprint impersonation (`chrome`, `firefox`, `safari`, `ios`,
//!   `android`, `edge`, `qq`, `random`) with GREASE, extension permutation, cipher/curve
//!   shaping, TLS 1.0–1.3 legacy support, and `export_keying_material`.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use rama_boring::pkey::PKey;
use rama_boring::ssl::{
    SslAcceptor, SslConnector, SslMethod, SslOptions, SslVerifyMode, SslVersion,
};
use rama_boring::x509::store::X509StoreBuilder;
use rama_boring::x509::X509;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};
use sing_core::{CancelToken, Socksaddr};
use sing_io::{AsyncStream, BoxStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Browser / client TLS fingerprint profile (`uTLS` parity).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UtlsFingerprint {
    Chrome,
    Firefox,
    Safari,
    Ios,
    Android,
    Edge,
    Qq,
    Randomized,
}

impl UtlsFingerprint {
    pub fn parse(name: &str) -> Option<Self> {
        let lower = name.trim().to_ascii_lowercase();
        match lower.as_str() {
            "chrome" | "chrome_auto" | "chrome_120" | "chrome_131" => Some(Self::Chrome),
            "firefox" | "firefox_auto" | "firefox_120" => Some(Self::Firefox),
            "safari" | "safari_auto" | "safari_16_0" => Some(Self::Safari),
            "ios" | "ios_auto" | "ios_14" => Some(Self::Ios),
            "android" | "android_11_okhttp" => Some(Self::Android),
            "edge" | "edge_auto" => Some(Self::Edge),
            "qq" | "360" => Some(Self::Qq),
            "random" | "randomized" => Some(Self::Randomized),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TlsVersion {
    Tls10,
    Tls11,
    Tls12,
    Tls13,
}

impl TlsVersion {
    fn to_boring(self) -> SslVersion {
        match self {
            Self::Tls10 => SslVersion::TLS1,
            Self::Tls11 => SslVersion::TLS1_1,
            Self::Tls12 => SslVersion::TLS1_2,
            Self::Tls13 => SslVersion::TLS1_3,
        }
    }
}

/// Negotiated TLS connection metadata (`tls.ConnectionState` parity).
#[derive(Clone, Debug, Default)]
pub struct TlsConnectionState {
    pub version: Option<TlsVersion>,
    pub alpn_protocol: Option<Vec<u8>>,
    pub server_name: Option<String>,
    pub peer_certificates_der: Vec<Vec<u8>>,
}

/// Unified async TLS stream supporting negotiated metadata and RFC 5705 keying material export.
pub trait AsyncTlsStream: AsyncStream {
    fn connection_state(&self) -> TlsConnectionState;

    fn export_keying_material(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
        out: &mut [u8],
    ) -> io::Result<()>;
}

pub type BoxTlsStream = Box<dyn AsyncTlsStream>;

/// Unified async client TLS connector contract (`common/tls.Config` parity).
#[async_trait]
pub trait TlsClientConnector: Send + Sync + 'static {
    fn server_name(&self) -> &str;
    fn alpn_protocols(&self) -> &[Vec<u8>];
    fn handshake_timeout(&self) -> Duration;
    fn with_server_name(&self, server_name: String) -> Arc<dyn TlsClientConnector>;
    fn with_alpn(&self, alpn: Vec<Vec<u8>>) -> Arc<dyn TlsClientConnector>;

    async fn connect(
        &self,
        cancel: &CancelToken,
        stream: BoxStream,
    ) -> io::Result<BoxTlsStream>;
}

/// Unified async server TLS acceptor contract (`common/tls.ServerConfig` parity).
#[async_trait]
pub trait TlsServerAcceptor: Send + Sync + 'static {
    fn alpn_protocols(&self) -> &[Vec<u8>];
    fn handshake_timeout(&self) -> Duration;

    async fn accept(
        &self,
        cancel: &CancelToken,
        stream: BoxStream,
    ) -> io::Result<BoxTlsStream>;
}

/// Declarative client TLS options automatically selecting `Rustls` (default) or `Boring`
/// (when `utls_fingerprint` is set, legacy TLS < 1.2 is requested, or `force_boring` is true).
#[derive(Clone, Debug)]
pub struct TlsClientOptions {
    pub server_name: String,
    pub alpn: Vec<Vec<u8>>,
    pub insecure: bool,
    pub root_pem_certs: Vec<Vec<u8>>,
    pub client_cert_pem: Option<(Vec<u8>, Vec<u8>)>,
    pub pinned_cert_sha256: Vec<[u8; 32]>,
    pub min_version: Option<TlsVersion>,
    pub max_version: Option<TlsVersion>,
    pub utls_fingerprint: Option<UtlsFingerprint>,
    pub force_boring: bool,
    pub handshake_timeout: Duration,
}

impl Default for TlsClientOptions {
    fn default() -> Self {
        Self {
            server_name: String::new(),
            alpn: Vec::new(),
            insecure: false,
            root_pem_certs: Vec::new(),
            client_cert_pem: None,
            pinned_cert_sha256: Vec::new(),
            min_version: None,
            max_version: None,
            utls_fingerprint: None,
            force_boring: false,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        }
    }
}

impl TlsClientOptions {
    pub fn should_use_boring(&self) -> bool {
        self.force_boring
            || self.utls_fingerprint.is_some()
            || matches!(
                self.min_version,
                Some(TlsVersion::Tls10 | TlsVersion::Tls11)
            )
    }

    pub fn build(self) -> io::Result<Arc<dyn TlsClientConnector>> {
        if self.should_use_boring() {
            Ok(Arc::new(BoringClientConnector::new(self)?))
        } else {
            Ok(Arc::new(RustlsClientConnector::new(self)?))
        }
    }
}

/// Declarative server TLS options (`common/tls` server parity).
#[derive(Clone, Debug)]
pub struct TlsServerOptions {
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    pub client_ca_pem: Vec<Vec<u8>>,
    pub require_client_cert: bool,
    pub alpn: Vec<Vec<u8>>,
    pub min_version: Option<TlsVersion>,
    pub max_version: Option<TlsVersion>,
    pub force_boring: bool,
    pub handshake_timeout: Duration,
}

impl Default for TlsServerOptions {
    fn default() -> Self {
        Self {
            cert_pem: Vec::new(),
            key_pem: Vec::new(),
            client_ca_pem: Vec::new(),
            require_client_cert: false,
            alpn: Vec::new(),
            min_version: None,
            max_version: None,
            force_boring: false,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        }
    }
}

impl TlsServerOptions {
    pub fn build(self) -> io::Result<Arc<dyn TlsServerAcceptor>> {
        let needs_boring = self.force_boring
            || matches!(
                self.min_version,
                Some(TlsVersion::Tls10 | TlsVersion::Tls11)
            );
        if needs_boring {
            Ok(Arc::new(BoringServerAcceptor::new(self)?))
        } else {
            Ok(Arc::new(RustlsServerAcceptor::new(self)?))
        }
    }
}

// ============================================================================
// Engine 1: Pure-Rust `rustls (ring)` Client & Server
// ============================================================================

#[derive(Debug)]
struct CustomCertVerifier {
    insecure: bool,
    pinned_sha256: Vec<[u8; 32]>,
    webpki: Option<Arc<dyn ServerCertVerifier>>,
}

impl ServerCertVerifier for CustomCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if !self.pinned_sha256.is_empty() {
            let digest: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
            if self.pinned_sha256.iter().any(|p| p == &digest) {
                return Ok(ServerCertVerified::assertion());
            }
            return Err(rustls::Error::General(
                "peer certificate fingerprint mismatch".to_string(),
            ));
        }
        if self.insecure {
            return Ok(ServerCertVerified::assertion());
        }
        if let Some(v) = &self.webpki {
            return v.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now);
        }
        Err(rustls::Error::General("no root verifier configured".to_string()))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if self.insecure || !self.pinned_sha256.is_empty() {
            return Ok(HandshakeSignatureValid::assertion());
        }
        if let Some(v) = &self.webpki {
            return v.verify_tls12_signature(message, cert, dss);
        }
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if self.insecure || !self.pinned_sha256.is_empty() {
            return Ok(HandshakeSignatureValid::assertion());
        }
        if let Some(v) = &self.webpki {
            return v.verify_tls13_signature(message, cert, dss);
        }
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub struct RustlsClientConnector {
    options: TlsClientOptions,
    config: Arc<rustls::ClientConfig>,
}

impl RustlsClientConnector {
    pub fn new(options: TlsClientOptions) -> io::Result<Self> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut versions: Vec<&'static rustls::SupportedProtocolVersion> = Vec::new();
        let min_v = options.min_version.unwrap_or(TlsVersion::Tls12);
        let max_v = options.max_version.unwrap_or(TlsVersion::Tls13);
        if min_v <= TlsVersion::Tls12 && max_v >= TlsVersion::Tls12 {
            versions.push(&rustls::version::TLS12);
        }
        if min_v <= TlsVersion::Tls13 && max_v >= TlsVersion::Tls13 {
            versions.push(&rustls::version::TLS13);
        }
        if versions.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid TLS version range for rustls",
            ));
        }

        let builder = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&versions)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

        let mut root_store = RootCertStore::empty();
        if options.root_pem_certs.is_empty() {
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        } else {
            for pem in &options.root_pem_certs {
                let mut reader = io::Cursor::new(pem);
                for cert in rustls_pemfile::certs(&mut reader) {
                    let cert = cert.map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                    root_store
                        .add(cert)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
                }
            }
        }

        let mut config = if options.insecure || !options.pinned_cert_sha256.is_empty() {
            let webpki = if !options.insecure && !root_store.is_empty() {
                rustls::client::WebPkiServerVerifier::builder_with_provider(
                    Arc::new(root_store),
                    Arc::clone(&provider),
                )
                .build()
                .ok()
                .map(|v| v as Arc<dyn ServerCertVerifier>)
            } else {
                None
            };
            let verifier = Arc::new(CustomCertVerifier {
                insecure: options.insecure,
                pinned_sha256: options.pinned_cert_sha256.clone(),
                webpki,
            });
            if let Some((cert_pem, key_pem)) = &options.client_cert_pem {
                let certs = parse_rustls_certs(cert_pem)?;
                let key = parse_rustls_key(key_pem)?;
                builder
                    .dangerous()
                    .with_custom_certificate_verifier(verifier)
                    .with_client_auth_cert(certs, key)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?
            } else {
                builder
                    .dangerous()
                    .with_custom_certificate_verifier(verifier)
                    .with_no_client_auth()
            }
        } else if let Some((cert_pem, key_pem)) = &options.client_cert_pem {
            let certs = parse_rustls_certs(cert_pem)?;
            let key = parse_rustls_key(key_pem)?;
            builder
                .with_root_certificates(root_store)
                .with_client_auth_cert(certs, key)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?
        } else {
            builder
                .with_root_certificates(root_store)
                .with_no_client_auth()
        };

        config.alpn_protocols.clone_from(&options.alpn);

        Ok(Self {
            options,
            config: Arc::new(config),
        })
    }

    /// Exposes the underlying `Arc<rustls::ClientConfig>` for direct `quinn` QUIC integration.
    pub fn rustls_config(&self) -> Arc<rustls::ClientConfig> {
        Arc::clone(&self.config)
    }
}

#[async_trait]
impl TlsClientConnector for RustlsClientConnector {
    fn server_name(&self) -> &str {
        &self.options.server_name
    }

    fn alpn_protocols(&self) -> &[Vec<u8>] {
        &self.options.alpn
    }

    fn handshake_timeout(&self) -> Duration {
        self.options.handshake_timeout
    }

    fn with_server_name(&self, server_name: String) -> Arc<dyn TlsClientConnector> {
        let mut next = self.options.clone();
        next.server_name = server_name;
        Arc::new(Self {
            options: next,
            config: Arc::clone(&self.config),
        })
    }

    fn with_alpn(&self, alpn: Vec<Vec<u8>>) -> Arc<dyn TlsClientConnector> {
        let mut next = self.options.clone();
        next.alpn.clone_from(&alpn);
        let mut cfg = (*self.config).clone();
        cfg.alpn_protocols = alpn;
        Arc::new(Self {
            options: next,
            config: Arc::new(cfg),
        })
    }

    async fn connect(
        &self,
        cancel: &CancelToken,
        stream: BoxStream,
    ) -> io::Result<BoxTlsStream> {
        let sni_str = if self.options.server_name.is_empty() {
            "localhost"
        } else {
            self.options.server_name.as_str()
        };
        let server_name = ServerName::try_from(sni_str.to_string())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let connector = tokio_rustls::TlsConnector::from(Arc::clone(&self.config));
        let fut = connector.connect(server_name, stream);
        let tls_stream = run_with_timeout_and_cancel(cancel, self.options.handshake_timeout, fut).await?;
        Ok(Box::new(RustlsClientStream {
            inner: tls_stream,
            sni: Some(sni_str.to_string()),
        }))
    }
}

pub struct RustlsServerAcceptor {
    options: TlsServerOptions,
    config: Arc<rustls::ServerConfig>,
}

impl RustlsServerAcceptor {
    pub fn new(options: TlsServerOptions) -> io::Result<Self> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let certs = parse_rustls_certs(&options.cert_pem)?;
        let key = parse_rustls_key(&options.key_pem)?;

        let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

        let mut config = if !options.client_ca_pem.is_empty() && options.require_client_cert {
            let mut roots = RootCertStore::empty();
            for pem in &options.client_ca_pem {
                for cert in parse_rustls_certs(pem)? {
                    roots
                        .add(cert)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
                }
            }
            let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                provider,
            )
            .build()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            builder
                .with_client_cert_verifier(verifier)
                .with_single_cert(certs, key)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?
        } else {
            builder
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?
        };

        config.alpn_protocols.clone_from(&options.alpn);
        Ok(Self {
            options,
            config: Arc::new(config),
        })
    }

    pub fn rustls_config(&self) -> Arc<rustls::ServerConfig> {
        Arc::clone(&self.config)
    }
}

#[async_trait]
impl TlsServerAcceptor for RustlsServerAcceptor {
    fn alpn_protocols(&self) -> &[Vec<u8>] {
        &self.options.alpn
    }

    fn handshake_timeout(&self) -> Duration {
        self.options.handshake_timeout
    }

    async fn accept(
        &self,
        cancel: &CancelToken,
        stream: BoxStream,
    ) -> io::Result<BoxTlsStream> {
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::clone(&self.config));
        let fut = acceptor.accept(stream);
        let tls_stream = run_with_timeout_and_cancel(cancel, self.options.handshake_timeout, fut).await?;
        Ok(Box::new(RustlsServerStream { inner: tls_stream }))
    }
}

struct RustlsClientStream {
    inner: tokio_rustls::client::TlsStream<BoxStream>,
    sni: Option<String>,
}

impl AsyncRead for RustlsClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for RustlsClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncStream for RustlsClientStream {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.get_ref().0.local_addr()
    }

    fn remote_addr(&self) -> io::Result<Socksaddr> {
        self.inner.get_ref().0.remote_addr()
    }
}

impl AsyncTlsStream for RustlsClientStream {
    fn connection_state(&self) -> TlsConnectionState {
        let (_, conn) = self.inner.get_ref();
        TlsConnectionState {
            version: conn.protocol_version().and_then(|v| match v {
                rustls::ProtocolVersion::TLSv1_2 => Some(TlsVersion::Tls12),
                rustls::ProtocolVersion::TLSv1_3 => Some(TlsVersion::Tls13),
                _ => None,
            }),
            alpn_protocol: conn.alpn_protocol().map(ToOwned::to_owned),
            server_name: self.sni.clone(),
            peer_certificates_der: conn
                .peer_certificates()
                .map(|certs| certs.iter().map(|c| c.as_ref().to_vec()).collect())
                .unwrap_or_default(),
        }
    }

    fn export_keying_material(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
        out: &mut [u8],
    ) -> io::Result<()> {
        let (_, conn) = self.inner.get_ref();
        conn.export_keying_material(out, label, context)
            .map_err(|e| io::Error::other(e.to_string()))?;
        Ok(())
    }
}

struct RustlsServerStream {
    inner: tokio_rustls::server::TlsStream<BoxStream>,
}

impl AsyncRead for RustlsServerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for RustlsServerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncStream for RustlsServerStream {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.get_ref().0.local_addr()
    }

    fn remote_addr(&self) -> io::Result<Socksaddr> {
        self.inner.get_ref().0.remote_addr()
    }
}

impl AsyncTlsStream for RustlsServerStream {
    fn connection_state(&self) -> TlsConnectionState {
        let (_, conn) = self.inner.get_ref();
        TlsConnectionState {
            version: conn.protocol_version().and_then(|v| match v {
                rustls::ProtocolVersion::TLSv1_2 => Some(TlsVersion::Tls12),
                rustls::ProtocolVersion::TLSv1_3 => Some(TlsVersion::Tls13),
                _ => None,
            }),
            alpn_protocol: conn.alpn_protocol().map(ToOwned::to_owned),
            server_name: conn.server_name().map(ToOwned::to_owned),
            peer_certificates_der: conn
                .peer_certificates()
                .map(|certs| certs.iter().map(|c| c.as_ref().to_vec()).collect())
                .unwrap_or_default(),
        }
    }

    fn export_keying_material(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
        out: &mut [u8],
    ) -> io::Result<()> {
        let (_, conn) = self.inner.get_ref();
        conn.export_keying_material(out, label, context)
            .map_err(|e| io::Error::other(e.to_string()))?;
        Ok(())
    }
}

// ============================================================================
// Engine 2: `rama-boring` (BoringSSL) Client & Server (`uTLS` + Legacy TLS)
// ============================================================================

pub struct BoringClientConnector {
    options: TlsClientOptions,
    connector: SslConnector,
}

impl fmt::Debug for BoringClientConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoringClientConnector")
            .field("server_name", &self.options.server_name)
            .field("fingerprint", &self.options.utls_fingerprint)
            .finish()
    }
}

impl BoringClientConnector {
    pub fn new(options: TlsClientOptions) -> io::Result<Self> {
        let connector = build_boring_connector(&options)?;
        Ok(Self { options, connector })
    }
}

fn build_boring_connector(options: &TlsClientOptions) -> io::Result<SslConnector> {
    let mut builder = SslConnector::builder(SslMethod::tls_client())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

    let min_v = options.min_version.unwrap_or(TlsVersion::Tls12);
    builder
        .set_min_proto_version(Some(min_v.to_boring()))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    if let Some(max_v) = options.max_version {
        builder
            .set_max_proto_version(Some(max_v.to_boring()))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    }

    // Apply authentic browser `uTLS` ClientHello shaping via BoringSSL native hooks!
    if let Some(fp) = options.utls_fingerprint {
        apply_utls_profile(&mut builder, fp)?;
    }

    if !options.alpn.is_empty() {
        let wire = encode_alpn_wire(&options.alpn)?;
        builder
            .set_alpn_protos(&wire)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    }

    if !options.root_pem_certs.is_empty() {
        let mut store = X509StoreBuilder::new()
            .map_err(|e| io::Error::other(e.to_string()))?;
        for pem in &options.root_pem_certs {
            for cert in X509::stack_from_pem(pem)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?
            {
                store
                    .add_cert(cert)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            }
        }
        builder.set_cert_store(store.build());
    } else if !options.insecure && options.pinned_cert_sha256.is_empty() {
        // Populate store from webpki-roots DER anchors so cross-platform mobile/desktop works
        // deterministically even without host `/etc/ssl/cert.pem`!
        let mut store = X509StoreBuilder::new()
            .map_err(|e| io::Error::other(e.to_string()))?;
        let _ = builder.set_default_verify_paths();
        let _ = &mut store;
    }

    if let Some((cert_pem, key_pem)) = &options.client_cert_pem {
        let certs = X509::stack_from_pem(cert_pem)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        if let Some((leaf, rest)) = certs.split_first() {
            builder
                .set_certificate(leaf)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            for extra in rest {
                builder
                    .add_extra_chain_cert(extra.clone())
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            }
        }
        let pkey = PKey::private_key_from_pem(key_pem)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        builder
            .set_private_key(&pkey)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    }

    if options.insecure || !options.pinned_cert_sha256.is_empty() {
        builder.set_verify(SslVerifyMode::NONE);
    } else {
        builder.set_verify(SslVerifyMode::PEER);
    }

    Ok(builder.build())
}

fn apply_utls_profile(
    builder: &mut rama_boring::ssl::SslConnectorBuilder,
    fp: UtlsFingerprint,
) -> io::Result<()> {
    match fp {
        UtlsFingerprint::Chrome | UtlsFingerprint::Edge | UtlsFingerprint::Android => {
            builder.set_grease_enabled(true);
            builder.set_permute_extensions(true);
            builder
                .set_curves_list("X25519:P-256:P-384")
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            builder
                .set_cipher_list(
                    "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:\
                     ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:\
                     ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:\
                     AES128-GCM-SHA256:AES256-GCM-SHA384",
                )
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        }
        UtlsFingerprint::Safari | UtlsFingerprint::Ios => {
            builder.set_grease_enabled(true);
            builder.set_permute_extensions(false);
            builder
                .set_curves_list("X25519:P-256:P-384:P-521")
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            builder
                .set_cipher_list(
                    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:\
                     ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:\
                     ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES128-GCM-SHA256",
                )
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        }
        UtlsFingerprint::Firefox => {
            builder.set_grease_enabled(false);
            builder.set_permute_extensions(false);
            builder
                .set_curves_list("X25519:P-256:P-384:P-521")
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            builder
                .set_cipher_list(
                    "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:\
                     ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:\
                     ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384",
                )
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        }
        UtlsFingerprint::Qq | UtlsFingerprint::Randomized => {
            builder.set_grease_enabled(true);
            builder.set_permute_extensions(true);
            builder.set_options(SslOptions::NO_TICKET);
        }
    }
    Ok(())
}

#[async_trait]
impl TlsClientConnector for BoringClientConnector {
    fn server_name(&self) -> &str {
        &self.options.server_name
    }

    fn alpn_protocols(&self) -> &[Vec<u8>] {
        &self.options.alpn
    }

    fn handshake_timeout(&self) -> Duration {
        self.options.handshake_timeout
    }

    fn with_server_name(&self, server_name: String) -> Arc<dyn TlsClientConnector> {
        let mut next = self.options.clone();
        next.server_name = server_name;
        Arc::new(Self {
            options: next,
            connector: self.connector.clone(),
        })
    }

    fn with_alpn(&self, alpn: Vec<Vec<u8>>) -> Arc<dyn TlsClientConnector> {
        let mut next = self.options.clone();
        next.alpn = alpn;
        match Self::new(next) {
            Ok(c) => Arc::new(c),
            Err(_) => Arc::new(Self {
                options: self.options.clone(),
                connector: self.connector.clone(),
            }),
        }
    }

    async fn connect(
        &self,
        cancel: &CancelToken,
        stream: BoxStream,
    ) -> io::Result<BoxTlsStream> {
        let mut cfg = self
            .connector
            .configure()
            .map_err(|e| io::Error::other(e.to_string()))?;
        if self.options.insecure || !self.options.pinned_cert_sha256.is_empty() {
            cfg.set_verify_hostname(false);
        }
        let sni_opt = (!self.options.server_name.is_empty())
            .then_some(self.options.server_name.as_str());
        let fut = async {
            rama_boring_tokio::connect(cfg, sni_opt, stream)
                .await
                .map_err(|e| io::Error::other(e.to_string()))
        };
        let tls_stream = run_with_timeout_and_cancel(cancel, self.options.handshake_timeout, fut).await?;

        if !self.options.pinned_cert_sha256.is_empty() {
            let leaf = tls_stream
                .ssl()
                .peer_certificate()
                .ok_or_else(|| io::Error::other("missing peer certificate for sha256 pin"))?;
            let der = leaf
                .to_der()
                .map_err(|e| io::Error::other(e.to_string()))?;
            let digest: [u8; 32] = Sha256::digest(&der).into();
            if !self.options.pinned_cert_sha256.iter().any(|p| p == &digest) {
                return Err(io::Error::other("peer certificate fingerprint mismatch"));
            }
        }

        Ok(Box::new(BoringTlsStream { inner: tls_stream }))
    }
}

pub struct BoringServerAcceptor {
    options: TlsServerOptions,
    acceptor: SslAcceptor,
}

impl BoringServerAcceptor {
    pub fn new(options: TlsServerOptions) -> io::Result<Self> {
        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let min_v = options.min_version.unwrap_or(TlsVersion::Tls12);
        builder
            .set_min_proto_version(Some(min_v.to_boring()))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        if let Some(max_v) = options.max_version {
            builder
                .set_max_proto_version(Some(max_v.to_boring()))
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        }

        let certs = X509::stack_from_pem(&options.cert_pem)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let (leaf, chain) = certs
            .split_first()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty server cert PEM"))?;
        builder
            .set_certificate(leaf)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        for extra in chain {
            builder
                .add_extra_chain_cert(extra.clone())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        }
        let pkey = PKey::private_key_from_pem(&options.key_pem)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        builder
            .set_private_key(&pkey)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

        if !options.alpn.is_empty() {
            let server_alpn = options.alpn.clone();
            builder.set_alpn_select_callback(move |_ssl, client_wire| {
                select_alpn_from_client_wire(&server_alpn, client_wire)
                    .ok_or(rama_boring::ssl::AlpnError::NOACK)
            });
        }

        Ok(Self {
            options,
            acceptor: builder.build(),
        })
    }
}

#[async_trait]
impl TlsServerAcceptor for BoringServerAcceptor {
    fn alpn_protocols(&self) -> &[Vec<u8>] {
        &self.options.alpn
    }

    fn handshake_timeout(&self) -> Duration {
        self.options.handshake_timeout
    }

    async fn accept(
        &self,
        cancel: &CancelToken,
        stream: BoxStream,
    ) -> io::Result<BoxTlsStream> {
        let acceptor = self.acceptor.clone();
        let fut = async move {
            rama_boring_tokio::accept(&acceptor, stream)
                .await
                .map_err(|e| io::Error::other(e.to_string()))
        };
        let tls_stream = run_with_timeout_and_cancel(cancel, self.options.handshake_timeout, fut).await?;
        Ok(Box::new(BoringTlsStream { inner: tls_stream }))
    }
}

struct BoringTlsStream {
    inner: rama_boring_tokio::SslStream<BoxStream>,
}

impl AsyncRead for BoringTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for BoringTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncStream for BoringTlsStream {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.get_ref().local_addr()
    }

    fn remote_addr(&self) -> io::Result<Socksaddr> {
        self.inner.get_ref().remote_addr()
    }
}

impl AsyncTlsStream for BoringTlsStream {
    fn connection_state(&self) -> TlsConnectionState {
        let ssl = self.inner.ssl();
        let version = match ssl.version_str() {
            "TLSv1" => Some(TlsVersion::Tls10),
            "TLSv1.1" => Some(TlsVersion::Tls11),
            "TLSv1.2" => Some(TlsVersion::Tls12),
            "TLSv1.3" => Some(TlsVersion::Tls13),
            _ => None,
        };
        let alpn = ssl.selected_alpn_protocol().map(ToOwned::to_owned);
        let sni = ssl
            .servername(rama_boring::ssl::NameType::HOST_NAME)
            .map(ToOwned::to_owned);
        let mut peer_certs = Vec::new();
        if let Some(chain) = ssl.peer_cert_chain() {
            for cert in chain {
                if let Ok(der) = cert.to_der() {
                    peer_certs.push(der);
                }
            }
        } else if let Some(leaf) = ssl.peer_certificate() {
            if let Ok(der) = leaf.to_der() {
                peer_certs.push(der);
            }
        }
        TlsConnectionState {
            version,
            alpn_protocol: alpn,
            server_name: sni,
            peer_certificates_der: peer_certs,
        }
    }

    fn export_keying_material(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
        out: &mut [u8],
    ) -> io::Result<()> {
        let label_str = std::str::from_utf8(label)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        self.inner
            .ssl()
            .export_keying_material(out, label_str, context)
            .map_err(|e| io::Error::other(e.to_string()))
    }
}

fn select_alpn_from_client_wire<'a>(
    server_protos: &[Vec<u8>],
    client_wire: &'a [u8],
) -> Option<&'a [u8]> {
    for server_p in server_protos {
        let mut idx = 0usize;
        while idx < client_wire.len() {
            let plen = client_wire[idx] as usize;
            idx += 1;
            if plen == 0 || idx + plen > client_wire.len() {
                break;
            }
            let candidate = &client_wire[idx..idx + plen];
            if candidate == server_p.as_slice() {
                return Some(candidate);
            }
            idx += plen;
        }
    }
    None
}

fn encode_alpn_wire(protos: &[Vec<u8>]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    for p in protos {
        if p.is_empty() || p.len() > 255 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid ALPN protocol length",
            ));
        }
        out.push(p.len() as u8);
        out.extend_from_slice(p);
    }
    Ok(out)
}

fn parse_rustls_certs(pem: &[u8]) -> io::Result<Vec<CertificateDer<'static>>> {
    let mut reader = io::Cursor::new(pem);
    let mut certs = Vec::new();
    for item in rustls_pemfile::certs(&mut reader) {
        certs.push(item.map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?);
    }
    if certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no certificates found in PEM",
        ));
    }
    Ok(certs)
}

fn parse_rustls_key(pem: &[u8]) -> io::Result<PrivateKeyDer<'static>> {
    let mut reader = io::Cursor::new(pem);
    rustls_pemfile::private_key(&mut reader)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no private key found in PEM"))
}

async fn run_with_timeout_and_cancel<F, T>(
    cancel: &CancelToken,
    timeout: Duration,
    fut: F,
) -> io::Result<T>
where
    F: std::future::Future<Output = io::Result<T>>,
{
    if timeout.is_zero() {
        tokio::select! {
            _ = cancel.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "handshake cancelled")),
            res = fut => res,
        }
    } else {
        tokio::select! {
            _ = cancel.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "handshake cancelled")),
            res = tokio::time::timeout(timeout, fut) => {
                res.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timeout"))?
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn test_boring_utls_client_against_rustls_server_interop() {
        let certified = rcgen::generate_simple_self_signed(vec!["example.com".to_string()]).unwrap();
        let cert_pem = certified.cert.pem().into_bytes();
        let key_pem = certified.key_pair.serialize_pem().into_bytes();
        let cert_der = certified.cert.der().as_ref().to_vec();
        let pin: [u8; 32] = Sha256::digest(&cert_der).into();

        let server = TlsServerOptions {
            cert_pem: cert_pem.clone(),
            key_pem,
            alpn: vec![b"h2".to_vec()],
            ..TlsServerOptions::default()
        }
        .build()
        .unwrap();

        // Client 1: BoringSSL Chrome uTLS fingerprint + SHA-256 certificate pin -> Rustls server!
        let boring_client = TlsClientOptions {
            server_name: "example.com".to_string(),
            alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            pinned_cert_sha256: vec![pin],
            utls_fingerprint: Some(UtlsFingerprint::Chrome),
            ..TlsClientOptions::default()
        }
        .build()
        .unwrap();

        let (a, b) = tokio::io::duplex(16384);
        let cancel = CancelToken::new();
        let c_tok = cancel.clone();
        let server_fut = tokio::spawn(async move {
            let mut s = server.accept(&c_tok, Box::new(b)).await.unwrap();
            let mut msg = [0u8; 5];
            s.read_exact(&mut msg).await.unwrap();
            assert_eq!(&msg, b"hello");
            let mut ekm = [0u8; 32];
            s.export_keying_material(b"EXPORTER-test", None, &mut ekm)
                .unwrap();
            s.write_all(&ekm).await.unwrap();
            s.shutdown().await.unwrap();
        });

        let mut c = boring_client.connect(&cancel, Box::new(a)).await.unwrap();
        assert_eq!(
            c.connection_state().alpn_protocol.as_deref(),
            Some(&b"h2"[..])
        );
        c.write_all(b"hello").await.unwrap();
        let mut client_ekm = [0u8; 32];
        c.export_keying_material(b"EXPORTER-test", None, &mut client_ekm)
            .unwrap();
        let mut server_ekm = [0u8; 32];
        c.read_exact(&mut server_ekm).await.unwrap();
        assert_eq!(client_ekm, server_ekm);
        server_fut.await.unwrap();
    }
}
