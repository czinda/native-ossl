#![allow(dead_code)]

use native_ossl::digest::DigestAlg;
use native_ossl::pkey::{KeygenCtx, Pkey, Private};
use native_ossl::x509::{X509Builder, X509NameOwned, X509};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, Error, ServerConfig};
use rustls_native_ossl::{CertChainVerifier, OsslChainVerifier, SUPPORTED_SIG_ALGS};
#[cfg(feature = "rustls-0-24")]
use std::io;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

#[cfg(not(feature = "rustls-0-24"))]
use {
    rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    rustls::crypto::SupportedKxGroup,
    rustls::{DigitallySignedStruct, SignatureScheme, SupportedCipherSuite},
};

#[cfg(feature = "rustls-0-24")]
use {
    rustls::client::danger::{
        HandshakeSignatureValid, PeerVerified, ServerIdentity, ServerVerifier,
        SignatureVerificationInput,
    },
    rustls::crypto::kx::SupportedKxGroup,
    rustls::crypto::SignatureScheme,
    rustls::SignerPublicKey,
};

// ── Key generation ──────────────────────────────────────────────────────────

pub fn generate_ed25519_keypair() -> Pkey<Private> {
    KeygenCtx::new(c"ED25519")
        .expect("KeygenCtx ED25519")
        .generate()
        .expect("ED25519 keygen")
}

pub fn generate_ec_keypair(group: &std::ffi::CStr) -> Pkey<Private> {
    let params = native_ossl::params::ParamBuilder::new()
        .unwrap()
        .push_utf8_string(c"group", group)
        .unwrap()
        .build()
        .unwrap();
    let mut kgen = KeygenCtx::new(c"EC").expect("KeygenCtx EC");
    kgen.set_params(&params).expect("set EC params");
    kgen.generate().expect("EC keygen")
}

pub fn generate_rsa_keypair(bits: u32) -> Pkey<Private> {
    let params = native_ossl::params::ParamBuilder::new()
        .unwrap()
        .push_uint(c"bits", bits)
        .unwrap()
        .build()
        .unwrap();
    let mut kgen = KeygenCtx::new(c"RSA").expect("KeygenCtx RSA");
    kgen.set_params(&params).expect("set RSA params");
    kgen.generate().expect("RSA keygen")
}

pub fn generate_ml_dsa_keypair(variant: &std::ffi::CStr) -> Option<Pkey<Private>> {
    let mut kgen = KeygenCtx::new(variant).ok()?;
    Some(kgen.generate().expect("ML-DSA keygen"))
}

pub fn has_ml_dsa() -> bool {
    KeygenCtx::new(c"ML-DSA-65").is_ok()
}

pub fn has_ml_kem() -> bool {
    KeygenCtx::new(c"ML-KEM-768").is_ok()
}

// ── Certificate helpers ─────────────────────────────────────────────────────

pub fn build_self_signed_cert(cn: &[u8], key: &Pkey<Private>, digest: Option<&DigestAlg>) -> X509 {
    let mut name = X509NameOwned::new().expect("X509NameOwned");
    name.add_entry_by_txt(c"CN", cn).expect("add CN");

    X509Builder::new()
        .expect("X509Builder::new")
        .set_version(2)
        .expect("set_version")
        .set_serial_number(1)
        .expect("set_serial_number")
        .set_not_before_offset(0)
        .expect("set_not_before")
        .set_not_after_offset(365 * 86400)
        .expect("set_not_after")
        .set_subject_name(&name)
        .expect("set_subject_name")
        .set_issuer_name(&name)
        .expect("set_issuer_name")
        .set_public_key(key)
        .expect("set_public_key")
        .sign(key, digest)
        .expect("sign")
        .build()
}

pub fn cert_to_rustls_der(cert: &X509) -> CertificateDer<'static> {
    CertificateDer::from(cert.to_der().expect("cert to_der"))
}

pub fn key_to_rustls_pkcs8(key: &Pkey<Private>) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(key.to_pkcs8_der().expect("to_pkcs8_der").into())
}

// ── Test certificate verifier ───────────────────────────────────────────────

/// Certificate verifier for integration tests that skips hostname verification.
///
/// Test certificates are built with `X509Builder` which cannot add SAN
/// extensions, so hostname checking would always fail.  Hostname
/// verification is covered by unit tests in `cert_verifier::tests`
/// (e.g. `verify_chain_hostname_matches_san`).
#[derive(Debug)]
pub struct TestServerCertVerifier {
    chain_verifier: OsslChainVerifier,
}

impl TestServerCertVerifier {
    pub fn new(ca_cert_der: &CertificateDer<'_>) -> Self {
        TestServerCertVerifier {
            chain_verifier: OsslChainVerifier::new(std::slice::from_ref(ca_cert_der))
                .expect("OsslChainVerifier::new"),
        }
    }
}

impl TestServerCertVerifier {
    fn verify_chain_inner(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<(), Error> {
        let ee = X509::from_der(end_entity.as_ref())
            .map_err(|e| Error::General(format!("cert parse: {e}")))?;
        let ints: Vec<X509> = intermediates
            .iter()
            .map(|d| {
                X509::from_der(d.as_ref())
                    .map_err(|e| Error::General(format!("intermediate parse: {e}")))
            })
            .collect::<Result<_, _>>()?;
        self.chain_verifier.verify_chain(&ee, &ints, None, now)?;
        Ok(())
    }

    fn verify_schemes() -> Vec<SignatureScheme> {
        let mut schemes = SUPPORTED_SIG_ALGS.supported_schemes();
        schemes.extend([
            SignatureScheme::ML_DSA_44,
            SignatureScheme::ML_DSA_65,
            SignatureScheme::ML_DSA_87,
        ]);
        schemes
    }
}

#[cfg(not(feature = "rustls-0-24"))]
impl ServerCertVerifier for TestServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.verify_chain_inner(end_entity, intermediates, now)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &SUPPORTED_SIG_ALGS)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        match dss.scheme {
            SignatureScheme::ML_DSA_44
            | SignatureScheme::ML_DSA_65
            | SignatureScheme::ML_DSA_87 => {
                rustls_native_ossl::verify_ml_dsa_tls13_signature(message, cert, dss)
            }
            _ => rustls::crypto::verify_tls13_signature(message, cert, dss, &SUPPORTED_SIG_ALGS),
        }
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        Self::verify_schemes()
    }
}

#[cfg(feature = "rustls-0-24")]
impl ServerVerifier for TestServerCertVerifier {
    fn verify_identity(&self, identity: &ServerIdentity<'_>) -> Result<PeerVerified, Error> {
        match &identity.identity {
            rustls::crypto::Identity::X509(cert_id) => {
                let intermediates: Vec<CertificateDer<'_>> = cert_id
                    .intermediates
                    .iter()
                    .map(|c| CertificateDer::from(c.as_ref()))
                    .collect();
                self.verify_chain_inner(&cert_id.end_entity, &intermediates, identity.now)?;
            }
            _ => {
                return Err(Error::General(
                    "only X.509 certificate identity is supported".into(),
                ));
            }
        }
        Ok(PeerVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        input: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, Error> {
        if matches!(
            input.signature.scheme,
            SignatureScheme::ML_DSA_44 | SignatureScheme::ML_DSA_65 | SignatureScheme::ML_DSA_87
        ) {
            match input.signer {
                SignerPublicKey::X509(cert) => rustls_native_ossl::verify_ml_dsa_tls13_signature(
                    input.message,
                    cert,
                    input.signature,
                ),
                _ => Err(Error::General("ML-DSA requires X.509 certificate".into())),
            }
        } else {
            rustls::crypto::verify_tls12_signature(input, &SUPPORTED_SIG_ALGS)
        }
    }

    fn verify_tls13_signature(
        &self,
        input: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, Error> {
        if matches!(
            input.signature.scheme,
            SignatureScheme::ML_DSA_44 | SignatureScheme::ML_DSA_65 | SignatureScheme::ML_DSA_87
        ) {
            match input.signer {
                SignerPublicKey::X509(cert) => rustls_native_ossl::verify_ml_dsa_tls13_signature(
                    input.message,
                    cert,
                    input.signature,
                ),
                _ => Err(Error::General("ML-DSA requires X.509 certificate".into())),
            }
        } else {
            rustls::crypto::verify_tls13_signature(input, &SUPPORTED_SIG_ALGS)
        }
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        Self::verify_schemes()
    }

    fn request_ocsp_response(&self) -> bool {
        false
    }

    fn hash_config(&self, h: &mut dyn std::hash::Hasher) {
        h.write(b"TestServerCertVerifier");
    }
}

// ── Provider helpers ────────────────────────────────────────────────────────

#[cfg(not(feature = "rustls-0-24"))]
pub fn custom_provider(
    cipher_suites: Vec<SupportedCipherSuite>,
    kx_groups: Vec<&'static dyn SupportedKxGroup>,
) -> CryptoProvider {
    CryptoProvider {
        cipher_suites,
        kx_groups,
        ..rustls_native_ossl::default_provider()
    }
}

#[cfg(feature = "rustls-0-24")]
pub fn custom_provider(
    cipher_suites: Vec<rustls::SupportedCipherSuite>,
    kx_groups: Vec<&'static dyn SupportedKxGroup>,
) -> CryptoProvider {
    let mut tls12 = Vec::new();
    let mut tls13 = Vec::new();
    for suite in cipher_suites {
        match suite {
            rustls::SupportedCipherSuite::Tls12(s) => tls12.push(s),
            rustls::SupportedCipherSuite::Tls13(s) => tls13.push(s),
            _ => {}
        }
    }
    CryptoProvider {
        tls12_cipher_suites: std::borrow::Cow::Owned(tls12),
        tls13_cipher_suites: std::borrow::Cow::Owned(tls13),
        kx_groups: std::borrow::Cow::Owned(kx_groups),
        ..rustls_native_ossl::default_provider()
    }
}

// ── Config builders ─────────────────────────────────────────────────────────

#[cfg(not(feature = "rustls-0-24"))]
pub fn build_server_config(
    provider: CryptoProvider,
    cert_der: CertificateDer<'static>,
    key_der: PrivateKeyDer<'static>,
) -> Arc<ServerConfig> {
    Arc::new(
        ServerConfig::builder_with_provider(provider.into())
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .expect("with_single_cert"),
    )
}

#[cfg(feature = "rustls-0-24")]
pub fn build_server_config(
    provider: CryptoProvider,
    cert_der: CertificateDer<'static>,
    key_der: PrivateKeyDer<'static>,
) -> Arc<ServerConfig> {
    let identity = Arc::new(
        rustls::crypto::Identity::from_cert_chain(vec![cert_der])
            .expect("Identity::from_cert_chain"),
    );
    Arc::new(
        ServerConfig::builder(provider.into())
            .with_no_client_auth()
            .with_single_cert(identity, key_der)
            .expect("with_single_cert"),
    )
}

#[cfg(not(feature = "rustls-0-24"))]
pub fn build_server_config_tls12(
    provider: CryptoProvider,
    cert_der: CertificateDer<'static>,
    key_der: PrivateKeyDer<'static>,
) -> Arc<ServerConfig> {
    Arc::new(
        ServerConfig::builder_with_provider(provider.into())
            .with_protocol_versions(&[&rustls::version::TLS12])
            .expect("protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .expect("with_single_cert"),
    )
}

#[cfg(feature = "rustls-0-24")]
pub fn build_server_config_tls12(
    mut provider: CryptoProvider,
    cert_der: CertificateDer<'static>,
    key_der: PrivateKeyDer<'static>,
) -> Arc<ServerConfig> {
    // Force TLS 1.2 only by removing all TLS 1.3 cipher suites
    provider.tls13_cipher_suites = std::borrow::Cow::Borrowed(&[]);
    let identity = Arc::new(
        rustls::crypto::Identity::from_cert_chain(vec![cert_der])
            .expect("Identity::from_cert_chain"),
    );
    Arc::new(
        ServerConfig::builder(provider.into())
            .with_no_client_auth()
            .with_single_cert(identity, key_der)
            .expect("with_single_cert"),
    )
}

#[cfg(not(feature = "rustls-0-24"))]
pub fn build_server_config_with_client_auth(
    provider: CryptoProvider,
    server_cert_der: CertificateDer<'static>,
    server_key_der: PrivateKeyDer<'static>,
    client_ca_der: &CertificateDer<'static>,
) -> Arc<ServerConfig> {
    let client_verifier =
        rustls_native_ossl::OsslClientCertVerifier::builder(std::slice::from_ref(client_ca_der))
            .expect("client cert verifier builder")
            .build();

    Arc::new(
        ServerConfig::builder_with_provider(provider.into())
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_client_cert_verifier(Arc::new(client_verifier))
            .with_single_cert(vec![server_cert_der], server_key_der)
            .expect("with_single_cert"),
    )
}

#[cfg(feature = "rustls-0-24")]
pub fn build_server_config_with_client_auth(
    provider: CryptoProvider,
    server_cert_der: CertificateDer<'static>,
    server_key_der: PrivateKeyDer<'static>,
    client_ca_der: &CertificateDer<'static>,
) -> Arc<ServerConfig> {
    let client_verifier =
        rustls_native_ossl::OsslClientCertVerifier::builder(std::slice::from_ref(client_ca_der))
            .expect("client cert verifier builder")
            .build();

    let identity = Arc::new(
        rustls::crypto::Identity::from_cert_chain(vec![server_cert_der])
            .expect("Identity::from_cert_chain"),
    );
    Arc::new(
        ServerConfig::builder(provider.into())
            .with_client_cert_verifier(Arc::new(client_verifier))
            .with_single_cert(identity, server_key_der)
            .expect("with_single_cert"),
    )
}

#[cfg(not(feature = "rustls-0-24"))]
pub fn build_client_config(
    provider: CryptoProvider,
    ca_cert_der: &CertificateDer<'static>,
) -> Arc<ClientConfig> {
    Arc::new(
        ClientConfig::builder_with_provider(provider.into())
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(TestServerCertVerifier::new(ca_cert_der)))
            .with_no_client_auth(),
    )
}

#[cfg(feature = "rustls-0-24")]
pub fn build_client_config(
    provider: CryptoProvider,
    ca_cert_der: &CertificateDer<'static>,
) -> Arc<ClientConfig> {
    Arc::new(
        ClientConfig::builder(provider.into())
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(TestServerCertVerifier::new(ca_cert_der)))
            .with_no_client_auth()
            .expect("with_no_client_auth"),
    )
}

#[cfg(not(feature = "rustls-0-24"))]
pub fn build_client_config_tls12(
    provider: CryptoProvider,
    ca_cert_der: &CertificateDer<'static>,
) -> Arc<ClientConfig> {
    Arc::new(
        ClientConfig::builder_with_provider(provider.into())
            .with_protocol_versions(&[&rustls::version::TLS12])
            .expect("protocol versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(TestServerCertVerifier::new(ca_cert_der)))
            .with_no_client_auth(),
    )
}

#[cfg(feature = "rustls-0-24")]
pub fn build_client_config_tls12(
    mut provider: CryptoProvider,
    ca_cert_der: &CertificateDer<'static>,
) -> Arc<ClientConfig> {
    // Force TLS 1.2 only by removing all TLS 1.3 cipher suites
    provider.tls13_cipher_suites = std::borrow::Cow::Borrowed(&[]);
    Arc::new(
        ClientConfig::builder(provider.into())
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(TestServerCertVerifier::new(ca_cert_der)))
            .with_no_client_auth()
            .expect("with_no_client_auth"),
    )
}

#[cfg(not(feature = "rustls-0-24"))]
pub fn build_client_config_with_cert(
    provider: CryptoProvider,
    ca_cert_der: &CertificateDer<'static>,
    client_cert_der: CertificateDer<'static>,
    client_key_der: PrivateKeyDer<'static>,
) -> Arc<ClientConfig> {
    Arc::new(
        ClientConfig::builder_with_provider(provider.into())
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(TestServerCertVerifier::new(ca_cert_der)))
            .with_client_auth_cert(vec![client_cert_der], client_key_der)
            .expect("with_client_auth_cert"),
    )
}

#[cfg(feature = "rustls-0-24")]
pub fn build_client_config_with_cert(
    provider: CryptoProvider,
    ca_cert_der: &CertificateDer<'static>,
    client_cert_der: CertificateDer<'static>,
    client_key_der: PrivateKeyDer<'static>,
) -> Arc<ClientConfig> {
    let identity = Arc::new(
        rustls::crypto::Identity::from_cert_chain(vec![client_cert_der])
            .expect("Identity::from_cert_chain"),
    );
    Arc::new(
        ClientConfig::builder(provider.into())
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(TestServerCertVerifier::new(ca_cert_der)))
            .with_client_auth_cert(identity, client_key_der)
            .expect("with_client_auth_cert"),
    )
}

// ── TLS stream helper ──────────────────────────────────────────────────────
// NOTE: A near-identical copy exists in examples/hybrid_pq.rs (TlsStreamWrapper).
// rustls 0.24 moved StreamOwned to a separate crate; this is the replacement.

#[cfg(feature = "rustls-0-24")]
pub struct TlsStream<C: rustls::Connection> {
    conn: C,
    sock: TcpStream,
}

#[cfg(feature = "rustls-0-24")]
impl<C: rustls::Connection> TlsStream<C> {
    pub fn new(conn: C, sock: TcpStream) -> Self {
        Self { conn, sock }
    }

    fn do_handshake(&mut self) -> io::Result<()> {
        while self.conn.is_handshaking() {
            while self.conn.wants_write() {
                self.conn.write_tls(&mut self.sock)?;
            }
            self.sock.flush()?;
            if self.conn.is_handshaking() && self.conn.wants_read() {
                if self.conn.read_tls(&mut self.sock)? == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "closed during handshake",
                    ));
                }
                if let Err(e) = self.conn.process_new_packets() {
                    // Flush any pending alert before returning the error
                    while self.conn.wants_write() {
                        let _ = self.conn.write_tls(&mut self.sock);
                    }
                    let _ = self.sock.flush();
                    return Err(io::Error::new(io::ErrorKind::InvalidData, e));
                }
            }
        }
        while self.conn.wants_write() {
            self.conn.write_tls(&mut self.sock)?;
        }
        self.sock.flush()
    }
}

#[cfg(feature = "rustls-0-24")]
impl<C: rustls::Connection> Read for TlsStream<C> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.do_handshake()?;
        loop {
            match self.conn.reader().read(buf) {
                Ok(0) => return Ok(0),
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
            if self.conn.read_tls(&mut self.sock)? == 0 {
                return Ok(0);
            }
            if let Err(e) = self.conn.process_new_packets() {
                while self.conn.wants_write() {
                    let _ = self.conn.write_tls(&mut self.sock);
                }
                let _ = self.sock.flush();
                return Err(io::Error::new(io::ErrorKind::InvalidData, e));
            }
            while self.conn.wants_write() {
                self.conn.write_tls(&mut self.sock)?;
            }
            self.sock.flush()?;
        }
    }
}

#[cfg(feature = "rustls-0-24")]
impl<C: rustls::Connection> Write for TlsStream<C> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.do_handshake()?;
        self.conn.writer().write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.conn.writer().flush()?;
        while self.conn.wants_write() {
            self.conn.write_tls(&mut self.sock)?;
        }
        self.sock.flush()
    }
}

// ── Client connection helper ───────────────────────────────────────────────

#[cfg(not(feature = "rustls-0-24"))]
pub fn new_client_connection(
    config: Arc<ClientConfig>,
    server_name: ServerName<'static>,
) -> rustls::ClientConnection {
    rustls::ClientConnection::new(config, server_name).expect("ClientConnection::new")
}

#[cfg(feature = "rustls-0-24")]
#[allow(clippy::needless_pass_by_value)]
pub fn new_client_connection(
    config: Arc<ClientConfig>,
    server_name: ServerName<'static>,
) -> rustls::ClientConnection {
    config
        .connect(server_name)
        .build()
        .expect("ClientConnection")
}

// ── Handshake driver ────────────────────────────────────────────────────────

#[cfg(not(feature = "rustls-0-24"))]
pub fn do_tls_handshake(server_cfg: Arc<ServerConfig>, client_cfg: Arc<ClientConfig>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();

    let server_handle = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().expect("accept");
        let conn = rustls::ServerConnection::new(server_cfg).expect("ServerConnection::new");
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).expect("server read");
        assert_eq!(&buf, b"ping");
        tls.write_all(b"pong").expect("server write");
        tls.flush().expect("server flush");
    });

    let tcp = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    let server_name = ServerName::try_from("localhost").unwrap().to_owned();
    let conn = new_client_connection(client_cfg, server_name);
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    tls.write_all(b"ping").expect("client write");
    tls.flush().expect("client flush");
    let mut buf = [0u8; 4];
    tls.read_exact(&mut buf).expect("client read");
    assert_eq!(&buf, b"pong");

    server_handle.join().expect("server thread panicked");
}

#[cfg(feature = "rustls-0-24")]
pub fn do_tls_handshake(server_cfg: Arc<ServerConfig>, client_cfg: Arc<ClientConfig>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();

    let server_handle = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().expect("accept");
        let conn = rustls::ServerConnection::new(server_cfg).expect("ServerConnection::new");
        let mut tls = TlsStream::new(conn, tcp);
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).expect("server read");
        assert_eq!(&buf, b"ping");
        tls.write_all(b"pong").expect("server write");
        tls.flush().expect("server flush");
    });

    let tcp = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    let server_name = ServerName::try_from("localhost").unwrap().to_owned();
    let conn = new_client_connection(client_cfg, server_name);
    let mut tls = TlsStream::new(conn, tcp);
    tls.write_all(b"ping").expect("client write");
    tls.flush().expect("client flush");
    let mut buf = [0u8; 4];
    tls.read_exact(&mut buf).expect("client read");
    assert_eq!(&buf, b"pong");

    server_handle.join().expect("server thread panicked");
}

#[cfg(not(feature = "rustls-0-24"))]
pub fn do_tls_handshake_expect_failure(
    server_cfg: Arc<ServerConfig>,
    client_cfg: Arc<ClientConfig>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();

    let server_handle = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().expect("accept");
        let conn = rustls::ServerConnection::new(server_cfg).expect("ServerConnection::new");
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        let mut buf = [0u8; 1];
        let _ = tls.read(&mut buf);
    });

    let tcp = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    let server_name = ServerName::try_from("localhost").unwrap().to_owned();
    let conn = new_client_connection(client_cfg, server_name);
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    let mut buf = [0u8; 1];
    let result = tls.read(&mut buf);
    assert!(
        result.is_err(),
        "handshake should have failed but succeeded"
    );

    let _ = server_handle.join();
}

#[cfg(feature = "rustls-0-24")]
pub fn do_tls_handshake_expect_failure(
    server_cfg: Arc<ServerConfig>,
    client_cfg: Arc<ClientConfig>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();

    let server_handle = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().expect("accept");
        let conn = rustls::ServerConnection::new(server_cfg).expect("ServerConnection::new");
        let mut tls = TlsStream::new(conn, tcp);
        let mut buf = [0u8; 1];
        let _ = tls.read(&mut buf);
    });

    let tcp = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    let server_name = ServerName::try_from("localhost").unwrap().to_owned();
    let conn = new_client_connection(client_cfg, server_name);
    let mut tls = TlsStream::new(conn, tcp);
    let mut buf = [0u8; 1];
    let result = tls.read(&mut buf);
    assert!(
        result.is_err(),
        "handshake should have failed but succeeded"
    );

    let _ = server_handle.join();
}
