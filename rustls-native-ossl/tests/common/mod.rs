#![allow(dead_code)]

use native_ossl::digest::DigestAlg;
use native_ossl::pkey::{KeygenCtx, Pkey, Private};
use native_ossl::x509::{X509Builder, X509NameOwned, X509};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error, ServerConfig, SignatureScheme, SupportedCipherSuite,
};
use rustls_native_ossl::{CertChainVerifier, OsslChainVerifier, SUPPORTED_SIG_ALGS};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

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

impl ServerCertVerifier for TestServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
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
        let mut schemes = SUPPORTED_SIG_ALGS.supported_schemes();
        schemes.extend([
            SignatureScheme::ML_DSA_44,
            SignatureScheme::ML_DSA_65,
            SignatureScheme::ML_DSA_87,
        ]);
        schemes
    }
}

// ── Provider helpers ────────────────────────────────────────────────────────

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

// ── Config builders ─────────────────────────────────────────────────────────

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

// ── Handshake driver ────────────────────────────────────────────────────────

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
    let conn =
        rustls::ClientConnection::new(client_cfg, server_name).expect("ClientConnection::new");
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    tls.write_all(b"ping").expect("client write");
    tls.flush().expect("client flush");
    let mut buf = [0u8; 4];
    tls.read_exact(&mut buf).expect("client read");
    assert_eq!(&buf, b"pong");

    server_handle.join().expect("server thread panicked");
}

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
    let conn =
        rustls::ClientConnection::new(client_cfg, server_name).expect("ClientConnection::new");
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    let mut buf = [0u8; 1];
    let result = tls.read(&mut buf);
    assert!(
        result.is_err(),
        "handshake should have failed but succeeded"
    );

    let _ = server_handle.join();
}
