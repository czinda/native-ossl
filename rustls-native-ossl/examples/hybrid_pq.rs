//! Hybrid post-quantum TLS example.
//!
//! Classical TLS (X25519 + Ed25519 self-signed cert) provides authentication
//! and channel security.  An application-layer ML-KEM-768 key exchange is then
//! layered on top to add post-quantum forward secrecy.  Both peers derive an
//! identical 32-byte hybrid session key via HKDF-SHA256 over the ML-KEM shared
//! secret.
//!
//! Requires OpenSSL 3.3+ with ML-KEM support.  Run with:
//!   cargo run --example `hybrid_pq`

use native_ossl::digest::DigestAlg;
use native_ossl::kdf::HkdfBuilder;
use native_ossl::pkey::{DecapCtx, EncapCtx, KeygenCtx, Pkey, Public};
use native_ossl::x509::{X509Builder, X509NameOwned};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error, ServerConfig, SignatureScheme,
};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

// ── Crypto helpers ────────────────────────────────────────────────────────────

fn sha256_of(data: &[u8]) -> [u8; 32] {
    let alg = DigestAlg::fetch(c"SHA2-256", None).unwrap();
    let mut ctx = alg.new_context().unwrap();
    ctx.update(data).unwrap();
    let mut out = [0u8; 32];
    ctx.finish(&mut out).unwrap();
    out
}

fn hkdf_sha256_32(ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let alg = DigestAlg::fetch(c"SHA2-256", None).unwrap();
    HkdfBuilder::new(&alg)
        .key(ikm)
        .info(info)
        .derive_to_vec(32)
        .unwrap()
        .try_into()
        .unwrap()
}

fn hex_encode(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, x| {
            write!(s, "{x:02x}").expect("write to String is infallible");
            s
        })
}

fn short_hex(b: &[u8]) -> String {
    let h = hex_encode(b);
    format!("{}…{}", &h[..8], &h[h.len() - 8..])
}

// ── Framing helpers (4-byte big-endian length prefix) ─────────────────────────

const MAX_FRAME_LEN: usize = 4 * 1024 * 1024; // 4 MiB — enough for any ML-KEM message

fn send_frame(w: &mut dyn Write, data: &[u8]) {
    let len = u32::try_from(data.len()).expect("frame too large for u32");
    w.write_all(&len.to_be_bytes()).unwrap();
    w.write_all(data).unwrap();
    w.flush().unwrap();
}

fn recv_frame(r: &mut dyn Read) -> Vec<u8> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf).unwrap();
    let len = u32::from_be_bytes(len_buf) as usize;
    assert!(
        len <= MAX_FRAME_LEN,
        "frame length {len} exceeds maximum {MAX_FRAME_LEN}",
    );
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).unwrap();
    buf
}

// ── Fingerprint-based ServerCertVerifier ─────────────────────────────────────

#[derive(Debug)]
struct FingerprintVerifier {
    fingerprint: [u8; 32],
}

impl ServerCertVerifier for FingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let got = sha256_of(end_entity.as_ref());
        println!(
            "[client] verifying cert for {server_name:?}: SHA-256 = {}",
            hex_encode(&got)
        );
        if got == self.fingerprint {
            println!("[client] cert fingerprint matches — server identity confirmed");
            Ok(ServerCertVerified::assertion())
        } else {
            println!("[client] cert fingerprint MISMATCH — rejecting");
            Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls_native_ossl::SUPPORTED_SIG_ALGS,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls_native_ossl::SUPPORTED_SIG_ALGS,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

// ── Setup helpers ─────────────────────────────────────────────────────────────

/// Build a self-signed Ed25519 TLS server config and return
/// `(ServerConfig, fingerprint)`.
fn build_server_cfg() -> Result<(Arc<ServerConfig>, [u8; 32]), Box<dyn std::error::Error>> {
    println!("[setup] generating Ed25519 keypair for server identity…");
    let ed_key = KeygenCtx::new(c"ED25519")
        .expect("KeygenCtx::new ED25519")
        .generate()
        .expect("Ed25519 keygen");
    println!("[setup] Ed25519 keypair generated");

    println!("[setup] building self-signed X.509 certificate (CN=hybrid-pq-server)…");
    let mut name = X509NameOwned::new().expect("X509NameOwned::new");
    name.add_entry_by_txt(c"CN", b"hybrid-pq-server")
        .expect("add CN");

    let cert = X509Builder::new()?
        .set_version(2)?
        .set_serial_number(1)?
        .set_not_before_offset(0)?
        .set_not_after_offset(365 * 86400)?
        .set_subject_name(&name)?
        .set_issuer_name(&name)?
        .set_public_key(&ed_key)?
        .sign(&ed_key, None)?
        .build();

    let cert_der = cert.to_der().expect("cert to_der");
    let fingerprint = sha256_of(&cert_der);
    println!(
        "[setup] certificate ready ({} bytes), SHA-256 fingerprint: {}",
        cert_der.len(),
        hex_encode(&fingerprint)
    );

    let pkcs8 = ed_key.to_pkcs8_der().expect("to_pkcs8_der");
    let tls_cert = CertificateDer::from(cert_der);
    let tls_key = PrivateKeyDer::Pkcs8(pkcs8.into());

    let server_cfg = Arc::new(
        ServerConfig::builder_with_provider(rustls_native_ossl::default_provider().into())
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![tls_cert], tls_key)
            .expect("with_single_cert"),
    );
    println!("[setup] ServerConfig ready (provider: rustls-native-ossl / OpenSSL)");
    Ok((server_cfg, fingerprint))
}

/// Server-thread body: receive ML-KEM-768 pubkey, encapsulate, send ciphertext,
/// and return the derived hybrid session key.
fn run_server(server_cfg: Arc<ServerConfig>, listener: Arc<TcpListener>) -> [u8; 32] {
    let listener = Arc::try_unwrap(listener).expect("sole owner of listener");
    let (tcp, peer) = listener.accept().expect("accept");
    println!("[server] TCP connection accepted from {peer}");

    let conn = rustls::ServerConnection::new(server_cfg).expect("ServerConnection::new");
    let mut tls = rustls::StreamOwned::new(conn, tcp);

    println!("[server] waiting for TLS handshake + client ML-KEM-768 public key…");
    let spki = recv_frame(&mut tls);
    println!(
        "[server] TLS handshake complete; received ML-KEM-768 SPKI ({} bytes): {}",
        spki.len(),
        short_hex(&spki)
    );

    let ml_kem_pub = Pkey::<Public>::from_der(&spki).expect("ML-KEM pub from_der");
    println!("[server] ML-KEM-768 public key parsed");

    println!("[server] running ML-KEM-768 encapsulation…");
    let mut encap = EncapCtx::new(&ml_kem_pub).expect("EncapCtx::new");
    let result = encap.encapsulate().expect("encapsulate");
    println!(
        "[server] encapsulation complete — ciphertext {} bytes, shared secret {} bytes: {}",
        result.wrapped_key.len(),
        result.shared_secret.len(),
        short_hex(&result.shared_secret)
    );

    send_frame(&mut tls, &result.wrapped_key);
    println!(
        "[server] ciphertext sent ({} bytes)",
        result.wrapped_key.len()
    );

    let hybrid_key = hkdf_sha256_32(&result.shared_secret, b"hybrid-pq-session");
    println!("[server] hybrid session key: {}", hex_encode(&hybrid_key));
    hybrid_key
}

/// Client body: connect, send ML-KEM-768 pubkey, receive ciphertext, decapsulate,
/// and return the derived hybrid session key.
fn run_client(port: u16, fingerprint: [u8; 32]) -> [u8; 32] {
    let client_cfg = Arc::new(
        ClientConfig::builder_with_provider(rustls_native_ossl::default_provider().into())
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(FingerprintVerifier { fingerprint }))
            .with_no_client_auth(),
    );

    let tcp = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    let server_name = ServerName::try_from("hybrid-pq-server").expect("ServerName");
    let conn =
        rustls::ClientConnection::new(client_cfg, server_name).expect("ClientConnection::new");
    let mut tls = rustls::StreamOwned::new(conn, tcp);

    println!("[client] generating ML-KEM-768 keypair…");
    let ml_kem_priv = KeygenCtx::new(c"ML-KEM-768")
        .expect("KeygenCtx::new ML-KEM-768")
        .generate()
        .expect("ML-KEM-768 keygen");

    let ml_kem_spki = ml_kem_priv.public_key_to_der().expect("public_key_to_der");
    println!(
        "[client] sending ML-KEM-768 public key ({} bytes)…",
        ml_kem_spki.len()
    );
    send_frame(&mut tls, &ml_kem_spki);
    println!("[client] TLS handshake complete, public key delivered to server");

    let wrapped_key = recv_frame(&mut tls);
    println!(
        "[client] received ciphertext ({} bytes): {}",
        wrapped_key.len(),
        short_hex(&wrapped_key)
    );

    let mut decap = DecapCtx::new(&ml_kem_priv).expect("DecapCtx::new");
    let shared_secret = decap.decapsulate(&wrapped_key).expect("decapsulate");
    println!(
        "[client] decapsulation complete — shared secret {} bytes: {}",
        shared_secret.len(),
        short_hex(&shared_secret)
    );

    let hybrid_key = hkdf_sha256_32(&shared_secret, b"hybrid-pq-session");
    println!("[client] hybrid session key: {}", hex_encode(&hybrid_key));
    hybrid_key
}

// ── Main ─────────────────────────────────────────────────────────────────────

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (server_cfg, fingerprint) = build_server_cfg()?;

    let listener = Arc::new(TcpListener::bind("127.0.0.1:0").expect("bind"));
    let port = listener.local_addr().unwrap().port();
    println!("[server] listening on 127.0.0.1:{port}");
    let server_handle = std::thread::spawn(move || run_server(server_cfg, listener));
    println!("[client] server is ready on port {port}");

    let hybrid_key = run_client(port, fingerprint);

    println!("\n[verify] collecting server result…");
    let server_key = server_handle.join().expect("server thread panicked");
    assert_eq!(hybrid_key, server_key, "hybrid session keys must match!");
    println!("[verify] SUCCESS — both parties derived the same hybrid session key.");
    println!(
        "\nSummary\
        \n  Classical TLS:  X25519 key exchange + Ed25519 certificate (OpenSSL)\
        \n  PQ layer:       ML-KEM-768 encapsulation / decapsulation (OpenSSL)\
        \n  Hybrid key:     HKDF-SHA256(ML-KEM shared secret, \"hybrid-pq-session\")\
        \n  Result:         {}\n",
        hex_encode(&hybrid_key)
    );
    Ok(())
}
