//! A rustls [`CryptoProvider`] backed by OpenSSL via the `native-ossl` crate.
//!
//! # Usage
//!
//! The entry point is [`default_provider`], which returns a fully configured
//! [`CryptoProvider`] that can be installed process-wide or passed to an
//! individual `ClientConfig` or `ServerConfig`.
//!
//! ## Install as the process-wide default
//!
//! ```rust,no_run
//! rustls_native_ossl::default_provider()
//!     .install_default()
//!     .expect("failed to install OpenSSL crypto provider");
//! ```
//!
//! ## Pass explicitly to a single config
//!
//! ```rust,ignore
//! use rustls::{ClientConfig, RootCertStore};
//!
//! let roots = RootCertStore::empty();
//! let config = ClientConfig::builder_with_provider(
//!     rustls_native_ossl::default_provider().into(),
//! )
//! .with_safe_default_protocol_versions()
//! .unwrap()
//! .with_root_certificates(roots)
//! .with_no_client_auth();
//! ```
//!
//! # Feature flags
//!
//! | Feature | Default | Description |
//! |---|---|---|
//! | `tls12` | yes | Enables TLS 1.2 cipher suites |
//! | `rustls-0-24` | no | Build against rustls 0.24 API (upstream `main`) |
//!
//! Disable the `tls12` feature to build a TLS-1.3-only configuration:
//!
//! ```toml
//! rustls-native-ossl = { version = "0.1", default-features = false }
//! ```
//!
//! Enable `rustls-0-24` when your dependency tree resolves rustls 0.24:
//!
//! ```toml
//! rustls-native-ossl = { version = "0.1", features = ["rustls-0-24"] }
//! ```
//!
//! Session ticket support is not yet implemented under `rustls-0-24`;
//! TLS session resumption via tickets is unavailable.
//!
//! # Provided algorithms
//!
//! **Cipher suites** — [`ALL_CIPHER_SUITES`] lists all supported suites.
//! TLS 1.3 suites (AES-256-GCM-SHA384, AES-128-GCM-SHA256,
//! ChaCha20-Poly1305-SHA256) are always available.  Six TLS 1.2 ECDHE suites
//! are included when the `tls12` feature is enabled.
//!
//! **Key exchange** — [`ALL_KX_GROUPS`] contains X25519, secp256r1, and
//! secp384r1, with X25519 preferred.
//!
//! **Signature verification** — [`SUPPORTED_SIG_ALGS`] covers ECDSA (P-256
//! and P-384), Ed25519, RSA-PSS, and RSA-PKCS1 across SHA-256/384/512.
//! ML-DSA-44/65/87 TLS 1.3 verification is handled by
//! [`verify_ml_dsa_tls13_signature`] (requires OpenSSL 3.3+).
//!
//! **Signing** — [`sign::any_supported_type`] loads ECDSA, Ed25519, RSA, and
//! ML-DSA-44/65/87 private keys.  ML-DSA signing requires OpenSSL 3.3+.

pub mod cert_verifier;
#[allow(unused_imports)]
mod compat;
mod hash;
mod hmac;
mod kx;
pub mod sign;
#[cfg(feature = "tls12")]
mod tls12;
mod tls13;
mod verify;

pub use cert_verifier::{
    verify_ml_dsa_tls13_signature, CertChainVerifier, OsslChainVerifier, OsslClientCertVerifier,
    OsslClientCertVerifierBuilder, OsslServerCertVerifier, OsslServerCertVerifierBuilder,
};
pub use verify::SUPPORTED_SIG_ALGS;

use native_ossl::rand::Rand;
use rustls::crypto::GetRandomFailed;
use rustls::crypto::{CryptoProvider, KeyProvider, SecureRandom};
use rustls::pki_types::PrivateKeyDer;

use crate::compat::SupportedKxGroup;

use crate::compat::SigningKey;
use rustls::SupportedCipherSuite;

/// Build a `CryptoProvider` backed by native-ossl (OpenSSL).
///
/// Use `provider.install_default()` to make this the process-wide default,
/// or pass it explicitly via `ClientConfig::builder_with_provider`.
#[cfg(not(feature = "rustls-0-24"))]
pub fn default_provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: DEFAULT_CIPHER_SUITES.to_vec(),
        kx_groups: DEFAULT_KX_GROUPS.to_vec(),
        signature_verification_algorithms: verify::SUPPORTED_SIG_ALGS,
        secure_random: &NativeOssl,
        key_provider: &NativeOssl,
    }
}

/// Build a `CryptoProvider` backed by native-ossl (OpenSSL).
///
/// Use `provider.install_default()` to make this the process-wide default,
/// or pass it explicitly via `ClientConfig::builder_with_provider`.
#[cfg(feature = "rustls-0-24")]
pub fn default_provider() -> CryptoProvider {
    CryptoProvider {
        tls12_cipher_suites: std::borrow::Cow::Borrowed(DEFAULT_TLS12_CIPHER_SUITES),
        tls13_cipher_suites: std::borrow::Cow::Borrowed(DEFAULT_TLS13_CIPHER_SUITES),
        kx_groups: std::borrow::Cow::Borrowed(DEFAULT_KX_GROUPS),
        signature_verification_algorithms: verify::SUPPORTED_SIG_ALGS,
        secure_random: &NativeOssl,
        key_provider: &NativeOssl,
        ticketer_factory: &NativeOsslTicketer,
    }
}

// ── 0.23: combined cipher suite statics ─────────────────────────────────────

/// Default cipher suites (TLS 1.3 first, TLS 1.2 after).
#[cfg(not(feature = "rustls-0-24"))]
pub static DEFAULT_CIPHER_SUITES: &[SupportedCipherSuite] = ALL_CIPHER_SUITES;

/// All cipher suites supported by this provider.
#[cfg(not(feature = "rustls-0-24"))]
pub static ALL_CIPHER_SUITES: &[SupportedCipherSuite] = &[
    // TLS 1.3
    tls13::TLS13_AES_256_GCM_SHA384,
    tls13::TLS13_AES_128_GCM_SHA256,
    tls13::TLS13_CHACHA20_POLY1305_SHA256,
    // TLS 1.2
    #[cfg(feature = "tls12")]
    tls12::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    #[cfg(feature = "tls12")]
    tls12::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    #[cfg(feature = "tls12")]
    tls12::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    #[cfg(feature = "tls12")]
    tls12::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    #[cfg(feature = "tls12")]
    tls12::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    #[cfg(feature = "tls12")]
    tls12::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
];

// ── 0.24: split cipher suite statics ────────────────────────────────────────

#[cfg(feature = "rustls-0-24")]
pub static DEFAULT_TLS13_CIPHER_SUITES: &[&rustls::Tls13CipherSuite] = &[
    &tls13::TLS13_AES_256_GCM_SHA384_SUITE,
    &tls13::TLS13_AES_128_GCM_SHA256_SUITE,
    &tls13::TLS13_CHACHA20_POLY1305_SHA256_SUITE,
];

#[cfg(feature = "rustls-0-24")]
pub static DEFAULT_TLS12_CIPHER_SUITES: &[&rustls::Tls12CipherSuite] = &[
    #[cfg(feature = "tls12")]
    &tls12::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384_SUITE,
    #[cfg(feature = "tls12")]
    &tls12::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256_SUITE,
    #[cfg(feature = "tls12")]
    &tls12::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256_SUITE,
    #[cfg(feature = "tls12")]
    &tls12::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384_SUITE,
    #[cfg(feature = "tls12")]
    &tls12::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256_SUITE,
    #[cfg(feature = "tls12")]
    &tls12::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256_SUITE,
];

/// All cipher suites as `SupportedCipherSuite` for use in tests and custom providers.
#[cfg(feature = "rustls-0-24")]
pub static ALL_CIPHER_SUITES: &[SupportedCipherSuite] = &[
    SupportedCipherSuite::Tls13(&tls13::TLS13_AES_256_GCM_SHA384_SUITE),
    SupportedCipherSuite::Tls13(&tls13::TLS13_AES_128_GCM_SHA256_SUITE),
    SupportedCipherSuite::Tls13(&tls13::TLS13_CHACHA20_POLY1305_SHA256_SUITE),
    #[cfg(feature = "tls12")]
    SupportedCipherSuite::Tls12(&tls12::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384_SUITE),
    #[cfg(feature = "tls12")]
    SupportedCipherSuite::Tls12(&tls12::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256_SUITE),
    #[cfg(feature = "tls12")]
    SupportedCipherSuite::Tls12(&tls12::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256_SUITE),
    #[cfg(feature = "tls12")]
    SupportedCipherSuite::Tls12(&tls12::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384_SUITE),
    #[cfg(feature = "tls12")]
    SupportedCipherSuite::Tls12(&tls12::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256_SUITE),
    #[cfg(feature = "tls12")]
    SupportedCipherSuite::Tls12(&tls12::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256_SUITE),
];

/// Default key exchange groups (X25519 preferred).
pub static DEFAULT_KX_GROUPS: &[&dyn SupportedKxGroup] = ALL_KX_GROUPS;

/// All key exchange groups supported by this provider.
pub static ALL_KX_GROUPS: &[&dyn SupportedKxGroup] = &[kx::X25519, kx::SECP256R1, kx::SECP384R1];

/// Public re-exports of cipher suites and KX groups for users who want to
/// build a custom `CryptoProvider`.
pub mod cipher_suite {
    #[cfg(feature = "rustls-0-24")]
    use rustls::SupportedCipherSuite;

    #[cfg(all(feature = "tls12", not(feature = "rustls-0-24")))]
    pub use super::tls12::{
        TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    };
    #[cfg(all(feature = "tls12", feature = "rustls-0-24"))]
    pub use super::tls12::{
        TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256_SUITE,
        TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384_SUITE,
        TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256_SUITE,
        TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256_SUITE, TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384_SUITE,
        TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256_SUITE,
    };
    #[cfg(not(feature = "rustls-0-24"))]
    pub use super::tls13::{
        TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
    };
    #[cfg(feature = "rustls-0-24")]
    pub use super::tls13::{
        TLS13_AES_128_GCM_SHA256_SUITE, TLS13_AES_256_GCM_SHA384_SUITE,
        TLS13_CHACHA20_POLY1305_SHA256_SUITE,
    };

    // 0.24 compatibility wrappers: re-export cipher suites as SupportedCipherSuite
    // under the 0.23-compatible names so test code works unchanged.
    #[cfg(feature = "rustls-0-24")]
    pub const TLS13_AES_128_GCM_SHA256: SupportedCipherSuite =
        SupportedCipherSuite::Tls13(&super::tls13::TLS13_AES_128_GCM_SHA256_SUITE);
    #[cfg(feature = "rustls-0-24")]
    pub const TLS13_AES_256_GCM_SHA384: SupportedCipherSuite =
        SupportedCipherSuite::Tls13(&super::tls13::TLS13_AES_256_GCM_SHA384_SUITE);
    #[cfg(feature = "rustls-0-24")]
    pub const TLS13_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
        SupportedCipherSuite::Tls13(&super::tls13::TLS13_CHACHA20_POLY1305_SHA256_SUITE);
    #[cfg(all(feature = "tls12", feature = "rustls-0-24"))]
    pub const TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: SupportedCipherSuite =
        SupportedCipherSuite::Tls12(&super::tls12::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384_SUITE);
    #[cfg(all(feature = "tls12", feature = "rustls-0-24"))]
    pub const TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: SupportedCipherSuite =
        SupportedCipherSuite::Tls12(&super::tls12::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256_SUITE);
    #[cfg(all(feature = "tls12", feature = "rustls-0-24"))]
    pub const TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
        SupportedCipherSuite::Tls12(
            &super::tls12::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256_SUITE,
        );
    #[cfg(all(feature = "tls12", feature = "rustls-0-24"))]
    pub const TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384: SupportedCipherSuite =
        SupportedCipherSuite::Tls12(&super::tls12::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384_SUITE);
    #[cfg(all(feature = "tls12", feature = "rustls-0-24"))]
    pub const TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: SupportedCipherSuite =
        SupportedCipherSuite::Tls12(&super::tls12::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256_SUITE);
    #[cfg(all(feature = "tls12", feature = "rustls-0-24"))]
    pub const TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
        SupportedCipherSuite::Tls12(
            &super::tls12::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256_SUITE,
        );
}

pub mod kx_group {
    pub use super::kx::{SECP256R1, SECP384R1, X25519};
}

// ── Provider singleton ────────────────────────────────────────────────────────

#[derive(Debug)]
struct NativeOssl;

impl SecureRandom for NativeOssl {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        Rand::fill(buf).map_err(|e| {
            log::error!("RAND_bytes failed (requested {} bytes): {e}", buf.len());
            GetRandomFailed
        })
    }
}

#[cfg(not(feature = "rustls-0-24"))]
impl KeyProvider for NativeOssl {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<std::sync::Arc<dyn SigningKey>, rustls::Error> {
        sign::any_supported_type(&key_der)
    }
}

#[cfg(feature = "rustls-0-24")]
impl KeyProvider for NativeOssl {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Box<dyn SigningKey>, rustls::Error> {
        sign::any_supported_type(&key_der)
    }
}

#[cfg(feature = "rustls-0-24")]
#[derive(Debug)]
struct NativeOsslTicketer;

#[cfg(feature = "rustls-0-24")]
impl rustls::crypto::TicketerFactory for NativeOsslTicketer {
    fn ticketer(
        &self,
    ) -> Result<std::sync::Arc<dyn rustls::crypto::TicketProducer>, rustls::Error> {
        log::warn!("session ticket support is not implemented; TLS session resumption via tickets is unavailable");
        Err(rustls::Error::General(
            "session tickets not implemented".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use rustls::crypto::{hash::Hash, hmac::Hmac};

    #[test]
    fn provider_has_cipher_suites() {
        let provider = crate::default_provider();
        #[cfg(not(feature = "rustls-0-24"))]
        assert!(!provider.cipher_suites.is_empty());
        #[cfg(feature = "rustls-0-24")]
        assert!(
            !provider.tls13_cipher_suites.is_empty() || !provider.tls12_cipher_suites.is_empty()
        );
    }

    #[test]
    fn provider_has_kx_groups() {
        let provider = crate::default_provider();
        assert!(!provider.kx_groups.is_empty());
    }

    #[test]
    fn hash_sha256_known_vector() {
        let h = super::hash::SHA256.hash(b"");
        // SHA-256("") first 4 bytes
        assert_eq!(&h.as_ref()[..4], &[0xe3, 0xb0, 0xc4, 0x42]);
    }

    #[test]
    fn hash_sha256_context_roundtrip() {
        let mut ctx = super::hash::SHA256.start();
        ctx.update(b"abc");
        let out = ctx.finish();
        // SHA-256("abc")
        assert_eq!(
            out.as_ref(),
            &[
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad,
            ]
        );
    }

    #[test]
    fn hmac_sign_verify_roundtrip() {
        let hmac_alg = &super::hmac::HMAC_SHA256;
        let key = hmac_alg.with_key(b"secret");
        let tag = key.sign(&[b"hello", b" ", b"world"]);
        let tag2 = hmac_alg.with_key(b"secret").sign(&[b"hello world"]);
        assert_eq!(tag.as_ref(), tag2.as_ref());
    }

    #[test]
    fn x25519_kx_shared_secret() {
        #[cfg(not(feature = "rustls-0-24"))]
        let alice_kx = super::kx::X25519.start().unwrap();
        #[cfg(feature = "rustls-0-24")]
        let alice_kx = super::kx::X25519.start().unwrap().into_single();
        #[cfg(not(feature = "rustls-0-24"))]
        let bob_kx = super::kx::X25519.start().unwrap();
        #[cfg(feature = "rustls-0-24")]
        let bob_kx = super::kx::X25519.start().unwrap().into_single();

        let alice_pub = alice_kx.pub_key().to_vec();
        let bob_pub = bob_kx.pub_key().to_vec();

        let alice_secret = alice_kx.complete(&bob_pub).unwrap();
        let bob_secret = bob_kx.complete(&alice_pub).unwrap();
        assert_eq!(
            alice_secret.secret_bytes(),
            bob_secret.secret_bytes(),
            "Alice and Bob must derive the same shared secret"
        );
    }

    #[test]
    fn random_fill_works() {
        let provider = crate::default_provider();
        let mut buf = [0u8; 32];
        provider.secure_random.fill(&mut buf).unwrap();
        assert_ne!(buf, [0u8; 32]);
    }

    #[test]
    fn hmac_different_data_produces_different_tags() {
        use rustls::crypto::hmac::Hmac;
        let key = super::hmac::HMAC_SHA256.with_key(b"secret");
        let tag1 = key.sign(&[b"hello"]);
        let tag2 = key.sign(&[b"world"]);
        assert_ne!(tag1.as_ref(), tag2.as_ref());
    }

    #[test]
    fn kx_wrong_peer_key_length_rejected() {
        #[cfg(not(feature = "rustls-0-24"))]
        let kx = super::kx::X25519.start().unwrap();
        #[cfg(feature = "rustls-0-24")]
        let kx = super::kx::X25519.start().unwrap().into_single();
        assert!(kx.complete(&[0u8; 31]).is_err());
    }

    #[test]
    fn kx_ec_compressed_point_rejected() {
        #[cfg(not(feature = "rustls-0-24"))]
        let kx = super::kx::SECP256R1.start().unwrap();
        #[cfg(feature = "rustls-0-24")]
        let kx = super::kx::SECP256R1.start().unwrap().into_single();
        let mut bad = [0u8; 65];
        bad[0] = 0x02;
        assert!(kx.complete(&bad).is_err());
    }

    #[cfg(feature = "rustls-0-24")]
    #[test]
    fn cipher_suites_split_matches_all() {
        use rustls::SupportedCipherSuite;
        use std::collections::HashSet;

        let from_split: HashSet<_> = crate::DEFAULT_TLS13_CIPHER_SUITES
            .iter()
            .map(|s| SupportedCipherSuite::Tls13(s))
            .chain(
                crate::DEFAULT_TLS12_CIPHER_SUITES
                    .iter()
                    .map(|s| SupportedCipherSuite::Tls12(s)),
            )
            .map(|s| format!("{s:?}"))
            .collect();

        let from_all: HashSet<_> = crate::ALL_CIPHER_SUITES
            .iter()
            .map(|s| format!("{s:?}"))
            .collect();

        assert_eq!(
            from_split, from_all,
            "DEFAULT_TLS13 + DEFAULT_TLS12 must equal ALL_CIPHER_SUITES"
        );
    }
}
