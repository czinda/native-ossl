//! Version-compatibility shim for rustls 0.23 / 0.24 API differences.
//!
//! All items that moved between versions are re-exported here under a
//! stable name so the rest of the crate can `use crate::compat::*`.

// ── Enums that moved to `crypto::` in 0.24 ─────────────────────────────────

#[cfg(feature = "rustls-0-24")]
pub use rustls::crypto::CipherSuite;
#[cfg(not(feature = "rustls-0-24"))]
pub use rustls::CipherSuite;

#[cfg(feature = "rustls-0-24")]
pub use rustls::crypto::SignatureScheme;
#[cfg(not(feature = "rustls-0-24"))]
pub use rustls::SignatureScheme;

#[cfg(feature = "rustls-0-24")]
pub use rustls::crypto::SignatureAlgorithm;
#[cfg(not(feature = "rustls-0-24"))]
pub use rustls::SignatureAlgorithm;

// ── KX types that moved to `crypto::kx::` in 0.24 ──────────────────────────

#[cfg(feature = "rustls-0-24")]
pub use rustls::crypto::kx::NamedGroup;
#[cfg(not(feature = "rustls-0-24"))]
pub use rustls::NamedGroup;

#[cfg(feature = "rustls-0-24")]
pub use rustls::crypto::kx::ActiveKeyExchange;
#[cfg(not(feature = "rustls-0-24"))]
pub use rustls::crypto::ActiveKeyExchange;

#[cfg(feature = "rustls-0-24")]
pub use rustls::crypto::kx::SharedSecret;
#[cfg(not(feature = "rustls-0-24"))]
pub use rustls::crypto::SharedSecret;

#[cfg(feature = "rustls-0-24")]
pub use rustls::crypto::kx::SupportedKxGroup;
#[cfg(not(feature = "rustls-0-24"))]
pub use rustls::crypto::SupportedKxGroup;

#[cfg(feature = "rustls-0-24")]
pub use rustls::crypto::kx::KeyExchangeAlgorithm;
#[cfg(not(feature = "rustls-0-24"))]
pub use rustls::crypto::KeyExchangeAlgorithm;

// ── Signing types that moved from `sign::` to `crypto::` in 0.24 ───────────

#[cfg(feature = "rustls-0-24")]
pub use rustls::crypto::SigningKey;
#[cfg(not(feature = "rustls-0-24"))]
pub use rustls::sign::SigningKey;

#[cfg(feature = "rustls-0-24")]
pub use rustls::crypto::Signer as RustlsSigner;
#[cfg(not(feature = "rustls-0-24"))]
pub use rustls::sign::Signer as RustlsSigner;

// ── Error types that moved to `error::` in 0.24 ────────────────────────────

#[cfg(feature = "rustls-0-24")]
pub use rustls::error::CertificateError;
#[cfg(not(feature = "rustls-0-24"))]
pub use rustls::CertificateError;

#[cfg(feature = "rustls-0-24")]
pub use rustls::error::PeerMisbehaved;
#[cfg(not(feature = "rustls-0-24"))]
pub use rustls::PeerMisbehaved;

// ── OtherError construction ─────────────────────────────────────────────────

#[cfg(not(feature = "rustls-0-24"))]
pub fn other_error(e: impl std::error::Error + Send + Sync + 'static) -> rustls::OtherError {
    rustls::OtherError(std::sync::Arc::new(e))
}

#[cfg(feature = "rustls-0-24")]
pub fn other_error(e: impl std::error::Error + Send + Sync + 'static) -> rustls::error::OtherError {
    rustls::error::OtherError::new(e)
}

// ── FIPS return type helper ─────────────────────────────────────────────────

#[cfg(not(feature = "rustls-0-24"))]
pub type FipsReturn = bool;

#[cfg(feature = "rustls-0-24")]
pub type FipsReturn = rustls::pki_types::FipsStatus;

#[cfg(not(feature = "rustls-0-24"))]
pub const FIPS_NOT_VALIDATED: FipsReturn = false;

#[cfg(feature = "rustls-0-24")]
pub const FIPS_NOT_VALIDATED: FipsReturn = rustls::pki_types::FipsStatus::Unvalidated;

// ── Server verifier trait (renamed in 0.24) ─────────────────────────────────

#[cfg(not(feature = "rustls-0-24"))]
pub use rustls::client::danger::ServerCertVerifier as CompatServerVerifier;
#[cfg(feature = "rustls-0-24")]
pub use rustls::client::danger::ServerVerifier as CompatServerVerifier;

#[cfg(feature = "rustls-0-24")]
pub use rustls::client::danger::PeerVerified as ServerCertVerified;
#[cfg(not(feature = "rustls-0-24"))]
pub use rustls::client::danger::ServerCertVerified;

// ── Client verifier trait (renamed in 0.24) ─────────────────────────────────

#[cfg(not(feature = "rustls-0-24"))]
pub use rustls::server::danger::ClientCertVerifier as CompatClientVerifier;
#[cfg(feature = "rustls-0-24")]
pub use rustls::server::danger::ClientVerifier as CompatClientVerifier;

#[cfg(not(feature = "rustls-0-24"))]
pub use rustls::server::danger::ClientCertVerified;
#[cfg(feature = "rustls-0-24")]
pub use rustls::server::danger::PeerVerified as ClientCertVerified;

// ── HandshakeSignatureValid (same in both, but re-exported here for convenience)

pub use rustls::client::danger::HandshakeSignatureValid;

// ── KX start() return type ──────────────────────────────────────────────────

#[cfg(feature = "rustls-0-24")]
pub use rustls::crypto::kx::StartedKeyExchange;

// ── DigitallySignedStruct ──────────────────────────────────────────────────

pub use rustls::DigitallySignedStruct;

// ── Iv constructor ─────────────────────────────────────────────────────────

/// # Panics
/// Panics (on rustls 0.24) if `value` exceeds the maximum IV length.
#[cfg(not(feature = "rustls-0-24"))]
pub fn iv_from_slice(value: &[u8]) -> rustls::crypto::cipher::Iv {
    rustls::crypto::cipher::Iv::copy(value)
}

/// # Panics
/// Panics if `value` exceeds the maximum IV length.
#[cfg(feature = "rustls-0-24")]
pub fn iv_from_slice(value: &[u8]) -> rustls::crypto::cipher::Iv {
    rustls::crypto::cipher::Iv::new(value).expect("IV length exceeds maximum")
}

// ── Nonce accessor ─────────────────────────────────────────────────────────

#[cfg(not(feature = "rustls-0-24"))]
pub fn nonce_bytes(nonce: &rustls::crypto::cipher::Nonce) -> &[u8] {
    &nonce.0
}

#[cfg(feature = "rustls-0-24")]
pub fn nonce_bytes(nonce: &rustls::crypto::cipher::Nonce) -> &[u8] {
    nonce.as_ref()
}

// ── ContentType / ProtocolVersion (moved to enums:: in 0.24) ───────────────

#[cfg(feature = "rustls-0-24")]
pub use rustls::enums::ContentType;
#[cfg(not(feature = "rustls-0-24"))]
pub use rustls::ContentType;

#[cfg(feature = "rustls-0-24")]
pub use rustls::enums::ProtocolVersion;
#[cfg(not(feature = "rustls-0-24"))]
pub use rustls::ProtocolVersion;
