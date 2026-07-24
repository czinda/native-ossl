//! Ephemeral Diffie-Hellman key agreement, mirroring `ring::agreement`.
//!
//! Supports X25519, ECDH on P-256, and ECDH on P-384.  Each key agreement
//! is one-shot: the private key is consumed by [`agree_ephemeral`] and cannot
//! be reused.  EC peer public keys must use the uncompressed point format
//! (first byte `0x04`); compressed points are rejected before any OpenSSL
//! operation is attempted.

use crate::error::{log_and_unspecified, Unspecified};
use native_ossl::params::ParamBuilder;
use native_ossl::pkey::{DeriveCtx, KeygenCtx, Pkey, Private, Public};
use std::ffi::CStr;

use crate::spki::{P256_SPKI_HEADER, P384_SPKI_HEADER, X25519_SPKI_HEADER};

// ── Algorithm descriptor ──────────────────────────────────────────────────────

/// ECDH algorithm descriptor (mirrors `ring::agreement::Algorithm`).
#[derive(Debug)]
pub struct Algorithm {
    keygen_name: &'static CStr,
    group_param: Option<&'static CStr>,
    spki_header: &'static [u8],
    raw_key_len: usize,
}

pub static X25519: Algorithm = Algorithm {
    keygen_name: c"X25519",
    group_param: None,
    spki_header: X25519_SPKI_HEADER,
    raw_key_len: 32,
};

pub static ECDH_P256: Algorithm = Algorithm {
    keygen_name: c"EC",
    group_param: Some(c"P-256"),
    spki_header: P256_SPKI_HEADER,
    raw_key_len: 65,
};

pub static ECDH_P384: Algorithm = Algorithm {
    keygen_name: c"EC",
    group_param: Some(c"P-384"),
    spki_header: P384_SPKI_HEADER,
    raw_key_len: 97,
};

// ── EphemeralPrivateKey ───────────────────────────────────────────────────────

/// An ephemeral private key for key agreement (mirrors `ring::agreement::EphemeralPrivateKey`).
pub struct EphemeralPrivateKey {
    alg: &'static Algorithm,
    priv_key: Pkey<Private>,
    pub_key_bytes: Vec<u8>,
}

impl EphemeralPrivateKey {
    /// Generate a new ephemeral private key.
    ///
    /// # Errors
    ///
    /// Returns `Unspecified` if OpenSSL key generation fails.
    pub fn generate(
        alg: &'static Algorithm,
        _rng: &dyn crate::rand::SecureRandom,
    ) -> Result<Self, Unspecified> {
        let mut ctx = KeygenCtx::new(alg.keygen_name).map_err(log_and_unspecified)?;

        if let Some(group_name) = alg.group_param {
            let params = ParamBuilder::new()
                .and_then(|b| b.set(native_ossl::typed_params::ec::GROUP, group_name))
                .and_then(ParamBuilder::build)
                .map_err(log_and_unspecified)?;
            ctx.set_params(&params).map_err(log_and_unspecified)?;
        }

        let priv_key = ctx.generate().map_err(log_and_unspecified)?;

        let spki = priv_key.public_key_to_der().map_err(log_and_unspecified)?;
        let raw_pub = spki
            .get(alg.spki_header.len()..)
            .ok_or(Unspecified)?
            .to_vec();

        Ok(Self {
            alg,
            priv_key,
            pub_key_bytes: raw_pub,
        })
    }

    /// Return the public key corresponding to this private key.
    ///
    /// # Errors
    ///
    /// Returns `Unspecified` if OpenSSL fails to export the public key.
    pub fn compute_public_key(&self) -> Result<PublicKey, Unspecified> {
        Ok(PublicKey {
            alg: self.alg,
            bytes: self.pub_key_bytes.clone(),
        })
    }

    #[must_use]
    pub fn algorithm(&self) -> &'static Algorithm {
        self.alg
    }
}

impl std::fmt::Debug for EphemeralPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EphemeralPrivateKey")
            .field("alg", &self.alg)
            .finish_non_exhaustive()
    }
}

// ── PublicKey ─────────────────────────────────────────────────────────────────

/// Public key derived from an ephemeral private key (mirrors `ring::agreement::PublicKey`).
#[derive(Debug)]
pub struct PublicKey {
    alg: &'static Algorithm,
    bytes: Vec<u8>,
}

impl PublicKey {
    #[must_use]
    pub fn algorithm(&self) -> &'static Algorithm {
        self.alg
    }
}

impl AsRef<[u8]> for PublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

// ── UnparsedPublicKey ─────────────────────────────────────────────────────────

/// A peer's raw public key bytes (mirrors `ring::agreement::UnparsedPublicKey`).
#[derive(Debug)]
pub struct UnparsedPublicKey<B> {
    alg: &'static Algorithm,
    bytes: B,
}

impl<B: AsRef<[u8]>> UnparsedPublicKey<B> {
    pub fn new(algorithm: &'static Algorithm, bytes: B) -> Self {
        Self {
            alg: algorithm,
            bytes,
        }
    }

    pub fn algorithm(&self) -> &'static Algorithm {
        self.alg
    }
}

impl<B: AsRef<[u8]>> AsRef<[u8]> for UnparsedPublicKey<B> {
    fn as_ref(&self) -> &[u8] {
        self.bytes.as_ref()
    }
}

// ── agree_ephemeral ───────────────────────────────────────────────────────────

/// Perform one-shot ECDH key agreement (mirrors `ring::agreement::agree_ephemeral`).
///
/// Calls `kdf` with the raw shared secret bytes if ECDH succeeds.  On ECDH
/// failure, returns `Err(error_value)`.  If `kdf` returns an error, that error
/// is propagated directly.
///
/// # Errors
///
/// Returns `Err(error_value)` if the ECDH operation fails, or the error from `kdf`.
#[allow(clippy::needless_pass_by_value)]
pub fn agree_ephemeral<B, F, R, E>(
    my_private_key: EphemeralPrivateKey,
    peer_public_key: &UnparsedPublicKey<B>,
    error_value: E,
    kdf: F,
) -> Result<R, E>
where
    B: AsRef<[u8]>,
    F: FnOnce(&[u8]) -> Result<R, E>,
{
    match do_ecdh(
        &my_private_key.priv_key,
        my_private_key.alg,
        peer_public_key,
    ) {
        Ok(secret) => kdf(&secret),
        Err(()) => Err(error_value),
    }
}

fn do_ecdh<B>(
    priv_key: &Pkey<Private>,
    alg: &'static Algorithm,
    peer_public_key: &UnparsedPublicKey<B>,
) -> Result<Vec<u8>, ()>
where
    B: AsRef<[u8]>,
{
    let peer_bytes = peer_public_key.bytes.as_ref();
    if peer_bytes.len() != alg.raw_key_len {
        return Err(());
    }
    // EC uncompressed-point format: first byte must be 0x04.
    if alg.group_param.is_some() && peer_bytes.first() != Some(&0x04) {
        return Err(());
    }

    let mut spki = alg.spki_header.to_vec();
    spki.extend_from_slice(peer_bytes);

    let peer_key = Pkey::<Public>::from_der(&spki)
        .map_err(|e| log::debug!("ECDH peer key decode failed: {e}"))?;

    let mut derive =
        DeriveCtx::new(priv_key).map_err(|e| log::debug!("ECDH derive init failed: {e}"))?;
    derive
        .set_peer(&peer_key)
        .map_err(|e| log::debug!("ECDH set_peer failed: {e}"))?;

    let len = derive
        .derive_len()
        .map_err(|e| log::debug!("ECDH derive_len failed: {e}"))?;
    let mut secret = vec![0u8; len];
    derive
        .derive(&mut secret)
        .map_err(|e| log::debug!("ECDH derive failed: {e}"))?;
    Ok(secret)
}
