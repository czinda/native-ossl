//! Ephemeral key exchange groups for rustls, implementing `SupportedKxGroup`.
//!
//! Provides X25519, secp256r1 (P-256), and secp384r1 (P-384).  Each group
//! generates a fresh ephemeral keypair via OpenSSL for every handshake.  Peer
//! public keys are validated for correct length and, for EC groups, for
//! uncompressed point format (leading `0x04` byte) before the ECDH operation
//! is attempted.

use crate::compat::{
    ActiveKeyExchange, NamedGroup, PeerMisbehaved, SharedSecret, SupportedKxGroup,
};
use native_ossl::params::ParamBuilder;
use native_ossl::pkey::{DeriveCtx, KeygenCtx, Pkey, Private, Public};
use rustls::Error;

// ── SPKI headers for raw-to-SPKI reconstruction ──────────────────────────────

/// `SubjectPublicKeyInfo` DER prefix for X25519 (OID 1.3.101.110).
/// Full SPKI = HEADER + 32 raw bytes = 44 bytes.
const X25519_SPKI_HEADER: &[u8] = &[
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00,
];

/// `SubjectPublicKeyInfo` DER prefix for P-256 (id-ecPublicKey + prime256v1).
/// Full SPKI = HEADER + 65 raw bytes = 91 bytes.
const P256_SPKI_HEADER: &[u8] = &[
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// `SubjectPublicKeyInfo` DER prefix for P-384 (id-ecPublicKey + secp384r1).
/// Full SPKI = HEADER + 97 raw bytes = 120 bytes.
const P384_SPKI_HEADER: &[u8] = &[
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
    0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
];

// ── Public key-exchange group instances ──────────────────────────────────────

/// Ephemeral X25519 key exchange.
pub static X25519: &dyn SupportedKxGroup = &OsslKxGroup {
    name: NamedGroup::X25519,
    keygen_name: c"X25519",
    group_param: None,
    spki_header: X25519_SPKI_HEADER,
    pub_key_validator: |k| k.len() == 32,
};

/// Ephemeral ECDH on secp256r1 (P-256).
pub static SECP256R1: &dyn SupportedKxGroup = &OsslKxGroup {
    name: NamedGroup::secp256r1,
    keygen_name: c"EC",
    group_param: Some(c"P-256"),
    spki_header: P256_SPKI_HEADER,
    pub_key_validator: valid_p256_pub_key,
};

/// Ephemeral ECDH on secp384r1 (P-384).
pub static SECP384R1: &dyn SupportedKxGroup = &OsslKxGroup {
    name: NamedGroup::secp384r1,
    keygen_name: c"EC",
    group_param: Some(c"P-384"),
    spki_header: P384_SPKI_HEADER,
    pub_key_validator: valid_p384_pub_key,
};

fn valid_p256_pub_key(k: &[u8]) -> bool {
    k.len() == 65 && k[0] == 0x04
}

fn valid_p384_pub_key(k: &[u8]) -> bool {
    k.len() == 97 && k[0] == 0x04
}

// ── Key-exchange group implementation ────────────────────────────────────────

struct OsslKxGroup {
    name: NamedGroup,
    /// `EVP_PKEY` algorithm name (e.g. `c"X25519"`, `c"EC"`).
    keygen_name: &'static std::ffi::CStr,
    /// For EC algorithms: the curve group name (e.g. `c"P-256"`).
    group_param: Option<&'static std::ffi::CStr>,
    /// Fixed DER prefix prepended to raw public key bytes to form SPKI.
    spki_header: &'static [u8],
    /// Validates the peer's raw public key bytes before use (length + format).
    pub_key_validator: fn(&[u8]) -> bool,
}

impl OsslKxGroup {
    fn start_exchange(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut ctx = KeygenCtx::new(self.keygen_name)
            .map_err(|e| Error::General(format!("KeygenCtx::new: {e}")))?;

        if let Some(group_name) = self.group_param {
            let params = ParamBuilder::new()
                .and_then(|b| b.set(native_ossl::typed_params::ec::GROUP, group_name))
                .and_then(ParamBuilder::build)
                .map_err(|e| Error::General(format!("KeygenCtx params: {e}")))?;
            ctx.set_params(&params)
                .map_err(|e| Error::General(format!("KeygenCtx::set_params: {e}")))?;
        }

        let priv_key = ctx
            .generate()
            .map_err(|e| Error::General(format!("keygen: {e}")))?;

        let spki = priv_key
            .public_key_to_der()
            .map_err(|e| Error::General(format!("public_key_to_der: {e}")))?;
        let raw_pub = spki
            .get(self.spki_header.len()..)
            .ok_or_else(|| Error::General("SPKI DER shorter than expected header".into()))?
            .to_vec();

        Ok(Box::new(OsslKeyExchange {
            name: self.name,
            priv_key,
            pub_key_bytes: raw_pub,
            spki_header: self.spki_header,
            pub_key_validator: self.pub_key_validator,
        }))
    }
}

#[cfg(not(feature = "rustls-0-24"))]
impl SupportedKxGroup for OsslKxGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        self.start_exchange()
    }

    fn name(&self) -> NamedGroup {
        self.name
    }

    fn fips(&self) -> bool {
        crate::compat::FIPS_NOT_VALIDATED
    }
}

#[cfg(feature = "rustls-0-24")]
impl SupportedKxGroup for OsslKxGroup {
    fn start(&self) -> Result<crate::compat::StartedKeyExchange, Error> {
        self.start_exchange()
            .map(crate::compat::StartedKeyExchange::Single)
    }

    fn name(&self) -> NamedGroup {
        self.name
    }

    fn fips(&self) -> crate::compat::FipsReturn {
        crate::compat::FIPS_NOT_VALIDATED
    }
}

impl std::fmt::Debug for OsslKxGroup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.name.fmt(f)
    }
}

// ── In-progress key exchange ──────────────────────────────────────────────────

struct OsslKeyExchange {
    name: NamedGroup,
    priv_key: Pkey<Private>,
    pub_key_bytes: Vec<u8>,
    spki_header: &'static [u8],
    pub_key_validator: fn(&[u8]) -> bool,
}

impl ActiveKeyExchange for OsslKeyExchange {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        if !(self.pub_key_validator)(peer_pub_key) {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }

        // Reconstruct SPKI DER for the peer's raw public key.
        let mut spki = self.spki_header.to_vec();
        spki.extend_from_slice(peer_pub_key);

        let peer_key =
            Pkey::<Public>::from_der(&spki).map_err(|_| PeerMisbehaved::InvalidKeyShare)?;

        let mut derive = DeriveCtx::new(&self.priv_key)
            .map_err(|e| Error::General(format!("DeriveCtx::new: {e}")))?;
        derive.set_peer(&peer_key).map_err(|e| {
            log::debug!("ECDH set_peer: {e}");
            PeerMisbehaved::InvalidKeyShare
        })?;

        let len = derive
            .derive_len()
            .map_err(|e| Error::General(format!("DeriveCtx::derive_len: {e}")))?;
        let mut secret = vec![0u8; len];
        derive
            .derive(&mut secret)
            .map_err(|e| Error::General(format!("ECDH derive failed: {e}")))?;

        Ok(SharedSecret::from(secret.as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key_bytes
    }

    fn group(&self) -> NamedGroup {
        self.name
    }
}
