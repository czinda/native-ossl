//! Certificate signature verification for rustls, implementing
//! `SignatureVerificationAlgorithm`.
//!
//! [`SUPPORTED_SIG_ALGS`] is the `WebPkiSupportedAlgorithms` value passed to
//! the [`CryptoProvider`](rustls::crypto::CryptoProvider).  It covers ECDSA
//! (P-256 and P-384 with SHA-256/384 combinations), Ed25519, RSA-PSS, and
//! RSA-PKCS1.  RSA public keys smaller than 2048 bits are rejected before any
//! signature verification is attempted.

use crate::compat::SignatureScheme;
use native_ossl::digest::DigestAlg;
use native_ossl::pkey::{Pkey, Public, SignInit, Verifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{
    alg_id, AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm,
};

static SIG_ALGS_ALL: &[&dyn SignatureVerificationAlgorithm] = &[
    &ECDSA_P256_SHA256,
    &ECDSA_P256_SHA384,
    &ECDSA_P384_SHA256,
    &ECDSA_P384_SHA384,
    &ED25519,
    &RSA_PSS_2048_SHA256,
    &RSA_PSS_2048_SHA384,
    &RSA_PSS_2048_SHA512,
    &RSA_PKCS1_SHA256,
    &RSA_PKCS1_SHA384,
    &RSA_PKCS1_SHA512,
];

static SIG_ALGS_MAPPING: &[(SignatureScheme, &[&dyn SignatureVerificationAlgorithm])] = &[
    (
        SignatureScheme::ECDSA_NISTP384_SHA384,
        &[&ECDSA_P384_SHA384, &ECDSA_P256_SHA384],
    ),
    (
        SignatureScheme::ECDSA_NISTP256_SHA256,
        &[&ECDSA_P256_SHA256, &ECDSA_P384_SHA256],
    ),
    (SignatureScheme::ED25519, &[&ED25519]),
    (SignatureScheme::RSA_PSS_SHA512, &[&RSA_PSS_2048_SHA512]),
    (SignatureScheme::RSA_PSS_SHA384, &[&RSA_PSS_2048_SHA384]),
    (SignatureScheme::RSA_PSS_SHA256, &[&RSA_PSS_2048_SHA256]),
    (SignatureScheme::RSA_PKCS1_SHA512, &[&RSA_PKCS1_SHA512]),
    (SignatureScheme::RSA_PKCS1_SHA384, &[&RSA_PKCS1_SHA384]),
    (SignatureScheme::RSA_PKCS1_SHA256, &[&RSA_PKCS1_SHA256]),
];

/// All signature verification algorithms supported by this provider.
#[cfg(not(feature = "rustls-0-24"))]
pub static SUPPORTED_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: SIG_ALGS_ALL,
    mapping: SIG_ALGS_MAPPING,
};

/// All signature verification algorithms supported by this provider.
#[cfg(feature = "rustls-0-24")]
pub static SUPPORTED_SIG_ALGS: WebPkiSupportedAlgorithms =
    match WebPkiSupportedAlgorithms::new(SIG_ALGS_ALL, SIG_ALGS_MAPPING) {
        Ok(v) => v,
        Err(_) => panic!("invalid SUPPORTED_SIG_ALGS configuration"),
    };

// ── Algorithm identifier DER bytes for SPKI reconstruction ───────────────────

/// id-ecPublicKey with prime256v1 curve parameter.
/// SEQUENCE { OID 1.2.840.10045.2.1, OID 1.2.840.10045.3.1.7 }
const EC_P256_ALGO_ID: &[u8] = &[
    0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
    0xce, 0x3d, 0x03, 0x01, 0x07,
];

/// id-ecPublicKey with secp384r1 curve parameter.
/// SEQUENCE { OID 1.2.840.10045.2.1, OID 1.3.132.0.34 }
const EC_P384_ALGO_ID: &[u8] = &[
    0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04,
    0x00, 0x22,
];

/// id-Ed25519.
/// SEQUENCE { OID 1.3.101.112 }
const ED25519_ALGO_ID: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];

/// rsaEncryption with NULL params.
/// SEQUENCE { OID 1.2.840.113549.1.1.1, NULL }
const RSA_ALGO_ID: &[u8] = &[
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
];

// ── Singleton algorithm descriptors ──────────────────────────────────────────

static ECDSA_P256_SHA256: OsslVerifyAlg = OsslVerifyAlg {
    desc: "ECDSA-P256-SHA256",
    pub_key_alg_id: alg_id::ECDSA_P256,
    sig_alg_id: alg_id::ECDSA_SHA256,
    algo_id_der: EC_P256_ALGO_ID,
    digest_name: Some(c"SHA2-256"),
    padding: OsslPadding::None,
    min_bits: 0,
};

static ECDSA_P256_SHA384: OsslVerifyAlg = OsslVerifyAlg {
    desc: "ECDSA-P256-SHA384",
    pub_key_alg_id: alg_id::ECDSA_P256,
    sig_alg_id: alg_id::ECDSA_SHA384,
    algo_id_der: EC_P256_ALGO_ID,
    digest_name: Some(c"SHA2-384"),
    padding: OsslPadding::None,
    min_bits: 0,
};

static ECDSA_P384_SHA256: OsslVerifyAlg = OsslVerifyAlg {
    desc: "ECDSA-P384-SHA256",
    pub_key_alg_id: alg_id::ECDSA_P384,
    sig_alg_id: alg_id::ECDSA_SHA256,
    algo_id_der: EC_P384_ALGO_ID,
    digest_name: Some(c"SHA2-256"),
    padding: OsslPadding::None,
    min_bits: 0,
};

static ECDSA_P384_SHA384: OsslVerifyAlg = OsslVerifyAlg {
    desc: "ECDSA-P384-SHA384",
    pub_key_alg_id: alg_id::ECDSA_P384,
    sig_alg_id: alg_id::ECDSA_SHA384,
    algo_id_der: EC_P384_ALGO_ID,
    digest_name: Some(c"SHA2-384"),
    padding: OsslPadding::None,
    min_bits: 0,
};

static ED25519: OsslVerifyAlg = OsslVerifyAlg {
    desc: "ED25519",
    pub_key_alg_id: alg_id::ED25519,
    sig_alg_id: alg_id::ED25519,
    algo_id_der: ED25519_ALGO_ID,
    digest_name: None, // Ed25519 hashes internally
    padding: OsslPadding::None,
    min_bits: 0,
};

static RSA_PSS_2048_SHA256: OsslVerifyAlg = OsslVerifyAlg {
    desc: "RSA-PSS-SHA256",
    pub_key_alg_id: alg_id::RSA_ENCRYPTION,
    sig_alg_id: alg_id::RSA_PSS_SHA256,
    algo_id_der: RSA_ALGO_ID,
    digest_name: Some(c"SHA2-256"),
    padding: OsslPadding::Pss,
    min_bits: 2048,
};

static RSA_PSS_2048_SHA384: OsslVerifyAlg = OsslVerifyAlg {
    desc: "RSA-PSS-SHA384",
    pub_key_alg_id: alg_id::RSA_ENCRYPTION,
    sig_alg_id: alg_id::RSA_PSS_SHA384,
    algo_id_der: RSA_ALGO_ID,
    digest_name: Some(c"SHA2-384"),
    padding: OsslPadding::Pss,
    min_bits: 2048,
};

static RSA_PSS_2048_SHA512: OsslVerifyAlg = OsslVerifyAlg {
    desc: "RSA-PSS-SHA512",
    pub_key_alg_id: alg_id::RSA_ENCRYPTION,
    sig_alg_id: alg_id::RSA_PSS_SHA512,
    algo_id_der: RSA_ALGO_ID,
    digest_name: Some(c"SHA2-512"),
    padding: OsslPadding::Pss,
    min_bits: 2048,
};

static RSA_PKCS1_SHA256: OsslVerifyAlg = OsslVerifyAlg {
    desc: "RSA-PKCS1-SHA256",
    pub_key_alg_id: alg_id::RSA_ENCRYPTION,
    sig_alg_id: alg_id::RSA_PKCS1_SHA256,
    algo_id_der: RSA_ALGO_ID,
    digest_name: Some(c"SHA2-256"),
    padding: OsslPadding::Pkcs1,
    min_bits: 2048,
};

static RSA_PKCS1_SHA384: OsslVerifyAlg = OsslVerifyAlg {
    desc: "RSA-PKCS1-SHA384",
    pub_key_alg_id: alg_id::RSA_ENCRYPTION,
    sig_alg_id: alg_id::RSA_PKCS1_SHA384,
    algo_id_der: RSA_ALGO_ID,
    digest_name: Some(c"SHA2-384"),
    padding: OsslPadding::Pkcs1,
    min_bits: 2048,
};

static RSA_PKCS1_SHA512: OsslVerifyAlg = OsslVerifyAlg {
    desc: "RSA-PKCS1-SHA512",
    pub_key_alg_id: alg_id::RSA_ENCRYPTION,
    sig_alg_id: alg_id::RSA_PKCS1_SHA512,
    algo_id_der: RSA_ALGO_ID,
    digest_name: Some(c"SHA2-512"),
    padding: OsslPadding::Pkcs1,
    min_bits: 2048,
};

// ── Core algorithm struct ─────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy)]
enum OsslPadding {
    None,
    Pss,
    Pkcs1,
}

#[derive(Debug)]
struct OsslVerifyAlg {
    #[allow(dead_code)]
    desc: &'static str,
    pub_key_alg_id: AlgorithmIdentifier,
    sig_alg_id: AlgorithmIdentifier,
    /// Pre-encoded `AlgorithmIdentifier` SEQUENCE DER for SPKI reconstruction.
    algo_id_der: &'static [u8],
    /// Digest algorithm name for `EVP_DigestVerify` (None = Ed25519 internal).
    digest_name: Option<&'static std::ffi::CStr>,
    padding: OsslPadding,
    /// Minimum key size in bits (0 = no minimum). Enforces 2048-bit floor for RSA.
    min_bits: u32,
}

impl SignatureVerificationAlgorithm for OsslVerifyAlg {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.pub_key_alg_id
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.sig_alg_id
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        // Reconstruct SubjectPublicKeyInfo DER from raw key bytes.
        let spki = build_spki(self.algo_id_der, public_key);

        let pub_key = Pkey::<Public>::from_der(&spki).map_err(|e| {
            log::debug!("verify: pub key parse: {e}");
            InvalidSignature
        })?;

        if self.min_bits > 0 && pub_key.bits() < self.min_bits {
            return Err(InvalidSignature);
        }

        let digest = self
            .digest_name
            .map(|n| {
                DigestAlg::fetch(n, None).map_err(|e| {
                    log::debug!("verify: digest fetch: {e}");
                    InvalidSignature
                })
            })
            .transpose()?;

        let padding_params = match self.padding {
            OsslPadding::Pss => Some(
                native_ossl::params::ParamBuilder::new()
                    .and_then(|b| b.set(native_ossl::typed_params::sig::PAD_MODE, c"pss"))
                    .and_then(|b| b.set(native_ossl::typed_params::sig::SALTLEN, &-1))
                    .and_then(native_ossl::params::ParamBuilder::build)
                    .map_err(|e| {
                        log::debug!("verify: PSS params: {e}");
                        InvalidSignature
                    })?,
            ),
            OsslPadding::Pkcs1 => Some(
                native_ossl::params::ParamBuilder::new()
                    .and_then(|b| b.set(native_ossl::typed_params::sig::PAD_MODE, c"pkcs1"))
                    .and_then(native_ossl::params::ParamBuilder::build)
                    .map_err(|e| {
                        log::debug!("verify: PKCS1 params: {e}");
                        InvalidSignature
                    })?,
            ),
            OsslPadding::None => None,
        };

        let init = SignInit {
            digest: digest.as_ref(),
            params: padding_params.as_ref(),
        };

        let mut verifier = Verifier::new(&pub_key, &init).map_err(|e| {
            log::debug!("verify: Verifier::new: {e}");
            InvalidSignature
        })?;

        let ok = verifier.verify_oneshot(message, signature).map_err(|e| {
            log::debug!("verify: verify_oneshot: {e}");
            InvalidSignature
        })?;

        if ok {
            Ok(())
        } else {
            Err(InvalidSignature)
        }
    }
}

// ── SPKI DER construction ─────────────────────────────────────────────────────

/// Build a `SubjectPublicKeyInfo` DER from pre-encoded algorithm identifier and raw key bytes.
///
/// Structure: SEQUENCE { `algo_id_der`, BIT STRING { 0x00, `raw_key` } }
fn build_spki(algo_id_der: &[u8], raw_key: &[u8]) -> Vec<u8> {
    // BIT STRING content = unused-bits byte (0x00) + raw key
    let bit_string_content_len = 1 + raw_key.len();
    let bit_string_len = der_length_bytes(bit_string_content_len);

    // Outer SEQUENCE content = algo_id_der + BIT STRING tag + len + content
    let seq_content_len = algo_id_der.len() + 1 + bit_string_len.len() + bit_string_content_len;
    let seq_len = der_length_bytes(seq_content_len);

    let mut spki = Vec::with_capacity(1 + seq_len.len() + seq_content_len);
    spki.push(0x30); // SEQUENCE
    spki.extend_from_slice(&seq_len);
    spki.extend_from_slice(algo_id_der);
    spki.push(0x03); // BIT STRING
    spki.extend_from_slice(&bit_string_len);
    spki.push(0x00); // no unused bits
    spki.extend_from_slice(raw_key);
    spki
}

/// Encode `n` as DER length bytes (without the tag).
fn der_length_bytes(n: usize) -> Vec<u8> {
    if n <= 0x7f {
        vec![u8::try_from(n).expect("n <= 0x7f fits in u8")]
    } else if n <= 0xff {
        vec![0x81, u8::try_from(n).expect("n <= 0xff fits in u8")]
    } else {
        vec![
            0x82,
            u8::try_from(n >> 8).expect("high byte fits in u8"),
            u8::try_from(n & 0xff).expect("low byte fits in u8"),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::SignatureVerificationAlgorithm;

    /// Every algorithm referenced in `mapping` must also appear in `all`.
    /// This guards against the two slices drifting apart when a new algorithm
    /// is added to one but forgotten in the other.
    #[test]
    fn mapping_algorithms_all_present_in_all() {
        for (_scheme, algs) in SIG_ALGS_MAPPING {
            for alg in *algs {
                let in_all = SIG_ALGS_ALL.iter().any(|candidate| {
                    std::ptr::eq(
                        std::ptr::from_ref::<dyn SignatureVerificationAlgorithm>(*candidate),
                        std::ptr::from_ref::<dyn SignatureVerificationAlgorithm>(*alg),
                    )
                });
                assert!(in_all, "algorithm in mapping is not listed in `all`");
            }
        }
    }
}
