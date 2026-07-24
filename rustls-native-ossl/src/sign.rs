//! Private key loading and signing for rustls, implementing `SigningKey`.
//!
//! [`any_supported_type`] parses a DER-encoded private key (PKCS#8, SEC1, or
//! PKCS#1) and returns a `SigningKey` that selects an appropriate signature
//! scheme from those offered by the peer.  Supported key types are EC P-256,
//! EC P-384, Ed25519, ML-DSA-44/65/87 (requires OpenSSL 3.3+), and RSA
//! (PSS and PKCS#1, SHA-256/384/512).

use native_ossl::digest::DigestAlg;
use native_ossl::pkey::{Pkey, Private, SignInit, Signer};
use rustls::pki_types::PrivateKeyDer;
use rustls::Error;

use crate::compat::{RustlsSigner, SignatureScheme, SigningKey};
use std::sync::Arc;

#[cfg(not(feature = "rustls-0-24"))]
use crate::compat::SignatureAlgorithm;

/// Parse `der` as any supported key type, returning the first that succeeds.
///
/// # Errors
///
/// Returns [`rustls::Error`] if the key format is unsupported or parsing fails.
#[cfg(not(feature = "rustls-0-24"))]
pub fn any_supported_type(der: &PrivateKeyDer<'_>) -> Result<Arc<dyn SigningKey>, Error> {
    any_supported_type_inner(der).map(|k| Arc::new(k) as Arc<dyn SigningKey>)
}

/// Parse `der` as any supported key type, returning the first that succeeds.
///
/// # Errors
///
/// Returns [`rustls::Error`] if the key format is unsupported or parsing fails.
#[cfg(feature = "rustls-0-24")]
pub fn any_supported_type(der: &PrivateKeyDer<'_>) -> Result<Box<dyn SigningKey>, Error> {
    any_supported_type_inner(der).map(|k| Box::new(k) as Box<dyn SigningKey>)
}

fn any_supported_type_inner(der: &PrivateKeyDer<'_>) -> Result<OsslSigningKey, Error> {
    let key_bytes = match der {
        PrivateKeyDer::Pkcs8(d) => d.secret_pkcs8_der(),
        PrivateKeyDer::Sec1(d) => d.secret_sec1_der(),
        PrivateKeyDer::Pkcs1(d) => d.secret_pkcs1_der(),
        _ => {
            return Err(Error::General("unsupported private key format".into()));
        }
    };

    let key = Pkey::<Private>::from_der(key_bytes)
        .map_err(|e| Error::General(format!("failed to parse private key: {e}")))?;

    let schemes: &'static [SignatureScheme] = if key.is_a(c"EC") {
        let bits = key.bits();
        match bits {
            256 => &[SignatureScheme::ECDSA_NISTP256_SHA256],
            384 => &[SignatureScheme::ECDSA_NISTP384_SHA384],
            _ => {
                return Err(Error::General(format!(
                    "unsupported EC key size: {bits} bits"
                )))
            }
        }
    } else if key.is_a(c"RSA") {
        &[
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA256,
        ]
    } else if key.is_a(c"ED25519") {
        &[SignatureScheme::ED25519]
    } else if key.is_a(c"ML-DSA-44") {
        &[SignatureScheme::ML_DSA_44]
    } else if key.is_a(c"ML-DSA-65") {
        &[SignatureScheme::ML_DSA_65]
    } else if key.is_a(c"ML-DSA-87") {
        &[SignatureScheme::ML_DSA_87]
    } else {
        return Err(Error::General("unsupported private key algorithm".into()));
    };

    Ok(OsslSigningKey {
        key: Arc::new(key),
        schemes,
    })
}

struct OsslSigningKey {
    key: Arc<Pkey<Private>>,
    schemes: &'static [SignatureScheme],
}

impl SigningKey for OsslSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn RustlsSigner>> {
        let scheme = self.schemes.iter().find(|s| offered.contains(s)).copied()?;
        Some(Box::new(OsslSigner {
            key: Arc::clone(&self.key),
            scheme,
        }))
    }

    #[cfg(not(feature = "rustls-0-24"))]
    fn algorithm(&self) -> SignatureAlgorithm {
        self.schemes
            .first()
            .map_or(SignatureAlgorithm::Unknown(0), |s| match *s {
                SignatureScheme::RSA_PKCS1_SHA256
                | SignatureScheme::RSA_PKCS1_SHA384
                | SignatureScheme::RSA_PKCS1_SHA512
                | SignatureScheme::RSA_PSS_SHA256
                | SignatureScheme::RSA_PSS_SHA384
                | SignatureScheme::RSA_PSS_SHA512 => SignatureAlgorithm::RSA,
                SignatureScheme::ECDSA_NISTP256_SHA256 | SignatureScheme::ECDSA_NISTP384_SHA384 => {
                    SignatureAlgorithm::ECDSA
                }
                SignatureScheme::ED25519 => SignatureAlgorithm::ED25519,
                _ => SignatureAlgorithm::Unknown(0),
            })
    }

    fn public_key(&self) -> Option<rustls::pki_types::SubjectPublicKeyInfoDer<'static>> {
        match self.key.public_key_to_der() {
            Ok(spki) => Some(rustls::pki_types::SubjectPublicKeyInfoDer::from(spki)),
            Err(e) => {
                log::error!("public_key_to_der failed for {:?} key: {e}", self.schemes);
                None
            }
        }
    }
}

impl std::fmt::Debug for OsslSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "OsslSigningKey({:?})", self.schemes)
    }
}

struct OsslSigner {
    key: Arc<Pkey<Private>>,
    scheme: SignatureScheme,
}

impl OsslSigner {
    fn sign_inner(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let (digest_name, padding_params) = scheme_to_digest_and_params(self.scheme)?;

        let digest = if let Some(name) = digest_name {
            Some(
                DigestAlg::fetch(name, None)
                    .map_err(|e| Error::General(format!("digest fetch: {e}")))?,
            )
        } else {
            None
        };

        let init = SignInit {
            digest: digest.as_ref(),
            params: padding_params.as_ref(),
        };

        let mut signer = Signer::new(&self.key, &init)
            .map_err(|e| Error::General(format!("Signer::new: {e}")))?;

        signer
            .sign_oneshot(message)
            .map_err(|e| Error::General(format!("sign: {e}")))
    }
}

#[cfg(not(feature = "rustls-0-24"))]
impl RustlsSigner for OsslSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.sign_inner(message)
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

#[cfg(feature = "rustls-0-24")]
impl RustlsSigner for OsslSigner {
    fn sign(self: Box<Self>, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.sign_inner(message)
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

impl std::fmt::Debug for OsslSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "OsslSigner({:?})", self.scheme)
    }
}

/// Map a `SignatureScheme` to the OpenSSL digest name and optional padding params.
///
/// Returns `(digest_name, params)` where `params` carries RSA padding config
/// when the scheme is RSA-PSS.  Ed25519 has `digest_name = None`.
fn scheme_to_digest_and_params(
    scheme: SignatureScheme,
) -> Result<
    (
        Option<&'static std::ffi::CStr>,
        Option<native_ossl::params::Params<'static>>,
    ),
    Error,
> {
    use crate::compat::SignatureScheme as S;

    match scheme {
        // ECDSA — use digest that matches the scheme.
        S::ECDSA_NISTP256_SHA256 => Ok((Some(c"SHA2-256"), None)),
        S::ECDSA_NISTP384_SHA384 => Ok((Some(c"SHA2-384"), None)),

        // Ed25519 and ML-DSA are self-hashing; no pre-hash digest.
        S::ED25519 | S::ML_DSA_44 | S::ML_DSA_65 | S::ML_DSA_87 => Ok((None, None)),

        // RSA-PSS — needs padding=pss, saltlen=digest, and a digest.
        S::RSA_PSS_SHA256 => rsa_pss_params(c"SHA2-256"),
        S::RSA_PSS_SHA384 => rsa_pss_params(c"SHA2-384"),
        S::RSA_PSS_SHA512 => rsa_pss_params(c"SHA2-512"),

        // RSA-PKCS1 — needs padding=pkcs1 and a digest.
        S::RSA_PKCS1_SHA256 => rsa_pkcs1_params(c"SHA2-256"),
        S::RSA_PKCS1_SHA384 => rsa_pkcs1_params(c"SHA2-384"),
        S::RSA_PKCS1_SHA512 => rsa_pkcs1_params(c"SHA2-512"),

        _ => Err(Error::General(format!("unsupported scheme: {scheme:?}"))),
    }
}

fn rsa_pss_params(
    digest: &'static std::ffi::CStr,
) -> Result<
    (
        Option<&'static std::ffi::CStr>,
        Option<native_ossl::params::Params<'static>>,
    ),
    Error,
> {
    let params = native_ossl::params::ParamBuilder::new()
        .and_then(|b| b.set(native_ossl::typed_params::sig::PAD_MODE, c"pss"))
        .and_then(|b| b.set(native_ossl::typed_params::sig::SALTLEN, &-1)) // PSS_SALTLEN_DIGEST
        .and_then(native_ossl::params::ParamBuilder::build)
        .map_err(|e| Error::General(format!("RSA-PSS params: {e}")))?;
    Ok((Some(digest), Some(params)))
}

fn rsa_pkcs1_params(
    digest: &'static std::ffi::CStr,
) -> Result<
    (
        Option<&'static std::ffi::CStr>,
        Option<native_ossl::params::Params<'static>>,
    ),
    Error,
> {
    let params = native_ossl::params::ParamBuilder::new()
        .and_then(|b| b.set(native_ossl::typed_params::sig::PAD_MODE, c"pkcs1"))
        .and_then(native_ossl::params::ParamBuilder::build)
        .map_err(|e| Error::General(format!("RSA-PKCS1 params: {e}")))?;
    Ok((Some(digest), Some(params)))
}
