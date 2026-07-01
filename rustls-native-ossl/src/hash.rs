//! SHA-2 hash algorithm implementations for the rustls `Hash` trait.
//!
//! Exposes SHA-256 and SHA-384 as `rustls::crypto::hash::Hash` implementations
//! backed by OpenSSL EVP digest contexts.  Both one-shot and streaming
//! (fork-and-finish) modes are supported, as required by rustls for transcript
//! hashing during TLS handshakes.

use native_ossl::digest::{DigestAlg, DigestCtx};
use rustls::crypto::hash;
#[cfg(not(feature = "rustls-0-24"))]
use rustls::crypto::hash::HashAlgorithm;
#[cfg(feature = "rustls-0-24")]
use rustls::crypto::HashAlgorithm;
use std::ffi::CStr;

/// SHA-256 hash algorithm.
pub(crate) static SHA256: OsslHash = OsslHash {
    name: c"SHA2-256",
    alg: HashAlgorithm::SHA256,
    output_len: 32,
};

/// SHA-384 hash algorithm.
pub(crate) static SHA384: OsslHash = OsslHash {
    name: c"SHA2-384",
    alg: HashAlgorithm::SHA384,
    output_len: 48,
};

pub(crate) struct OsslHash {
    name: &'static CStr,
    alg: HashAlgorithm,
    output_len: usize,
}

/// # Panics
///
/// Methods on this type panic if OpenSSL fails to provide the requested
/// digest algorithm.  The `Hash` trait does not return `Result`, so errors
/// cannot be propagated.
impl hash::Hash for OsslHash {
    fn start(&self) -> Box<dyn hash::Context> {
        let digest_alg = DigestAlg::fetch(self.name, None).unwrap_or_else(|e| {
            log::error!("OpenSSL digest algorithm unavailable: {e}");
            panic!("OpenSSL digest algorithm unavailable: {e}")
        });
        let ctx = digest_alg.new_context().unwrap_or_else(|e| {
            log::error!("EVP_MD_CTX_new failed: {e}");
            panic!("EVP_MD_CTX_new failed: {e}")
        });
        Box::new(OsslHashCtx(ctx))
    }

    fn hash(&self, data: &[u8]) -> hash::Output {
        let alg = DigestAlg::fetch(self.name, None).unwrap_or_else(|e| {
            log::error!("OpenSSL digest algorithm unavailable: {e}");
            panic!("OpenSSL digest algorithm unavailable: {e}")
        });
        let bytes = alg.digest_to_vec(data).unwrap_or_else(|e| {
            log::error!("EVP_Digest failed: {e}");
            panic!("EVP_Digest failed: {e}")
        });
        hash::Output::new(&bytes)
    }

    fn output_len(&self) -> usize {
        self.output_len
    }

    fn algorithm(&self) -> HashAlgorithm {
        self.alg
    }
}

impl std::fmt::Debug for OsslHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "OsslHash({:?})", self.name)
    }
}

struct OsslHashCtx(DigestCtx);

impl hash::Context for OsslHashCtx {
    fn fork_finish(&self) -> hash::Output {
        let mut forked = self
            .0
            .fork()
            .unwrap_or_else(|e| panic!("EVP_MD_CTX_copy_ex failed: {e}"));
        let mut buf = [0u8; 64];
        let n = forked
            .finish(&mut buf)
            .unwrap_or_else(|e| panic!("EVP_DigestFinal_ex failed: {e}"));
        hash::Output::new(&buf[..n])
    }

    fn fork(&self) -> Box<dyn hash::Context> {
        Box::new(OsslHashCtx(
            self.0
                .fork()
                .unwrap_or_else(|e| panic!("EVP_MD_CTX_copy_ex failed: {e}")),
        ))
    }

    fn finish(mut self: Box<Self>) -> hash::Output {
        let mut buf = [0u8; 64];
        let n = self
            .0
            .finish(&mut buf)
            .unwrap_or_else(|e| panic!("EVP_DigestFinal_ex failed: {e}"));
        hash::Output::new(&buf[..n])
    }

    fn update(&mut self, data: &[u8]) {
        self.0
            .update(data)
            .unwrap_or_else(|e| panic!("EVP_DigestUpdate failed: {e}"));
    }
}
