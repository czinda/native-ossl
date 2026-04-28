//! HMAC implementations for the rustls `Hmac` and `Key` traits.
//!
//! Provides HMAC-SHA256 and HMAC-SHA384 backed by OpenSSL.  Key material is
//! stored in [`native_ossl::util::SecretBuf`] and erased on drop.  Both
//! single-slice and multi-slice signing are supported to avoid unnecessary
//! allocations when rustls signs concatenated transcript data.

use native_ossl::digest::DigestAlg;
use native_ossl::mac::HmacCtx;
use native_ossl::util::SecretBuf;
use rustls::crypto::hmac;
use std::ffi::CStr;

pub(crate) static HMAC_SHA256: OsslHmac = OsslHmac {
    digest_name: c"SHA2-256",
    hash_len: 32,
};

pub(crate) static HMAC_SHA384: OsslHmac = OsslHmac {
    digest_name: c"SHA2-384",
    hash_len: 48,
};

pub(crate) struct OsslHmac {
    digest_name: &'static CStr,
    hash_len: usize,
}

impl hmac::Hmac for OsslHmac {
    fn with_key(&self, key: &[u8]) -> Box<dyn hmac::Key> {
        let digest_alg = DigestAlg::fetch(self.digest_name, None)
            .unwrap_or_else(|e| panic!("OpenSSL digest unavailable: {e}"));
        Box::new(OsslHmacKey {
            digest_alg,
            key: SecretBuf::from_slice(key),
            hash_len: self.hash_len,
        })
    }

    fn hash_output_len(&self) -> usize {
        self.hash_len
    }
}

impl std::fmt::Debug for OsslHmac {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "OsslHmac({:?})", self.digest_name)
    }
}

struct OsslHmacKey {
    digest_alg: DigestAlg,
    key: SecretBuf,
    hash_len: usize,
}

impl hmac::Key for OsslHmacKey {
    fn sign(&self, data: &[&[u8]]) -> hmac::Tag {
        let mut ctx = HmacCtx::new(&self.digest_alg, self.key.as_ref())
            .unwrap_or_else(|e| panic!("HmacCtx::new failed: {e}"));
        for chunk in data {
            ctx.update(chunk)
                .unwrap_or_else(|e| panic!("HmacCtx::update failed: {e}"));
        }
        let tag_bytes = ctx
            .finish_to_vec()
            .unwrap_or_else(|e| panic!("HmacCtx::finish_to_vec failed: {e}"));
        hmac::Tag::new(&tag_bytes)
    }

    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> hmac::Tag {
        let mut ctx = HmacCtx::new(&self.digest_alg, self.key.as_ref())
            .unwrap_or_else(|e| panic!("HmacCtx::new failed: {e}"));
        ctx.update(first)
            .unwrap_or_else(|e| panic!("HmacCtx::update failed: {e}"));
        for chunk in middle {
            ctx.update(chunk)
                .unwrap_or_else(|e| panic!("HmacCtx::update failed: {e}"));
        }
        ctx.update(last)
            .unwrap_or_else(|e| panic!("HmacCtx::update failed: {e}"));
        let tag_bytes = ctx
            .finish_to_vec()
            .unwrap_or_else(|e| panic!("HmacCtx::finish_to_vec failed: {e}"));
        hmac::Tag::new(&tag_bytes)
    }

    fn tag_len(&self) -> usize {
        self.hash_len
    }
}
