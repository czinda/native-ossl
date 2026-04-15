//! Key derivation — `KdfAlg`, `KdfCtx`, and typed builders.
//!
//! Phase 6 delivers a low-level `EVP_KDF` wrapper and three typed builders:
//!
//! | Builder           | Algorithm   | RFC       |
//! |-------------------|-------------|-----------|
//! | [`HkdfBuilder`]   | HKDF        | RFC 5869  |
//! | [`Pbkdf2Builder`] | PBKDF2      | PKCS #5   |
//! | [`ScryptBuilder`] | scrypt      | RFC 7914  |

use crate::error::ErrorStack;
use native_ossl_sys as sys;
use std::ffi::CStr;

// ── KdfAlg — algorithm descriptor ────────────────────────────────────────────

/// An OpenSSL KDF algorithm descriptor (`EVP_KDF*`).
///
/// Fetched once and reused to create [`KdfCtx`] instances.
pub struct KdfAlg {
    ptr: *mut sys::EVP_KDF,
}

impl KdfAlg {
    /// Fetch a KDF algorithm from the global default library context.
    ///
    /// Common names: `c"HKDF"`, `c"PBKDF2"`, `c"SCRYPT"`, `c"TLS13-KDF"`.
    ///
    /// # Errors
    ///
    /// Returns `Err` if the algorithm is not available.
    pub fn fetch(name: &CStr) -> Result<Self, ErrorStack> {
        let ptr = unsafe {
            sys::EVP_KDF_fetch(std::ptr::null_mut(), name.as_ptr(), std::ptr::null())
        };
        if ptr.is_null() {
            return Err(ErrorStack::drain());
        }
        Ok(KdfAlg { ptr })
    }

    fn as_ptr(&self) -> *mut sys::EVP_KDF {
        self.ptr
    }
}

impl Drop for KdfAlg {
    fn drop(&mut self) {
        unsafe { sys::EVP_KDF_free(self.ptr) };
    }
}

// SAFETY: `EVP_KDF*` is reference-counted and immutable after fetch.
unsafe impl Send for KdfAlg {}
unsafe impl Sync for KdfAlg {}

// ── KdfCtx — stateful context ─────────────────────────────────────────────────

/// A key-derivation context (`EVP_KDF_CTX*`).
///
/// `!Clone` — create a new context for each derive operation.
pub struct KdfCtx {
    ptr: *mut sys::EVP_KDF_CTX,
}

impl KdfCtx {
    /// Create a new context from an algorithm descriptor.
    ///
    /// # Errors
    pub fn new(alg: &KdfAlg) -> Result<Self, ErrorStack> {
        let ptr = unsafe { sys::EVP_KDF_CTX_new(alg.as_ptr()) };
        if ptr.is_null() {
            return Err(ErrorStack::drain());
        }
        Ok(KdfCtx { ptr })
    }

    /// Derive key material into `out`.
    ///
    /// Parameters are supplied at derive time via the `params` argument.
    ///
    /// # Errors
    pub fn derive(
        &mut self,
        out: &mut [u8],
        params: &crate::params::Params<'_>,
    ) -> Result<(), ErrorStack> {
        crate::ossl_call!(sys::EVP_KDF_derive(
            self.ptr,
            out.as_mut_ptr(),
            out.len(),
            params.as_ptr()
        ))
    }
}

impl Drop for KdfCtx {
    fn drop(&mut self) {
        unsafe { sys::EVP_KDF_CTX_free(self.ptr) };
    }
}

unsafe impl Send for KdfCtx {}

// ── HKDF mode ─────────────────────────────────────────────────────────────────

/// HKDF extraction/expansion mode.
#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub enum HkdfMode {
    /// Extract a pseudorandom key (PRK) from the IKM, then expand it.
    ///
    /// This is the standard two-step mode from RFC 5869 §2.
    #[default]
    ExtractAndExpand,
    /// Extract phase only — output is the PRK.
    ExtractOnly,
    /// Expand phase only — input key must already be a PRK.
    ExpandOnly,
}

impl HkdfMode {
    fn as_uint(self) -> u32 {
        match self {
            HkdfMode::ExtractAndExpand => 0,
            HkdfMode::ExtractOnly => 1,
            HkdfMode::ExpandOnly => 2,
        }
    }
}

// ── HkdfBuilder ───────────────────────────────────────────────────────────────

/// HKDF key-derivation builder (RFC 5869).
///
/// ```ignore
/// let okm = HkdfBuilder::new(&sha256)
///     .key(ikm)
///     .salt(salt)
///     .info(info)
///     .derive_to_vec(32)?;
/// ```
pub struct HkdfBuilder<'a> {
    digest: &'a crate::digest::DigestAlg,
    key: Option<&'a [u8]>,
    salt: Option<&'a [u8]>,
    info: Option<&'a [u8]>,
    mode: HkdfMode,
}

impl<'a> HkdfBuilder<'a> {
    /// Create an `HKDF` builder bound to `digest`.
    ///
    /// The mode defaults to `ExtractAndExpand`.
    #[must_use]
    pub fn new(digest: &'a crate::digest::DigestAlg) -> Self {
        HkdfBuilder {
            digest,
            key: None,
            salt: None,
            info: None,
            mode: HkdfMode::default(),
        }
    }

    /// Set the input keying material (IKM).
    #[must_use]
    pub fn key(mut self, key: &'a [u8]) -> Self {
        self.key = Some(key);
        self
    }

    /// Set the salt (optional; defaults to zero-length within OpenSSL).
    #[must_use]
    pub fn salt(mut self, salt: &'a [u8]) -> Self {
        self.salt = Some(salt);
        self
    }

    /// Set the context/application-specific information bytes.
    #[must_use]
    pub fn info(mut self, info: &'a [u8]) -> Self {
        self.info = Some(info);
        self
    }

    /// Override the default extract-and-expand mode.
    #[must_use]
    pub fn mode(mut self, mode: HkdfMode) -> Self {
        self.mode = mode;
        self
    }

    /// Derive key material, writing into `out`.
    ///
    /// # Errors
    pub fn derive(self, out: &mut [u8]) -> Result<(), ErrorStack> {
        let name_ptr = unsafe { sys::OBJ_nid2sn(self.digest.nid()) };
        if name_ptr.is_null() {
            return Err(ErrorStack::drain());
        }
        let name = unsafe { CStr::from_ptr(name_ptr) };

        let mut builder = crate::params::ParamBuilder::new()?
            .push_utf8_string(c"digest", name)?
            .push_uint(c"mode", self.mode.as_uint())?;

        if let Some(k) = self.key {
            builder = builder.push_octet_slice(c"key", k)?;
        }
        if let Some(s) = self.salt {
            builder = builder.push_octet_slice(c"salt", s)?;
        }
        if let Some(i) = self.info {
            builder = builder.push_octet_slice(c"info", i)?;
        }

        let params = builder.build()?;
        let alg = KdfAlg::fetch(c"HKDF")?;
        KdfCtx::new(&alg)?.derive(out, &params)
    }

    /// Derive `len` bytes of key material, returning them in a freshly allocated `Vec<u8>`.
    ///
    /// # Errors
    pub fn derive_to_vec(self, len: usize) -> Result<Vec<u8>, ErrorStack> {
        let mut out = vec![0u8; len];
        self.derive(&mut out)?;
        Ok(out)
    }
}

// ── Pbkdf2Builder ─────────────────────────────────────────────────────────────

/// `PBKDF2` key-derivation builder (PKCS #5).
///
/// ```ignore
/// let dk = Pbkdf2Builder::new(&sha256, b"password", b"salt")
///     .iterations(600_000)
///     .derive_to_vec(32)?;
/// ```
pub struct Pbkdf2Builder<'a> {
    digest: &'a crate::digest::DigestAlg,
    password: &'a [u8],
    salt: &'a [u8],
    iterations: u32,
}

impl<'a> Pbkdf2Builder<'a> {
    /// Create a `PBKDF2` builder.
    ///
    /// The iteration count defaults to 600 000 (NIST SP 800-132 minimum for
    /// SHA-256 as of 2023).
    #[must_use]
    pub fn new(
        digest: &'a crate::digest::DigestAlg,
        password: &'a [u8],
        salt: &'a [u8],
    ) -> Self {
        Pbkdf2Builder {
            digest,
            password,
            salt,
            iterations: 600_000,
        }
    }

    /// Override the iteration count.
    #[must_use]
    pub fn iterations(mut self, n: u32) -> Self {
        self.iterations = n;
        self
    }

    /// Derive key material, writing into `out`.
    ///
    /// # Errors
    pub fn derive(self, out: &mut [u8]) -> Result<(), ErrorStack> {
        let name_ptr = unsafe { sys::OBJ_nid2sn(self.digest.nid()) };
        if name_ptr.is_null() {
            return Err(ErrorStack::drain());
        }
        let name = unsafe { CStr::from_ptr(name_ptr) };

        let params = crate::params::ParamBuilder::new()?
            .push_octet_slice(c"pass", self.password)?
            .push_octet_slice(c"salt", self.salt)?
            .push_uint(c"iter", self.iterations)?
            .push_utf8_string(c"digest", name)?
            .build()?;

        let alg = KdfAlg::fetch(c"PBKDF2")?;
        KdfCtx::new(&alg)?.derive(out, &params)
    }

    /// Derive `len` bytes of key material, returning them in a freshly allocated `Vec<u8>`.
    ///
    /// # Errors
    pub fn derive_to_vec(self, len: usize) -> Result<Vec<u8>, ErrorStack> {
        let mut out = vec![0u8; len];
        self.derive(&mut out)?;
        Ok(out)
    }
}

// ── ScryptParams / ScryptBuilder ──────────────────────────────────────────────

/// Scrypt cost parameters.
///
/// Use struct-update syntax for partial overrides:
/// ```ignore
/// ScryptParams { n: 1 << 20, ..ScryptParams::default() }
/// ```
pub struct ScryptParams {
    /// CPU/memory cost factor — must be a power of two and greater than 1.
    pub n: u64,
    /// Block size factor.
    pub r: u32,
    /// Parallelisation factor.
    pub p: u32,
}

impl Default for ScryptParams {
    fn default() -> Self {
        // RFC 7914 §2 interactive-login recommendation.
        ScryptParams { n: 16_384, r: 8, p: 1 }
    }
}

/// Scrypt key-derivation builder (RFC 7914).
///
/// ```ignore
/// let dk = ScryptBuilder::new(b"password", b"NaCl")
///     .params(ScryptParams { n: 1 << 20, ..ScryptParams::default() })
///     .derive_to_vec(64)?;
/// ```
pub struct ScryptBuilder<'a> {
    password: &'a [u8],
    salt: &'a [u8],
    params: ScryptParams,
}

impl<'a> ScryptBuilder<'a> {
    /// Create a scrypt builder.
    ///
    /// Cost parameters default to `ScryptParams::default()`.
    #[must_use]
    pub fn new(password: &'a [u8], salt: &'a [u8]) -> Self {
        ScryptBuilder {
            password,
            salt,
            params: ScryptParams::default(),
        }
    }

    /// Override the cost parameters.
    #[must_use]
    pub fn params(mut self, params: ScryptParams) -> Self {
        self.params = params;
        self
    }

    /// Derive key material, writing into `out`.
    ///
    /// # Errors
    pub fn derive(self, out: &mut [u8]) -> Result<(), ErrorStack> {
        let params = crate::params::ParamBuilder::new()?
            .push_octet_slice(c"pass", self.password)?
            .push_octet_slice(c"salt", self.salt)?
            .push_uint64(c"n", self.params.n)?
            .push_uint(c"r", self.params.r)?
            .push_uint(c"p", self.params.p)?
            .build()?;

        let alg = KdfAlg::fetch(c"SCRYPT")?;
        KdfCtx::new(&alg)?.derive(out, &params)
    }

    /// Derive `len` bytes of key material, returning them in a freshly allocated `Vec<u8>`.
    ///
    /// # Errors
    pub fn derive_to_vec(self, len: usize) -> Result<Vec<u8>, ErrorStack> {
        let mut out = vec![0u8; len];
        self.derive(&mut out)?;
        Ok(out)
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::digest::DigestAlg;

    /// RFC 5869 Test Case 1 — `HKDF-SHA-256`, known-answer test.
    ///
    /// IKM  = 0x0b0b...0b (22 bytes)
    /// salt = 0x000102...0c (13 bytes)
    /// info = 0xf0f1...f9 (10 bytes)
    /// L    = 42
    #[test]
    fn hkdf_sha256_rfc5869_tc1() {
        let digest = DigestAlg::fetch(c"SHA2-256", None).unwrap();

        let ikm  = [0x0b_u8; 22];
        let salt = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                    0x08, 0x09, 0x0a, 0x0b, 0x0c_u8];
        let info = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
                    0xf8, 0xf9_u8];

        let okm = HkdfBuilder::new(&digest)
            .key(&ikm)
            .salt(&salt)
            .info(&info)
            .derive_to_vec(42)
            .unwrap();

        assert_eq!(
            hex::encode(&okm),
            "3cb25f25faacd57a90434f64d0362f2a\
             2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
             34007208d5b887185865"
        );
    }

    /// HKDF without salt — RFC 5869 Test Case 3.
    ///
    /// IKM  = 0x0b0b...0b (22 bytes)
    /// salt = (not provided)
    /// info = (not provided)
    /// L    = 42
    #[test]
    fn hkdf_sha256_no_salt_no_info() {
        let digest = DigestAlg::fetch(c"SHA2-256", None).unwrap();
        let ikm = [0x0b_u8; 22];

        let okm = HkdfBuilder::new(&digest)
            .key(&ikm)
            .derive_to_vec(42)
            .unwrap();

        assert_eq!(
            hex::encode(&okm),
            "8da4e775a563c18f715f802a063c5a31\
             b8a11f5c5ee1879ec3454e5f3c738d2d\
             9d201395faa4b61a96c8"
        );
    }

    /// `PBKDF2-SHA256` known-answer test.
    ///
    /// Password   = "password"
    /// Salt       = "salt"
    /// Iterations = 1
    /// dkLen      = 32
    #[test]
    fn pbkdf2_sha256_known_answer() {
        let digest = DigestAlg::fetch(c"SHA2-256", None).unwrap();

        let dk = Pbkdf2Builder::new(&digest, b"password", b"salt")
            .iterations(1)
            .derive_to_vec(32)
            .unwrap();

        assert_eq!(
            hex::encode(&dk),
            "120fb6cffcf8b32c43e7225256c4f837\
             a86548c92ccc35480805987cb70be17b"
        );
    }

    /// Scrypt functional test — verify correct output length and non-zeroness.
    ///
    /// Uses tiny cost parameters (N=32, r=1, p=1) so the test is fast.
    #[test]
    fn scrypt_derives_nonzero_output() {
        let dk = ScryptBuilder::new(b"password", b"salt")
            .params(ScryptParams { n: 32, r: 1, p: 1 })
            .derive_to_vec(32)
            .unwrap();

        assert_eq!(dk.len(), 32);
        assert_ne!(dk, vec![0u8; 32]);
    }

    /// Two different passwords produce different keys.
    #[test]
    fn scrypt_different_passwords_differ() {
        let p = ScryptParams { n: 32, r: 1, p: 1 };

        let dk1 = ScryptBuilder::new(b"pass1", b"salt")
            .params(ScryptParams { n: p.n, r: p.r, p: p.p })
            .derive_to_vec(32)
            .unwrap();
        let dk2 = ScryptBuilder::new(b"pass2", b"salt")
            .params(ScryptParams { n: p.n, r: p.r, p: p.p })
            .derive_to_vec(32)
            .unwrap();

        assert_ne!(dk1, dk2);
    }
}
