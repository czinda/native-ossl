//! `Pkey<T>` — asymmetric key container and operations.
//!
//! Phase 5 delivers key loading/serialisation (5.1), keygen (5.2),
//! sign/verify (5.3), derive (5.4), asymmetric encrypt/decrypt (5.5),
//! and KEM encapsulate/decapsulate (5.6).
//!
//! # Type-state markers
//!
//! `Pkey<Private>`, `Pkey<Public>`, and `Pkey<Params>` statically prevent
//! misuse (e.g. signing with a public key).  `HasPrivate: HasPublic` means
//! every `Pkey<Private>` can also be used wherever `Pkey<Public>` is needed.

use crate::bio::{MemBio, MemBioBuf};
use crate::error::ErrorStack;
use native_ossl_sys as sys;
use std::marker::PhantomData;
use std::sync::Arc;

mod sign;
pub use sign::*;

mod raw_sign;
pub use raw_sign::*;

mod derive;
pub use derive::*;

mod encrypt;
pub use encrypt::*;

mod kem;
pub use kem::*;

mod message_sign;
pub use message_sign::*;

// ── Marker types and sealed trait hierarchy ───────────────────────────────────

/// Marker: key holds public key material only.
#[derive(Debug)]
pub struct Public;
/// Marker: key holds public + private key material.
#[derive(Debug)]
pub struct Private;
/// Marker: key holds PKEY parameters only (e.g. EC group with no key).
#[derive(Debug)]
pub struct Params;

mod sealed {
    /// Sealed base: any key role.
    pub trait HasParams {}
    impl HasParams for super::Public {}
    impl HasParams for super::Private {}
    impl HasParams for super::Params {}

    /// Sealed: key has public material.
    pub trait HasPublic: HasParams {}
    impl HasPublic for super::Public {}
    impl HasPublic for super::Private {}

    /// Sealed: key has private material.
    pub trait HasPrivate: HasPublic {}
    impl HasPrivate for super::Private {}
}

/// All key markers satisfy this bound.
pub trait HasParams: sealed::HasParams {}
impl<T: sealed::HasParams> HasParams for T {}

/// Public key material is accessible (both `Public` and `Private` keys).
pub trait HasPublic: sealed::HasPublic {}
impl<T: sealed::HasPublic> HasPublic for T {}

/// Private key material is accessible.
pub trait HasPrivate: sealed::HasPrivate {}
impl<T: sealed::HasPrivate> HasPrivate for T {}

// ── Pkey<T> — key container ───────────────────────────────────────────────────

/// An asymmetric key (`EVP_PKEY*`) with a compile-time role marker.
///
/// Cloneable via `EVP_PKEY_up_ref`; wrapping in `Arc<Pkey<T>>` is safe.
pub struct Pkey<T> {
    ptr: *mut sys::EVP_PKEY,
    _role: PhantomData<T>,
}

// SAFETY: `EVP_PKEY` uses atomic reference counting (`EVP_PKEY_up_ref` /
// `EVP_PKEY_free`).  Key material is immutable after construction; all
// read-only operations are thread-safe in OpenSSL 3.x.
unsafe impl<T> Send for Pkey<T> {}
unsafe impl<T> Sync for Pkey<T> {}

impl<T> std::fmt::Debug for Pkey<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pkey").finish_non_exhaustive()
    }
}

impl<T> Clone for Pkey<T> {
    fn clone(&self) -> Self {
        let rc = unsafe { sys::EVP_PKEY_up_ref(self.ptr) };
        assert_eq!(rc, 1, "EVP_PKEY_up_ref failed");
        Pkey {
            ptr: self.ptr,
            _role: PhantomData,
        }
    }
}

impl<T> Drop for Pkey<T> {
    fn drop(&mut self) {
        unsafe { sys::EVP_PKEY_free(self.ptr) };
    }
}

impl<T: HasParams> Pkey<T> {
    /// Construct from a raw (owned) `EVP_PKEY*`.
    ///
    /// # Safety
    ///
    /// `ptr` must be a valid, non-null `EVP_PKEY*` that the caller is giving up ownership of.
    ///
    /// # Panics
    ///
    /// Panics if `ptr` is null.
    #[must_use]
    pub unsafe fn from_ptr(ptr: *mut sys::EVP_PKEY) -> Self {
        assert!(!ptr.is_null(), "Pkey::from_ptr called with null pointer");
        Pkey {
            ptr,
            _role: PhantomData,
        }
    }

    /// Raw `EVP_PKEY*` pointer valid for the lifetime of `self`.
    #[must_use]
    pub fn as_ptr(&self) -> *mut sys::EVP_PKEY {
        self.ptr
    }

    /// Size of the key in bits (e.g. 256 for P-256, 2048 for RSA-2048).
    ///
    /// Returns `0` if the key size cannot be determined (e.g. the key is in a
    /// bad state or the algorithm does not support this query).  Callers
    /// performing security-level checks (e.g. `key.bits() >= 2048`) should
    /// treat `0` as an error condition, not as "key too small".
    #[must_use]
    pub fn bits(&self) -> u32 {
        let raw = unsafe { sys::EVP_PKEY_get_bits(self.ptr) };
        if let Ok(v) = u32::try_from(raw) {
            v
        } else {
            log::debug!("EVP_PKEY_get_bits returned {raw}, defaulting to 0");
            0
        }
    }

    /// Security strength in bits (e.g. 128 for P-256, 112 for RSA-2048).
    ///
    /// Returns `0` if the security strength cannot be determined.  Callers
    /// performing minimum-strength checks should treat `0` as an error, not
    /// as "insufficient strength".
    #[must_use]
    pub fn security_bits(&self) -> u32 {
        let raw = unsafe { sys::EVP_PKEY_get_security_bits(self.ptr) };
        if let Ok(v) = u32::try_from(raw) {
            v
        } else {
            log::debug!("EVP_PKEY_get_security_bits returned {raw}, defaulting to 0");
            0
        }
    }

    /// Maximum output size in bytes for this key's primary operation.
    ///
    /// For signing keys (RSA, ECDSA, Ed25519) this is the maximum signature
    /// length. For encryption keys (RSA-OAEP) this is the maximum ciphertext
    /// length. Use this to size output buffers before calling signing or
    /// encryption operations.
    ///
    /// Returns `0` if the key does not support a size query.  As with
    /// [`bits`](Self::bits), callers should treat `0` as an error condition.
    #[must_use]
    pub fn max_output_size(&self) -> usize {
        // SAFETY:
        // - self.ptr is non-null (constructor invariant)
        // - no mutable aliasing; &self ensures shared read-only access
        let raw = unsafe { sys::EVP_PKEY_get_size(self.ptr) };
        if let Ok(v) = usize::try_from(raw) {
            v
        } else {
            log::debug!("EVP_PKEY_get_size returned {raw}, defaulting to 0");
            0
        }
    }

    /// Return `true` if this key is of the named algorithm (e.g. `c"EC"`, `c"RSA"`).
    #[must_use]
    pub fn is_a(&self, name: &std::ffi::CStr) -> bool {
        unsafe { sys::EVP_PKEY_is_a(self.ptr, name.as_ptr()) == 1 }
    }

    /// Return `true` if this key's public component equals `other`'s.
    ///
    /// Wraps `EVP_PKEY_eq`.  Useful for verifying that a certificate's public
    /// key matches a private key before using them together.
    #[must_use]
    pub fn public_eq<U: HasPublic>(&self, other: &Pkey<U>) -> bool
    where
        T: HasPublic,
    {
        unsafe { sys::EVP_PKEY_eq(self.ptr, other.ptr) == 1 }
    }

    /// Fill the values for a pre-prepared mutable `Params` query array.
    ///
    /// Wraps `EVP_PKEY_get_params`.  The array must already contain the keys
    /// of interest with null data pointers; OpenSSL writes the values in place.
    ///
    /// # Errors
    pub fn get_params(&self, params: &mut crate::params::Params<'_>) -> Result<(), ErrorStack> {
        crate::ossl_call!(sys::EVP_PKEY_get_params(self.ptr, params.as_mut_ptr()))
    }

    /// DER-encode the public key (`SubjectPublicKeyInfo` format).
    ///
    /// Zero-copy: writes directly into a caller-owned `Vec<u8>` — no OpenSSL
    /// heap allocation occurs.
    ///
    /// # Errors
    ///
    /// Returns `Err` if serialisation fails.
    ///
    /// # Panics
    ///
    /// Panics if OpenSSL returns an inconsistent length (should never happen).
    pub fn public_key_to_der(&self) -> Result<Vec<u8>, ErrorStack>
    where
        T: HasPublic,
    {
        // First call with null to query the DER byte length.
        let len = unsafe { sys::i2d_PUBKEY(self.ptr, std::ptr::null_mut()) };
        if len < 0 {
            return Err(ErrorStack::drain());
        }
        let buf_len =
            usize::try_from(len).expect("i2d_PUBKEY returned negative length after success check");
        let mut buf = vec![0u8; buf_len];
        let mut out_ptr = buf.as_mut_ptr();
        let written = unsafe { sys::i2d_PUBKEY(self.ptr, std::ptr::addr_of_mut!(out_ptr)) };
        if written < 0 {
            return Err(ErrorStack::drain());
        }
        buf.truncate(
            usize::try_from(written).expect("i2d_PUBKEY returned negative after success check"),
        );
        Ok(buf)
    }

    /// Returns the default digest algorithm name for this key, or `None` if the
    /// key type mandates no external digest (e.g. Ed25519, ML-DSA).
    ///
    /// Wraps `EVP_PKEY_get_default_digest_name`.  The function returns 1 when the
    /// digest is optional and 2 when it is mandatory; both are treated as success.
    /// When the key's algorithm performs its own internal hashing (Ed25519, ML-DSA,
    /// SLH-DSA), OpenSSL writes `"none"` or an empty string — both map to `Ok(None)`.
    ///
    /// Callers should check this before deciding whether to pass a digest to
    /// `DigestSign` / `DigestVerify`: if `default_digest_name()` returns `None`,
    /// pass `digest: None` in `SignInit`; otherwise pass the returned name.
    ///
    /// # Errors
    ///
    /// Returns `Err` if OpenSSL cannot determine the digest.
    ///
    /// # Panics
    ///
    /// Panics if OpenSSL returns a non-UTF-8 digest name (should never happen).
    pub fn default_digest_name(&self) -> Result<Option<String>, ErrorStack>
    where
        T: HasPublic,
    {
        // SAFETY: self.ptr is a valid non-null EVP_PKEY* (constructor invariant).
        // EVP_PKEY_get_default_digest_name writes a NUL-terminated C string into
        // mdname and returns >= 1 on success.
        let mut buf = [0u8; 64];
        let rc = unsafe {
            sys::EVP_PKEY_get_default_digest_name(
                self.ptr,
                buf.as_mut_ptr().cast::<std::ffi::c_char>(),
                buf.len(),
            )
        };
        if rc < 1 {
            return Err(ErrorStack::drain());
        }
        // Find the NUL terminator.
        let name_bytes = buf
            .iter()
            .position(|&b| b == 0)
            .map_or(&buf[..], |pos| &buf[..pos]);
        // "none", "UNDEF", or empty string means no separate digest.
        // OpenSSL 3.5+ returns "UNDEF" for algorithms like Ed25519 that do
        // their own internal hashing without a caller-supplied digest.
        if name_bytes.is_empty()
            || name_bytes.eq_ignore_ascii_case(b"none")
            || name_bytes.eq_ignore_ascii_case(b"undef")
        {
            return Ok(None);
        }
        let name = std::str::from_utf8(name_bytes)
            .expect("OpenSSL returned non-UTF-8 digest name")
            .to_owned();
        Ok(Some(name))
    }
}

// ── PEM loading — private key ─────────────────────────────────────────────────

impl Pkey<Private> {
    /// Return the provider-side `keydata` pointer from the `EVP_PKEY` struct.
    ///
    /// This is the `void *keydata` field of `evp_pkey_st`.  It holds the
    /// algorithm-specific key material allocated by the provider's keymgmt
    /// implementation.  The pointer is valid for the lifetime of `self`.
    ///
    /// Only available with the `fips-provider` cargo feature.  Intended for
    /// use inside a FIPS provider when invoking `EVP_SIGNATURE` vtable functions
    /// that require `void *provkey` (= `keydata`).
    ///
    /// # Safety
    ///
    /// The returned pointer points into the internal state of this `Pkey`.
    /// It must not outlive `self` and must not be freed independently.
    /// The field offset is computed by the C compiler for the current target
    /// ABI via a build-time probe; see `native-ossl-sys/build.rs`.
    #[cfg(feature = "fips-provider")]
    pub unsafe fn keydata(&self) -> *mut std::ffi::c_void {
        // SAFETY: self.ptr is a valid non-null EVP_PKEY*.  We read the void* at
        // the ABI-correct byte offset of the `keydata` field in evp_pkey_st,
        // determined at build time by a C offsetof probe.
        self.ptr
            .cast::<u8>()
            .add(native_ossl_sys::fips_internal::EVP_PKEY_KEYDATA_OFFSET)
            .cast::<*mut std::ffi::c_void>()
            .read()
    }

    /// Load a private key from PEM bytes.
    ///
    /// Pass `passphrase = Some(cb)` for encrypted PEM; `None` for unencrypted.
    ///
    /// # Errors
    pub fn from_pem(pem: &[u8]) -> Result<Self, ErrorStack> {
        let bio = MemBioBuf::new(pem)?;
        let ptr = unsafe {
            sys::PEM_read_bio_PrivateKey(
                bio.as_ptr(),
                std::ptr::null_mut(),
                None,
                std::ptr::null_mut(),
            )
        };
        if ptr.is_null() {
            return Err(ErrorStack::drain());
        }
        Ok(unsafe { Pkey::from_ptr(ptr) })
    }

    /// Serialise the private key to PEM (`PKCS#8` `BEGIN PRIVATE KEY`).
    ///
    /// # Errors
    pub fn to_pem(&self) -> Result<Vec<u8>, ErrorStack> {
        let mut bio = MemBio::new()?;
        let rc = unsafe {
            sys::PEM_write_bio_PrivateKey(
                bio.as_ptr(),
                self.ptr,
                std::ptr::null(),
                std::ptr::null_mut(),
                0,
                None,
                std::ptr::null_mut(),
            )
        };
        if rc != 1 {
            return Err(ErrorStack::drain());
        }
        Ok(bio.into_vec())
    }

    /// Load a private key from PEM bytes within a specific library context.
    ///
    /// Uses `PEM_read_bio_PrivateKey_ex` so the key's internal algorithm fetch
    /// uses `ctx`'s provider set.  Necessary when the private key is later used
    /// for EVP operations inside an isolated (e.g. FIPS) context.
    ///
    /// # Errors
    pub fn from_pem_in(ctx: &Arc<crate::lib_ctx::LibCtx>, pem: &[u8]) -> Result<Self, ErrorStack> {
        let bio = MemBioBuf::new(pem)?;
        let ptr = unsafe {
            sys::PEM_read_bio_PrivateKey_ex(
                bio.as_ptr(),
                std::ptr::null_mut(),
                None,
                std::ptr::null_mut(),
                ctx.as_ptr(),
                std::ptr::null(),
            )
        };
        if ptr.is_null() {
            return Err(ErrorStack::drain());
        }
        Ok(unsafe { Pkey::from_ptr(ptr) })
    }

    /// Load a private key from DER bytes (auto-detecting `PKCS#8` / traditional).
    ///
    /// Zero-copy: the `EVP_PKEY` is decoded from the caller's slice without copying.
    ///
    /// # Errors
    pub fn from_der(der: &[u8]) -> Result<Self, ErrorStack> {
        let bio = MemBioBuf::new(der)?;
        let ptr = unsafe { sys::d2i_PrivateKey_bio(bio.as_ptr(), std::ptr::null_mut()) };
        if ptr.is_null() {
            return Err(ErrorStack::drain());
        }
        Ok(unsafe { Pkey::from_ptr(ptr) })
    }

    /// Load a private key from DER bytes using an explicit library context.
    ///
    /// The key format is detected automatically (`PKCS#8`, traditional, etc.).
    /// Wraps `d2i_AutoPrivateKey_ex` — unlike [`from_der`](Self::from_der) (which uses a
    /// `BIO`), this function passes the raw byte pointer directly to OpenSSL so that
    /// the key's internal algorithm fetch is bound to `ctx`'s provider set.  Use
    /// this when the loaded key will be used for EVP operations inside an isolated
    /// (e.g. FIPS) context.
    ///
    /// # Errors
    ///
    /// Returns `Err` if the DER bytes are malformed or the algorithm is not
    /// available in `ctx`.
    pub fn from_der_in(ctx: &Arc<crate::lib_ctx::LibCtx>, der: &[u8]) -> Result<Self, ErrorStack> {
        // `d2i_AutoPrivateKey_ex` expects a `*mut *const u8` input pointer; it
        // advances the pointer past the consumed bytes but we do not need the
        // updated value, so we bind it to a local that is discarded afterwards.
        let mut ptr = der.as_ptr();
        // SAFETY:
        // - Non-null: `der.as_ptr()` is always valid for a shared slice (even if
        //   zero-length; OpenSSL will reject zero-length DER before dereferencing).
        // - `ctx.as_ptr()` is non-null by `LibCtx` constructor invariant; `ctx`
        //   is kept alive by the `&Arc<LibCtx>` borrow for the entire call.
        // - Lifetime: `ptr` points into `der` which lives for the call duration;
        //   OpenSSL reads at most `der.len()` bytes before returning.
        // - Exclusivity / no data races: `der` is a shared immutable borrow; no
        //   other thread can mutate it.  `ptr` is a local stack copy — OpenSSL's
        //   write to `*pp` (advancing the pointer) touches only this variable,
        //   not the original slice.
        let pkey = unsafe {
            sys::d2i_AutoPrivateKey_ex(
                std::ptr::null_mut(),
                std::ptr::addr_of_mut!(ptr),
                i64::try_from(der.len()).unwrap_or(i64::MAX),
                ctx.as_ptr(),
                std::ptr::null(),
            )
        };
        if pkey.is_null() {
            return Err(ErrorStack::drain());
        }
        // SAFETY: `pkey` is non-null and freshly allocated by OpenSSL; we take
        // exclusive ownership of the reference count.
        Ok(unsafe { Pkey::from_ptr(pkey) })
    }

    /// Load a private key from passphrase-encrypted PEM.
    ///
    /// Passes `passphrase` directly to `PEM_read_bio_PrivateKey` via a
    /// `pem_password_cb`.  Returns `Err` if the key cannot be decrypted or
    /// the PEM is malformed.  For unencrypted PEM use [`from_pem`](Self::from_pem).
    ///
    /// # Errors
    pub fn from_pem_passphrase(pem: &[u8], passphrase: &[u8]) -> Result<Self, ErrorStack> {
        extern "C" fn passwd_cb(
            buf: *mut std::ffi::c_char,
            size: std::ffi::c_int,
            _rwflag: std::ffi::c_int,
            u: *mut std::ffi::c_void,
        ) -> std::ffi::c_int {
            // SAFETY: `u` is `&pw` where `pw: &[u8]` lives on the caller's stack.
            let pw: &[u8] = unsafe { *(u as *const &[u8]) };
            // size is the callback buffer capacity; it is always > 0 per the C contract.
            let max_len = usize::try_from(size).unwrap_or(0);
            let n = pw.len().min(max_len);
            if pw.len() > max_len {
                log::debug!(
                    "passphrase truncated from {} to {} bytes by OpenSSL callback buffer",
                    pw.len(),
                    max_len
                );
            }
            unsafe { std::ptr::copy_nonoverlapping(pw.as_ptr(), buf.cast::<u8>(), n) };
            // n <= max_len == size (as usize), so n fits in i32.
            i32::try_from(n).unwrap()
        }
        let bio = MemBioBuf::new(pem)?;
        let pw: &[u8] = passphrase;
        let ptr = unsafe {
            sys::PEM_read_bio_PrivateKey(
                bio.as_ptr(),
                std::ptr::null_mut(),
                Some(passwd_cb),
                std::ptr::addr_of!(pw).cast::<std::ffi::c_void>().cast_mut(),
            )
        };
        if ptr.is_null() {
            return Err(ErrorStack::drain());
        }
        Ok(unsafe { Pkey::from_ptr(ptr) })
    }

    /// Serialise the private key as passphrase-encrypted PKCS#8 PEM
    /// (`BEGIN ENCRYPTED PRIVATE KEY`).
    ///
    /// `cipher` controls the wrapping algorithm
    /// (e.g. `CipherAlg::fetch(c"AES-256-CBC", None)`).
    /// The passphrase is passed directly to OpenSSL via `kstr`/`klen`.
    ///
    /// # Panics
    ///
    /// Panics if `passphrase` is longer than `i32::MAX` bytes.
    ///
    /// # Errors
    pub fn to_pem_encrypted(
        &self,
        cipher: &crate::cipher::CipherAlg,
        passphrase: &[u8],
    ) -> Result<Vec<u8>, ErrorStack> {
        let mut bio = MemBio::new()?;
        let rc = unsafe {
            sys::PEM_write_bio_PKCS8PrivateKey(
                bio.as_ptr(),
                self.ptr,
                cipher.as_ptr(),
                passphrase.as_ptr().cast(),
                i32::try_from(passphrase.len()).expect("passphrase too long"),
                None,
                std::ptr::null_mut(),
            )
        };
        if rc != 1 {
            return Err(ErrorStack::drain());
        }
        Ok(bio.into_vec())
    }

    /// Serialise the private key as unencrypted PKCS#8 DER
    /// (`PrivateKeyInfo` / `OneAsymmetricKey`, RFC 5958).
    ///
    /// Equivalent to writing unencrypted PEM and stripping the base64 wrapper,
    /// but avoids the encode/decode round-trip.  To encrypt the output, use
    /// [`to_pem_encrypted`](Self::to_pem_encrypted) instead.
    ///
    /// # Errors
    pub fn to_pkcs8_der(&self) -> Result<Vec<u8>, ErrorStack> {
        let mut bio = MemBio::new()?;
        let rc = unsafe { sys::i2d_PKCS8PrivateKeyInfo_bio(bio.as_ptr(), self.ptr) };
        if rc != 1 {
            return Err(ErrorStack::drain());
        }
        Ok(bio.into_vec())
    }

    /// Load a private key identified by a PKCS#11 URI
    /// (e.g. `pkcs11:token=mytoken;object=mykey;type=private`).
    ///
    /// The `pkcs11` provider must already be loaded into `ctx` before calling
    /// this function — typically via
    /// [`LibCtx::load_pkcs11_provider`](crate::lib_ctx::LibCtx::load_pkcs11_provider).
    ///
    /// Internally, `OSSL_DECODER` dispatches the URI to the pkcs11 provider
    /// which returns a live `EVP_PKEY*` backed by the hardware token.
    ///
    /// # Errors
    ///
    /// Returns `Err` if the URI is syntactically invalid, the pkcs11 provider is
    /// not loaded, or the token / object cannot be found.
    pub fn from_pkcs11_uri(
        ctx: &Arc<crate::lib_ctx::LibCtx>,
        uri: &str,
    ) -> Result<Self, ErrorStack> {
        let uri_cs = std::ffi::CString::new(uri).map_err(|_| ErrorStack::drain())?;
        let uri_bytes = uri_cs.to_bytes();
        let mut pkey: *mut sys::EVP_PKEY = std::ptr::null_mut();
        // Use OSSL_DECODER with keytype=NULL so the pkcs11 provider can resolve
        // the algorithm from the token object.
        // SAFETY: pointers are either null sentinels or valid for the call duration.
        let dctx = unsafe {
            sys::OSSL_DECODER_CTX_new_for_pkey(
                std::ptr::addr_of_mut!(pkey),
                c"PEM".as_ptr(),  // pkcs11 URIs are presented as PEM-style text
                std::ptr::null(), // input_struct: any
                std::ptr::null(), // keytype: let provider decide
                SELECT_DOMAIN_PARAMETERS | 0x01 | 0x02, // KEYPAIR selection
                ctx.as_ptr(),
                std::ptr::null(), // propquery: default
            )
        };
        if dctx.is_null() {
            return Err(ErrorStack::drain());
        }
        let mut ptr = uri_bytes.as_ptr();
        let mut len = uri_bytes.len();
        let rc = unsafe {
            sys::OSSL_DECODER_from_data(
                dctx,
                std::ptr::addr_of_mut!(ptr),
                std::ptr::addr_of_mut!(len),
            )
        };
        unsafe { sys::OSSL_DECODER_CTX_free(dctx) };
        if rc != 1 || pkey.is_null() {
            return Err(ErrorStack::drain());
        }
        Ok(unsafe { Pkey::from_ptr(pkey) })
    }
}

// ── PEM loading — public key ──────────────────────────────────────────────────

impl Pkey<Public> {
    /// Load a public key from PEM (`SubjectPublicKeyInfo` or RSA public key).
    ///
    /// # Errors
    pub fn from_pem(pem: &[u8]) -> Result<Self, ErrorStack> {
        let bio = MemBioBuf::new(pem)?;
        let ptr = unsafe {
            sys::PEM_read_bio_PUBKEY(
                bio.as_ptr(),
                std::ptr::null_mut(),
                None,
                std::ptr::null_mut(),
            )
        };
        if ptr.is_null() {
            return Err(ErrorStack::drain());
        }
        Ok(unsafe { Pkey::from_ptr(ptr) })
    }

    /// Load a public key from PEM bytes within a specific library context.
    ///
    /// Uses `PEM_read_bio_PUBKEY_ex` so the key's internal algorithm fetch
    /// uses `ctx`'s provider set.  Necessary when the public key is later used
    /// for EVP operations inside an isolated (e.g. FIPS) context.
    ///
    /// # Errors
    pub fn from_pem_in(ctx: &Arc<crate::lib_ctx::LibCtx>, pem: &[u8]) -> Result<Self, ErrorStack> {
        let bio = MemBioBuf::new(pem)?;
        let ptr = unsafe {
            sys::PEM_read_bio_PUBKEY_ex(
                bio.as_ptr(),
                std::ptr::null_mut(),
                None,
                std::ptr::null_mut(),
                ctx.as_ptr(),
                std::ptr::null(),
            )
        };
        if ptr.is_null() {
            return Err(ErrorStack::drain());
        }
        Ok(unsafe { Pkey::from_ptr(ptr) })
    }

    /// Load a public key from DER (`SubjectPublicKeyInfo`).
    ///
    /// # Errors
    pub fn from_der(der: &[u8]) -> Result<Self, ErrorStack> {
        let bio = MemBioBuf::new(der)?;
        let ptr = unsafe { sys::d2i_PUBKEY_bio(bio.as_ptr(), std::ptr::null_mut()) };
        if ptr.is_null() {
            return Err(ErrorStack::drain());
        }
        Ok(unsafe { Pkey::from_ptr(ptr) })
    }

    /// Load a `SubjectPublicKeyInfo` DER public key using an explicit library context.
    ///
    /// Wraps `d2i_PUBKEY_ex` — unlike [`from_der`](Self::from_der) (which uses a
    /// `BIO`), this function passes the raw byte pointer directly so that the
    /// key's internal algorithm fetch is bound to `ctx`'s provider set.  Use
    /// this when the loaded key will be used for EVP operations inside an isolated
    /// (e.g. FIPS) context.
    ///
    /// # Errors
    ///
    /// Returns `Err` if the DER bytes are malformed or the algorithm is not
    /// available in `ctx`.
    pub fn from_der_in(ctx: &Arc<crate::lib_ctx::LibCtx>, der: &[u8]) -> Result<Self, ErrorStack> {
        let mut ptr = der.as_ptr();
        // SAFETY:
        // - Non-null: `der.as_ptr()` is always valid for a shared slice (even if
        //   zero-length; OpenSSL rejects zero-length DER before dereferencing).
        // - `ctx.as_ptr()` is non-null by `LibCtx` constructor invariant; `ctx`
        //   is kept alive by the `&Arc<LibCtx>` borrow for the entire call.
        // - Lifetime: `ptr` points into `der` which lives for the call duration;
        //   OpenSSL reads at most `der.len()` bytes before returning.
        // - Exclusivity / no data races: `der` is a shared immutable borrow; no
        //   other thread can mutate it.  `ptr` is a local stack copy — OpenSSL's
        //   write to `*pp` touches only this variable, not the original slice.
        let pkey = unsafe {
            sys::d2i_PUBKEY_ex(
                std::ptr::null_mut(),
                std::ptr::addr_of_mut!(ptr),
                i64::try_from(der.len()).unwrap_or(i64::MAX),
                ctx.as_ptr(),
                std::ptr::null(),
            )
        };
        if pkey.is_null() {
            return Err(ErrorStack::drain());
        }
        // SAFETY: `pkey` is non-null and freshly allocated by OpenSSL; we take
        // exclusive ownership of the reference count.
        Ok(unsafe { Pkey::from_ptr(pkey) })
    }

    /// Serialise the public key to PEM.
    ///
    /// # Errors
    pub fn to_pem(&self) -> Result<Vec<u8>, ErrorStack> {
        let mut bio = MemBio::new()?;
        let rc = unsafe { sys::PEM_write_bio_PUBKEY(bio.as_ptr(), self.ptr) };
        if rc != 1 {
            return Err(ErrorStack::drain());
        }
        Ok(bio.into_vec())
    }

    /// Decode RFC 3279 `DHDomainParameters` DER (OID 1.2.840.10046.2.1).
    ///
    /// Used for PKINIT DH group negotiation: the KDC advertises domain
    /// parameters as a bare DER blob whose outer OID is `dhpublicnumber`.
    /// `SubjectPublicKeyInfo` DER (from [`from_der`](Self::from_der)) does not
    /// handle this format; this method uses `OSSL_DECODER` instead.
    ///
    /// # Errors
    ///
    /// Returns `Err` if `data` is not a valid DER-encoded `DHDomainParameters`,
    /// or if the DHX algorithm is not available in the default library context.
    pub fn dhx_params_from_der(data: &[u8]) -> Result<Self, ErrorStack> {
        decoder_pkey_from_der(data, c"DHX", std::ptr::null_mut())
    }

    /// Decode RFC 3279 `DHDomainParameters` DER using an explicit library context.
    ///
    /// Like [`dhx_params_from_der`](Self::dhx_params_from_der) but binds the
    /// internal algorithm fetch to `ctx`'s provider set.
    ///
    /// # Errors
    pub fn dhx_params_from_der_in(
        ctx: &Arc<crate::lib_ctx::LibCtx>,
        data: &[u8],
    ) -> Result<Self, ErrorStack> {
        decoder_pkey_from_der(data, c"DHX", ctx.as_ptr())
    }

    /// Decode standalone EC domain parameters DER (without a public key).
    ///
    /// # Errors
    ///
    /// Returns `Err` if `data` is not valid EC domain parameter DER, or if the
    /// EC algorithm is not available in the default library context.
    pub fn ec_params_from_der(data: &[u8]) -> Result<Self, ErrorStack> {
        decoder_pkey_from_der(data, c"EC", std::ptr::null_mut())
    }

    /// Decode standalone EC domain parameters DER using an explicit library context.
    ///
    /// # Errors
    pub fn ec_params_from_der_in(
        ctx: &Arc<crate::lib_ctx::LibCtx>,
        data: &[u8],
    ) -> Result<Self, ErrorStack> {
        decoder_pkey_from_der(data, c"EC", ctx.as_ptr())
    }
}

// Upcast: every `Pkey<Private>` can be viewed as `Pkey<Public>`.
// Panics if `EVP_PKEY_up_ref` fails (only on reference count overflow,
// which is not reachable under normal use).
impl From<Pkey<Private>> for Pkey<Public> {
    fn from(k: Pkey<Private>) -> Self {
        let rc = unsafe { sys::EVP_PKEY_up_ref(k.ptr) };
        assert_eq!(rc, 1, "EVP_PKEY_up_ref failed");
        Pkey {
            ptr: k.ptr,
            _role: PhantomData,
        }
    }
}

// ── Key import from OSSL_PARAM ────────────────────────────────────────────────

// EVP_PKEY_fromdata / EVP_PKEY_todata selection constants.
// These must match the macros in <openssl/keymgmt.h>:
//   EVP_PKEY_PUBLIC_KEY = OSSL_KEYMGMT_SELECT_ALL_PARAMETERS | SELECT_PUBLIC_KEY
//                       = (0x04 | 0x80) | 0x02 = 0x86
//   EVP_PKEY_KEYPAIR    = EVP_PKEY_PUBLIC_KEY | SELECT_PRIVATE_KEY
//                       = 0x86 | 0x01 = 0x87
// Using the bare SELECT_PUBLIC_KEY (0x02) would omit domain parameters, which
// breaks EC keys (the curve group is a domain parameter, not a public-key param).
const PKEY_PUBLIC_KEY: i32 = 0x86;
const PKEY_KEYPAIR: i32 = 0x87;

// OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS = 0x04 (from <openssl/keymgmt.h>)
const SELECT_DOMAIN_PARAMETERS: i32 = 0x04;

/// Decode DER-encoded key material of the given `keytype` using `OSSL_DECODER`.
///
/// `libctx` may be null (to use the global default context).
fn decoder_pkey_from_der(
    data: &[u8],
    keytype: &std::ffi::CStr,
    libctx: *mut sys::OSSL_LIB_CTX,
) -> Result<Pkey<Public>, ErrorStack> {
    let mut pkey: *mut sys::EVP_PKEY = std::ptr::null_mut();
    // SAFETY: All pointers are either null (valid sentinel) or valid for the
    // duration of the call. `input_struct` and `propquery` are null to let
    // OpenSSL pick defaults.
    let dctx = unsafe {
        sys::OSSL_DECODER_CTX_new_for_pkey(
            std::ptr::addr_of_mut!(pkey),
            c"DER".as_ptr(),
            std::ptr::null(), // input_struct: any
            keytype.as_ptr(),
            SELECT_DOMAIN_PARAMETERS,
            libctx,
            std::ptr::null(), // propquery: default
        )
    };
    if dctx.is_null() {
        return Err(ErrorStack::drain());
    }
    let mut ptr = data.as_ptr();
    let mut len = data.len();
    // SAFETY: `ptr` points into `data` which lives for the entire call.
    // `OSSL_DECODER_from_data` advances `ptr` and decrements `len` in place;
    // neither write escapes this scope.
    let rc = unsafe {
        sys::OSSL_DECODER_from_data(
            dctx,
            std::ptr::addr_of_mut!(ptr),
            std::ptr::addr_of_mut!(len),
        )
    };
    unsafe { sys::OSSL_DECODER_CTX_free(dctx) };
    if rc != 1 || pkey.is_null() {
        return Err(ErrorStack::drain());
    }
    // SAFETY: `pkey` is freshly allocated by OpenSSL; we take sole ownership.
    Ok(unsafe { Pkey::from_ptr(pkey) })
}

/// Shared implementation for `EVP_PKEY_fromdata`.
fn pkey_fromdata(
    ctx: Option<&Arc<crate::lib_ctx::LibCtx>>,
    pkey_type: &std::ffi::CStr,
    params: &crate::params::Params<'_>,
    selection: i32,
) -> Result<*mut sys::EVP_PKEY, ErrorStack> {
    let libctx = ctx.map_or(std::ptr::null_mut(), |c| c.as_ptr());
    let pctx =
        unsafe { sys::EVP_PKEY_CTX_new_from_name(libctx, pkey_type.as_ptr(), std::ptr::null()) };
    if pctx.is_null() {
        return Err(ErrorStack::drain());
    }
    let rc = unsafe { sys::EVP_PKEY_fromdata_init(pctx) };
    if rc != 1 {
        unsafe { sys::EVP_PKEY_CTX_free(pctx) };
        return Err(ErrorStack::drain());
    }
    let mut pkey: *mut sys::EVP_PKEY = std::ptr::null_mut();
    let rc = unsafe {
        sys::EVP_PKEY_fromdata(
            pctx,
            std::ptr::addr_of_mut!(pkey),
            selection,
            // OSSL_PARAM array is read-only during fromdata; cast is safe.
            params.as_ptr().cast_mut(),
        )
    };
    unsafe { sys::EVP_PKEY_CTX_free(pctx) };
    if rc != 1 || pkey.is_null() {
        return Err(ErrorStack::drain());
    }
    Ok(pkey)
}

/// Shared implementation for `EVP_PKEY_todata`.
fn pkey_todata(
    ptr: *mut sys::EVP_PKEY,
    selection: i32,
) -> Result<crate::params::Params<'static>, ErrorStack> {
    let mut out: *mut sys::OSSL_PARAM = std::ptr::null_mut();
    let rc = unsafe { sys::EVP_PKEY_todata(ptr, selection, std::ptr::addr_of_mut!(out)) };
    if rc != 1 || out.is_null() {
        return Err(ErrorStack::drain());
    }
    // SAFETY: `out` is a freshly allocated OSSL_PARAM array from OpenSSL;
    // Params takes ownership and will free it via OSSL_PARAM_free on drop.
    Ok(unsafe { crate::params::Params::from_owned_ptr(out) })
}

impl Pkey<Private> {
    /// Import a private key pair from an `OSSL_PARAM` array.
    ///
    /// Equivalent to `EVP_PKEY_fromdata` with `EVP_PKEY_KEYPAIR` selection.
    /// Pass `ctx = None` to use the global default library context.
    ///
    /// # Errors
    pub fn from_params(
        ctx: Option<&Arc<crate::lib_ctx::LibCtx>>,
        pkey_type: &std::ffi::CStr,
        params: &crate::params::Params<'_>,
    ) -> Result<Self, ErrorStack> {
        pkey_fromdata(ctx, pkey_type, params, PKEY_KEYPAIR)
            .map(|ptr| unsafe { Pkey::from_ptr(ptr) })
    }

    /// Export all key parameters (private + public) as an owned `OSSL_PARAM` array.
    ///
    /// Uses `EVP_PKEY_KEYPAIR` selection so both private and public material
    /// are included in the returned array.
    ///
    /// # Errors
    pub fn export(&self) -> Result<crate::params::Params<'static>, ErrorStack> {
        pkey_todata(self.ptr, PKEY_KEYPAIR)
    }
}

impl Pkey<Public> {
    /// Import a public key from an `OSSL_PARAM` array.
    ///
    /// Equivalent to `EVP_PKEY_fromdata` with `EVP_PKEY_PUBLIC_KEY` selection.
    /// Pass `ctx = None` to use the global default library context.
    ///
    /// # Errors
    pub fn from_params(
        ctx: Option<&Arc<crate::lib_ctx::LibCtx>>,
        pkey_type: &std::ffi::CStr,
        params: &crate::params::Params<'_>,
    ) -> Result<Self, ErrorStack> {
        pkey_fromdata(ctx, pkey_type, params, PKEY_PUBLIC_KEY)
            .map(|ptr| unsafe { Pkey::from_ptr(ptr) })
    }

    /// Export the public key parameters as an owned `OSSL_PARAM` array.
    ///
    /// Uses `EVP_PKEY_PUBLIC_KEY` selection.
    ///
    /// # Errors
    pub fn export(&self) -> Result<crate::params::Params<'static>, ErrorStack> {
        pkey_todata(self.ptr, PKEY_PUBLIC_KEY)
    }
}

// ── Legacy DER encoding ──────────────────────────────────────────────────────

impl<T: HasPrivate> Pkey<T> {
    /// Encode this private key to legacy raw-key DER (not PKCS#8).
    ///
    /// Wraps `i2d_PrivateKey`.  The output is the algorithm-specific raw key
    /// structure (e.g. `RSAPrivateKey` / RFC 3447 for RSA, `ECPrivateKey` /
    /// RFC 5915 for EC) — **not** the `PrivateKeyInfo` / PKCS#8 wrapper.
    ///
    /// Use this for interoperability with software that requires the legacy
    /// format.  For new code prefer [`to_pkcs8_der`](crate::pkey::Pkey::to_pkcs8_der)
    /// (PKCS#8 / RFC 5958), which is algorithm-agnostic and more widely supported
    /// by modern toolkits.
    ///
    /// # Errors
    ///
    /// Returns `Err` if serialisation fails (e.g. the algorithm does not support
    /// legacy DER export, such as some post-quantum algorithms).
    pub fn to_der_legacy(&self) -> Result<Vec<u8>, ErrorStack> {
        // First call with null to query the required output length.
        // SAFETY:
        // - Non-null: `self.ptr` is non-null by `Pkey` constructor invariant.
        // - Lifetime: `self.ptr` is valid for the duration of `self`; this call
        //   does not store the pointer beyond the call.
        // - Exclusivity / no data races: `&self` ensures no concurrent mutable
        //   access to `self.ptr`; the null second argument means OpenSSL only
        //   reads the key, it does not write through `pp`.
        let len = unsafe { sys::i2d_PrivateKey(self.ptr, std::ptr::null_mut()) };
        if len < 0 {
            return Err(ErrorStack::drain());
        }
        let mut buf = vec![0u8; usize::try_from(len).unwrap_or(0)];
        let mut out_ptr = buf.as_mut_ptr();
        // SAFETY:
        // - Non-null: `self.ptr` is non-null (constructor invariant).
        // - `out_ptr` points into `buf` which has capacity `len` bytes; OpenSSL
        //   writes exactly `len` bytes and advances `out_ptr` past the data.
        // - Lifetime: `buf` is alive for the duration of this call; OpenSSL does
        //   not retain the pointer after returning.
        // - Exclusivity / no data races: `buf` is exclusively owned here; no
        //   other reference to its backing memory exists during the call.
        let written = unsafe { sys::i2d_PrivateKey(self.ptr, std::ptr::addr_of_mut!(out_ptr)) };
        if written < 0 {
            return Err(ErrorStack::drain());
        }
        buf.truncate(usize::try_from(written).unwrap_or(0));
        Ok(buf)
    }
}

// ── KeygenCtx — key generation ────────────────────────────────────────────────

/// Context for generating asymmetric key pairs (`EVP_PKEY_CTX` in keygen mode).
pub struct KeygenCtx {
    ptr: *mut sys::EVP_PKEY_CTX,
}

impl KeygenCtx {
    /// Create a keygen context for the named algorithm.
    ///
    /// Common names: `c"RSA"`, `c"EC"`, `c"ED25519"`, `c"X25519"`.
    ///
    /// # Errors
    pub fn new(name: &std::ffi::CStr) -> Result<Self, ErrorStack> {
        let ptr = unsafe {
            sys::EVP_PKEY_CTX_new_from_name(std::ptr::null_mut(), name.as_ptr(), std::ptr::null())
        };
        if ptr.is_null() {
            return Err(ErrorStack::drain());
        }
        let rc = unsafe { sys::EVP_PKEY_keygen_init(ptr) };
        if rc != 1 {
            unsafe { sys::EVP_PKEY_CTX_free(ptr) };
            return Err(ErrorStack::drain());
        }
        Ok(KeygenCtx { ptr })
    }

    /// Configure parameters before calling `generate`.
    ///
    /// # Errors
    pub fn set_params(&mut self, params: &crate::params::Params<'_>) -> Result<(), ErrorStack> {
        // SAFETY:
        // - self.ptr is non-null (constructor invariant)
        // - params.as_ptr() is valid for the duration of this call
        // - &mut self ensures exclusive access; no concurrent reads or writes
        crate::ossl_call!(sys::EVP_PKEY_CTX_set_params(self.ptr, params.as_ptr()))
    }

    /// Retrieve parameter values from this keygen context.
    ///
    /// Build a [`Params`][crate::params::Params] with placeholder values for the
    /// keys you want, call this method, then read back with `params.get_*`.
    ///
    /// Useful for reading algorithm-negotiated parameters after keygen initialisation
    /// (e.g. security strength, EC group name, RSA modulus size).
    ///
    /// # Errors
    ///
    /// Returns `Err` if `EVP_PKEY_CTX_get_params` fails.
    pub fn get_params(&self, params: &mut crate::params::Params<'_>) -> Result<(), ErrorStack> {
        // SAFETY:
        // - self.ptr is non-null (constructor invariant)
        // - params.as_mut_ptr() is valid for the duration of this call
        // - &self ensures no concurrent mutable access to self.ptr
        crate::ossl_call!(sys::EVP_PKEY_CTX_get_params(self.ptr, params.as_mut_ptr()))
    }

    /// Return the security strength of the key operation in bits.
    ///
    /// Available after keygen initialisation; reads `OSSL_PKEY_PARAM_SECURITY_BITS`
    /// (`"security-bits"`).
    ///
    /// # Errors
    ///
    /// Returns `Err` if the context does not support this parameter or is not
    /// sufficiently initialised.
    pub fn security_bits(&self) -> Result<u32, ErrorStack> {
        let mut params = crate::params::ParamBuilder::new()?
            .set(crate::typed_params::keygen::SECURITY_BITS, &0)?
            .build()?;
        // SAFETY: same as get_params — self.ptr is non-null, params pointer is valid.
        crate::ossl_call!(sys::EVP_PKEY_CTX_get_params(self.ptr, params.as_mut_ptr()))?;
        params
            .get_uint(crate::typed_params::keygen::SECURITY_BITS.name())
            .map_err(|_| crate::error::ErrorStack::drain())
    }

    /// Generate a key pair.
    ///
    /// # Errors
    pub fn generate(&mut self) -> Result<Pkey<Private>, ErrorStack> {
        let mut key: *mut sys::EVP_PKEY = std::ptr::null_mut();
        crate::ossl_call!(sys::EVP_PKEY_keygen(self.ptr, std::ptr::addr_of_mut!(key)))?;
        if key.is_null() {
            return Err(ErrorStack::drain());
        }
        Ok(unsafe { Pkey::from_ptr(key) })
    }
}

// SAFETY: `EVP_PKEY_CTX` is not thread-safe for concurrent access, but
// `KeygenCtx` owns its context exclusively and all mutating methods take
// `&mut self`, enforcing single-caller access.
unsafe impl Send for KeygenCtx {}

impl std::fmt::Debug for KeygenCtx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeygenCtx").finish_non_exhaustive()
    }
}

impl Drop for KeygenCtx {
    fn drop(&mut self) {
        unsafe { sys::EVP_PKEY_CTX_free(self.ptr) };
    }
}

// ── SignInit — shared parameters for Signer / Verifier ───────────────────────

/// Parameters for creating a [`Signer`] or [`Verifier`].
#[derive(Default)]
#[non_exhaustive]
pub struct SignInit<'a> {
    /// Digest algorithm, or `None` for pre-hashed / `EdDSA` one-shot mode.
    pub digest: Option<&'a crate::digest::DigestAlg>,
    /// Optional parameters (e.g. RSA PSS salt length).
    pub params: Option<&'a crate::params::Params<'a>>,
}

impl<'a> SignInit<'a> {
    /// Create a new `SignInit` with the given digest and optional parameters.
    #[must_use]
    pub fn new(
        digest: Option<&'a crate::digest::DigestAlg>,
        params: Option<&'a crate::params::Params<'a>>,
    ) -> Self {
        Self { digest, params }
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// Round-trip through PEM: generate Ed25519, export, re-import, verify key equality.
    #[test]
    fn pem_round_trip() {
        let mut kgen = KeygenCtx::new(c"ED25519").unwrap();
        let priv_key = kgen.generate().unwrap();

        let pem = priv_key.to_pem().unwrap();
        assert!(!pem.is_empty());
        assert!(pem.starts_with(b"-----BEGIN"));

        let priv_key2 = Pkey::<Private>::from_pem(&pem).unwrap();
        assert_eq!(priv_key.bits(), priv_key2.bits());
        assert!(priv_key.is_a(c"ED25519"));
    }

    /// Key metadata: Ed25519 should report 256 bits.
    #[test]
    fn ed25519_metadata() {
        let mut kgen = KeygenCtx::new(c"ED25519").unwrap();
        let key = kgen.generate().unwrap();
        assert_eq!(key.bits(), 256);
        assert_eq!(key.security_bits(), 128);
        assert!(key.is_a(c"ED25519"));
    }

    /// Encrypted PEM round-trip: generate → `to_pem_encrypted` → `from_pem_passphrase`.
    #[test]
    fn encrypted_pem_round_trip() {
        let mut kgen = KeygenCtx::new(c"ED25519").unwrap();
        let key = kgen.generate().unwrap();

        let cipher = crate::cipher::CipherAlg::fetch(c"AES-256-CBC", None).unwrap();
        let pem = key.to_pem_encrypted(&cipher, b"s3cret").unwrap();
        assert!(pem.starts_with(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"));

        let key2 = Pkey::<Private>::from_pem_passphrase(&pem, b"s3cret").unwrap();
        assert!(key.public_eq(&key2));
    }

    /// Wrong passphrase must return an error, not silently load a garbage key.
    #[test]
    fn encrypted_pem_wrong_passphrase_fails() {
        let mut kgen = KeygenCtx::new(c"ED25519").unwrap();
        let key = kgen.generate().unwrap();

        let cipher = crate::cipher::CipherAlg::fetch(c"AES-256-CBC", None).unwrap();
        let pem = key.to_pem_encrypted(&cipher, b"correct").unwrap();
        assert!(Pkey::<Private>::from_pem_passphrase(&pem, b"wrong").is_err());
    }

    /// PKCS#8 DER round-trip: generate → `to_pkcs8_der` → `from_der`.
    #[test]
    fn pkcs8_der_round_trip() {
        let mut kgen = KeygenCtx::new(c"ED25519").unwrap();
        let key = kgen.generate().unwrap();

        let der = key.to_pkcs8_der().unwrap();
        assert!(!der.is_empty());

        let key2 = Pkey::<Private>::from_der(&der).unwrap();
        assert!(key.public_eq(&key2));
    }

    #[test]
    fn pkey_max_output_size_ed25519() {
        let mut kgen = KeygenCtx::new(c"ED25519").unwrap();
        let key = kgen.generate().unwrap();
        // Ed25519 produces a fixed 64-byte signature.
        assert_eq!(key.max_output_size(), 64);
    }

    #[test]
    fn pkey_max_output_size_rsa() {
        let mut kgen = KeygenCtx::new(c"RSA").unwrap();
        let key = kgen.generate().unwrap();
        // RSA-2048: max output == key size in bytes (256).
        let size = key.max_output_size();
        assert!(size > 0, "RSA key must report non-zero max output size");
        assert_eq!(size, key.bits() as usize / 8);
    }

    /// `KeygenCtx::set_params` — set RSA bit length via params, generate, verify size.
    ///
    /// OpenSSL default RSA keygen produces 2048-bit keys; here we explicitly set
    /// `bits = 3072` and verify the generated key carries that size.
    #[test]
    fn pkey_ctx_set_params_rsa() {
        let mut kgen = KeygenCtx::new(c"RSA").unwrap();
        let params = crate::params::ParamBuilder::new()
            .unwrap()
            .set(crate::typed_params::keygen::BITS, &3072)
            .unwrap()
            .build()
            .unwrap();
        kgen.set_params(&params).unwrap();
        let key = kgen.generate().unwrap();
        assert_eq!(key.bits(), 3072, "generated RSA key must be 3072 bits");
    }

    /// `KeygenCtx::security_bits` — Ed25519 key object reports 128 security bits.
    ///
    /// `security_bits()` reads `security-bits` from the key context.  For Ed25519,
    /// the well-known security strength is 128 bits.  This test uses the
    /// `Pkey::security_bits` method (which wraps `EVP_PKEY_get_security_bits`)
    /// and the `KeygenCtx::security_bits` helper.  The keygen context method
    /// internally calls `EVP_PKEY_CTX_get_params`; the result depends on what the
    /// underlying provider exposes on a keygen context.
    #[test]
    fn pkey_ctx_security_bits() {
        // Verify that the key object itself reports the correct security level.
        let mut kgen = KeygenCtx::new(c"ED25519").unwrap();
        let key = kgen.generate().unwrap();
        assert_eq!(
            key.security_bits(),
            128,
            "Ed25519 key must report 128 security bits"
        );

        // KeygenCtx::security_bits() is a best-effort getter; it may return Err if
        // the provider does not expose security-bits on a keygen context.  We just
        // verify it does not panic.
        let _ = KeygenCtx::new(c"ED25519").unwrap().security_bits();
    }

    /// `Pkey<Public>::from_pem_in` loads a public key within an explicit `LibCtx`.
    #[test]
    fn pubkey_from_pem_in_roundtrip() {
        // Generate an EC key and export the public half to PEM.
        let mut kgen = KeygenCtx::new(c"ED25519").unwrap();
        let priv_key = kgen.generate().unwrap();
        let pub_pem = Pkey::<Public>::from(priv_key).to_pem().unwrap();

        // Re-import via from_pem_in using the default lib ctx.
        let lib_ctx = Arc::new(crate::lib_ctx::LibCtx::new().unwrap());
        let pub_key = Pkey::<Public>::from_pem_in(&lib_ctx, &pub_pem).unwrap();

        // Sanity: key is usable for verification.
        assert!(!pub_key.to_pem().unwrap().is_empty());
    }

    /// Ed25519 has no separate digest — `default_digest_name()` must return `Ok(None)`.
    #[test]
    fn pkey_default_digest_name_ed25519() {
        let mut kgen = KeygenCtx::new(c"ED25519").unwrap();
        let key = kgen.generate().unwrap();
        let result = key.default_digest_name().unwrap();
        assert_eq!(
            result, None,
            "Ed25519 performs its own internal hashing; expected no external digest"
        );
    }

    /// RSA with a default digest should return `Ok(Some(name))` with a non-empty name.
    #[test]
    fn pkey_default_digest_name_rsa() {
        let mut kgen = KeygenCtx::new(c"RSA").unwrap();
        let key = kgen.generate().unwrap();
        let result = key.default_digest_name().unwrap();
        assert!(
            result.is_some(),
            "RSA key should have a default digest name; got None"
        );
        let name = result.unwrap();
        assert!(
            !name.is_empty(),
            "RSA default digest name must not be empty"
        );
        // OpenSSL 3.x reports SHA256 (or SHA-256) as the RSA default digest.
        assert!(
            name.to_ascii_uppercase().contains("SHA"),
            "Expected a SHA-family digest name, got: {name}"
        );
    }

    /// `Pkey::<Private>::from_der_in` — round-trip through `to_der` (PKCS#8) and
    /// back via the LibCtx-aware `from_der_in`, using an Ed25519 key.
    ///
    /// Verifies that the reloaded key's public component matches the original.
    #[test]
    fn pkey_private_from_der_in_ed25519() {
        let ctx = Arc::new(crate::lib_ctx::LibCtx::new().unwrap());

        let key = KeygenCtx::new(c"ED25519").unwrap().generate().unwrap();

        // Serialise to PKCS#8 DER (the format auto-detected by from_der_in).
        let der = key.to_pkcs8_der().unwrap();
        assert!(!der.is_empty());

        // Reload via the LibCtx-aware path.
        let key2 = Pkey::<Private>::from_der_in(&ctx, &der).unwrap();

        // Public components must be identical.
        assert!(
            key.public_eq(&key2),
            "reloaded private key must equal original"
        );
    }

    /// `Pkey::<Public>::from_der_in` — round-trip through `public_key_to_der`
    /// (`SubjectPublicKeyInfo`) and back via the LibCtx-aware `from_der_in`.
    #[test]
    fn pkey_public_from_der_in_ed25519() {
        let ctx = Arc::new(crate::lib_ctx::LibCtx::new().unwrap());

        let priv_key = KeygenCtx::new(c"ED25519").unwrap().generate().unwrap();
        let pub_key = Pkey::<Public>::from(priv_key.clone());

        // Serialise the public key to SubjectPublicKeyInfo DER.
        let der = pub_key.public_key_to_der().unwrap();
        assert!(!der.is_empty());

        // Reload via the LibCtx-aware path.
        let pub_key2 = Pkey::<Public>::from_der_in(&ctx, &der).unwrap();

        // Must match the original private key's public component.
        assert!(
            priv_key.public_eq(&pub_key2),
            "reloaded public key must equal original"
        );
    }

    /// `to_der_legacy` — generate an RSA key and verify that the legacy DER
    /// output is non-empty (RSA has a well-defined `RSAPrivateKey` legacy format).
    #[test]
    fn pkey_to_der_legacy_produces_non_empty() {
        let key = KeygenCtx::new(c"RSA").unwrap().generate().unwrap();

        let der = key.to_der_legacy().unwrap();
        assert!(!der.is_empty(), "legacy DER for RSA must be non-empty");
    }

    /// Regression: RSA key built from raw components via typed
    /// `RsaPrivKeyBuilder` must survive a PKCS#8 DER round-trip.
    ///
    /// Using the wrong parameter names (`"p"` instead of `"rsa-factor1"`, etc.)
    /// causes OpenSSL to silently drop the CRT components, and the subsequent
    /// `to_pkcs8_der()` call fails with `ASN1_R_ILLEGAL_ZERO_CONTENT`.
    /// The typed builder prevents this class of bug at compile time.
    #[test]
    #[allow(clippy::many_single_char_names)]
    fn rsa_from_params_pkcs8_round_trip() {
        use crate::pkey_builder::RsaPrivKeyBuilder;
        use crate::pkey_params;

        // Generate a reference RSA key and export its components.
        let orig = KeygenCtx::new(c"RSA")
            .expect("create RSA keygen ctx")
            .generate()
            .expect("generate RSA key");
        let exported = orig.export().expect("export RSA key");

        let n = exported.get_bn(pkey_params::RSA_N).expect("extract RSA N");
        let e = exported.get_bn(pkey_params::RSA_E).expect("extract RSA E");
        let d = exported.get_bn(pkey_params::RSA_D).expect("extract RSA D");
        let p = exported
            .get_bn(pkey_params::RSA_FACTOR1)
            .expect("extract RSA factor1");
        let q = exported
            .get_bn(pkey_params::RSA_FACTOR2)
            .expect("extract RSA factor2");
        let dp = exported
            .get_bn(pkey_params::RSA_EXPONENT1)
            .expect("extract RSA exponent1");
        let dq = exported
            .get_bn(pkey_params::RSA_EXPONENT2)
            .expect("extract RSA exponent2");
        let qi = exported
            .get_bn(pkey_params::RSA_COEFFICIENT1)
            .expect("extract RSA coefficient1");

        // Rebuild using the typed builder — compile-time type safety.
        let rebuilt = RsaPrivKeyBuilder::new()
            .n(&n)
            .e(&e)
            .d(&d)
            .factor1(&p)
            .factor2(&q)
            .exponent1(&dp)
            .exponent2(&dq)
            .coefficient1(&qi)
            .build()
            .expect("RsaPrivKeyBuilder::build");

        // Wrong param names cause ASN1_R_ILLEGAL_ZERO_CONTENT here.
        let pkcs8 = rebuilt
            .to_pkcs8_der()
            .expect("PKCS#8 DER export -- wrong param names cause ASN1_R_ILLEGAL_ZERO_CONTENT");
        assert!(!pkcs8.is_empty());

        let reloaded = Pkey::<Private>::from_der(&pkcs8).expect("reload RSA from PKCS#8 DER");
        assert!(
            orig.public_eq(&reloaded),
            "PKCS#8 round-tripped RSA key must match the original"
        );
    }

    /// Regression: EC key built from raw components via typed
    /// `EcPrivKeyBuilder` must survive a PKCS#8 DER round-trip.
    ///
    /// Using `"d"` instead of `"priv"` causes OpenSSL to silently drop the
    /// private scalar.  The typed builder prevents this at compile time.
    #[test]
    fn ec_from_params_pkcs8_round_trip() {
        use crate::pkey_builder::EcPrivKeyBuilder;
        use crate::pkey_params;

        // Generate a reference EC P-256 key and export its components.
        let mut kgen = KeygenCtx::new(c"EC").expect("create EC keygen ctx");
        let gen_params = crate::params::ParamBuilder::new()
            .expect("new ParamBuilder")
            .push_utf8_string(pkey_params::GROUP_NAME, c"prime256v1")
            .expect("push group name")
            .build()
            .expect("build EC gen params");
        kgen.set_params(&gen_params).expect("set EC keygen params");
        let orig = kgen.generate().expect("generate EC key");
        let exported = orig.export().expect("export EC key");

        let priv_bn = exported
            .get_bn(pkey_params::PRIV_KEY)
            .expect("extract EC priv key");
        let pub_oct = exported
            .get_octet_string(pkey_params::PUB_KEY)
            .expect("extract EC pub key");

        // Rebuild using the typed builder.
        let rebuilt = EcPrivKeyBuilder::new()
            .group(c"prime256v1")
            .priv_key(&priv_bn)
            .pub_key(pub_oct)
            .build()
            .expect("EcPrivKeyBuilder::build");

        // Using "d" instead of "priv" causes this to fail.
        let pkcs8 = rebuilt
            .to_pkcs8_der()
            .expect("PKCS#8 DER export -- using 'd' instead of 'priv' causes failure here");
        assert!(!pkcs8.is_empty());

        let reloaded = Pkey::<Private>::from_der(&pkcs8).expect("reload EC from PKCS#8 DER");
        assert!(
            orig.public_eq(&reloaded),
            "PKCS#8 round-tripped EC key must match the original"
        );
    }

    /// Ed25519 key built from exported components via `RawKeyBuilder`
    /// must survive a PKCS#8 DER round-trip.
    #[test]
    fn ed25519_from_params_pkcs8_round_trip() {
        use crate::pkey_builder::RawKeyBuilder;
        use crate::pkey_params;

        let orig = KeygenCtx::new(c"ED25519")
            .expect("create ED25519 keygen ctx")
            .generate()
            .expect("generate ED25519 key");
        let exported = orig.export().expect("export ED25519 key");

        let priv_oct = exported
            .get_octet_string(pkey_params::PRIV_KEY)
            .expect("extract ED25519 priv key");
        let pub_oct = exported
            .get_octet_string(pkey_params::PUB_KEY)
            .expect("extract ED25519 pub key");

        let rebuilt = RawKeyBuilder::ed25519()
            .priv_key(priv_oct)
            .pub_key(pub_oct)
            .build_private()
            .expect("RawKeyBuilder::ed25519 build_private");

        let pkcs8 = rebuilt.to_pkcs8_der().expect("PKCS#8 DER export ED25519");
        assert!(!pkcs8.is_empty());

        let reloaded = Pkey::<Private>::from_der(&pkcs8).expect("reload ED25519 from PKCS#8 DER");
        assert!(
            orig.public_eq(&reloaded),
            "PKCS#8 round-tripped ED25519 key must match the original"
        );
    }

    /// X25519 key built from exported components via `RawKeyBuilder`
    /// must survive a PKCS#8 DER round-trip.
    #[test]
    fn x25519_from_params_pkcs8_round_trip() {
        use crate::pkey_builder::RawKeyBuilder;
        use crate::pkey_params;

        let orig = KeygenCtx::new(c"X25519")
            .expect("create X25519 keygen ctx")
            .generate()
            .expect("generate X25519 key");
        let exported = orig.export().expect("export X25519 key");

        let priv_oct = exported
            .get_octet_string(pkey_params::PRIV_KEY)
            .expect("extract X25519 priv key");
        let pub_oct = exported
            .get_octet_string(pkey_params::PUB_KEY)
            .expect("extract X25519 pub key");

        let rebuilt = RawKeyBuilder::x25519()
            .priv_key(priv_oct)
            .pub_key(pub_oct)
            .build_private()
            .expect("RawKeyBuilder::x25519 build_private");

        let pkcs8 = rebuilt.to_pkcs8_der().expect("PKCS#8 DER export X25519");
        assert!(!pkcs8.is_empty());

        let reloaded = Pkey::<Private>::from_der(&pkcs8).expect("reload X25519 from PKCS#8 DER");
        assert!(
            orig.public_eq(&reloaded),
            "PKCS#8 round-tripped X25519 key must match the original"
        );
    }

    /// DH key built from exported FFC domain parameters via
    /// `DhPrivKeyBuilder` must survive a PKCS#8 DER round-trip.
    #[test]
    fn dh_from_params_pkcs8_round_trip() {
        use crate::pkey_builder::DhPrivKeyBuilder;
        use crate::pkey_params;

        // Generate a DH key using the ffdhe2048 named group.
        let mut kgen = KeygenCtx::new(c"DH").expect("create DH keygen ctx");
        let gen_params = crate::params::ParamBuilder::new()
            .expect("new ParamBuilder")
            .push_utf8_string(pkey_params::GROUP_NAME, c"ffdhe2048")
            .expect("push group name")
            .build()
            .expect("build DH gen params");
        kgen.set_params(&gen_params).expect("set DH keygen params");
        let orig = kgen.generate().expect("generate DH key");
        let exported = orig.export().expect("export DH key");

        // Extract the FFC domain parameters and key material.
        let p = exported
            .get_bn(pkey_params::FFC_P)
            .expect("extract DH prime p");
        let g = exported
            .get_bn(pkey_params::FFC_G)
            .expect("extract DH generator g");
        let pub_bn = exported
            .get_bn(pkey_params::PUB_KEY)
            .expect("extract DH pub key");
        let priv_bn = exported
            .get_bn(pkey_params::PRIV_KEY)
            .expect("extract DH priv key");

        // Rebuild using the typed builder.
        let rebuilt = DhPrivKeyBuilder::new()
            .p(&p)
            .g(&g)
            .pub_key(&pub_bn)
            .priv_key(&priv_bn)
            .build()
            .expect("DhPrivKeyBuilder::build");

        let pkcs8 = rebuilt.to_pkcs8_der().expect("PKCS#8 DER export DH");
        assert!(!pkcs8.is_empty());

        let reloaded = Pkey::<Private>::from_der(&pkcs8).expect("reload DH from PKCS#8 DER");
        assert!(
            orig.public_eq(&reloaded),
            "PKCS#8 round-tripped DH key must match the original"
        );
    }

    /// ML-DSA-44 key built from exported components via `RawKeyBuilder`
    /// must survive a PKCS#8 DER round-trip.
    #[cfg(ossl_mldsa)]
    #[test]
    fn ml_dsa_from_params_pkcs8_round_trip() {
        use crate::pkey_builder::RawKeyBuilder;
        use crate::pkey_params;

        let orig = KeygenCtx::new(c"ML-DSA-44")
            .expect("create ML-DSA-44 keygen ctx")
            .generate()
            .expect("generate ML-DSA-44 key");
        let exported = orig.export().expect("export ML-DSA-44 key");

        let priv_oct = exported
            .get_octet_string(pkey_params::PRIV_KEY)
            .expect("extract ML-DSA-44 priv key");
        let pub_oct = exported
            .get_octet_string(pkey_params::PUB_KEY)
            .expect("extract ML-DSA-44 pub key");

        let rebuilt = RawKeyBuilder::ml_dsa_44()
            .priv_key(priv_oct)
            .pub_key(pub_oct)
            .build_private()
            .expect("RawKeyBuilder::ml_dsa_44 build_private");

        let pkcs8 = rebuilt.to_pkcs8_der().expect("PKCS#8 DER export ML-DSA-44");
        assert!(!pkcs8.is_empty());

        let reloaded = Pkey::<Private>::from_der(&pkcs8).expect("reload ML-DSA-44 from PKCS#8 DER");
        assert!(
            orig.public_eq(&reloaded),
            "PKCS#8 round-tripped ML-DSA-44 key must match the original"
        );
    }

    /// ML-KEM-768 key built from exported components via `RawKeyBuilder`
    /// must survive a PKCS#8 DER round-trip.
    #[cfg(ossl_mlkem)]
    #[test]
    fn ml_kem_from_params_pkcs8_round_trip() {
        use crate::pkey_builder::RawKeyBuilder;
        use crate::pkey_params;

        let orig = KeygenCtx::new(c"ML-KEM-768")
            .expect("create ML-KEM-768 keygen ctx")
            .generate()
            .expect("generate ML-KEM-768 key");
        let exported = orig.export().expect("export ML-KEM-768 key");

        let priv_oct = exported
            .get_octet_string(pkey_params::PRIV_KEY)
            .expect("extract ML-KEM-768 priv key");
        let pub_oct = exported
            .get_octet_string(pkey_params::PUB_KEY)
            .expect("extract ML-KEM-768 pub key");

        let rebuilt = RawKeyBuilder::ml_kem_768()
            .priv_key(priv_oct)
            .pub_key(pub_oct)
            .build_private()
            .expect("RawKeyBuilder::ml_kem_768 build_private");

        let pkcs8 = rebuilt
            .to_pkcs8_der()
            .expect("PKCS#8 DER export ML-KEM-768");
        assert!(!pkcs8.is_empty());

        let reloaded =
            Pkey::<Private>::from_der(&pkcs8).expect("reload ML-KEM-768 from PKCS#8 DER");
        assert!(
            orig.public_eq(&reloaded),
            "PKCS#8 round-tripped ML-KEM-768 key must match the original"
        );
    }

    /// Verify that `is_a()` correctly identifies key types for each
    /// algorithm family, confirming the `EVP_PKEY` type ID constants are
    /// consistent with OpenSSL's naming.
    #[test]
    fn key_type_identification() {
        let rsa = KeygenCtx::new(c"RSA")
            .expect("RSA keygen")
            .generate()
            .expect("gen RSA");
        assert!(rsa.is_a(c"RSA"));
        assert!(!rsa.is_a(c"EC"));

        let mut ec_kgen = KeygenCtx::new(c"EC").expect("EC keygen");
        let ec_params = crate::params::ParamBuilder::new()
            .unwrap()
            .set(crate::typed_params::ec::GROUP, c"P-256")
            .unwrap()
            .build()
            .unwrap();
        ec_kgen.set_params(&ec_params).unwrap();
        let ec = ec_kgen.generate().expect("gen EC");
        assert!(ec.is_a(c"EC"));

        let ed = KeygenCtx::new(c"ED25519")
            .expect("ED25519 keygen")
            .generate()
            .expect("gen ED25519");
        assert!(ed.is_a(c"ED25519"));
        assert!(!ed.is_a(c"ED448"));

        let x = KeygenCtx::new(c"X25519")
            .expect("X25519 keygen")
            .generate()
            .expect("gen X25519");
        assert!(x.is_a(c"X25519"));
        assert!(!x.is_a(c"X448"));
    }

    /// Verify that `is_a()` correctly identifies post-quantum key types.
    #[cfg(ossl_mldsa)]
    #[test]
    fn pq_key_type_identification() {
        let mldsa = KeygenCtx::new(c"ML-DSA-44")
            .expect("ML-DSA-44 keygen")
            .generate()
            .expect("gen ML-DSA-44");
        assert!(mldsa.is_a(c"ML-DSA-44"));
        assert!(!mldsa.is_a(c"ML-DSA-65"));
    }

    /// Verify the common query constants (`BITS`, `SECURITY_BITS`, `MAX_SIZE`)
    /// produce values consistent with the accessor methods.
    #[test]
    fn common_query_constants() {
        use crate::pkey_params;

        let key = KeygenCtx::new(c"ED25519")
            .expect("ED25519 keygen")
            .generate()
            .expect("gen ED25519");

        assert_eq!(key.bits(), 256);
        assert_eq!(key.security_bits(), 128);
        assert!(key.max_output_size() > 0);
        assert!(key.is_a(c"ED25519"));

        // Verify the string constants are the ones OpenSSL recognises by
        // checking they match the wrapper method values.
        let exported = key.export().expect("export ED25519 public");
        assert!(
            exported.get_octet_string(pkey_params::PUB_KEY).is_ok(),
            "PUB_KEY constant must be recognised by OpenSSL"
        );
        assert!(
            exported.get_octet_string(pkey_params::PRIV_KEY).is_ok(),
            "PRIV_KEY constant must be recognised by OpenSSL"
        );
    }
}
