//! Per-algorithm key import builders.
//!
//! Each builder encapsulates the correct `OSSL_PARAM` names and value types
//! for a specific algorithm family, making it impossible to use the wrong
//! parameter name or value type at compile time.
//!
//! # Example
//!
//! ```ignore
//! use native_ossl::pkey_builder::{RsaPrivKeyBuilder, EcPrivKeyBuilder, RawKeyBuilder};
//!
//! // RSA — all fields are big-endian BIGNUM bytes
//! let key = RsaPrivKeyBuilder::new()
//!     .n(&n).e(&e).d(&d)
//!     .factor1(&p).factor2(&q)
//!     .exponent1(&dp).exponent2(&dq)
//!     .coefficient1(&qi)
//!     .build()?;
//!
//! // EC P-256
//! let key = EcPrivKeyBuilder::new()
//!     .group(c"P-256")
//!     .priv_key(&scalar_bytes)
//!     .pub_key(&point_bytes)
//!     .build()?;
//!
//! // Ed25519 / ML-DSA / ML-KEM — raw octet keys
//! let key = RawKeyBuilder::ed25519()
//!     .priv_key(priv_oct)
//!     .pub_key(pub_oct)
//!     .build_private()?;
//! ```

use crate::error::ErrorStack;
use crate::lib_ctx::LibCtx;
use crate::params::ParamBuilder;
use crate::pkey::{Pkey, Private, Public};
use crate::typed_params::{dh, ec, raw_key, rsa};
use std::ffi::CStr;
use std::sync::Arc;

// ── RSA ──────────────────────────────────────────────────────────────────────

/// Builder for importing an RSA private key from raw components.
///
/// All component values are big-endian BIGNUM byte slices.
pub struct RsaPrivKeyBuilder<'a> {
    ctx: Option<&'a Arc<LibCtx>>,
    n: Option<&'a [u8]>,
    e: Option<&'a [u8]>,
    d: Option<&'a [u8]>,
    factor1: Option<&'a [u8]>,
    factor2: Option<&'a [u8]>,
    exponent1: Option<&'a [u8]>,
    exponent2: Option<&'a [u8]>,
    coefficient1: Option<&'a [u8]>,
}

impl<'a> RsaPrivKeyBuilder<'a> {
    #[must_use]
    pub fn new() -> Self {
        RsaPrivKeyBuilder {
            ctx: None,
            n: None,
            e: None,
            d: None,
            factor1: None,
            factor2: None,
            exponent1: None,
            exponent2: None,
            coefficient1: None,
        }
    }

    /// Set the library context for key creation.
    #[must_use]
    pub fn lib_ctx(mut self, ctx: &'a Arc<LibCtx>) -> Self {
        self.ctx = Some(ctx);
        self
    }

    /// RSA modulus *n*.
    #[must_use]
    pub fn n(mut self, val: &'a [u8]) -> Self {
        self.n = Some(val);
        self
    }

    /// RSA public exponent *e*.
    #[must_use]
    pub fn e(mut self, val: &'a [u8]) -> Self {
        self.e = Some(val);
        self
    }

    /// RSA private exponent *d*.
    #[must_use]
    pub fn d(mut self, val: &'a [u8]) -> Self {
        self.d = Some(val);
        self
    }

    /// RSA first prime factor *p*.
    #[must_use]
    pub fn factor1(mut self, val: &'a [u8]) -> Self {
        self.factor1 = Some(val);
        self
    }

    /// RSA second prime factor *q*.
    #[must_use]
    pub fn factor2(mut self, val: &'a [u8]) -> Self {
        self.factor2 = Some(val);
        self
    }

    /// RSA CRT exponent *dP*.
    #[must_use]
    pub fn exponent1(mut self, val: &'a [u8]) -> Self {
        self.exponent1 = Some(val);
        self
    }

    /// RSA CRT exponent *dQ*.
    #[must_use]
    pub fn exponent2(mut self, val: &'a [u8]) -> Self {
        self.exponent2 = Some(val);
        self
    }

    /// RSA CRT coefficient *qInv*.
    #[must_use]
    pub fn coefficient1(mut self, val: &'a [u8]) -> Self {
        self.coefficient1 = Some(val);
        self
    }

    /// Build the RSA private key.
    ///
    /// Requires at minimum `n`, `e`, and `d`.
    ///
    /// # Errors
    ///
    /// Returns `Err` if required components (`n`, `e`, `d`) are missing or
    /// OpenSSL rejects the key material.
    pub fn build(self) -> Result<Pkey<Private>, ErrorStack> {
        let n = self.n.ok_or_else(ErrorStack::drain)?;
        let e = self.e.ok_or_else(ErrorStack::drain)?;
        let d = self.d.ok_or_else(ErrorStack::drain)?;
        let mut builder = ParamBuilder::new()?;
        builder = builder.set(rsa::N, n)?;
        builder = builder.set(rsa::E, e)?;
        builder = builder.set(rsa::D, d)?;
        if let Some(v) = self.factor1 {
            builder = builder.set(rsa::FACTOR1, v)?;
        }
        if let Some(v) = self.factor2 {
            builder = builder.set(rsa::FACTOR2, v)?;
        }
        if let Some(v) = self.exponent1 {
            builder = builder.set(rsa::EXPONENT1, v)?;
        }
        if let Some(v) = self.exponent2 {
            builder = builder.set(rsa::EXPONENT2, v)?;
        }
        if let Some(v) = self.coefficient1 {
            builder = builder.set(rsa::COEFFICIENT1, v)?;
        }
        let params = builder.build()?;
        Pkey::<Private>::from_params(self.ctx, c"RSA", &params)
    }
}

impl Default for RsaPrivKeyBuilder<'_> {
    fn default() -> Self {
        Self::new()
    }
}

/// Builder for importing an RSA public key from raw components.
pub struct RsaPubKeyBuilder<'a> {
    ctx: Option<&'a Arc<LibCtx>>,
    n: Option<&'a [u8]>,
    e: Option<&'a [u8]>,
}

impl<'a> RsaPubKeyBuilder<'a> {
    #[must_use]
    pub fn new() -> Self {
        RsaPubKeyBuilder {
            ctx: None,
            n: None,
            e: None,
        }
    }

    /// Set the library context for key creation.
    #[must_use]
    pub fn lib_ctx(mut self, ctx: &'a Arc<LibCtx>) -> Self {
        self.ctx = Some(ctx);
        self
    }

    /// RSA modulus *n*.
    #[must_use]
    pub fn n(mut self, val: &'a [u8]) -> Self {
        self.n = Some(val);
        self
    }

    /// RSA public exponent *e*.
    #[must_use]
    pub fn e(mut self, val: &'a [u8]) -> Self {
        self.e = Some(val);
        self
    }

    /// Build the RSA public key.
    ///
    /// Requires both `n` and `e`.
    ///
    /// # Errors
    ///
    /// Returns `Err` if required components (`n`, `e`) are missing or OpenSSL
    /// rejects the key material.
    pub fn build(self) -> Result<Pkey<Public>, ErrorStack> {
        let n = self.n.ok_or_else(ErrorStack::drain)?;
        let e = self.e.ok_or_else(ErrorStack::drain)?;
        let params = ParamBuilder::new()?
            .set(rsa::N, n)?
            .set(rsa::E, e)?
            .build()?;
        Pkey::<Public>::from_params(self.ctx, c"RSA", &params)
    }
}

impl Default for RsaPubKeyBuilder<'_> {
    fn default() -> Self {
        Self::new()
    }
}

// ── EC ───────────────────────────────────────────────────────────────────────

/// Builder for importing an EC private key from raw components.
///
/// The private scalar is big-endian BIGNUM bytes; the public point is an
/// uncompressed octet string.
pub struct EcPrivKeyBuilder<'a> {
    ctx: Option<&'a Arc<LibCtx>>,
    group: Option<&'a CStr>,
    priv_key: Option<&'a [u8]>,
    pub_key: Option<&'a [u8]>,
}

impl<'a> EcPrivKeyBuilder<'a> {
    #[must_use]
    pub fn new() -> Self {
        EcPrivKeyBuilder {
            ctx: None,
            group: None,
            priv_key: None,
            pub_key: None,
        }
    }

    /// Set the library context for key creation.
    #[must_use]
    pub fn lib_ctx(mut self, ctx: &'a Arc<LibCtx>) -> Self {
        self.ctx = Some(ctx);
        self
    }

    /// EC curve name — e.g. `c"P-256"`, `c"prime256v1"`, `c"secp384r1"`.
    #[must_use]
    pub fn group(mut self, name: &'a CStr) -> Self {
        self.group = Some(name);
        self
    }

    /// EC private scalar (big-endian BIGNUM bytes).
    #[must_use]
    pub fn priv_key(mut self, val: &'a [u8]) -> Self {
        self.priv_key = Some(val);
        self
    }

    /// EC public point (uncompressed octet string).
    #[must_use]
    pub fn pub_key(mut self, val: &'a [u8]) -> Self {
        self.pub_key = Some(val);
        self
    }

    /// Build the EC private key.
    ///
    /// Requires `group` and `priv_key`.
    ///
    /// # Errors
    ///
    /// Returns `Err` if required components (`group`, `priv_key`) are missing or
    /// OpenSSL rejects the key material.
    pub fn build(self) -> Result<Pkey<Private>, ErrorStack> {
        let group = self.group.ok_or_else(ErrorStack::drain)?;
        let priv_key = self.priv_key.ok_or_else(ErrorStack::drain)?;
        let mut builder = ParamBuilder::new()?
            .set(ec::GROUP, group)?
            .set(ec::PRIV_KEY, priv_key)?;
        if let Some(v) = self.pub_key {
            builder = builder.set(ec::PUB_KEY, v)?;
        }
        let params = builder.build()?;
        Pkey::<Private>::from_params(self.ctx, c"EC", &params)
    }
}

impl Default for EcPrivKeyBuilder<'_> {
    fn default() -> Self {
        Self::new()
    }
}

/// Builder for importing an EC public key from raw components.
pub struct EcPubKeyBuilder<'a> {
    ctx: Option<&'a Arc<LibCtx>>,
    group: Option<&'a CStr>,
    pub_key: Option<&'a [u8]>,
}

impl<'a> EcPubKeyBuilder<'a> {
    #[must_use]
    pub fn new() -> Self {
        EcPubKeyBuilder {
            ctx: None,
            group: None,
            pub_key: None,
        }
    }

    /// Set the library context for key creation.
    #[must_use]
    pub fn lib_ctx(mut self, ctx: &'a Arc<LibCtx>) -> Self {
        self.ctx = Some(ctx);
        self
    }

    /// EC curve name.
    #[must_use]
    pub fn group(mut self, name: &'a CStr) -> Self {
        self.group = Some(name);
        self
    }

    /// EC public point (uncompressed octet string).
    #[must_use]
    pub fn pub_key(mut self, val: &'a [u8]) -> Self {
        self.pub_key = Some(val);
        self
    }

    /// Build the EC public key.
    ///
    /// Requires `group` and `pub_key`.
    ///
    /// # Errors
    ///
    /// Returns `Err` if required components (`group`, `pub_key`) are missing or
    /// OpenSSL rejects the key.
    pub fn build(self) -> Result<Pkey<Public>, ErrorStack> {
        let group = self.group.ok_or_else(ErrorStack::drain)?;
        let pub_key = self.pub_key.ok_or_else(ErrorStack::drain)?;
        let params = ParamBuilder::new()?
            .set(ec::GROUP, group)?
            .set(ec::PUB_KEY, pub_key)?
            .build()?;
        Pkey::<Public>::from_params(self.ctx, c"EC", &params)
    }
}

impl Default for EcPubKeyBuilder<'_> {
    fn default() -> Self {
        Self::new()
    }
}

// ── DH ───────────────────────────────────────────────────────────────────────

/// Builder for importing a DH private key from FFC domain parameters.
///
/// All numeric fields are big-endian BIGNUM byte slices.
pub struct DhPrivKeyBuilder<'a> {
    ctx: Option<&'a Arc<LibCtx>>,
    group: Option<&'a CStr>,
    p: Option<&'a [u8]>,
    g: Option<&'a [u8]>,
    q: Option<&'a [u8]>,
    pub_key: Option<&'a [u8]>,
    priv_key: Option<&'a [u8]>,
}

impl<'a> DhPrivKeyBuilder<'a> {
    #[must_use]
    pub fn new() -> Self {
        DhPrivKeyBuilder {
            ctx: None,
            group: None,
            p: None,
            g: None,
            q: None,
            pub_key: None,
            priv_key: None,
        }
    }

    /// Set the library context for key creation.
    #[must_use]
    pub fn lib_ctx(mut self, ctx: &'a Arc<LibCtx>) -> Self {
        self.ctx = Some(ctx);
        self
    }

    /// DH named group — e.g. `c"ffdhe2048"`.  Alternative to explicit p/g.
    #[must_use]
    pub fn group(mut self, name: &'a CStr) -> Self {
        self.group = Some(name);
        self
    }

    /// DH prime *p*.
    #[must_use]
    pub fn p(mut self, val: &'a [u8]) -> Self {
        self.p = Some(val);
        self
    }

    /// DH generator *g*.
    #[must_use]
    pub fn g(mut self, val: &'a [u8]) -> Self {
        self.g = Some(val);
        self
    }

    /// DH subprime *q* (optional).
    #[must_use]
    pub fn q(mut self, val: &'a [u8]) -> Self {
        self.q = Some(val);
        self
    }

    /// DH public key.
    #[must_use]
    pub fn pub_key(mut self, val: &'a [u8]) -> Self {
        self.pub_key = Some(val);
        self
    }

    /// DH private key.
    #[must_use]
    pub fn priv_key(mut self, val: &'a [u8]) -> Self {
        self.priv_key = Some(val);
        self
    }

    /// Build the DH private key.
    ///
    /// Requires `priv_key` and either a named `group` or explicit `p` and `g`.
    ///
    /// # Errors
    ///
    /// Returns `Err` if required components (`priv_key`, domain parameters)
    /// are missing or OpenSSL rejects the key.
    pub fn build(self) -> Result<Pkey<Private>, ErrorStack> {
        let priv_key = self.priv_key.ok_or_else(ErrorStack::drain)?;
        if self.group.is_none() && (self.p.is_none() || self.g.is_none()) {
            return Err(ErrorStack::drain());
        }
        let mut builder = ParamBuilder::new()?;
        if let Some(name) = self.group {
            builder = builder.set(dh::GROUP, name)?;
        }
        if let Some(v) = self.p {
            builder = builder.set(dh::P, v)?;
        }
        if let Some(v) = self.g {
            builder = builder.set(dh::G, v)?;
        }
        if let Some(v) = self.q {
            builder = builder.set(dh::Q, v)?;
        }
        if let Some(v) = self.pub_key {
            builder = builder.set(dh::PUB_KEY, v)?;
        }
        builder = builder.set(dh::PRIV_KEY, priv_key)?;
        let params = builder.build()?;
        Pkey::<Private>::from_params(self.ctx, c"DH", &params)
    }
}

impl Default for DhPrivKeyBuilder<'_> {
    fn default() -> Self {
        Self::new()
    }
}

/// Builder for importing a DH public key.
///
/// All numeric fields are big-endian BIGNUM byte slices.
pub struct DhPubKeyBuilder<'a> {
    ctx: Option<&'a Arc<LibCtx>>,
    group: Option<&'a CStr>,
    p: Option<&'a [u8]>,
    g: Option<&'a [u8]>,
    q: Option<&'a [u8]>,
    pub_key: Option<&'a [u8]>,
}

impl<'a> DhPubKeyBuilder<'a> {
    #[must_use]
    pub fn new() -> Self {
        DhPubKeyBuilder {
            ctx: None,
            group: None,
            p: None,
            g: None,
            q: None,
            pub_key: None,
        }
    }

    /// Set the library context for key creation.
    #[must_use]
    pub fn lib_ctx(mut self, ctx: &'a Arc<LibCtx>) -> Self {
        self.ctx = Some(ctx);
        self
    }

    /// DH named group — e.g. `c"ffdhe2048"`.  Alternative to explicit p/g.
    #[must_use]
    pub fn group(mut self, name: &'a CStr) -> Self {
        self.group = Some(name);
        self
    }

    /// DH prime *p*.
    #[must_use]
    pub fn p(mut self, val: &'a [u8]) -> Self {
        self.p = Some(val);
        self
    }

    /// DH generator *g*.
    #[must_use]
    pub fn g(mut self, val: &'a [u8]) -> Self {
        self.g = Some(val);
        self
    }

    /// DH subprime *q* (optional).
    #[must_use]
    pub fn q(mut self, val: &'a [u8]) -> Self {
        self.q = Some(val);
        self
    }

    /// DH public key.
    #[must_use]
    pub fn pub_key(mut self, val: &'a [u8]) -> Self {
        self.pub_key = Some(val);
        self
    }

    /// Build the DH public key.
    ///
    /// Requires `pub_key` and either a named `group` or explicit `p` and `g`.
    ///
    /// # Errors
    ///
    /// Returns `Err` if required components (`pub_key`, domain parameters)
    /// are missing or OpenSSL rejects the key.
    pub fn build(self) -> Result<Pkey<Public>, ErrorStack> {
        let pub_key = self.pub_key.ok_or_else(ErrorStack::drain)?;
        if self.group.is_none() && (self.p.is_none() || self.g.is_none()) {
            return Err(ErrorStack::drain());
        }
        let mut builder = ParamBuilder::new()?;
        if let Some(name) = self.group {
            builder = builder.set(dh::GROUP, name)?;
        }
        if let Some(v) = self.p {
            builder = builder.set(dh::P, v)?;
        }
        if let Some(v) = self.g {
            builder = builder.set(dh::G, v)?;
        }
        if let Some(v) = self.q {
            builder = builder.set(dh::Q, v)?;
        }
        builder = builder.set(dh::PUB_KEY, pub_key)?;
        let params = builder.build()?;
        Pkey::<Public>::from_params(self.ctx, c"DH", &params)
    }
}

impl Default for DhPubKeyBuilder<'_> {
    fn default() -> Self {
        Self::new()
    }
}

// ── Raw key builder (Ed25519, X25519, ML-DSA, ML-KEM, SLH-DSA) ──────────────

/// Builder for importing keys where both public and private material are
/// raw octet strings (Ed25519, Ed448, X25519, X448, ML-DSA, ML-KEM, SLH-DSA).
pub struct RawKeyBuilder<'a> {
    ctx: Option<&'a Arc<LibCtx>>,
    algorithm: &'static CStr,
    priv_key: Option<&'a [u8]>,
    pub_key: Option<&'a [u8]>,
}

impl<'a> RawKeyBuilder<'a> {
    /// Create a builder for the given algorithm name.
    ///
    /// Prefer the named constructors (`ed25519()`, `x25519()`, etc.) for
    /// well-known algorithms.
    #[must_use]
    pub fn new(algorithm: &'static CStr) -> Self {
        RawKeyBuilder {
            ctx: None,
            algorithm,
            priv_key: None,
            pub_key: None,
        }
    }

    /// Ed25519 key builder.
    #[must_use]
    pub fn ed25519() -> Self {
        Self::new(c"ED25519")
    }

    /// Ed448 key builder.
    #[must_use]
    pub fn ed448() -> Self {
        Self::new(c"ED448")
    }

    /// X25519 key builder.
    #[must_use]
    pub fn x25519() -> Self {
        Self::new(c"X25519")
    }

    /// X448 key builder.
    #[must_use]
    pub fn x448() -> Self {
        Self::new(c"X448")
    }

    /// ML-DSA-44 key builder.
    #[must_use]
    pub fn ml_dsa_44() -> Self {
        Self::new(c"ML-DSA-44")
    }

    /// ML-DSA-65 key builder.
    #[must_use]
    pub fn ml_dsa_65() -> Self {
        Self::new(c"ML-DSA-65")
    }

    /// ML-DSA-87 key builder.
    #[must_use]
    pub fn ml_dsa_87() -> Self {
        Self::new(c"ML-DSA-87")
    }

    /// ML-KEM-512 key builder.
    #[must_use]
    pub fn ml_kem_512() -> Self {
        Self::new(c"ML-KEM-512")
    }

    /// ML-KEM-768 key builder.
    #[must_use]
    pub fn ml_kem_768() -> Self {
        Self::new(c"ML-KEM-768")
    }

    /// ML-KEM-1024 key builder.
    #[must_use]
    pub fn ml_kem_1024() -> Self {
        Self::new(c"ML-KEM-1024")
    }

    /// SLH-DSA-SHA2-128s key builder.
    #[must_use]
    pub fn slh_dsa_sha2_128s() -> Self {
        Self::new(c"SLH-DSA-SHA2-128s")
    }

    /// SLH-DSA-SHA2-128f key builder.
    #[must_use]
    pub fn slh_dsa_sha2_128f() -> Self {
        Self::new(c"SLH-DSA-SHA2-128f")
    }

    /// SLH-DSA-SHA2-192s key builder.
    #[must_use]
    pub fn slh_dsa_sha2_192s() -> Self {
        Self::new(c"SLH-DSA-SHA2-192s")
    }

    /// SLH-DSA-SHA2-192f key builder.
    #[must_use]
    pub fn slh_dsa_sha2_192f() -> Self {
        Self::new(c"SLH-DSA-SHA2-192f")
    }

    /// SLH-DSA-SHA2-256s key builder.
    #[must_use]
    pub fn slh_dsa_sha2_256s() -> Self {
        Self::new(c"SLH-DSA-SHA2-256s")
    }

    /// SLH-DSA-SHA2-256f key builder.
    #[must_use]
    pub fn slh_dsa_sha2_256f() -> Self {
        Self::new(c"SLH-DSA-SHA2-256f")
    }

    /// Set the library context for key creation.
    #[must_use]
    pub fn lib_ctx(mut self, ctx: &'a Arc<LibCtx>) -> Self {
        self.ctx = Some(ctx);
        self
    }

    /// Private key (raw octet bytes).
    #[must_use]
    pub fn priv_key(mut self, val: &'a [u8]) -> Self {
        self.priv_key = Some(val);
        self
    }

    /// Public key (raw octet bytes).
    #[must_use]
    pub fn pub_key(mut self, val: &'a [u8]) -> Self {
        self.pub_key = Some(val);
        self
    }

    /// Build a private key (includes both private and public material).
    ///
    /// Requires `priv_key`.
    ///
    /// # Errors
    ///
    /// Returns `Err` if `priv_key` is missing, OpenSSL does not recognise the
    /// algorithm name, or the key material is rejected.
    pub fn build_private(self) -> Result<Pkey<Private>, ErrorStack> {
        let priv_key = self.priv_key.ok_or_else(ErrorStack::drain)?;
        let mut builder = ParamBuilder::new()?.set(raw_key::PRIV_KEY, priv_key)?;
        if let Some(v) = self.pub_key {
            builder = builder.set(raw_key::PUB_KEY, v)?;
        }
        let params = builder.build()?;
        Pkey::<Private>::from_params(self.ctx, self.algorithm, &params)
    }

    /// Build a public-only key.
    ///
    /// Requires `pub_key`.
    ///
    /// # Errors
    ///
    /// Returns `Err` if `pub_key` is missing or the key material is invalid.
    pub fn build_public(self) -> Result<Pkey<Public>, ErrorStack> {
        let pub_key = self.pub_key.ok_or_else(ErrorStack::drain)?;
        let params = ParamBuilder::new()?
            .set(raw_key::PUB_KEY, pub_key)?
            .build()?;
        Pkey::<Public>::from_params(self.ctx, self.algorithm, &params)
    }
}
