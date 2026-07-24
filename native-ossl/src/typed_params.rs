//! Algorithm-scoped typed parameter constants for [`ParamBuilder::set`].
//!
//! Each submodule groups the OpenSSL `OSSL_PARAM` names that belong to a
//! specific algorithm family.  Every constant is a typed marker (e.g.
//! [`BnParam`], [`Utf8Param`]) that pairs the parameter name with its
//! expected Rust value type, enabling compile-time type checking.
//!
//! # Relationship with `pkey_params`
//!
//! Two modules expose OpenSSL parameter-name constants:
//!
//! | Module | Purpose | Type safety |
//! |--------|---------|-------------|
//! | **`typed_params`** (this module) | Building `OSSL_PARAM` arrays via [`ParamBuilder::set`] | Compile-time (typed markers) |
//! | [`pkey_params`](crate::pkey_params) | Reading values back from `Params` via `get_bn` / `get_octet_string` / `get_uint` | None (bare `&CStr`) |
//!
//! **New code should always use `typed_params` for parameter construction.**
//! The untyped `pkey_params` constants remain necessary for the getter side
//! (`Params::get_*`) until typed getters are added.
//!
//! When adding a new algorithm, constants must be added to **both** modules:
//! typed markers here for building, and `&CStr` names in `pkey_params` for
//! reading.
//!
//! # Why per-algorithm submodules?
//!
//! Several OpenSSL parameter names (`"pub"`, `"priv"`, `"seed"`) have
//! **different value types** depending on the algorithm.  For example:
//!
//! * `ec::PRIV_KEY` is a [`BnParam`] (the EC private scalar is a BIGNUM)
//! * `curve25519::PRIV_KEY` is an [`OctetParam`] (Ed25519 keys are raw bytes)
//!
//! By scoping constants to algorithm submodules, the compiler enforces the
//! correct type automatically.
//!
//! # Example
//!
//! ```ignore
//! use native_ossl::params::ParamBuilder;
//! use native_ossl::typed_params::{rsa, ec, sig};
//!
//! // RSA — BnParam enforces &[u8] values
//! let params = ParamBuilder::new()?
//!     .set(rsa::N, &n_bytes)?
//!     .set(rsa::E, &e_bytes)?
//!     .build()?;
//!
//! // EC — GROUP is Utf8Param, enforces &CStr
//! let params = ParamBuilder::new()?
//!     .set(ec::GROUP, c"P-256")?
//!     .build()?;
//!
//! // Signature ops
//! let params = ParamBuilder::new()?
//!     .set(sig::PAD_MODE, c"pss")?
//!     .set(sig::SALTLEN, &-1)?
//!     .build()?;
//! ```
//!
//! [`ParamBuilder::set`]: crate::params::ParamBuilder::set
//! [`BnParam`]: crate::params::BnParam
//! [`Utf8Param`]: crate::params::Utf8Param
//! [`OctetParam`]: crate::params::OctetParam

use crate::params::{BnParam, IntParam, OctetParam, UintParam, Utf8Param};

/// RSA key parameters.
pub mod rsa {
    use super::{BnParam, IntParam};

    /// RSA modulus *n* (`"n"`).
    pub const N: BnParam = BnParam(c"n");

    /// RSA public exponent *e* (`"e"`).
    pub const E: BnParam = BnParam(c"e");

    /// RSA private exponent *d* (`"d"`).
    pub const D: BnParam = BnParam(c"d");

    /// RSA first prime factor *p* (`"rsa-factor1"`).
    pub const FACTOR1: BnParam = BnParam(c"rsa-factor1");

    /// RSA second prime factor *q* (`"rsa-factor2"`).
    pub const FACTOR2: BnParam = BnParam(c"rsa-factor2");

    /// RSA CRT exponent *dP* (`"rsa-exponent1"`).
    pub const EXPONENT1: BnParam = BnParam(c"rsa-exponent1");

    /// RSA CRT exponent *dQ* (`"rsa-exponent2"`).
    pub const EXPONENT2: BnParam = BnParam(c"rsa-exponent2");

    /// RSA CRT coefficient *qInv* (`"rsa-coefficient1"`).
    pub const COEFFICIENT1: BnParam = BnParam(c"rsa-coefficient1");

    /// RSA number of primes (`"primes"`).
    pub const PRIMES: IntParam = IntParam(c"primes");
}

/// EC (Elliptic Curve) key parameters.
pub mod ec {
    use super::{BnParam, IntParam, OctetParam, Utf8Param};

    /// EC/DH group (curve) name (`"group"`) — e.g. `c"P-256"`, `c"prime256v1"`.
    pub const GROUP: Utf8Param = Utf8Param(c"group");

    /// EC private scalar (`"priv"`) — big-endian BIGNUM bytes.
    pub const PRIV_KEY: BnParam = BnParam(c"priv");

    /// EC public point (`"pub"`) — uncompressed octet string.
    pub const PUB_KEY: OctetParam = OctetParam(c"pub");

    /// EC public-key affine X coordinate (`"qx"`).
    pub const PUB_X: BnParam = BnParam(c"qx");

    /// EC public-key affine Y coordinate (`"qy"`).
    pub const PUB_Y: BnParam = BnParam(c"qy");

    /// EC point conversion format (`"point-format"`).
    pub const POINT_FORMAT: Utf8Param = Utf8Param(c"point-format");

    /// EC encoding — named curve vs explicit (`"encoding"`).
    pub const ENCODING: Utf8Param = Utf8Param(c"encoding");

    /// Use cofactor ECDH (`"use-cofactor-flag"`).
    pub const USE_COFACTOR: IntParam = IntParam(c"use-cofactor-flag");

    /// Encoded public key (`"encoded-pub-key"`).
    pub const ENCODED_PUB_KEY: OctetParam = OctetParam(c"encoded-pub-key");
}

/// DH / DSA (FFC) domain and key parameters.
pub mod dh {
    use super::{BnParam, IntParam, UintParam, Utf8Param};

    /// DH/DSA group name (`"group"`) — e.g. `c"ffdhe2048"`.
    pub const GROUP: Utf8Param = Utf8Param(c"group");

    /// DH/DSA prime *p* (`"p"`).
    pub const P: BnParam = BnParam(c"p");

    /// DH/DSA subprime *q* (`"q"`).
    pub const Q: BnParam = BnParam(c"q");

    /// DH/DSA generator *g* (`"g"`).
    pub const G: BnParam = BnParam(c"g");

    /// DH/DSA cofactor *j* (`"j"`).
    pub const COFACTOR: BnParam = BnParam(c"j");

    /// DH public key (`"pub"`) — BIGNUM.
    pub const PUB_KEY: BnParam = BnParam(c"pub");

    /// DH private key (`"priv"`) — BIGNUM.
    pub const PRIV_KEY: BnParam = BnParam(c"priv");

    /// DH/DSA prime bit-length (`"pbits"`).
    pub const PBITS: UintParam = UintParam(c"pbits");

    /// DH/DSA subprime bit-length (`"qbits"`).
    pub const QBITS: UintParam = UintParam(c"qbits");

    /// DH safe-prime generator (`"safeprime-generator"`).
    pub const GENERATOR: IntParam = IntParam(c"safeprime-generator");

    /// DH private key length (`"priv_len"`).
    pub const PRIV_LEN: IntParam = IntParam(c"priv_len");
}

/// Ed25519 / Ed448 / X25519 / X448 key parameters.
///
/// All keys in this family are raw octet strings.
pub mod curve25519 {
    use super::OctetParam;

    /// Private key (`"priv"`) — raw bytes.
    pub const PRIV_KEY: OctetParam = OctetParam(c"priv");

    /// Public key (`"pub"`) — raw bytes.
    pub const PUB_KEY: OctetParam = OctetParam(c"pub");

    /// Encoded public key (`"encoded-pub-key"`).
    pub const ENCODED_PUB_KEY: OctetParam = OctetParam(c"encoded-pub-key");
}

/// ML-DSA (FIPS 204) key parameters.
pub mod ml_dsa {
    use super::{IntParam, OctetParam, Utf8Param};

    /// ML-DSA seed (`"seed"`).
    pub const SEED: OctetParam = OctetParam(c"seed");

    /// ML-DSA private key (`"priv"`).
    pub const PRIV_KEY: OctetParam = OctetParam(c"priv");

    /// ML-DSA public key (`"pub"`).
    pub const PUB_KEY: OctetParam = OctetParam(c"pub");

    /// ML-DSA input format preference (`"ml-dsa.input_formats"`).
    pub const INPUT_FORMATS: Utf8Param = Utf8Param(c"ml-dsa.input_formats");

    /// ML-DSA output format preference (`"ml-dsa.output_formats"`).
    pub const OUTPUT_FORMATS: Utf8Param = Utf8Param(c"ml-dsa.output_formats");

    /// ML-DSA prefer seed for keygen (`"ml-dsa.prefer_seed"`).
    pub const PREFER_SEED: IntParam = IntParam(c"ml-dsa.prefer_seed");

    /// ML-DSA retain seed after keygen (`"ml-dsa.retain_seed"`).
    pub const RETAIN_SEED: IntParam = IntParam(c"ml-dsa.retain_seed");
}

/// ML-KEM (FIPS 203) key parameters.
pub mod ml_kem {
    use super::{IntParam, OctetParam, Utf8Param};

    /// ML-KEM seed (`"seed"`).
    pub const SEED: OctetParam = OctetParam(c"seed");

    /// ML-KEM private key (`"priv"`).
    pub const PRIV_KEY: OctetParam = OctetParam(c"priv");

    /// ML-KEM public key (`"pub"`).
    pub const PUB_KEY: OctetParam = OctetParam(c"pub");

    /// ML-KEM input format preference (`"ml-kem.input_formats"`).
    pub const INPUT_FORMATS: Utf8Param = Utf8Param(c"ml-kem.input_formats");

    /// ML-KEM output format preference (`"ml-kem.output_formats"`).
    pub const OUTPUT_FORMATS: Utf8Param = Utf8Param(c"ml-kem.output_formats");

    /// ML-KEM prefer seed for keygen (`"ml-kem.prefer_seed"`).
    pub const PREFER_SEED: IntParam = IntParam(c"ml-kem.prefer_seed");

    /// ML-KEM retain seed after keygen (`"ml-kem.retain_seed"`).
    pub const RETAIN_SEED: IntParam = IntParam(c"ml-kem.retain_seed");
}

/// SLH-DSA (FIPS 205) key parameters.
pub mod slh_dsa {
    use super::OctetParam;

    /// SLH-DSA seed (`"seed"`).
    pub const SEED: OctetParam = OctetParam(c"seed");

    /// SLH-DSA private key (`"priv"`).
    pub const PRIV_KEY: OctetParam = OctetParam(c"priv");

    /// SLH-DSA public key (`"pub"`).
    pub const PUB_KEY: OctetParam = OctetParam(c"pub");
}

/// Key generation parameters (shared across algorithms).
pub mod keygen {
    use super::{IntParam, UintParam};

    /// Key size in bits (`"bits"`).
    pub const BITS: UintParam = UintParam(c"bits");

    /// Security strength in bits (`"security-bits"`).
    pub const SECURITY_BITS: UintParam = UintParam(c"security-bits");

    /// Maximum output size in bytes (`"max-size"`).
    pub const MAX_SIZE: IntParam = IntParam(c"max-size");
}

/// Shared raw-octet key parameters for algorithms where both public and
/// private keys are opaque byte strings (Ed25519, X25519, ML-DSA, ML-KEM,
/// SLH-DSA, etc.).
pub mod raw_key {
    use super::OctetParam;

    /// Private key (`"priv"`) — raw bytes.
    pub const PRIV_KEY: OctetParam = OctetParam(c"priv");

    /// Public key (`"pub"`) — raw bytes.
    pub const PUB_KEY: OctetParam = OctetParam(c"pub");
}

/// Signature and asymmetric-encryption operation parameters.
///
/// These constants cover both signature operations (RSA-PSS, ECDSA padding
/// modes) and asymmetric encryption operations (RSA-OAEP padding, MGF1
/// digest).  OpenSSL uses the same parameter names for both — e.g.
/// `"pad-mode"` applies to `EVP_PKEY_sign` and `EVP_PKEY_encrypt` alike.
///
/// An [`op`] alias is provided for callers who find `sig::PAD_MODE`
/// misleading when used in an encryption context — `op::PAD_MODE` reads more
/// naturally there.
pub mod sig {
    use super::{IntParam, OctetParam, Utf8Param};

    /// Padding mode (`"pad-mode"`) — e.g. `c"pss"`, `c"oaep"`, `c"pkcs1"`.
    pub const PAD_MODE: Utf8Param = Utf8Param(c"pad-mode");

    /// Salt length (`"saltlen"`).
    pub const SALTLEN: IntParam = IntParam(c"saltlen");

    /// Digest algorithm (`"digest"`) — e.g. `c"SHA2-256"`.
    pub const DIGEST: Utf8Param = Utf8Param(c"digest");

    /// MGF1 digest algorithm (`"mgf1-digest"`).
    pub const MGF1_DIGEST: Utf8Param = Utf8Param(c"mgf1-digest");

    /// Signature context string (`"context-string"`).
    pub const CONTEXT_STRING: OctetParam = OctetParam(c"context-string");

    /// Default digest algorithm name (`"default-digest"`).
    pub const DEFAULT_DIGEST: Utf8Param = Utf8Param(c"default-digest");

    /// Mandatory digest algorithm name (`"mandatory-digest"`).
    pub const MANDATORY_DIGEST: Utf8Param = Utf8Param(c"mandatory-digest");

    /// Algorithm ID — DER-encoded `AlgorithmIdentifier` (`"algorithm-id"`).
    pub const ALGORITHM_ID: OctetParam = OctetParam(c"algorithm-id");
}

/// Alias for [`sig`] — reads more naturally for asymmetric encryption contexts.
///
/// `op::PAD_MODE` and `op::DIGEST` are identical to `sig::PAD_MODE` and
/// `sig::DIGEST`; the alias simply avoids the "signature" connotation when
/// configuring RSA-OAEP or similar encryption operations.
pub use sig as op;
