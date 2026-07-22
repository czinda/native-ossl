//! `OSSL_PKEY_PARAM_*` name constants for [`ParamBuilder`](crate::params::ParamBuilder).
//!
//! OpenSSL's `EVP_PKEY_fromdata` and `EVP_PKEY_todata` use string-keyed
//! parameters defined in `<openssl/core_names.h>`.  The constants below mirror
//! the subset most commonly needed when importing or exporting RSA and EC key
//! material.
//!
//! # Example
//!
//! ```ignore
//! use native_ossl::params::ParamBuilder;
//! use native_ossl::pkey_params;
//!
//! let params = ParamBuilder::new()?
//!     .push_bn(pkey_params::RSA_N, &n_bytes)?
//!     .push_bn(pkey_params::RSA_E, &e_bytes)?
//!     .push_bn(pkey_params::RSA_D, &d_bytes)?
//!     .push_bn(pkey_params::RSA_FACTOR1, &p_bytes)?
//!     .push_bn(pkey_params::RSA_FACTOR2, &q_bytes)?
//!     .push_bn(pkey_params::RSA_EXPONENT1, &dp_bytes)?
//!     .push_bn(pkey_params::RSA_EXPONENT2, &dq_bytes)?
//!     .push_bn(pkey_params::RSA_COEFFICIENT1, &qi_bytes)?
//!     .build()?;
//! ```

use std::ffi::CStr;

// ── RSA key parameters ──────────────────────────────────────────────────────

/// RSA modulus *n* — `OSSL_PKEY_PARAM_RSA_N` (`"n"`).
pub const RSA_N: &CStr = c"n";

/// RSA public exponent *e* — `OSSL_PKEY_PARAM_RSA_E` (`"e"`).
pub const RSA_E: &CStr = c"e";

/// RSA private exponent *d* — `OSSL_PKEY_PARAM_RSA_D` (`"d"`).
pub const RSA_D: &CStr = c"d";

/// RSA first prime factor *p* — `OSSL_PKEY_PARAM_RSA_FACTOR1` (`"rsa-factor1"`).
pub const RSA_FACTOR1: &CStr = c"rsa-factor1";

/// RSA second prime factor *q* — `OSSL_PKEY_PARAM_RSA_FACTOR2` (`"rsa-factor2"`).
pub const RSA_FACTOR2: &CStr = c"rsa-factor2";

/// RSA CRT exponent *dP* — `OSSL_PKEY_PARAM_RSA_EXPONENT1` (`"rsa-exponent1"`).
pub const RSA_EXPONENT1: &CStr = c"rsa-exponent1";

/// RSA CRT exponent *dQ* — `OSSL_PKEY_PARAM_RSA_EXPONENT2` (`"rsa-exponent2"`).
pub const RSA_EXPONENT2: &CStr = c"rsa-exponent2";

/// RSA CRT coefficient *qInv* — `OSSL_PKEY_PARAM_RSA_COEFFICIENT1` (`"rsa-coefficient1"`).
pub const RSA_COEFFICIENT1: &CStr = c"rsa-coefficient1";

/// RSA number of primes — `OSSL_PKEY_PARAM_RSA_PRIMES` (`"primes"`).
pub const RSA_PRIMES: &CStr = c"primes";

/// RSA PSS salt length — `OSSL_PKEY_PARAM_RSA_PSS_SALTLEN` (`"saltlen"`).
pub const RSA_PSS_SALTLEN: &CStr = c"saltlen";

// ── EC / DH shared key parameters ──────────────────────────────────────────

/// EC/DH group (curve) name — `OSSL_PKEY_PARAM_GROUP_NAME` (`"group"`).
pub const GROUP_NAME: &CStr = c"group";

/// Public key (octet string) — `OSSL_PKEY_PARAM_PUB_KEY` (`"pub"`).
pub const PUB_KEY: &CStr = c"pub";

/// Private key / EC private scalar — `OSSL_PKEY_PARAM_PRIV_KEY` (`"priv"`).
pub const PRIV_KEY: &CStr = c"priv";

/// EC public-key affine X coordinate — `OSSL_PKEY_PARAM_EC_PUB_X` (`"qx"`).
pub const EC_PUB_X: &CStr = c"qx";

/// EC public-key affine Y coordinate — `OSSL_PKEY_PARAM_EC_PUB_Y` (`"qy"`).
pub const EC_PUB_Y: &CStr = c"qy";

/// EC point conversion format — `OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT` (`"point-format"`).
pub const EC_POINT_CONVERSION_FORMAT: &CStr = c"point-format";

/// EC encoding (named curve vs explicit) — `OSSL_PKEY_PARAM_EC_ENCODING` (`"encoding"`).
pub const EC_ENCODING: &CStr = c"encoding";

/// Use cofactor ECDH — `OSSL_PKEY_PARAM_USE_COFACTOR_ECDH` (`"use-cofactor-flag"`).
pub const USE_COFACTOR_ECDH: &CStr = c"use-cofactor-flag";

/// Encoded public key (octet string) — `OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY` (`"encoded-pub-key"`).
pub const ENCODED_PUBLIC_KEY: &CStr = c"encoded-pub-key";

// ── DH / DSA (FFC) domain parameters ───────────────────────────────────────

/// DH/DSA prime *p* — `OSSL_PKEY_PARAM_FFC_P` (`"p"`).
pub const FFC_P: &CStr = c"p";

/// DH/DSA subprime *q* — `OSSL_PKEY_PARAM_FFC_Q` (`"q"`).
pub const FFC_Q: &CStr = c"q";

/// DH/DSA generator *g* — `OSSL_PKEY_PARAM_FFC_G` (`"g"`).
pub const FFC_G: &CStr = c"g";

/// DH/DSA cofactor *j* — `OSSL_PKEY_PARAM_FFC_COFACTOR` (`"j"`).
pub const FFC_COFACTOR: &CStr = c"j";

/// DH/DSA prime bit-length — `OSSL_PKEY_PARAM_FFC_PBITS` (`"pbits"`).
pub const FFC_PBITS: &CStr = c"pbits";

/// DH/DSA subprime bit-length — `OSSL_PKEY_PARAM_FFC_QBITS` (`"qbits"`).
pub const FFC_QBITS: &CStr = c"qbits";

/// DH safe-prime generator — `OSSL_PKEY_PARAM_DH_GENERATOR` (`"safeprime-generator"`).
pub const DH_GENERATOR: &CStr = c"safeprime-generator";

/// DH private key length — `OSSL_PKEY_PARAM_DH_PRIV_LEN` (`"priv_len"`).
pub const DH_PRIV_LEN: &CStr = c"priv_len";
