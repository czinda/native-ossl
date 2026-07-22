//! `OSSL_PKEY_PARAM_*` name constants for [`ParamBuilder`](crate::params::ParamBuilder).
//!
//! OpenSSL's `EVP_PKEY_fromdata` and `EVP_PKEY_todata` use string-keyed
//! parameters defined in `<openssl/core_names.h>`.  The constants below mirror
//! the subset most commonly needed when importing or exporting RSA key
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
