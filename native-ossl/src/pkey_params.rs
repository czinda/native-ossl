//! `OSSL_PKEY_PARAM_*` name constants and `EVP_PKEY_*` type IDs for
//! [`ParamBuilder`](crate::params::ParamBuilder) and key-type identification.
//!
//! OpenSSL's `EVP_PKEY_fromdata` and `EVP_PKEY_todata` use string-keyed
//! parameters defined in `<openssl/core_names.h>`.  The constants below mirror
//! the subset most commonly needed when importing or exporting key material.
//!
//! The `EVP_PKEY_*` / `NID_*` integer constants are useful for matching
//! against the return value of `EVP_PKEY_get_id()` (legacy key type ID).
//!
//! # Prefer `typed_params` for new code
//!
//! The [`typed_params`](crate::typed_params) module provides algorithm-scoped
//! typed constants that enforce correct value types at compile time.  For key
//! import, the [`pkey_builder`](crate::pkey_builder) module provides
//! per-algorithm builders that eliminate parameter-name errors entirely.
//!
//! The untyped `&CStr` constants in this module remain available for advanced
//! use and backward compatibility.
//!
//! # Example
//!
//! ```ignore
//! use native_ossl::params::ParamBuilder;
//! use native_ossl::typed_params::rsa;
//!
//! // Typed constants enforce correct value types at compile time:
//! let params = ParamBuilder::new()?
//!     .set(rsa::N, &n_bytes)?       // BnParam → push_bn
//!     .set(rsa::E, &e_bytes)?
//!     .set(rsa::D, &d_bytes)?
//!     .set(rsa::FACTOR1, &p_bytes)?
//!     .set(rsa::FACTOR2, &q_bytes)?
//!     .set(rsa::EXPONENT1, &dp_bytes)?
//!     .set(rsa::EXPONENT2, &dq_bytes)?
//!     .set(rsa::COEFFICIENT1, &qi_bytes)?
//!     .build()?;
//! ```

use std::ffi::CStr;

// ── EVP_PKEY type IDs (NID values) ─────────────────────────────────────────
//
// These mirror the `#define EVP_PKEY_*` macros from `<openssl/evp.h>`.
// Each resolves to the underlying `NID_*` integer from `<openssl/obj_mac.h>`.

/// `EVP_PKEY_NONE` — no key type (`NID_undef`).
pub const EVP_PKEY_NONE: i32 = 0;

// ── RSA family ──

/// `EVP_PKEY_RSA` — RSA encryption (`NID_rsaEncryption`).
pub const EVP_PKEY_RSA: i32 = 6;

/// `EVP_PKEY_RSA2` — legacy RSA alias (`NID_rsa`).
pub const EVP_PKEY_RSA2: i32 = 19;

/// `EVP_PKEY_RSA_PSS` — RSA-PSS (`NID_rsassaPss`).
pub const EVP_PKEY_RSA_PSS: i32 = 912;

// ── DSA family ──

/// `EVP_PKEY_DSA` — DSA (`NID_dsa`).
pub const EVP_PKEY_DSA: i32 = 116;

/// `EVP_PKEY_DSA1` — legacy DSA alias (`NID_dsa_2`).
pub const EVP_PKEY_DSA1: i32 = 67;

/// `EVP_PKEY_DSA2` — legacy DSA alias (`NID_dsaWithSHA`).
pub const EVP_PKEY_DSA2: i32 = 66;

/// `EVP_PKEY_DSA3` — legacy DSA alias (`NID_dsaWithSHA1`).
pub const EVP_PKEY_DSA3: i32 = 113;

/// `EVP_PKEY_DSA4` — legacy DSA alias (`NID_dsaWithSHA1_2`).
pub const EVP_PKEY_DSA4: i32 = 70;

// ── DH family ──

/// `EVP_PKEY_DH` — DH key agreement (`NID_dhKeyAgreement`).
pub const EVP_PKEY_DH: i32 = 28;

/// `EVP_PKEY_DHX` — X9.42 DH (`NID_dhpublicnumber`).
pub const EVP_PKEY_DHX: i32 = 920;

// ── EC (Elliptic Curve) ──

/// `EVP_PKEY_EC` — EC public key (`NID_X9_62_id_ecPublicKey`).
pub const EVP_PKEY_EC: i32 = 408;

/// `EVP_PKEY_SM2` — SM2 (Chinese national EC algorithm) (`NID_sm2`).
pub const EVP_PKEY_SM2: i32 = 1172;

// ── X25519 / X448 (key agreement) ──

/// `EVP_PKEY_X25519` — X25519 ECDH (`NID_X25519`).
pub const EVP_PKEY_X25519: i32 = 1034;

/// `EVP_PKEY_X448` — X448 ECDH (`NID_X448`).
pub const EVP_PKEY_X448: i32 = 1035;

// ── Ed25519 / Ed448 (EdDSA signatures) ──

/// `EVP_PKEY_ED25519` — Ed25519 (`NID_ED25519`).
pub const EVP_PKEY_ED25519: i32 = 1087;

/// `EVP_PKEY_ED448` — Ed448 (`NID_ED448`).
pub const EVP_PKEY_ED448: i32 = 1088;

// ── ML-DSA (FIPS 204, post-quantum signatures) ──

/// `EVP_PKEY_ML_DSA_44` — ML-DSA-44 (`NID_ML_DSA_44`).
pub const EVP_PKEY_ML_DSA_44: i32 = 1457;

/// `EVP_PKEY_ML_DSA_65` — ML-DSA-65 (`NID_ML_DSA_65`).
pub const EVP_PKEY_ML_DSA_65: i32 = 1458;

/// `EVP_PKEY_ML_DSA_87` — ML-DSA-87 (`NID_ML_DSA_87`).
pub const EVP_PKEY_ML_DSA_87: i32 = 1459;

// ── ML-KEM (FIPS 203, post-quantum key encapsulation) ──
//
// Note: OpenSSL defines `EVP_PKEY_ML_KEM_*` only in an internal header
// (`include/crypto/ml_kem.h`), but the NID values are public.

/// ML-KEM-512 (`NID_ML_KEM_512`).
pub const EVP_PKEY_ML_KEM_512: i32 = 1454;

/// ML-KEM-768 (`NID_ML_KEM_768`).
pub const EVP_PKEY_ML_KEM_768: i32 = 1455;

/// ML-KEM-1024 (`NID_ML_KEM_1024`).
pub const EVP_PKEY_ML_KEM_1024: i32 = 1456;

// ── SLH-DSA (FIPS 205, post-quantum hash-based signatures) ──

/// `EVP_PKEY_SLH_DSA_SHA2_128S` — SLH-DSA-SHA2-128s (`NID_SLH_DSA_SHA2_128s`).
pub const EVP_PKEY_SLH_DSA_SHA2_128S: i32 = 1460;

/// `EVP_PKEY_SLH_DSA_SHA2_128F` — SLH-DSA-SHA2-128f (`NID_SLH_DSA_SHA2_128f`).
pub const EVP_PKEY_SLH_DSA_SHA2_128F: i32 = 1461;

/// `EVP_PKEY_SLH_DSA_SHA2_192S` — SLH-DSA-SHA2-192s (`NID_SLH_DSA_SHA2_192s`).
pub const EVP_PKEY_SLH_DSA_SHA2_192S: i32 = 1462;

/// `EVP_PKEY_SLH_DSA_SHA2_192F` — SLH-DSA-SHA2-192f (`NID_SLH_DSA_SHA2_192f`).
pub const EVP_PKEY_SLH_DSA_SHA2_192F: i32 = 1463;

/// `EVP_PKEY_SLH_DSA_SHA2_256S` — SLH-DSA-SHA2-256s (`NID_SLH_DSA_SHA2_256s`).
pub const EVP_PKEY_SLH_DSA_SHA2_256S: i32 = 1464;

/// `EVP_PKEY_SLH_DSA_SHA2_256F` — SLH-DSA-SHA2-256f (`NID_SLH_DSA_SHA2_256f`).
pub const EVP_PKEY_SLH_DSA_SHA2_256F: i32 = 1465;

/// `EVP_PKEY_SLH_DSA_SHAKE_128S` — SLH-DSA-SHAKE-128s (`NID_SLH_DSA_SHAKE_128s`).
pub const EVP_PKEY_SLH_DSA_SHAKE_128S: i32 = 1466;

/// `EVP_PKEY_SLH_DSA_SHAKE_128F` — SLH-DSA-SHAKE-128f (`NID_SLH_DSA_SHAKE_128f`).
pub const EVP_PKEY_SLH_DSA_SHAKE_128F: i32 = 1467;

/// `EVP_PKEY_SLH_DSA_SHAKE_192S` — SLH-DSA-SHAKE-192s (`NID_SLH_DSA_SHAKE_192s`).
pub const EVP_PKEY_SLH_DSA_SHAKE_192S: i32 = 1468;

/// `EVP_PKEY_SLH_DSA_SHAKE_192F` — SLH-DSA-SHAKE-192f (`NID_SLH_DSA_SHAKE_192f`).
pub const EVP_PKEY_SLH_DSA_SHAKE_192F: i32 = 1469;

/// `EVP_PKEY_SLH_DSA_SHAKE_256S` — SLH-DSA-SHAKE-256s (`NID_SLH_DSA_SHAKE_256s`).
pub const EVP_PKEY_SLH_DSA_SHAKE_256S: i32 = 1470;

/// `EVP_PKEY_SLH_DSA_SHAKE_256F` — SLH-DSA-SHAKE-256f (`NID_SLH_DSA_SHAKE_256f`).
pub const EVP_PKEY_SLH_DSA_SHAKE_256F: i32 = 1471;

// ── HSS/LMS (hash-based stateful signatures) ──

/// `EVP_PKEY_HSS_LMS` — HSS/LMS (`NID_id_alg_hss_lms_hashsig`).
pub const EVP_PKEY_HSS_LMS: i32 = 1501;

/// `EVP_PKEY_KEYMGMT` — provider-only key type (no legacy NID).
pub const EVP_PKEY_KEYMGMT: i32 = -1;

// ── EC named-curve NIDs ────────────────────────────────────────────────────
//
// Common named curves from `<openssl/obj_mac.h>`.  Use with
// `EVP_PKEY_CTX_set_ec_paramgen_curve_nid` or for matching against the
// curve NID returned from an EC key.

/// P-256 / secp256r1 (`NID_X9_62_prime256v1`).
pub const NID_X9_62_PRIME256V1: i32 = 415;

/// P-384 / secp384r1 (`NID_secp384r1`).
pub const NID_SECP384R1: i32 = 715;

/// P-521 / secp521r1 (`NID_secp521r1`).
pub const NID_SECP521R1: i32 = 716;

/// secp256k1 — Bitcoin/Ethereum curve (`NID_secp256k1`).
pub const NID_SECP256K1: i32 = 714;

/// brainpoolP256r1 (`NID_brainpoolP256r1`).
pub const NID_BRAINPOOLP256R1: i32 = 927;

/// brainpoolP384r1 (`NID_brainpoolP384r1`).
pub const NID_BRAINPOOLP384R1: i32 = 931;

/// brainpoolP512r1 (`NID_brainpoolP512r1`).
pub const NID_BRAINPOOLP512R1: i32 = 933;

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

// ── ML-DSA specific parameters ─────────────────────────────────────────────

/// ML-DSA seed — `OSSL_PKEY_PARAM_ML_DSA_SEED` (`"seed"`).
///
/// Note: all post-quantum seed parameters (`ML_DSA_SEED`, `ML_KEM_SEED`,
/// `SLH_DSA_SEED`) share the same underlying string `"seed"`.  OpenSSL
/// disambiguates by key type context, not by the parameter name.
pub const ML_DSA_SEED: &CStr = c"seed";

/// ML-DSA input format preference — `OSSL_PKEY_PARAM_ML_DSA_INPUT_FORMATS`.
pub const ML_DSA_INPUT_FORMATS: &CStr = c"ml-dsa.input_formats";

/// ML-DSA output format preference — `OSSL_PKEY_PARAM_ML_DSA_OUTPUT_FORMATS`.
pub const ML_DSA_OUTPUT_FORMATS: &CStr = c"ml-dsa.output_formats";

/// ML-DSA prefer seed for keygen — `OSSL_PKEY_PARAM_ML_DSA_PREFER_SEED`.
pub const ML_DSA_PREFER_SEED: &CStr = c"ml-dsa.prefer_seed";

/// ML-DSA retain seed after keygen — `OSSL_PKEY_PARAM_ML_DSA_RETAIN_SEED`.
pub const ML_DSA_RETAIN_SEED: &CStr = c"ml-dsa.retain_seed";

// ── ML-KEM specific parameters ─────────────────────────────────────────────

/// ML-KEM seed — `OSSL_PKEY_PARAM_ML_KEM_SEED` (`"seed"`).
///
/// Note: shares the same wire value `"seed"` as [`ML_DSA_SEED`] and
/// [`SLH_DSA_SEED`]; disambiguated by key type context.
pub const ML_KEM_SEED: &CStr = c"seed";

/// ML-KEM input format preference — `OSSL_PKEY_PARAM_ML_KEM_INPUT_FORMATS`.
pub const ML_KEM_INPUT_FORMATS: &CStr = c"ml-kem.input_formats";

/// ML-KEM output format preference — `OSSL_PKEY_PARAM_ML_KEM_OUTPUT_FORMATS`.
pub const ML_KEM_OUTPUT_FORMATS: &CStr = c"ml-kem.output_formats";

/// ML-KEM prefer seed for keygen — `OSSL_PKEY_PARAM_ML_KEM_PREFER_SEED`.
pub const ML_KEM_PREFER_SEED: &CStr = c"ml-kem.prefer_seed";

/// ML-KEM retain seed after keygen — `OSSL_PKEY_PARAM_ML_KEM_RETAIN_SEED`.
pub const ML_KEM_RETAIN_SEED: &CStr = c"ml-kem.retain_seed";

// ── SLH-DSA specific parameters ────────────────────────────────────────────

/// SLH-DSA seed — `OSSL_PKEY_PARAM_SLH_DSA_SEED` (`"seed"`).
///
/// Note: shares the same wire value `"seed"` as [`ML_DSA_SEED`] and
/// [`ML_KEM_SEED`]; disambiguated by key type context.
pub const SLH_DSA_SEED: &CStr = c"seed";

// ── Common query / operation parameters ────────────────────────────────────

/// Key size in bits — `OSSL_PKEY_PARAM_BITS` (`"bits"`).
pub const BITS: &CStr = c"bits";

/// Security strength in bits — `OSSL_PKEY_PARAM_SECURITY_BITS` (`"security-bits"`).
pub const SECURITY_BITS: &CStr = c"security-bits";

/// Maximum output size in bytes — `OSSL_PKEY_PARAM_MAX_SIZE` (`"max-size"`).
pub const MAX_SIZE: &CStr = c"max-size";

/// Default digest algorithm name — `OSSL_PKEY_PARAM_DEFAULT_DIGEST` (`"default-digest"`).
pub const DEFAULT_DIGEST: &CStr = c"default-digest";

/// Mandatory digest algorithm name — `OSSL_PKEY_PARAM_MANDATORY_DIGEST` (`"mandatory-digest"`).
pub const MANDATORY_DIGEST: &CStr = c"mandatory-digest";

/// Padding mode — `OSSL_PKEY_PARAM_PAD_MODE` (`"pad-mode"`).
pub const PAD_MODE: &CStr = c"pad-mode";

/// Digest algorithm name — `OSSL_PKEY_PARAM_DIGEST` (`"digest"`).
pub const DIGEST: &CStr = c"digest";

/// MGF1 digest algorithm — `OSSL_PKEY_PARAM_MGF1_DIGEST` (`"mgf1-digest"`).
pub const MGF1_DIGEST: &CStr = c"mgf1-digest";

/// Signature context string — `OSSL_SIGNATURE_PARAM_CONTEXT_STRING` (`"context-string"`).
pub const CONTEXT_STRING: &CStr = c"context-string";

/// Algorithm ID (DER-encoded `AlgorithmIdentifier`) — `OSSL_PKEY_PARAM_ALGORITHM_ID`.
pub const ALGORITHM_ID: &CStr = c"algorithm-id";
