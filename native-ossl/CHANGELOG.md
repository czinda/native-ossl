# Changelog

All notable changes to `native-ossl` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]


## [0.1.2] — 2026-04-17

### Added

- Add MessageSigner::sign and MessageVerifier::verify

## [0.1.1] - 2026-04-16

### Added

- Add CI, release, and packaging infrastructure
- Add #[must_use] to GlobalRandCtx::as_rand_ctx()
- Add #[must_use] to is_running()
- Normalize formatting with cargo fmt --all
- Add Pkcs12KdfBuilder (RFC 7292 Appendix B legacy KDF)
- Add Pkey<Private>::from_pem_passphrase() and to_pem_encrypted()
- Add Pkey<Private>::to_pkcs8_der()
- Implement Sync for DigestCtx
- Add ct_eq() constant-time byte-slice comparison
- Add DigestCtx::new_empty() and DigestCtx::reinit()

### Fixed

- Fix constants
- Fix ptr_as_ptr, cast_possible_truncation/wrap
- Fix redundant_closure and doc_markdown
- Fix cast_possible_truncation, manual_div_ceil, elidable_lifetime_names
- Fix manual_let_else, unnecessary_cast, cast_sign_loss
- Examples/pkey: fix Ed25519 signer and RSA-OAEP decrypt buffer
- Fix broken intra-doc link to MessageSigner in RawSigner

## [0.1.0] - 2026-04-15

### Added

- Initial release: idiomatic safe Rust bindings to the OpenSSL 3.x C API
- `LibCtx` — library context and provider loading
- `DigestCtx` — hash/digest operations
- `CipherCtx` — symmetric encryption and decryption
- `MacCtx` — HMAC, CMAC, GMAC, and other MACs
- `KdfCtx` — key derivation: HKDF, PBKDF2, SCRYPT, SSKDF, TLS1-PRF, KBKDF
- `Pkey` / `PkeyCtx` — asymmetric keys: RSA, EC, Ed25519/Ed448, X25519/X448
- `X509`, `X509Crl`, `X509Store` — certificate, CRL, and trust-store handling
- `OcspRequest` / `OcspResponse` — OCSP request and response processing
- PKCS#12 bundle parsing and construction
- `SslCtx` / `SslStream` — TLS/SSL connections
- `fips::is_running()` and FIPS provider enablement helpers
- `RandCtx` / `GlobalRandCtx` — random number generation
- `Bio` — OpenSSL BIO abstraction
- `Params` builder/reader for OpenSSL structured parameter lists
- `ErrStack` — structured OpenSSL error retrieval
- Public `as_ptr()` / `from_ptr()` raw pointer accessors on all wrapper types
- Cfg flags forwarded from `native-ossl-sys`: `ossl320`, `ossl_v400`, and PQC algorithm flags (`ossl_mlkem`, `ossl_mldsa`, `ossl_slhdsa`)
- `fips-provider` feature flag (enables internal FIPS provider APIs from `native-ossl-sys`)

[Unreleased]: https://codeberg.org/abbra/native-ossl/compare/v0.1.1...HEAD
[0.1.1]: https://codeberg.org/abbra/native-ossl/compare/v0.1.0...v0.1.1
[0.1.0]: https://codeberg.org/abbra/native-ossl/releases/tag/v0.1.0
