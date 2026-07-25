# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] — 2026-07-25

### Added

- **Typed parameter API** — `ParamBuilder::set()` replaces the raw `push_*`
  methods with compile-time type checking; new `typed_params` module provides
  algorithm-scoped constants (`rsa::N`, `ec::GROUP`, `sig::PAD_MODE`,
  `keygen::BITS`, etc.) that pair each OpenSSL parameter name with its
  expected Rust type
- **Key import builders** (`pkey_builder`) — per-algorithm builders
  (`RsaPrivKeyBuilder`, `EcPrivKeyBuilder`, `RawKeyBuilder`,
  `DhPrivKeyBuilder`, and public-key variants) that construct keys from raw
  components with correct parameter names enforced at compile time
- ML-DSA-44/65/87 server-side signing in `rustls-native-ossl` for TLS 1.3
  handshakes with post-quantum ML-DSA keys (OpenSSL 3.3+)
- `verify_ml_dsa_tls13_signature()` made public and re-exported from
  `rustls-native-ossl` crate root for custom certificate verifiers
- 26 TLS handshake integration tests in `rustls-native-ossl` covering all
  key types, cipher suites, key exchange groups, client auth, and negative cases
- Upstream rustls compatibility canary CI job

### Changed

- **`pkey` module split** — the monolithic `pkey.rs` (3 200+ lines) is now a
  `pkey/` directory with focused submodules (`sign`, `raw_sign`, `derive`,
  `encrypt`, `kem`, `message_sign`); public API is unchanged
- **`SignInit` is `#[non_exhaustive]`** — construct via `SignInit::new(digest,
  params)` or `SignInit::default()` instead of struct literals; this allows
  future fields to be added without a breaking change
- `MessageSigner::new` and `MessageVerifier::new` now take `&SigAlg`
  (immutable borrow) instead of `&mut SigAlg`
- All `pkey` context types (`Signer`, `Verifier`, `RawSigner`, `RawVerifier`,
  `DeriveCtx`, `PkeyEncryptCtx`, `PkeyDecryptCtx`, `EncapCtx`, `DecapCtx`,
  `KeygenCtx`) now implement `Debug` and `Send`
- All consumers across `ring-native-ossl`, `rustls-native-ossl`, and examples
  migrated from raw `push_*` calls to the typed parameter API

### Fixed

- `rustls-native-ossl`: `log::error!` replaces `eprintln!` in signing key
  error path

## [0.1.10] — 2026-06-12

### Added

- ML-DSA TLS 1.3 handshake support in `rustls-native-ossl`: both server and
  client verifiers now advertise and verify ML-DSA-44/65/87 schemes
  (draft-ietf-tls-mldsa; requires OpenSSL 3.3+)
- `copr-chain-build` Makefile target for staged COPR builds across all four
  crates (`contrib/`)

### Fixed

- `X509StoreCtx::set_time()` now rejects out-of-range timestamps on 32-bit
  platforms via `try_into()` instead of silently wrapping the cast

### Changed

- `.gitignore` extended to cover `.worktrees/`, generated packaging artifacts,
  and Python cache directories
- `cargo-package` source targets and a local `SOURCES/` directory added to the
  packaging Makefile for offline / air-gapped RPM builds

## [0.1.1] - 2026-04-16

### Added

- `Pkcs12KdfBuilder`: RFC 7292 Appendix B legacy PKCS#12 KDF (`native-ossl`)
- `Pkey<Private>::from_pem_passphrase()` and `to_pem_encrypted()` for password-protected PEM keys (`native-ossl`)
- `Pkey<Private>::to_pkcs8_der()` for DER-encoded PKCS#8 private key export (`native-ossl`)
- `DigestCtx::new_empty()` and `DigestCtx::reinit()` for digest context reuse (`native-ossl`)
- `ct_eq()`: constant-time byte-slice comparison (`native-ossl`)
- `DigestCtx` now implements `Sync` (`native-ossl`)
- `ossl310` cfg flag for OpenSSL 3.1.0+ feature gating (`native-ossl-sys`)
- `Clone` for `RandCtx` gated on `cfg(ossl310)` (`native-ossl`)
- `ErrState` gated on `cfg(ossl320)` (`native-ossl`)
- `KbkdfCounterLen` derives `Default` (`native-ossl`)
- `#[must_use]` on `GlobalRandCtx::as_rand_ctx()` and `fips::is_running()` (`native-ossl`)
- Support for `KRYOPTIC_OPENSSL_SOURCES` environment variable in `discover_openssl()` (`native-ossl-sys`)
- CI, release automation, and RPM packaging infrastructure (`contrib/`)
- Workspace-level `version` field in `Cargo.toml`

### Changed

- Renamed OpenSSL 4.0 cfg flag from `ossl400` to `ossl_v400` for consistency (`native-ossl`, `native-ossl-sys`)
- Build system no longer rebuilds C wrappers on every invocation (`native-ossl-sys`)
- Normalized code formatting with `cargo fmt --all`

### Fixed

- Ed25519 signer and RSA-OAEP decrypt buffer handling in `examples/pkey`
- `pkey` module: incorrect constant values
- `x509`: `ptr_as_ptr`, `cast_possible_truncation`, `cast_possible_wrap` clippy warnings; `const X509_NAME*` cast in `X509Crl::issuer_name()`
- `params`: `cast_possible_truncation`, `manual_div_ceil`, `elidable_lifetime_names` clippy warnings
- `ocsp`: `manual_let_else`, `unnecessary_cast`, `cast_sign_loss` clippy warnings
- `pkcs12`: `cast_possible_truncation`/`wrap` in `drain_x509_stack`
- `native-ossl-sys/build.rs`: `ptr_arg`, `manual_assert`, `doc_markdown` clippy warnings
- Broken intra-doc link to `MessageSigner` in `RawSigner` (`native-ossl`)
- `native-ossl-sys`: updated `discover_openssl()` documentation for two-variable fallback

## [0.1.0] - 2026-04-15

### Added

- Initial public release of `native-ossl` and `native-ossl-sys`
- Safe Rust bindings over the OpenSSL 3.x C API via `native-ossl-sys` (bindgen-generated, allowlisted)
- High-level idiomatic Rust API in `native-ossl` covering:
  - Library context (`LibCtx`) and provider loading
  - Digest / hash (`DigestCtx`)
  - Symmetric cipher (`CipherCtx`)
  - Message Authentication Code (`MacCtx`)
  - Key Derivation Functions: HKDF, PBKDF2, SCRYPT, SSKDF, TLS1-PRF, KBKDF (`KdfCtx`)
  - Asymmetric keys (`Pkey`, `PkeyCtx`) — RSA, EC, Ed25519/Ed448, X25519/X448
  - X.509 certificates, CRLs, and certificate stores (`X509`, `X509Crl`, `X509Store`)
  - OCSP request/response handling (`OcspRequest`, `OcspResponse`)
  - PKCS#12 bundle parsing and construction
  - TLS/SSL via `SslCtx` and `SslStream`
  - FIPS mode detection and enablement
  - Random number generation (`RandCtx`, `GlobalRandCtx`)
  - BIO abstraction (`Bio`)
  - Params builder/reader for OpenSSL structured parameters
  - `ErrStack` for structured OpenSSL error retrieval
- OpenSSL version cfg flags: `ossl320`, `ossl_v400`
- Post-quantum cryptography examples (ML-KEM, ML-DSA, SLH-DSA) gated on `ossl_mlkem`, `ossl_mldsa`, `ossl_slhdsa` cfg flags
- Per-module usage examples (`examples/`)
- Book-style documentation (`docs/`)
- Public `as_ptr()` / `from_ptr()` raw pointer accessors on all wrapper types

[Unreleased]: https://codeberg.org/abbra/native-ossl/compare/v0.2.0...HEAD
[0.2.0]: https://codeberg.org/abbra/native-ossl/compare/v0.1.10...v0.2.0
[0.1.10]: https://codeberg.org/abbra/native-ossl/compare/v0.1.9...v0.1.10
[0.1.1]: https://codeberg.org/abbra/native-ossl/compare/v0.1.0...v0.1.1
[0.1.0]: https://codeberg.org/abbra/native-ossl/releases/tag/v0.1.0
