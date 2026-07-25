# Changelog

All notable changes to `rustls-native-ossl` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]


## [0.2.0] — 2026-07-25

### Changed

- Adopt the typed parameter API from `native-ossl` — all raw
  `push_utf8_string(c"group", ...)` and `push_utf8_string(c"digest", ...)`
  calls replaced with `ParamBuilder::set(typed_params::ec::GROUP, ...)` and
  `set(typed_params::sig::DIGEST, ...)` for compile-time type safety
- Use `SignInit::new()` constructor instead of struct-literal syntax, matching
  the `#[non_exhaustive]` change in `native-ossl` 0.2.0

## [0.1.13] — 2026-07-23

### Added

- **rustls 0.24 support** — the new `rustls-0-24` Cargo feature flag builds the
  entire `CryptoProvider` against the rustls 0.24 API while preserving full
  backward compatibility with rustls 0.23 (the default); all cipher suites,
  key-exchange groups, signature algorithms, and certificate verifiers are
  available in both versions via compile-time `#[cfg]` dispatch
- ML-DSA signing support for TLS 1.3 handshakes — `OsslSigner` can now produce
  ML-DSA-44, ML-DSA-65, and ML-DSA-87 signatures during the TLS 1.3 handshake
  when the server holds an ML-DSA leaf certificate (requires OpenSSL 3.3+)
- TLS handshake integration tests exercising client/server round-trips with
  ECDSA and Ed25519 certificates
- Dual-version `hybrid_pq` example updated for rustls 0.24

### Fixed

- Replace `eprintln!` with `log::error!` in the signing-key error path for
  consistent structured logging

## [0.1.12] — 2026-06-24

### Added

- Update RPM spec files to 0.1.11

## [0.1.11] — 2026-06-20

Workspace version bump; no functional changes to this crate.

## [0.1.10] — 2026-06-12

### Added

- ML-DSA TLS 1.3 handshake support: `supported_verify_schemes()` for both
  `OsslServerCertVerifier` and `OsslClientCertVerifier` now advertises
  `ML_DSA_44`, `ML_DSA_65`, and `ML_DSA_87` (IANA TLS code points
  0x0904–0x0906, draft-ietf-tls-mldsa), enabling TLS 1.3 handshakes with
  post-quantum ML-DSA keys
- `verify_ml_dsa_tls13_signature()` — new helper that parses the end-entity
  certificate DER, extracts the public key, and calls `verify_oneshot` with a
  digest-less `SignInit` (ML-DSA is self-hashing like Ed25519); unknown schemes
  are delegated to the default rustls TLS 1.3 verification path; requires
  OpenSSL 3.3+ (FIPS 204 / ML-DSA support)

## [0.1.9] — 2026-05-24

### Added

- `OsslServerCertVerifier` and `OsslClientCertVerifier` — rustls
  danger-trait implementations that route chain validation through OpenSSL's
  `X509_verify_cert` instead of `rustls-webpki`, enabling post-quantum
  algorithms (ML-DSA-87, SLH-DSA) and any other algorithm supported by the
  installed OpenSSL 3.x
- `CertChainVerifier` trait for pluggable custom chain validation logic
- `OsslChainVerifier` — default `CertChainVerifier` implementation backed by
  `X509_verify_cert`; hostname and IP address checking via
  `X509_STORE_CTX_get0_param`, verification time pinned to the
  rustls-supplied `UnixTime`
- `OsslServerVerifierBuilder` / `OsslClientVerifierBuilder` — builder pattern
  for constructing verifiers; `builder_with_verifier()` accepts a custom
  `CertChainVerifier`
- Root-hint subject extraction from CA DER for `CertificateRequest` messages
- `log` crate dependency; OCSP staples are silently accepted with `log::warn`
  (revocation not checked)

## [0.1.8] — 2026-04-28

Workspace version bump; no functional changes to this crate.

## [0.1.7] — 2026-04-28

Initial release.  `rustls-native-ossl` is a complete rustls `CryptoProvider`
backed by native-ossl (OpenSSL).

### Added

- TLS 1.3 cipher suites: AES-128-GCM-SHA256, AES-256-GCM-SHA384,
  ChaCha20-Poly1305-SHA256
- TLS 1.2 cipher suites (enabled by default `tls12` feature): six ECDHE suites
  covering AES-128/256-GCM and ChaCha20-Poly1305 with SHA-256/384
- Key exchange: X25519, P-256 (secp256r1), P-384 (secp384r1)
- Signature verification and signing: ECDSA (P-256, P-384), Ed25519, RSA-PSS,
  RSA-PKCS1; RSA keys smaller than 2048 bits are rejected
- All secret key material held in `SecretBuf` and zeroed via `OPENSSL_cleanse`
  on drop
- `examples/hybrid_pq.rs` — demonstrates layering ML-KEM-768 over a classical
  TLS 1.3 connection for post-quantum forward secrecy using HKDF-SHA256;
  requires OpenSSL 3.3+ with ML-KEM support

[Unreleased]: https://codeberg.org/abbra/native-ossl/compare/v0.2.0...HEAD
[0.2.0]: https://codeberg.org/abbra/native-ossl/compare/v0.1.13...v0.2.0
[0.1.13]: https://codeberg.org/abbra/native-ossl/compare/v0.1.12...v0.1.13
[0.1.12]: https://codeberg.org/abbra/native-ossl/compare/v0.1.11...v0.1.12
[0.1.11]: https://codeberg.org/abbra/native-ossl/compare/v0.1.10...v0.1.11
[0.1.10]: https://codeberg.org/abbra/native-ossl/compare/v0.1.9...v0.1.10
[0.1.9]: https://codeberg.org/abbra/native-ossl/compare/v0.1.8...v0.1.9
[0.1.8]: https://codeberg.org/abbra/native-ossl/compare/v0.1.7...v0.1.8
[0.1.7]: https://codeberg.org/abbra/native-ossl/compare/v0.1.6...v0.1.7
