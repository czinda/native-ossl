# Changelog

All notable changes to `rustls-native-ossl` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- ML-DSA-44/65/87 server-side **signing** support: `any_supported_type()` now
  detects ML-DSA private keys and `scheme_to_digest_and_params()` maps
  `ML_DSA_44`/`ML_DSA_65`/`ML_DSA_87` signature schemes to digest-less
  (self-hashing) signing; requires OpenSSL 3.3+
- `verify_ml_dsa_tls13_signature()` is now **public** and re-exported from the
  crate root (`rustls_native_ossl::verify_ml_dsa_tls13_signature`), enabling
  custom `ServerCertVerifier` / `ClientCertVerifier` implementations to verify
  ML-DSA TLS 1.3 handshake signatures without using `OsslServerCertVerifier`
- 26 TLS handshake integration tests in `tests/tls_handshake.rs` covering
  Ed25519, ECDSA P-256/P-384, RSA-2048, ML-DSA-44/65/87, ML-KEM-768
  application-layer key exchange, all three TLS 1.3 cipher suites, all three
  key exchange groups, six TLS 1.2 cipher suites, client certificate
  authentication, and negative (untrusted CA / untrusted client cert) cases
- Shared test helpers in `tests/common/mod.rs` for key generation, certificate
  building, config construction, and handshake driving
- Upstream rustls compatibility canary: `.github/workflows/rustls-canary.yml`
  (weekly scheduled + manual dispatch) and `canary` job in
  `contrib/ci/local-ci.sh`
- `ML_DSA_SIG_ALG` constant extracted in `sign.rs` for the placeholder
  `SignatureAlgorithm::Unknown(0x09)` used by ML-DSA keys

### Fixed

- `OsslSigningKey::public_key()` error path now uses `log::error!` instead of
  `eprintln!`, consistent with the rest of the crate's logging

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

[Unreleased]: https://codeberg.org/abbra/native-ossl/compare/v0.1.12...HEAD
[0.1.12]: https://codeberg.org/abbra/native-ossl/compare/v0.1.11...v0.1.12
[0.1.11]: https://codeberg.org/abbra/native-ossl/compare/v0.1.10...v0.1.11
[0.1.10]: https://codeberg.org/abbra/native-ossl/compare/v0.1.9...v0.1.10
[0.1.9]: https://codeberg.org/abbra/native-ossl/compare/v0.1.8...v0.1.9
[0.1.8]: https://codeberg.org/abbra/native-ossl/compare/v0.1.7...v0.1.8
[0.1.7]: https://codeberg.org/abbra/native-ossl/compare/v0.1.6...v0.1.7
