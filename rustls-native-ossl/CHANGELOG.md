# Changelog

All notable changes to `rustls-native-ossl` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]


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
