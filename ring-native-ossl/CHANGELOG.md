# Changelog

All notable changes to `ring-native-ossl` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]


## [0.2.0] — 2026-07-25

### Changed

- Adopt the typed parameter API from `native-ossl` — all raw
  `push_utf8_string(c"group", ...)` and `push_utf8_string(c"pad-mode", ...)`
  calls replaced with `ParamBuilder::set(typed_params::ec::GROUP, ...)` and
  `set(typed_params::sig::PAD_MODE, ...)` for compile-time type safety
- Use `SignInit::new()` constructor instead of struct-literal syntax, matching
  the `#[non_exhaustive]` change in `native-ossl` 0.2.0

## [0.1.13] — 2026-07-23

Workspace version bump; no functional changes to this crate.

## [0.1.12] — 2026-06-24

### Added

- Update RPM spec files to 0.1.11

## [0.1.11] — 2026-06-20

Workspace version bump; no functional changes to this crate.

## [0.1.10] — 2026-06-12

Workspace version bump; no functional changes to this crate.

## [0.1.9] — 2026-05-24

Workspace version bump; no functional changes to this crate.

## [0.1.8] — 2026-04-28

Workspace version bump; no functional changes to this crate.

## [0.1.7] — 2026-04-28

Initial release.  `ring-native-ossl` is a structural drop-in for the `ring`
crate backed by native-ossl (OpenSSL).

### Added

- `ring::digest` — SHA-1, SHA-256, SHA-384, SHA-512 digest contexts
- `ring::hmac` — HMAC with SHA-256/384/512; keys zeroed on drop via
  `OPENSSL_cleanse`
- `ring::hkdf` — HKDF extract/expand over SHA-256/384/512
- `ring::aead` — AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 with
  `LessSafeKey` and nonce sequencing; key material zeroed on drop
- `ring::agreement` — ECDH over X25519, P-256, and P-384; peer public keys
  validated for uncompressed-point format and exact length before use
- `ring::signature` — ECDSA sign/verify (P-256, P-384), Ed25519, RSA-PSS,
  RSA-PKCS1 (sign and verify)
- `ring::rand` — `SecureRandom` backed by `RAND_bytes`

[Unreleased]: https://codeberg.org/abbra/native-ossl/compare/v0.2.0...HEAD
[0.2.0]: https://codeberg.org/abbra/native-ossl/compare/v0.1.13...v0.2.0
[0.1.13]: https://codeberg.org/abbra/native-ossl/compare/v0.1.12...v0.1.13
[0.1.12]: https://codeberg.org/abbra/native-ossl/compare/v0.1.11...v0.1.12
[0.1.11]: https://codeberg.org/abbra/native-ossl/compare/v0.1.10...v0.1.11
[0.1.10]: https://codeberg.org/abbra/native-ossl/compare/v0.1.9...v0.1.10
[0.1.9]: https://codeberg.org/abbra/native-ossl/compare/v0.1.8...v0.1.9
[0.1.8]: https://codeberg.org/abbra/native-ossl/compare/v0.1.7...v0.1.8
[0.1.7]: https://codeberg.org/abbra/native-ossl/compare/v0.1.6...v0.1.7
