# Changelog

All notable changes to `native-ossl-sys` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]


## [0.1.2] — 2026-04-17

### Added

- Add MessageSigner::sign and MessageVerifier::verify

## [0.1.1] - 2026-04-16

### Added

- Add CI, release, and packaging infrastructure
- Add ossl310 cfg flag for OpenSSL 3.1.0+

### Fixed

- Fix ptr_arg, manual_assert, doc_markdown

## [0.1.0] - 2026-04-15

### Added

- Initial release: bindgen-generated, allowlisted FFI bindings to the OpenSSL 3.x C API
- `discover_openssl()` build helper supporting `OPENSSL_DIR` / `PKG_CONFIG` based detection
- Cfg flags: `ossl320` (OpenSSL 3.2+), `ossl_v400` (OpenSSL 4.0+)
- `fips-provider` feature flag for non-public OpenSSL headers required to implement a FIPS provider (vtable access, internal self-test APIs); not needed for code that merely runs in FIPS mode

[Unreleased]: https://codeberg.org/abbra/native-ossl/compare/v0.1.1...HEAD
[0.1.1]: https://codeberg.org/abbra/native-ossl/compare/v0.1.0...v0.1.1
[0.1.0]: https://codeberg.org/abbra/native-ossl/releases/tag/v0.1.0
