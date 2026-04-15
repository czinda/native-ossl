# Building and Testing

## Prerequisites

Install OpenSSL development headers and `pkg-config`:

```bash
# Fedora / RHEL
sudo dnf install openssl-devel

# Ubuntu / Debian
sudo apt install libssl-dev pkg-config

# macOS (Homebrew)
brew install openssl@3
export PKG_CONFIG_PATH="$(brew --prefix openssl@3)/lib/pkgconfig"
```

Verify the version (3.5.0 or later required):

```bash
pkg-config --modversion openssl
```

Minimum Rust version: **1.77** (required for `c"..."` C-string literal syntax).

## Building

```bash
# Check all crates without producing binaries
cargo check --all-targets

# Build in release mode
cargo build --release

# Build and run the encrypt-demo example
cargo run -p encrypt-demo
```

## Testing

```bash
# Run the full test suite
cargo test --all

# Run tests for a specific crate
cargo test -p native-ossl

# Run a specific test
cargo test -p native-ossl digest::tests::sha256_known_vector
```

The test suite requires a live OpenSSL library. Tests connect to no external
services; all cryptographic operations are in-process.

## Linting

```bash
# Run Clippy with pedantic lints as errors
cargo clippy --all-targets -- -D warnings

# Format check (does not modify files)
cargo fmt --all --check

# Apply formatting
cargo fmt --all
```

All pedantic Clippy lints are active workspace-wide. The only exception is
`native-ossl-sys/src/lib.rs`, which suppresses lints on bindgen-generated code
locally. Do not add blanket `#![allow(...)]` to any hand-written file.

## `bindgen` Regeneration

Bindings are regenerated automatically by `build.rs` whenever OpenSSL headers
change. No manual step is required. To force regeneration:

```bash
cargo clean -p native-ossl-sys && cargo build -p native-ossl-sys
```

The generated file is written to `$OUT_DIR/ossl_bindings.rs` and is not committed
to the repository.

## FIPS Mode

To test with the OpenSSL FIPS provider, install it:

```bash
# Fedora
sudo dnf install openssl-fips-provider

# Verify FIPS provider is loadable
openssl list -providers -provider fips
```

Run FIPS-related tests:

```bash
cargo test
```

No feature flag is required. FIPS tests load a `LibCtx`, load the `fips` and
`base` providers, and fetch algorithms from that isolated context. They call
`fips::is_running` at runtime and skip themselves if the FIPS provider is
not installed.

### The `fips-provider` Feature

The `fips-provider` Cargo feature is only for code that **implements** a FIPS
provider from Rust — accessing OpenSSL's internal provider vtable, `PROV_CTX`
helpers, and related non-public APIs. It is unrelated to running in FIPS mode.
Ordinary application code does not need this feature; `fips::is_running()` is
always available without it.

```bash
cargo build --features fips-provider
```

This feature currently has no implemented effect beyond its declaration. Full
implementation requires non-public OpenSSL headers that are not present in a
standard installed package. A future `OPENSSL_SOURCE_DIR` environment variable
will point the build system to the OpenSSL source tree so that `build.rs` can
include headers such as `crypto/evp.h`, `prov/provider_ctx.h`, and
`internal/provider.h` during bindgen.

## OpenSSL 4.0 Version-Gated Features

Some APIs (`DigestCtx::serialize_size`, `DigestCtx::serialize`, `DigestCtx::deserialize`)
are only compiled when the installed OpenSSL is version 4.0 or later. The build
system detects this automatically:

- `native-ossl-sys/build.rs` checks `OPENSSL_VERSION_NUMBER >= 0x4000_0000` at
  bindgen time and emits `cargo::rustc-cfg=ossl400` plus `cargo::metadata=OSSL400=1`.
- `native-ossl/build.rs` reads the `DEP_SSL_OSSL400` env var forwarded by Cargo
  and re-emits `cargo::rustc-cfg=ossl400` for the wrapper crate.

No manual flag is needed. To confirm which cfg flags are active for a build:

```bash
cargo rustc -p native-ossl -- --print=cfg 2>&1 | grep ossl
```

Tests for these features are gated with `#[cfg(ossl400)]` and are automatically
skipped when building against OpenSSL 3.x.

## Integration Tests

Integration tests live in `native-ossl/tests/`:

```
tests/
├── test_digest.rs      — SHA-2, SHA-3 NIST test vectors
├── test_cipher.rs      — AES-GCM, ChaCha20-Poly1305 NIST vectors
├── test_mac.rs         — HMAC, CMAC NIST vectors
├── test_pkey.rs        — RSA, ECDSA, Ed25519 sign/verify round-trips
├── test_kdf.rs         — HKDF, PBKDF2, scrypt test vectors
├── test_x509.rs        — parse real certificates, verify self-signed
└── test_ssl.rs         — in-process TLS with paired memory BIOs
```

Run them separately to reduce noise:

```bash
cargo test -p native-ossl --test test_digest
cargo test -p native-ossl --test test_ssl
```

## The `encrypt-demo` Example

`examples/encrypt-demo` demonstrates hybrid encryption using RSA-OAEP + AES-256-GCM:

```bash
cargo run -p encrypt-demo
```

It exercises: key generation, public key serialization, RSA-OAEP encryption of a
symmetric key, AES-256-GCM encryption of a payload, decryption and verification of
the authentication tag, and round-trip assertion.

## Documentation

Build the mdbook documentation locally:

```bash
# Install mdBook if not present
cargo install mdbook

# Build and open in browser
cd docs
mdbook build --open

# Serve with live reload during editing
mdbook serve
```

The built book is written to `docs/book/` and is not committed to the repository.

## Vendored OpenSSL Build

To build against a specific OpenSSL source tree rather than the system library:

```bash
# Point to the OpenSSL source tree
export NATIVE_OSSL_OPENSSL_SOURCES=/path/to/openssl-3.5.0

cargo build --features vendored
```

The `vendored` feature invokes the `build_vendored()` path in `build.rs`, which
runs `./Configure` and `make` against the source tree and links the result
statically. This is useful for reproducible builds and CI environments without a
system OpenSSL installation.

## Continuous Integration Checklist

A release-ready state requires:

```bash
cargo fmt --all --check                    # formatting
cargo clippy --all-targets -- -D warnings  # lints
cargo test --all                           # tests (FIPS skipped if provider absent)
cargo doc --no-deps                        # documentation compiles
```

All of these must pass with zero warnings.
