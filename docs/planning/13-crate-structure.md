# Crate Structure

## Workspace Layout

```
native-ossl/
├── Cargo.toml                      ← workspace root + shared lint config
│
├── native-ossl-sys/                ← raw FFI layer (unsafe only)
│   ├── Cargo.toml
│   ├── build.rs                    ← bindgen + pkg-config + version detection
│   └── src/
│       └── lib.rs                  ← suppress lints on generated code; re-export
│
└── native-ossl/                    ← safe Rust wrappers (public API)
    ├── Cargo.toml
    └── src/
        ├── lib.rs                  ← pub use; pedantic lints active here
        ├── error.rs                ← Error, ErrorStack, ossl_call!, ossl_ptr!
        ├── lib_ctx.rs              ← LibCtx (OSSL_LIB_CTX), Provider
        ├── params.rs               ← ParamBuilder, Params<'_>
        ├── bio.rs                  ← MemBio, MemBioBuf<'a>, Bio
        ├── digest.rs               ← DigestAlg, DigestCtx (no lifetime parameter)
        ├── cipher.rs               ← CipherAlg, CipherCtx<Dir>, AeadEncryptCtx, AeadDecryptCtx
        ├── mac.rs                  ← MacAlg, MacCtx, HmacCtx, CmacCtx
        ├── pkey.rs                 ← Pkey<T>, SignInit<'a>, Signer, Verifier, DeriveCtx, KeygenCtx
        ├── kdf.rs                  ← KdfAlg, KdfCtx, HkdfBuilder, Pbkdf2Builder, ScryptBuilder
        ├── rand.rs                 ← Rand
        ├── x509.rs                 ← X509, X509Name<'_>, X509NameOwned, X509Builder
        └── ssl.rs                  ← SslCtx, Ssl, SslSession, TlsVersion, SslVerifyMode, SslIoError
```

---

## Workspace `Cargo.toml`

```toml
[workspace]
members  = ["native-ossl-sys", "native-ossl", "examples/encrypt-demo"]
resolver = "2"

# ── Lint configuration ────────────────────────────────────────────────────────
# All member crates inherit these lints via `[lints] workspace = true`.
# native-ossl-sys/src/lib.rs suppresses them locally for generated bindgen code.
# The gate checklist runs `cargo clippy -- -D warnings` which promotes every
# warning (including all pedantic ones) to a hard error.

[workspace.lints.rust]
# Every unsafe *operation* inside an unsafe fn must be individually justified.
unsafe_op_in_unsafe_fn = "warn"

[workspace.lints.clippy]
# Pedantic lint group — includes style, correctness, and complexity lints
# that are stricter than the default set.
pedantic = { level = "warn", priority = -1 }

# ── Project-wide allow-list ───────────────────────────────────────────────────
# Each suppression must have an inline reason. Add new ones here only when the
# lint's fix would make the code actively worse for this codebase.
#
# Lints intentionally NOT suppressed here (lint = error via -D warnings):
#   - too_many_arguments  — fix by introducing a config struct with Default
#   - type_complexity     — fix by introducing a named result/output struct
#   - must_use_candidate  — fix by adding #[must_use] where appropriate; see below

# Repeated module name in type names is idiomatic for OpenSSL wrappers:
# e.g. `digest::DigestAlg`, `cipher::CipherAlg`. Renaming to `digest::Alg`
# would lose the information that is visible at the use site.
module_name_repetitions = "allow"

# This codebase does not yet write rustdoc. Re-enable when docs are added.
missing_errors_doc  = "allow"
missing_panics_doc  = "allow"
```

---

## `native-ossl-sys/Cargo.toml`

```toml
[package]
name    = "native-ossl-sys"
version = "0.1.0"
edition = "2021"
links   = "ssl"

[build-dependencies]
bindgen    = "0.72"
pkg-config = "0.3"

[features]
default  = ["dynamic"]
dynamic  = []       # link against system OpenSSL (≥ 3.5.0 required)
vendored = []       # build from NATIVE_OSSL_OPENSSL_SOURCES env var
fips     = []       # link libfips.a instead of libcrypto.a

# Inherit workspace lint configuration.
# src/lib.rs suppresses pedantic lints locally for the generated bindgen output.
[lints]
workspace = true
```

---

## `native-ossl-sys/build.rs`

Modeled on `/home/abokovoy/src/upstream/kryoptic/ossl/build.rs`.

```rust
use bindgen::callbacks::{IntKind, ParseCallbacks};

// Minimum supported version: OpenSSL 3.5.0
const OPENSSL_3_5_0: i64 = 0x3050_0000;

struct OsslCallbacks;

impl ParseCallbacks for OsslCallbacks {
    fn int_macro(&self, name: &str, value: i64) -> Option<IntKind> {
        if name == "OPENSSL_VERSION_NUMBER" {
            if value < OPENSSL_3_5_0 {
                panic!(
                    "OpenSSL 3.5.0 or later is required (found version number {:#010x})",
                    value
                );
            }
            // No further version-split cfg flags are needed: 3.5+ is the floor.
        }
        None
    }

    fn item_name(&self, _original_item_name: &str) -> Option<String> {
        None   // no renaming
    }
}

fn main() {
    if cfg!(feature = "vendored") {
        build_vendored();
    } else {
        link_system();
    }
}

fn link_system() {
    let lib = pkg_config::Config::new()
        .atleast_version("3.5.0")
        .probe("openssl")
        .expect("OpenSSL >= 3.5.0 not found via pkg-config");

    let include_dir = lib.include_paths[0].as_path();

    let bindings = bindgen::Builder::default()
        .header(include_dir.join("openssl/evp.h").to_str().unwrap())
        .header(include_dir.join("openssl/err.h").to_str().unwrap())
        .header(include_dir.join("openssl/params.h").to_str().unwrap())
        .header(include_dir.join("openssl/param_build.h").to_str().unwrap())
        .header(include_dir.join("openssl/bio.h").to_str().unwrap())
        .header(include_dir.join("openssl/x509.h").to_str().unwrap())
        .header(include_dir.join("openssl/ssl.h").to_str().unwrap())
        .header(include_dir.join("openssl/rand.h").to_str().unwrap())
        // OSSL_LIB_CTX and OSSL_PROVIDER live in crypto.h.
        .header(include_dir.join("openssl/crypto.h").to_str().unwrap())
        .parse_callbacks(Box::new(OsslCallbacks))
        // Allowlist only what native-ossl needs (smaller binary, faster compile)
        .allowlist_function("EVP_.*")
        .allowlist_function("ERR_.*")
        .allowlist_function("OSSL_LIB_CTX_.*")   // new: library context lifecycle
        .allowlist_function("OSSL_PROVIDER_.*")   // new: provider load/unload
        .allowlist_function("OSSL_PARAM.*")
        .allowlist_function("BIO_.*")
        .allowlist_function("X509_.*")
        .allowlist_function("PEM_.*")
        .allowlist_function("SSL_.*")
        .allowlist_function("TLS_.*")
        .allowlist_function("RAND_.*")
        .allowlist_function("d2i_.*")
        .allowlist_function("i2d_.*")
        .allowlist_type("EVP_.*")
        .allowlist_type("ERR_.*")
        .allowlist_type("OSSL_.*")           // covers OSSL_LIB_CTX, OSSL_PROVIDER
        .allowlist_type("BIO.*")
        .allowlist_type("X509.*")
        .allowlist_type("SSL.*")
        .allowlist_var("EVP_.*")
        .allowlist_var("SSL_.*")
        .allowlist_var("OSSL_.*")
        .allowlist_var("NID_.*")
        .generate()
        .expect("bindgen failed");

    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap());
    bindings.write_to_file(out.join("ossl_bindings.rs")).unwrap();
}

fn build_vendored() {
    // Read NATIVE_OSSL_OPENSSL_SOURCES env var for OpenSSL source tree
    // Run ./Configure + make + link statically
    todo!("vendored build")
}
```

---

## `native-ossl/Cargo.toml`

```toml
[package]
name    = "native-ossl"
version = "0.1.0"
edition = "2021"

[dependencies]
native-ossl-sys = { path = "../native-ossl-sys" }

[features]
default = []
# Enable FIPS-only code paths (requires FIPS-capable OpenSSL build)
fips = ["native-ossl-sys/fips"]

# All pedantic lints (and the rest of the workspace lint table) apply here.
# Individual allow attributes inside source files must carry an inline comment
# explaining why the lint is suppressed for that specific item.
[lints]
workspace = true
```

---

## `native-ossl-sys/src/lib.rs`

The generated bindgen output does not conform to pedantic Rust style — identifiers
are transcribed directly from C headers. All lint groups are suppressed here and
only here; no other file in the workspace carries a blanket `#![allow(clippy::...)]`.

```rust
// Suppress lints on bindgen-generated C bindings.
// These attributes apply only to this file and the generated code it includes.
// All hand-written code in the workspace is subject to pedantic lints.
#![allow(
    // Standard bindgen output style — C naming conventions:
    non_upper_case_globals,
    non_camel_case_types,
    non_snake_case,
    // Bindgen generates many items that the wrapper crate accesses selectively:
    dead_code,
    // Pedantic and all clippy lints — generated code is not our style concern:
    clippy::pedantic,
    clippy::restriction,
    clippy::all,
)]

include!(concat!(env!("OUT_DIR"), "/ossl_bindings.rs"));
```

## `native-ossl/src/lib.rs`

All pedantic lints are active here (inherited from workspace). Individual `allow`
attributes on specific items must carry an inline `// reason:` comment.

```rust
pub mod error;
pub mod params;
pub mod bio;
pub mod digest;
pub mod cipher;
pub mod mac;
pub mod pkey;
pub mod kdf;
pub mod rand;
pub mod x509;
pub mod ssl;

// Commonly re-exported types at crate root
pub use error::{Error, ErrorStack};
pub use params::{ParamBuilder, Params};
pub use bio::{MemBio, MemBioBuf, Bio};
pub use digest::{DigestAlg, DigestCtx};
pub use cipher::{CipherAlg, CipherCtx, AeadEncryptCtx, AeadDecryptCtx};
pub use mac::{MacAlg, MacCtx, HmacCtx, CmacCtx};
pub use pkey::{Pkey, Private, Public, Params as PkeyParams,
               SignInit, Signer, Verifier, DeriveCtx, KeygenCtx,
               PkeyEncryptCtx, PkeyDecryptCtx, EncapCtx, DecapCtx, EncapResult};
pub use kdf::{KdfAlg, KdfCtx, HkdfBuilder, Pbkdf2Builder, ScryptBuilder, ScryptParams};
pub use rand::Rand;
pub use x509::{X509, X509Name, X509NameOwned, X509Builder, X509Extension};
pub use ssl::{SslCtx, Ssl, SslSession, TlsVersion, SslVerifyMode, SslIoError, ShutdownResult};
```

---

## Version Policy

**Minimum supported version: OpenSSL 3.5.0.**

`build.rs` enforces this at compile time (see `OsslCallbacks::int_macro` above).
If an older library is found, the build fails with a clear message.

No `#[cfg]` version-split flags are emitted. The codebase assumes 3.5 features
are always present, including:
- ML-DSA (FIPS 204) — `EVP_PKEY` algorithm name `"ML-DSA-44/65/87"`
- SLH-DSA (FIPS 205) — `EVP_PKEY` algorithm name `"SLH-DSA-SHA2-128s"` etc.
- ML-KEM (FIPS 203) — `EVP_PKEY_encapsulate` / `EVP_PKEY_decapsulate`
- HPKE — `/usr/include/openssl/hpke.h`

The only Cargo features are `dynamic` (default) and `vendored` (static build),
plus `fips` to link `libfips.a`. There are no `pq` or `mldsa` feature gates.

---

## Module Dependency Order

Build and review modules in this order (each depends on prior):

1. `error`     — no deps within crate
2. `lib_ctx`   — depends: `error`
3. `params`    — depends: `error`
4. `bio`       — depends: `error`
5. `digest`    — depends: `error`, `params`, `lib_ctx`
6. `cipher`    — depends: `error`, `params`, `lib_ctx`
7. `mac`       — depends: `error`, `params`, `lib_ctx`, `digest` (for HmacCtx)
8. `rand`      — depends: `error`, `params`, `lib_ctx`
9. `pkey`      — depends: `error`, `params`, `bio`, `lib_ctx`, `digest` (for DigestCtx used by Signer/Verifier)
10. `kdf`      — depends: `error`, `params`, `digest` (for DigestAlg used by HkdfBuilder etc.)
11. `x509`     — depends: `error`, `params`, `bio`, `pkey`, `lib_ctx`
12. `ssl`      — depends: `error`, `params`, `bio`, `pkey`, `x509`, `lib_ctx`

---

## Lint Handling Guide

### `#[must_use]` — when to annotate

`clippy::must_use_candidate` is active (not suppressed). Apply `#[must_use]` to:

- Terminal builder methods (`build()`, `derive()`, `finish()`, `encapsulate()`,
  `generate()`) — discarding the result is almost certainly a bug.
- Property query methods that return a primitive (`output_len() -> usize`,
  `security_bits() -> u32`, `strength() -> u32`).
- Constructors and allocating functions that return new owned values.

Builder *setter* methods that consume `self` and return `Result<Self, ErrorStack>` for
method chaining are already `#[must_use]` because `Result` is `#[must_use]` — no extra
annotation is needed. Setter methods that return `()` (side-effect only) should not be
annotated. If the lint fires on one of these, suppress it **locally** with a reason:

```rust
// Builder setter — the effect is the point; discarding the updated Self is
// caught at the call site by the type system since we consume self.
#[allow(clippy::must_use_candidate, reason = "side-effecting setter")]
pub fn set_params(&mut self, params: &Params<'_>) -> Result<(), ErrorStack> { … }
```

### `too_many_arguments` and `type_complexity` — never suppress

When either lint fires, the fix is always to introduce a named struct with `Default`.
See principle P9 in `00-overview.md` for the pattern. Never add `#[allow]` for these.

---

## Safety Contract Summary

Every `unsafe` block in `native-ossl` must be accompanied by a comment explaining:
1. Why the C pointer is non-null at that point
2. Why the lifetime of borrowed pointers is correctly bounded
3. Why the operation is free of data races (usually: exclusive `&mut self`)

Template comment:

```rust
// SAFETY:
// - self.ptr is non-null (invariant upheld by constructor)
// - data slice outlives this call (borrow checker enforces)
// - &mut self ensures exclusive access to the context
let ret = unsafe { sys::EVP_DigestUpdate(self.ptr, data.as_ptr() as *const _, data.len()) };
```

---

## Testing Strategy

### Unit tests (per module)

Each module has a `#[cfg(test)]` section testing the Rust wrapper in isolation:
- `DigestAlg::fetch` succeeds for known algorithms
- Digest output matches known test vectors (NIST CAVP vectors)
- Error cases: wrong output buffer size, wrong key size, etc.

### Integration tests (`tests/`)

```
tests/
├── test_digest.rs      — SHA-2, SHA-3 NIST vectors
├── test_cipher.rs      — AES-GCM, ChaCha20-Poly1305 NIST vectors
├── test_mac.rs         — HMAC, CMAC NIST vectors
├── test_pkey.rs        — RSA, ECDSA, Ed25519 sign/verify round-trips
├── test_kdf.rs         — HKDF, PBKDF2, SCRYPT test vectors
├── test_x509.rs        — parse real certificates, verify self-signed
└── test_ssl.rs         — in-process TLS with paired memory BIOs
```

### Cargo check / clippy

```bash
cargo check --all-targets
# Pedantic lints are configured in [workspace.lints]; -D warnings promotes them
# to hard errors. native-ossl-sys suppresses them locally for generated code.
cargo clippy --all-targets -- -D warnings
cargo test --all
```

---

## Known Limitations (Out of Scope for v0.1)

- **OCSP** — online certificate status; requires HTTP client integration
- **PKCS#12** — PFX import/export
- **CRL** — certificate revocation list parsing and checking
- **X.509 chain verification** — `X509_STORE` / `X509_STORE_CTX`
- **QUIC** — separate connection model
- **Engines** — deprecated in OpenSSL 3.x (providers preferred)
- **Async I/O** — `Ssl` is sync; async wrappers are a separate crate concern
- **Provider development** — writing custom OpenSSL providers in Rust
