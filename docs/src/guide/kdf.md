# Key Derivation

## Overview

Key derivation uses the OpenSSL `EVP_KDF` API. Three typed builders cover the most
common cases; raw `KdfAlg` + `KdfCtx` covers everything else.

- **`HkdfBuilder`** — HKDF (RFC 5869)
- **`Pbkdf2Builder`** — PBKDF2 (PKCS #5 / RFC 8018)
- **`ScryptBuilder`** — scrypt (RFC 7914)
- **`KdfAlg` + `KdfCtx`** — raw access to any `EVP_KDF` algorithm

Builders hold borrowed slices with lifetimes — no data is copied until the final
`derive()` call. `derive()` writes directly into a caller-provided buffer.

## Typed Builders

### `HkdfBuilder<'a>`

```rust
pub struct HkdfBuilder<'a> { /* borrowed slices */ }

impl<'a> HkdfBuilder<'a> {
    pub fn new(digest: &'a DigestAlg) -> Self;   // no allocation

    pub fn key(self,  key:  &'a [u8]) -> Self;   // IKM (input key material)
    pub fn salt(self, salt: &'a [u8]) -> Self;   // optional
    pub fn info(self, info: &'a [u8]) -> Self;   // optional context info
    pub fn mode(self, mode: HkdfMode) -> Self;

    /// Derive into caller-provided buffer.
    pub fn derive(self, out: &mut [u8]) -> Result<(), ErrorStack>;

    /// Derive `len` bytes into a freshly allocated Vec.
    pub fn derive_to_vec(self, len: usize) -> Result<Vec<u8>, ErrorStack>;
}
```

### `HkdfMode`

```rust
pub enum HkdfMode {
    ExtractAndExpand,  // RFC 5869 §2 default — extract then expand
    ExtractOnly,       // output is the PRK (pseudorandom key)
    ExpandOnly,        // input must already be a PRK
}
```

### `Pbkdf2Builder<'a>`

```rust
pub struct Pbkdf2Builder<'a> { /* borrowed slices */ }

impl<'a> Pbkdf2Builder<'a> {
    /// Password and salt are required at construction; digest selects the PRF.
    pub fn new(digest: &'a DigestAlg, password: &'a [u8], salt: &'a [u8]) -> Self;

    pub fn iterations(self, n: u32) -> Self;   // default: 1; NIST recommends ≥ 10000

    pub fn derive(self, out: &mut [u8]) -> Result<(), ErrorStack>;
    pub fn derive_to_vec(self, len: usize) -> Result<Vec<u8>, ErrorStack>;
}
```

### `ScryptBuilder<'a>`

```rust
pub struct ScryptBuilder<'a> { /* borrowed slices */ }

pub struct ScryptParams {
    pub n: u64,  // CPU/memory cost; must be a power of 2
    pub r: u32,  // block size factor
    pub p: u32,  // parallelization factor
}

impl Default for ScryptParams {
    fn default() -> Self {
        ScryptParams { n: 16384, r: 8, p: 1 }  // OWASP-recommended minimums
    }
}

impl<'a> ScryptBuilder<'a> {
    /// Password and salt are required; uses ScryptParams::default().
    pub fn new(password: &'a [u8], salt: &'a [u8]) -> Self;

    pub fn params(self, params: ScryptParams) -> Self;

    pub fn derive(self, out: &mut [u8]) -> Result<(), ErrorStack>;
    pub fn derive_to_vec(self, len: usize) -> Result<Vec<u8>, ErrorStack>;
}
```

## Raw KDF Access

For algorithms without a typed builder (`TLS13-KDF`, `SSKDF`, `X963KDF`, etc.):

```rust
pub struct KdfAlg { /* EVP_KDF* */ }

impl KdfAlg {
    pub fn fetch(name: &CStr) -> Result<Self, ErrorStack>;
}

pub struct KdfCtx { /* EVP_KDF_CTX* */ }

impl KdfCtx {
    pub fn new(alg: &KdfAlg) -> Result<Self, ErrorStack>;

    /// Derive key material. Parameters are supplied at derive time.
    pub fn derive(&mut self, out: &mut [u8], params: &Params<'_>) -> Result<(), ErrorStack>;
}
```

## Algorithm Reference

| Builder / API | `EVP_KDF` name | Standard |
|--------------|----------------|----------|
| `HkdfBuilder` | `c"HKDF"` | RFC 5869 |
| `Pbkdf2Builder` | `c"PBKDF2"` | PKCS #5 / RFC 8018 |
| `ScryptBuilder` | `c"SCRYPT"` | RFC 7914 |
| `KdfCtx` direct | `c"TLS13-KDF"` | RFC 8446 |
| `KdfCtx` direct | `c"SSKDF"` | NIST SP 800-56Cr2 |
| `KdfCtx` direct | `c"X963KDF"` | ANSI X9.63 |

## Examples

### HKDF (Expand from existing PRK)

```rust
use native_ossl::kdf::{HkdfBuilder, HkdfMode};
use native_ossl::digest::DigestAlg;

let sha256 = DigestAlg::fetch(c"SHA2-256", None)?;

let ikm  = b"input key material";
let salt = b"random salt";
let info = b"context info";

let mut okm = [0u8; 32];
HkdfBuilder::new(&sha256)
    .key(ikm)
    .salt(salt)
    .info(info)
    .derive(&mut okm)?;
```

### PBKDF2 (Password Hashing)

```rust
use native_ossl::kdf::Pbkdf2Builder;
use native_ossl::digest::DigestAlg;

let sha256 = DigestAlg::fetch(c"SHA2-256", None)?;

let mut key = [0u8; 32];
Pbkdf2Builder::new(&sha256, b"my password", b"random salt")
    .iterations(100_000)
    .derive(&mut key)?;
```

### scrypt (Memory-Hard Password Hashing)

```rust
use native_ossl::kdf::{ScryptBuilder, ScryptParams};

let mut key = [0u8; 32];
ScryptBuilder::new(b"my password", b"random salt")
    .params(ScryptParams { n: 32768, r: 8, p: 1 })
    .derive(&mut key)?;
```

### Raw `KdfCtx` (TLS 1.3 KDF)

```rust
use native_ossl::kdf::{KdfAlg, KdfCtx};
use native_ossl::params::ParamBuilder;

let alg = KdfAlg::fetch(c"TLS13-KDF")?;
let mut ctx = KdfCtx::new(&alg)?;

let params = ParamBuilder::new()?
    .push_utf8_string(c"digest", c"SHA2-256")?
    .push_utf8_string(c"mode",   c"EXTRACT_ONLY")?
    .push_octet_slice(c"key",    b"my ikm")?
    .build()?;

let mut out = [0u8; 32];
ctx.derive(&mut out, &params)?;
```

## Design Notes

- **`EVP_KDF`, not `EVP_PKEY_CTX`** — earlier versions of OpenSSL used
  `EVP_PKEY_CTX` in derive mode for KDFs. OpenSSL 3.x provides the dedicated
  `EVP_KDF` API, which has a cleaner parameter interface.
- **Builders are consumed by `derive`** — create a new builder for each derivation.
  This prevents accidental reuse of parameters from a previous call.
- **No context stored in builder** — `KdfAlg` and `KdfCtx` are created inside
  `derive()` and freed when it returns. There is no lifetime entanglement between
  the builder and the EVP context.
- **`ScryptParams` struct** — scrypt has three interdependent cost parameters. A
  struct prevents passing them in the wrong order.
- **PBKDF2 iteration count** — NIST SP 800-132 recommends at least 10,000 iterations
  for password hashing. This wrapper does not enforce a minimum; callers choose.
