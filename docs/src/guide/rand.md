# Random Numbers

## Two Tiers

### Simple API — `Rand` (recommended for most uses)

Wraps OpenSSL's `RAND_bytes` / `RAND_priv_bytes`. Uses the library's built-in DRBG
hierarchy automatically. No setup required.

```rust
pub struct Rand;

impl Rand {
    /// Fill `buf` with cryptographically random bytes (public randomness).
    /// Zero-copy: writes directly into caller's buffer.
    pub fn fill(buf: &mut [u8]) -> Result<(), ErrorStack>;

    /// Fill `buf` with private randomness (suitable for key material).
    /// In FIPS mode this uses a separate private DRBG.
    pub fn fill_private(buf: &mut [u8]) -> Result<(), ErrorStack>;

    /// Allocate and fill `n` random bytes.
    pub fn bytes(n: usize) -> Result<Vec<u8>, ErrorStack>;

    /// Allocate and fill `n` private random bytes.
    pub fn bytes_private(n: usize) -> Result<Vec<u8>, ErrorStack>;
}
```

### Explicit DRBG — `RandAlg` + `RandCtx`

For FIPS compliance, DRBG hierarchy management, or prediction-resistant generation.

```rust
pub struct RandAlg { /* EVP_RAND* */ }

impl RandAlg {
    pub fn fetch(name: &CStr, props: Option<&CStr>) -> Result<Self, ErrorStack>;
    pub fn fetch_in(ctx: &Arc<LibCtx>, name: &CStr, props: Option<&CStr>)
        -> Result<Self, ErrorStack>;
}

pub struct RandCtx { /* EVP_RAND_CTX* */ }

impl RandCtx {
    /// Create with optional parent DRBG (for seeding hierarchy).
    pub fn new(alg: &RandAlg, parent: Option<&RandCtx>) -> Result<Self, ErrorStack>;

    /// Instantiate (seed) the DRBG.
    pub fn instantiate(&mut self, params: Option<&Params<'_>>) -> Result<(), ErrorStack>;

    /// Generate with full control over strength and prediction resistance.
    pub fn generate(&mut self, out: &mut [u8], req: &GenerateRequest<'_>)
        -> Result<(), ErrorStack>;

    /// Simple fill with default parameters (strength=256, no prediction resistance).
    pub fn fill(&mut self, out: &mut [u8]) -> Result<(), ErrorStack>;

    pub fn strength(&self) -> u32;
    pub fn state(&self) -> RandState;
}

impl Clone for RandCtx { /* EVP_RAND_CTX_up_ref */ }
```

`RandCtx` is `Clone` (via `EVP_RAND_CTX_up_ref`) but `generate` takes `&mut self`
because the DRBG state changes on each call. Use a `Mutex<RandCtx>` for shared access.

## `GenerateRequest`

Wraps the `EVP_RAND_generate` parameters that go beyond the output buffer:

```rust
pub struct GenerateRequest<'a> {
    /// Minimum security strength in bits. Default: 256.
    pub strength: u32,
    /// If true, reseed from entropy source before generating.
    /// Has a performance cost; use only when required by policy.
    pub prediction_resistance: bool,
    /// Optional additional input to mix into the generation step.
    pub additional_input: Option<&'a [u8]>,
}

impl Default for GenerateRequest<'_> {
    fn default() -> Self {
        Self { strength: 256, prediction_resistance: false, additional_input: None }
    }
}
```

## DRBG Algorithm Names

| Name | Description |
|------|-------------|
| `c"CTR-DRBG"` | NIST SP 800-90A CTR_DRBG (AES-256) — default |
| `c"HASH-DRBG"` | NIST SP 800-90A Hash_DRBG (SHA-512) |
| `c"HMAC-DRBG"` | NIST SP 800-90A HMAC_DRBG (SHA-256) |
| `c"SEED-SRC"` | Entropy source (seeder for parent DRBG) |

## Examples

### Simple Random Bytes

```rust
use native_ossl::rand::Rand;

// Fill a key buffer in place.
let mut key = [0u8; 32];
Rand::fill(&mut key)?;

// Allocate a random nonce.
let nonce = Rand::bytes(12)?;

// Private randomness for key material.
let mut session_key = [0u8; 32];
Rand::fill_private(&mut session_key)?;
```

### Explicit DRBG

```rust
use native_ossl::rand::{RandAlg, RandCtx, GenerateRequest};

let alg = RandAlg::fetch(c"CTR-DRBG", None)?;
let mut ctx = RandCtx::new(&alg, None)?;
ctx.instantiate(None)?;

let mut buf = [0u8; 32];
ctx.fill(&mut buf)?;
```

### Prediction-Resistant Generation

```rust
use native_ossl::rand::{RandAlg, RandCtx, GenerateRequest};

let alg = RandAlg::fetch(c"CTR-DRBG", None)?;
let mut ctx = RandCtx::new(&alg, None)?;
ctx.instantiate(None)?;

let mut buf = [0u8; 32];
let req = GenerateRequest {
    prediction_resistance: true,
    additional_input: Some(b"personalization string"),
    ..Default::default()
};
ctx.generate(&mut buf, &req)?;
```

### DRBG Hierarchy

```rust
use native_ossl::rand::{RandAlg, RandCtx};

// Parent: entropy source.
let seed_alg = RandAlg::fetch(c"SEED-SRC", None)?;
let mut parent = RandCtx::new(&seed_alg, None)?;
parent.instantiate(None)?;

// Child: DRBG seeded from parent.
let drbg_alg = RandAlg::fetch(c"CTR-DRBG", None)?;
let mut child = RandCtx::new(&drbg_alg, Some(&parent))?;
child.instantiate(None)?;

let mut buf = [0u8; 64];
child.fill(&mut buf)?;
```

## Design Notes

- **`Rand::fill` vs `RandCtx`** — for most applications, `Rand::fill` and
  `Rand::fill_private` are sufficient. The explicit `RandCtx` API is for FIPS-validated
  use cases where the caller must manage the DRBG instance directly.
- **`Rand::fill_private`** — in FIPS mode, public and private DRBGs are seeded
  independently. Use `fill_private` / `bytes_private` for key material.
- **`generate` takes `&mut self`** — even though `RandCtx` is `Clone` (via `up_ref`),
  `generate` modifies DRBG internal state. Concurrent access without a mutex is a data
  race; `&mut self` prevents it.
- **Output size limit** — `RAND_bytes` accepts only `int` length (≤ ~2 GiB). The
  wrapper handles oversized requests by splitting into multiple calls internally.
