# Random Number Generation

## OpenSSL Model

OpenSSL provides two tiers of randomness:

1. **Simple API** (`RAND_bytes`, `RAND_priv_bytes`) — fills a buffer from the global DRBG
2. **EVP_RAND_CTX API** — explicit DRBG handle, configurable entropy source

Relevant header: `/usr/include/openssl/rand.h`

```c
// Simple API
int RAND_bytes(unsigned char *buf, int num);        // public randomness
int RAND_priv_bytes(unsigned char *buf, int num);   // private/sensitive keys

// EVP_RAND_CTX (modern, explicit DRBG management)
EVP_RAND     *EVP_RAND_fetch(OSSL_LIB_CTX *ctx, const char *algorithm,
                             const char *properties);
void          EVP_RAND_free(EVP_RAND *rand);
EVP_RAND_CTX *EVP_RAND_CTX_new(EVP_RAND *rand, EVP_RAND_CTX *parent);
void          EVP_RAND_CTX_free(EVP_RAND_CTX *ctx);
int           EVP_RAND_CTX_up_ref(EVP_RAND_CTX *ctx);  // ← has up_ref!

int EVP_RAND_generate(EVP_RAND_CTX *ctx, unsigned char *out, size_t outlen,
                      unsigned int strength, int prediction_resistance,
                      const unsigned char *adin, size_t adinlen);
int EVP_RAND_set_params(EVP_RAND_CTX *ctx, const OSSL_PARAM params[]);
int EVP_RAND_get_params(EVP_RAND_CTX *ctx, OSSL_PARAM params[]);

// Access the library's built-in DRBGs (borrowed pointers)
EVP_RAND_CTX *RAND_get0_primary(OSSL_LIB_CTX *ctx);
EVP_RAND_CTX *RAND_get0_public(OSSL_LIB_CTX *ctx);
EVP_RAND_CTX *RAND_get0_private(OSSL_LIB_CTX *ctx);

// DRBG properties
unsigned int EVP_RAND_get_strength(EVP_RAND_CTX *ctx);  // security strength in bits
int          EVP_RAND_get_state(EVP_RAND_CTX *ctx);     // ready, error, uninstantiated
```

## Rust Types

### `Rand` — free functions (simple API)

```rust
pub struct Rand;

impl Rand {
    /// Fill `buf` with cryptographically random bytes (public randomness).
    /// Zero-copy: writes directly into caller's buffer.
    pub fn fill(buf: &mut [u8]) -> Result<(), ErrorStack>;

    /// Fill `buf` with private randomness (suitable for key material).
    pub fn fill_private(buf: &mut [u8]) -> Result<(), ErrorStack>;

    /// Allocate and fill `n` random bytes.
    pub fn bytes(n: usize) -> Result<Vec<u8>, ErrorStack>;

    /// Allocate and fill `n` private random bytes.
    pub fn bytes_private(n: usize) -> Result<Vec<u8>, ErrorStack>;
}
```

**`Rand::fill`** maps to `RAND_bytes(buf.as_mut_ptr(), buf.len() as i32)`.

**`Rand::fill_private`** maps to `RAND_priv_bytes`. The distinction matters for
implementations where public and private DRBGs are separate (FIPS mode).

### `RandAlg` — algorithm descriptor

```rust
pub struct RandAlg {
    ptr: *mut EVP_RAND,
}

impl RandAlg {
    /// Fetch from the global default library context.
    pub fn fetch(name: &CStr, props: Option<&CStr>) -> Result<Self, ErrorStack>;

    /// Fetch from an explicit library context.
    /// The `Arc` is cloned and stored so the context outlives this descriptor.
    pub fn fetch_in(
        ctx: &Arc<LibCtx>,
        name: &CStr,
        props: Option<&CStr>,
    ) -> Result<Self, ErrorStack>;

    pub(crate) fn as_ptr(&self) -> *const EVP_RAND;
}

impl Drop for RandAlg { /* EVP_RAND_free */ }
```

### `GenerateRequest` — DRBG generation parameters

Wraps the four `EVP_RAND_generate` parameters that go beyond the output buffer.
Using a struct avoids triggering `clippy::too_many_arguments` and lets callers
set only the fields they care about via struct update syntax.

```rust
pub struct GenerateRequest<'a> {
    /// Minimum security strength in bits. Typical default: 256.
    pub strength: u32,
    /// If true, the DRBG reseeds from the entropy source before generating.
    /// Has a performance cost; use only when required by policy.
    pub prediction_resistance: bool,
    /// Optional additional input to mix into the generation step.
    pub additional_input: Option<&'a [u8]>,
}

impl Default for GenerateRequest<'_> {
    fn default() -> Self {
        Self {
            strength: 256,
            prediction_resistance: false,
            additional_input: None,
        }
    }
}
```

### `RandCtx` — explicit DRBG context

```rust
pub struct RandCtx {
    ptr: *mut EVP_RAND_CTX,
}

impl RandCtx {
    /// Create a new DRBG context with optional parent (for seeding hierarchy).
    pub fn new(alg: &RandAlg, parent: Option<&RandCtx>) -> Result<Self, ErrorStack>;

    /// Instantiate with parameters (entropy source, reseed interval, etc.).
    pub fn instantiate(&mut self, params: Option<&Params<'_>>) -> Result<(), ErrorStack>;

    /// Generate random bytes using the given request parameters.
    /// For simple cases, use `fill()` or construct via `Default`:
    /// ```rust
    /// let req = GenerateRequest { prediction_resistance: true, ..Default::default() };
    /// ctx.generate(&mut buf, &req)?;
    /// ```
    pub fn generate(&mut self, out: &mut [u8], req: &GenerateRequest<'_>) -> Result<(), ErrorStack>;

    /// Simple generate: fill `out` with random bytes using default strength.
    pub fn fill(&mut self, out: &mut [u8]) -> Result<(), ErrorStack>;

    /// Security strength in bits.
    pub fn strength(&self) -> u32;

    /// DRBG state: ready, error, uninstantiated.
    pub fn state(&self) -> RandState;

    /// Clone with ref-count increment.
    pub fn clone_ref(&self) -> Self;
}

pub enum RandState {
    Uninitialised,
    Ready,
    Error,
}

impl Clone for RandCtx {
    fn clone(&self) -> Self {
        unsafe { EVP_RAND_CTX_up_ref(self.ptr) };
        RandCtx { ptr: self.ptr }
    }
}

impl Drop for RandCtx {
    fn drop(&mut self) { unsafe { EVP_RAND_CTX_free(self.ptr) }; }
}

unsafe impl Send for RandCtx {}
unsafe impl Sync for RandCtx {}
```

**`Arc<RandCtx>`**: Because `EVP_RAND_CTX` has `up_ref`, `RandCtx` can be cloned and
wrapped in `Arc` for shared access across threads. However, `generate()` takes `&mut self`
because the DRBG state changes on each call — shared access requires `Mutex`.

### Library built-in DRBGs (borrowed)

```rust
/// Access the library's primary/public/private DRBG.
/// The returned reference is borrowed from the library context.
pub fn global_public_rng() -> &'static RandCtx;
pub fn global_private_rng() -> &'static RandCtx;
```

These call `RAND_get0_public(NULL)` / `RAND_get0_private(NULL)`. The returned pointers
are **borrowed from the library** (do not free). In Rust, they are exposed as
`&'static` references using `transmute` of the raw C pointer.

## Common DRBG Algorithm Names

| Algorithm name  | Description                          |
|-----------------|--------------------------------------|
| `c"CTR-DRBG"`   | NIST SP 800-90A CTR_DRBG (AES-256)  |
| `c"HASH-DRBG"`  | NIST SP 800-90A Hash_DRBG (SHA-512)  |
| `c"HMAC-DRBG"`  | NIST SP 800-90A HMAC_DRBG (SHA-256)  |
| `c"SEED-SRC"`   | Entropy source (seeder)              |

The default DRBG used by `RAND_bytes` is typically `CTR-DRBG` seeded from the OS.

## Usage Examples

```rust
// Simple: fill a buffer with random bytes
let mut key = [0u8; 32];
Rand::fill(&mut key)?;

// Simple: allocate random bytes
let nonce = Rand::bytes(12)?;

// Explicit DRBG: useful for FIPS compliance, DRBG hierarchy, or prediction resistance
let alg = RandAlg::fetch(c"CTR-DRBG", None)?;
let mut ctx = RandCtx::new(&alg, None)?;
ctx.instantiate(None)?;

let mut buf = [0u8; 64];
ctx.fill(&mut buf)?;

// With prediction resistance and additional input
let req = GenerateRequest {
    prediction_resistance: true,
    additional_input: Some(b"personalization string"),
    ..Default::default()
};
ctx.generate(&mut buf, &req)?;
```

## Design Notes

- **`RAND_bytes` vs `EVP_RAND_generate`**: For most callers, `Rand::fill()` is
  sufficient. The explicit `RandCtx` API is for FIPS-validated use cases where the
  caller must manage the DRBG instance directly.
- **Output size limit per call**: `RAND_bytes` accepts only `int` length (max ~2 GiB).
  The Rust wrapper splits requests larger than `i32::MAX` into chunks.
- **Prediction resistance**: When `prediction_resistance=true`, the DRBG reseeds before
  generating. This has a performance cost and may not be available on all entropy sources.
- **FIPS mode**: In FIPS mode, the `fill_private` / `bytes_private` path uses a
  separate private DRBG. The `RAND_get0_private` DRBG is seeded independently of the
  public DRBG.
- **`generate` takes `&mut self`**: Even though `RandCtx` can be cloned (via `up_ref`),
  the `generate` operation modifies DRBG internal state (counter, V, C, reseed counter).
  Concurrent access without a mutex is a data race; `&mut self` prevents that.
