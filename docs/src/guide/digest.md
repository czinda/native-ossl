# Digests

## Two-Object Model

Hash operations use two distinct types:

- **`DigestAlg`** — the algorithm descriptor. Fetch once, reuse many times. `Send + Sync`.
- **`DigestCtx`** — the stateful computation context. One per hash computation.

This separation lets you query algorithm metadata (output size, block size) before
allocating any context, and lets multiple contexts share the same algorithm descriptor
concurrently without copies.

## `DigestAlg` — Algorithm Descriptor

```rust
pub struct DigestAlg { /* EVP_MD* */ }

impl DigestAlg {
    /// Fetch from the global default library context.
    pub fn fetch(name: &CStr, props: Option<&CStr>) -> Result<Self, ErrorStack>;

    /// Fetch from an explicit library context (for FIPS isolation).
    pub fn fetch_in(ctx: &Arc<LibCtx>, name: &CStr, props: Option<&CStr>)
        -> Result<Self, ErrorStack>;

    /// Output length in bytes (e.g. 32 for SHA-256).
    pub fn output_len(&self) -> usize;

    /// Block size in bytes (e.g. 64 for SHA-256).
    pub fn block_size(&self) -> usize;

    /// OpenSSL numeric ID; prefer name-based dispatch over this.
    pub fn nid(&self) -> i32;

    /// Create a new stateful hashing context.
    pub fn new_context(&self) -> Result<DigestCtx, ErrorStack>;

    /// One-shot hash: hash `data` and write the result into `out`.
    /// `out` must be at least `self.output_len()` bytes.
    pub fn digest(&self, data: &[u8], out: &mut [u8]) -> Result<usize, ErrorStack>;

    /// One-shot hash returning an owned `Vec<u8>`.
    pub fn digest_to_vec(&self, data: &[u8]) -> Result<Vec<u8>, ErrorStack>;
}
```

`DigestAlg` is `Clone` (via `EVP_MD_up_ref`) and `Drop` (via `EVP_MD_free`). Both
clones point to the same C object; the last drop frees it.

## `DigestCtx` — Stateful Context

```rust
pub struct DigestCtx { /* EVP_MD_CTX* */ }

impl DigestCtx {
    /// Feed data into the hash. May be called multiple times.
    /// Zero-copy: reads directly from caller's slice.
    pub fn update(&mut self, data: &[u8]) -> Result<(), ErrorStack>;

    /// Finalise and write the hash into `out`.
    /// `out` must be at least `alg.output_len()` bytes.
    /// Returns the number of bytes written.
    pub fn finish(&mut self, out: &mut [u8]) -> Result<usize, ErrorStack>;

    /// Finalise with variable output length (XOF: SHAKE-128, SHAKE-256).
    /// `out.len()` determines the output length.
    pub fn finish_xof(&mut self, out: &mut [u8]) -> Result<(), ErrorStack>;

    /// Fork the current mid-stream state into a new independent context.
    /// Equivalent to `EVP_MD_CTX_copy_ex` — a deep copy of the hashing state.
    pub fn fork(&self) -> Result<DigestCtx, ErrorStack>;
}
```

`DigestCtx` has no lifetime parameter. `EVP_DigestInit_ex2` internalises the algorithm
pointer inside the C context; the `DigestAlg` wrapper can be dropped independently.

`DigestCtx` is `!Clone` — use `fork()` to copy mid-stream state.

## Algorithm Names

| OpenSSL name string | Output bytes | Notes |
|---------------------|-------------|-------|
| `c"SHA2-256"` | 32 | SHA-256 |
| `c"SHA2-384"` | 48 | SHA-384 |
| `c"SHA2-512"` | 64 | SHA-512 |
| `c"SHA3-256"` | 32 | SHA3-256 |
| `c"SHA3-512"` | 64 | SHA3-512 |
| `c"SHA1"` | 20 | Avoid in new protocols |
| `c"MD5"` | 16 | Avoid; legacy only |
| `c"SHAKE128"` | variable | XOF; use `finish_xof` |
| `c"SHAKE256"` | variable | XOF; use `finish_xof` |
| `c"SM3"` | 32 | Chinese national standard |

## Examples

### Streaming SHA-256

```rust
use native_ossl::digest::DigestAlg;

// Fetch once — descriptor is Send + Sync and can be shared across threads.
let sha256 = DigestAlg::fetch(c"SHA2-256", None)?;
assert_eq!(sha256.output_len(), 32);

let mut buf = [0u8; 32];

let mut ctx = sha256.new_context()?;
ctx.update(b"hello, ")?;
ctx.update(b"world")?;
ctx.finish(&mut buf)?;
```

### One-Shot Hash

```rust
let sha256 = DigestAlg::fetch(c"SHA2-256", None)?;
let mut buf = [0u8; 32];
sha256.digest(b"hello, world", &mut buf)?;
```

### XOF (SHAKE-256)

```rust
let shake = DigestAlg::fetch(c"SHAKE256", None)?;
let mut ctx = shake.new_context()?;
ctx.update(b"input data")?;

// Caller chooses the output length.
let mut out = vec![0u8; 64];
ctx.finish_xof(&mut out)?;
```

### Fork Mid-Stream

```rust
let sha256 = DigestAlg::fetch(c"SHA2-256", None)?;
let mut ctx = sha256.new_context()?;
ctx.update(b"common prefix")?;

// Deep copy of the hashing state at this point.
let mut fork = ctx.fork()?;

ctx.update(b" path A")?;
fork.update(b" path B")?;

let mut hash_a = [0u8; 32];
let mut hash_b = [0u8; 32];
ctx.finish(&mut hash_a)?;
fork.finish(&mut hash_b)?;
// hash_a and hash_b differ only in suffix
```

## Design Notes

- **No `reset()`** — after `finish`, create a new context via `alg.new_context()`.
- **`fork()` not `clone()`** — naming it `fork` signals that copying the C context state
  is explicit and potentially expensive, unlike a cheap reference clone.
- **XOF algorithms** (`SHAKE128`, `SHAKE256`) must use `finish_xof`, not `finish`. Both
  are on the same `DigestCtx` type — there is no separate XOF context type.
- **Property queries** (`fips=yes`) can be passed as the `props` argument to `fetch`
  or `fetch_in` to restrict which implementation is selected.
