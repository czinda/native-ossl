# Digest (Hash Functions)

## OpenSSL Model

Hash operations use two distinct C types:
- `EVP_MD` — the algorithm descriptor (fetched once, reusable, owns algorithm implementation)
- `EVP_MD_CTX` — the stateful context (one per hash computation, exclusive ownership)

Relevant section of `/usr/include/openssl/evp.h`:

```c
// Algorithm lifecycle
EVP_MD *EVP_MD_fetch(OSSL_LIB_CTX *ctx, const char *algorithm, const char *properties);
void    EVP_MD_free(EVP_MD *md);
int     EVP_MD_up_ref(EVP_MD *md);   // Returns 1 on success

// Algorithm properties (queryable without a context)
int EVP_MD_get_size(const EVP_MD *md);        // output length in bytes
int EVP_MD_get_block_size(const EVP_MD *md);  // block size in bytes
int EVP_MD_get_type(const EVP_MD *md);        // NID

// Context lifecycle
EVP_MD_CTX *EVP_MD_CTX_new(void);
void        EVP_MD_CTX_free(EVP_MD_CTX *ctx);
// Note: EVP_MD_CTX has NO up_ref — exclusive ownership only
// State clone: EVP_MD_CTX_copy_ex(out_ctx, in_ctx) — copies mid-stream state

// Streaming API
int EVP_DigestInit_ex2(EVP_MD_CTX *ctx, const EVP_MD *type,
                       const OSSL_PARAM params[]);
int EVP_DigestUpdate(EVP_MD_CTX *ctx, const void *d, size_t cnt);
int EVP_DigestFinal_ex(EVP_MD_CTX *ctx, unsigned char *md, unsigned int *s);

// Convenience one-shot
int EVP_Digest(const void *data, size_t count, unsigned char *md,
               unsigned int *size, const EVP_MD *type, ENGINE *impl);

// Borrowed accessor (do not free)
const EVP_MD *EVP_MD_CTX_get0_md(const EVP_MD_CTX *ctx);
```

## Rust Types

### `DigestAlg` — algorithm descriptor

```rust
pub struct DigestAlg {
    ptr: *mut EVP_MD,
}

impl DigestAlg {
    /// Fetch algorithm by name from the global default library context.
    /// `name`: e.g. c"SHA2-256", c"SHA2-512", c"SHA3-256"
    /// `props`: optional property query string (e.g. c"fips=yes"); pass None for default
    pub fn fetch(name: &CStr, props: Option<&CStr>) -> Result<Self, ErrorStack>;

    /// Fetch from an explicit library context.
    /// The `Arc` is cloned and stored so the context outlives this descriptor.
    pub fn fetch_in(
        ctx: &Arc<LibCtx>,
        name: &CStr,
        props: Option<&CStr>,
    ) -> Result<Self, ErrorStack>;

    /// Output length in bytes (e.g. 32 for SHA-256).
    /// Queryable without creating a context.
    pub fn output_len(&self) -> usize;

    /// Block size in bytes (e.g. 64 for SHA-256).
    pub fn block_size(&self) -> usize;

    /// NID (numeric identifier); rarely needed, prefer name-based dispatch.
    pub fn nid(&self) -> i32;

    /// Create a new stateful context for this algorithm.
    pub fn new_context(&self) -> Result<DigestCtx, ErrorStack>;

    pub(crate) fn as_ptr(&self) -> *const EVP_MD;
}

impl Clone for DigestAlg {
    fn clone(&self) -> Self {
        unsafe { EVP_MD_up_ref(self.ptr) };  // panics on failure (OOM)
        DigestAlg { ptr: self.ptr }
    }
}

impl Drop for DigestAlg {
    fn drop(&mut self) { unsafe { EVP_MD_free(self.ptr) }; }
}

unsafe impl Send for DigestAlg {}
unsafe impl Sync for DigestAlg {}
```

**Why `Clone` via `up_ref`**: `EVP_MD` is a fetched algorithm object; `EVP_MD_up_ref`
increments its refcount. Both clones call `EVP_MD_free` in `Drop`, which decrements.
The OpenSSL library itself handles the actual deallocation when the count reaches zero.

### `DigestCtx` — stateful context

```rust
pub struct DigestCtx {
    ptr: *mut EVP_MD_CTX,
    // No lifetime parameter — DigestAlg is not borrowed by the context.
    // EVP_DigestInit_ex2 stores the algorithm inside the C context; the Rust
    // DigestAlg wrapper is not referenced after init.
}

impl DigestCtx {
    /// Feed data into the ongoing hash computation.
    /// May be called multiple times; zero-copy from caller's slice.
    pub fn update(&mut self, data: &[u8]) -> Result<(), ErrorStack>;

    /// Finalise the hash and write the output into `out`.
    /// `out` must be at least `alg.output_len()` bytes.
    /// Returns the number of bytes written.
    pub fn finish(&mut self, out: &mut [u8]) -> Result<usize, ErrorStack>;

    /// Finalise with XOF (extendable-output) mode.
    ///
    /// Used by SHAKE-128, SHAKE-256.  `out.len()` determines the output length.
    /// Calls `EVP_DigestFinalXOF`.
    pub fn finish_xof(&mut self, out: &mut [u8]) -> Result<(), ErrorStack>;

    /// Fork the current mid-stream state into a new context.
    ///
    /// Equivalent to `EVP_MD_CTX_copy_ex` — a deep copy of the context state.
    /// Named `fork` (not `clone`) to signal the operation may be expensive.
    pub fn fork(&self) -> Result<DigestCtx, ErrorStack>;
}

impl Drop for DigestCtx {
    fn drop(&mut self) { unsafe { EVP_MD_CTX_free(self.ptr) }; }
}

// EVP_MD_CTX has no up_ref — DigestCtx is !Clone.
unsafe impl Send for DigestCtx {}
```

**No `'alg` lifetime**: `EVP_DigestInit_ex2` internalises the algorithm pointer inside
the `EVP_MD_CTX`; OpenSSL manages the algorithm's lifetime from that point.  The Rust
`DigestAlg` wrapper need not outlive the context.

**No `reset()` or `algorithm()`**: These methods were planned but not implemented.  For
a new computation, create a fresh context via `alg.new_context()`.

## Convenience Functions

```rust
impl DigestAlg {
    /// One-shot hash: hash `data` and write result into `out`.
    /// `out` must be at least `self.output_len()` bytes.
    pub fn digest(&self, data: &[u8], out: &mut [u8]) -> Result<usize, ErrorStack>;

    /// One-shot hash returning owned Vec.
    pub fn digest_to_vec(&self, data: &[u8]) -> Result<Vec<u8>, ErrorStack>;
}
```

The `digest_to_vec` variant allocates a `Vec` of the correct size, calls `EVP_Digest`,
and returns it. The `digest` variant writes into a caller-provided buffer (zero-allocation
path).

## Common Algorithm Names

| Enum variant        | OpenSSL name string | Output bytes |
|---------------------|---------------------|-------------|
| `Sha256`            | `c"SHA2-256"`       | 32           |
| `Sha384`            | `c"SHA2-384"`       | 48           |
| `Sha512`            | `c"SHA2-512"`       | 64           |
| `Sha3_256`          | `c"SHA3-256"`       | 32           |
| `Sha3_512`          | `c"SHA3-512"`       | 64           |
| `Sha1`              | `c"SHA1"`           | 20           |
| `Md5` (deprecated)  | `c"MD5"`            | 16           |
| `Shake128`          | `c"SHAKE128"`       | variable     |
| `Shake256`          | `c"SHAKE256"`       | variable     |
| `Sm3`               | `c"SM3"`            | 32           |

For XOF algorithms (SHAKE128/256), use `DigestCtx::finish_xof(&mut [u8])` instead of
`finish`.  The caller's slice length determines the output length.  There is no separate
`DigestCtxXof` type.

## Usage Example

```rust
// Fetch once, reuse across calls
let alg = DigestAlg::fetch(c"SHA2-256", None)?;
assert_eq!(alg.output_len(), 32);

let mut buf = [0u8; 32];

// Streaming
let mut ctx = alg.new_context()?;
ctx.update(b"hello ")?;
ctx.update(b"world")?;
ctx.finish(&mut buf)?;

// One-shot
alg.digest(b"hello world", &mut buf)?;

// Fork mid-stream
let mut ctx = alg.new_context()?;
ctx.update(b"common prefix")?;
let mut fork_ctx = ctx.fork()?;  // deep copy of context state
ctx.update(b" path A")?;
fork_ctx.update(b" path B")?;
```

## Design Notes

- **No `Clone` for `DigestCtx`** — use `fork()` which calls `EVP_MD_CTX_copy_ex`.
  `Clone` would imply independent ownership, but copying a context requires an explicit
  C call; naming it `fork` is more honest.
- **No `reset()` method** — after `finish`, create a new context with `alg.new_context()`
  rather than attempting to reset the old one.
- **`EVP_DigestFinal_ex` vs `EVP_DigestFinalXOF`** — regular algorithms use the former
  (fixed output length), XOF algorithms use `finish_xof` which calls the latter (caller
  specifies output length via slice length).  Both are on the same `DigestCtx` type.
- **No `'alg` lifetime on `DigestCtx`** — `EVP_DigestInit_ex2` stores the algorithm
  pointer inside the C context.  OpenSSL holds the reference; the Rust `DigestAlg`
  wrapper can be dropped independently.
- **Output length as `usize`** — `EVP_MD_get_size` returns `int` in C; the Rust wrapper
  converts and returns `usize` (guaranteed non-negative for valid algorithms).
