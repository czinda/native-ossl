# native-ossl: Architecture Overview

## Purpose

`native-ossl` provides idiomatic Rust wrappers around the OpenSSL 3.x C API. The goals, in priority order:

1. **Zero copying** — borrow caller data directly wherever OpenSSL accepts a pointer+length pair; allocate only when the C API demands it.
2. **Minimal transformation** — no re-encoding of data between representations; data stays in its original form at the boundary.
3. **Memory safety** — every C object has exactly one clear Rust owner; no double-frees, no use-after-free.
4. **Ergonomics** — fluent builders for multi-step setup; type-state for preventing misuse at compile time; `Result`-based error propagation.
5. **Property querying** — algorithm descriptors expose metadata (output size, block size, key length ranges) before any stateful context is created.

## Crate Layout

```
native-ossl/                   ← workspace root
├── Cargo.toml                 ← [workspace] members
│
├── native-ossl-sys/           ← raw FFI layer
│   ├── Cargo.toml
│   ├── build.rs               ← pkg-config + bindgen + version cfg flags
│   └── src/lib.rs             ← include!(bindings.rs)
│
└── native-ossl/               ← safe Rust wrappers
    ├── Cargo.toml
    └── src/
        ├── lib.rs             ← re-exports; feature gates
        ├── error.rs           ← Error, ErrorStack, drain_error_stack()
        ├── lib_ctx.rs         ← LibCtx (OSSL_LIB_CTX wrapper), Provider
        ├── params.rs          ← ParamBuilder<'_>, Params<'_>
        ├── bio.rs             ← MemBio, MemBioBuf<'a>, BioBuf
        ├── digest.rs          ← DigestAlg, DigestCtx
        ├── cipher.rs          ← CipherAlg, CipherCtx<Dir>
        ├── mac.rs             ← MacAlg, MacCtx
        ├── pkey.rs            ← Pkey<T>, PkeyCtx, Signer, Verifier, DeriveCtx
        ├── kdf.rs             ← HkdfBuilder, Pbkdf2Builder, ScryptBuilder
        ├── rand.rs            ← Rand, RandCtx
        ├── x509.rs            ← X509, X509Name, X509Builder
        └── ssl.rs             ← SslCtx, Ssl, SslSession, SslIoError
```

## Guiding Principles

### P1 — Own or Borrow, Never Copy Unnecessarily

The C API takes `(const void *data, size_t len)`. Rust `&[u8]` maps directly:

```rust
EVP_DigestUpdate(ctx, data.as_ptr() as *const _, data.len())
```

No `Vec` allocation is needed. Input data is always borrowed (`&[u8]`). Output buffers
are either:
- caller-provided (`&mut [u8]`) — zero-copy into caller's memory, or
- freshly allocated (`Vec<u8>`) — only when the output size is not known at the call site.

#### Two kinds of zero-copy at the DER boundary

**Byte-level zero-copy** — always achievable.  `d2i_*` reads from the caller's pointer
directly; `BIO_new_mem_buf` (used for PEM) borrows the slice pointer.  No intermediate
byte buffer is ever allocated.

**Semantic-level zero-copy** — impossible for keys and ASN.1 objects.  OpenSSL always
builds its own internal representation (parsed ASN.1 tree, BIGNUM fields).  This is
correct: OpenSSL manages key memory independently for zeroization and constant-time
guarantees.  Callers should not expect the parsed `Pkey` or `X509` to share bytes with
the original `&[u8]`.

#### The DER cursor pattern — `&mut &[u8]`

The C `d2i_*` signature returns how many bytes were consumed by advancing `*in`:

```c
X509 *d2i_X509(X509 **a, const unsigned char **in, long len);
//                                              ^^^
//              *in is advanced past the consumed bytes after parsing
```

The Rust equivalent is `&mut &[u8]`.  Every `from_der` method takes a mutable slice
reference so the caller can parse multiple objects from one buffer without any copies:

```rust
// Parse a certificate from a DER slice (full slice consumed):
let cert = X509::from_der(der_bytes)?;

// Parse from PEM (zero-copy read via MemBioBuf):
let cert = X509::from_pem(pem_bytes)?;
```

The output side allocates a fresh `Vec<u8>`:

```rust
let der_bytes = cert.to_der()?;   // query length, allocate, encode
let pem_bytes = cert.to_pem()?;   // similar via MemBio
```

### P2 — Ownership Dictated by Whether `_up_ref` Exists

| C type             | Has `_up_ref`? | Rust ownership        |
|--------------------|---------------|-----------------------|
| `OSSL_LIB_CTX`    | No (public)   | `Arc<LibCtx>` — Rust manages lifetime |
| `EVP_MD_CTX`       | No            | exclusive `Box`-like  |
| `EVP_CIPHER_CTX`   | No            | exclusive             |
| `EVP_PKEY_CTX`     | No            | exclusive             |
| `EVP_MAC_CTX`      | No            | exclusive; `dup()` ok |
| `EVP_RAND_CTX`     | Yes           | `Arc`-wrapped         |
| `BIO`              | Yes           | `Arc`-wrapped         |
| `X509`             | Yes           | `Arc`-wrapped         |
| `EVP_PKEY`         | Yes           | `Arc`-wrapped; carries `Option<Arc<LibCtx>>` |
| `EVP_MD` (alg)     | Fetch-owned   | owned; carries `Option<Arc<LibCtx>>`  |
| `EVP_CIPHER` (alg) | Fetch-owned   | owned; carries `Option<Arc<LibCtx>>`  |

`OSSL_LIB_CTX` has no public `up_ref`. Rust manages shared ownership with
`Arc<LibCtx>`: algorithm descriptors and keys fetched from a non-default context
store a clone of the `Arc` to ensure the context outlives them. When `None`, the
global default context (OpenSSL's implicit `NULL`) is used.

Stateful contexts without `up_ref` must never be shared. All mutating operations take
`&mut self`. This mirrors the OpenSSL contract: do not call `EVP_DigestUpdate` from
two threads on the same `EVP_MD_CTX`.

### P3 — Borrowed Pointers Are Lifetime-Bound

Functions named `get0_*` in OpenSSL return internal borrowed pointers. These are
never stored in Rust beyond the lifetime of the parent object:

```rust
impl DigestCtx {
    pub fn algorithm(&self) -> &DigestAlg { /* lifetime of &self */ }
}
```

Functions named `get1_*` increment a reference count and return an owned value.
These become independent owners in Rust.

### P4 — Typestate for Compile-Time Correctness

Where the C API has distinct init functions that lock in a direction or key type,
Rust uses zero-sized marker types:

```rust
pub struct Encrypt;
pub struct Decrypt;
pub struct CipherCtx<Dir> { /* ... */ }

impl CipherCtx<Encrypt> { pub fn update(&mut self, ...) }
impl CipherCtx<Decrypt> { pub fn update(&mut self, ...) }
// Cannot call encrypt update on a decrypt context
```

Key visibility uses a trait hierarchy:
```rust
pub unsafe trait HasParams {}
pub unsafe trait HasPublic: HasParams {}
pub unsafe trait HasPrivate: HasPublic {}

pub struct Public;
pub struct Private;

unsafe impl HasPublic for Public {}
unsafe impl HasPrivate for Private {}
unsafe impl<T: HasPublic> HasPublic for T {}
```

### P5 — Fluent Builders for Setup-Heavy Operations

Operations that require several parameters before they can run use a builder:

```rust
HkdfBuilder::new(DigestAlg::Sha256)   // -> HkdfBuilder<'_, NoKey>
    .key(&ikm)                          // -> HkdfBuilder<'_, WithKey>
    .salt(&salt)                        // optional
    .info(&info)                        // optional
    .derive(&mut okm)?;                 // writes into caller buffer
```

Builders hold borrowed references (lifetimes prevent use-after-free). No data is
copied until the final `derive()`/`build()` call, and even then only when the C API
requires it.

### P6 — Query Before Create

Algorithm descriptors (`DigestAlg`, `CipherAlg`, `MacAlg`) can be fetched once and
queried for metadata before allocating stateful contexts:

```rust
let alg = DigestAlg::fetch(c"SHA2-256", None)?;
let n = alg.output_len();    // query size before allocating context
let mut buf = vec![0u8; n];
let mut ctx = alg.new_context()?;
ctx.update(data)?;
ctx.finish(&mut buf)?;
```

### P7 — Algorithm Names as `&CStr`

OpenSSL 3.x identifies algorithms by name string (not numeric IDs). Rust uses:
- `c"SHA2-256"` literal syntax (Rust 1.77+) at call sites
- Enum variants (`DigestAlg::Sha256`) converted to `&'static CStr` internally
- `fetch_by_name(name: &CStr, propq: Option<&CStr>)` for non-enumerated algorithms

### P8 — Error Propagation via `ErrorStack`

Every public function that calls into OpenSSL returns `Result<T, ErrorStack>`. On
failure, the full OpenSSL error queue is drained and packed into `ErrorStack`. This
is thread-local and needs no synchronization. See `01-error-handling.md`.

### P9 — Named Structs for Complex Return Types and Multi-Parameter Configurations

When a function would need to return multiple values, use a named struct instead of a
bare tuple. When a function would take more than four parameters (triggering
`clippy::too_many_arguments`) or return a type that would trigger
`clippy::type_complexity`, introduce a named configuration or result struct.

These lints are **never** suppressed at the workspace or module level. The correct fix
is always a struct. Implement `Default` so callers with mostly-default values can use
struct update syntax:

```rust
// Instead of: fn encapsulate(...) -> Result<(Vec<u8>, Vec<u8>), ErrorStack>
pub struct EncapResult {
    pub wrapped_key: Vec<u8>,
    pub shared_secret: Vec<u8>,
}
// encapsulate queries sizes, allocates both buffers, returns them in the struct.
pub fn encapsulate(&mut self) -> Result<EncapResult, ErrorStack>;

// Instead of: fn generate(&mut self, out, strength, prediction_resistance, adin)
pub struct GenerateRequest<'a> {
    pub strength: u32,
    pub prediction_resistance: bool,
    pub additional_input: Option<&'a [u8]>,
}
impl Default for GenerateRequest<'_> {
    fn default() -> Self {
        Self { strength: 256, prediction_resistance: false, additional_input: None }
    }
}
pub fn generate(&mut self, out: &mut [u8], req: &GenerateRequest<'_>) -> Result<(), ErrorStack>;
```

Callers use struct update syntax for conciseness:

```rust
let req = GenerateRequest { prediction_resistance: true, ..Default::default() };
ctx.generate(&mut buf, &req)?;
```

## Dependency Graph

```
native-ossl-sys   (FFI, no safe abstractions)
       ↑
native-ossl       (safe wrappers)
  ├── error       (no deps within crate)
  ├── lib_ctx     (depends: error)
  ├── params      (depends: error)
  ├── bio         (depends: error)
  ├── digest      (depends: error, params, lib_ctx)
  ├── cipher      (depends: error, params, lib_ctx)
  ├── mac         (depends: error, params, lib_ctx)
  ├── pkey        (depends: error, params, bio, lib_ctx)
  ├── kdf         (depends: error, params, pkey)
  ├── rand        (depends: error, params, lib_ctx)
  ├── x509        (depends: error, params, bio, pkey)
  └── ssl         (depends: error, params, bio, pkey, x509, lib_ctx)
```

`lib_ctx` sits at the same level as `params` and `bio` — every module that
calls a C `*_fetch` or `*_new_ex` function may accept an optional `&Arc<LibCtx>`.

## Relationship to Existing Crates

`native-ossl` is intentionally a new crate rather than a fork of `rust-openssl` because:

- It targets OpenSSL 3.x exclusively (no legacy API support needed)
- It prioritises zero-copy buffer handling over high-level convenience types
- It exposes `OSSL_PARAM` builder directly, enabling arbitrary provider parameters

Patterns borrowed from existing crates:
- `kryoptic/ossl` — `build.rs` version detection, `OsslParamBuilder` design
- `rust-openssl` — `HasPrivate`/`HasPublic` marker trait typestate
- `synta-ffi` — thread-local error storage pattern
