# Parameters

## Overview

OpenSSL 3.x passes configuration to algorithms and contexts through arrays of `OSSL_PARAM`
structures. Each entry is a key-value pair. The `ParamBuilder<'a>` type provides a fluent,
typed API for constructing these arrays.

Most callers never need `ParamBuilder` directly — it is used internally by algorithm
constructors and KDF builders. You need it when:
- Setting AEAD tag length or AAD before cipher operations
- Configuring RSA-OAEP padding mode and digest
- Passing scrypt/PBKDF2 parameters at derive time
- Customising KMAC with a customisation string

## `ParamBuilder<'a>`

```rust
pub struct ParamBuilder<'a> { /* OSSL_PARAM_BLD* */ }

impl<'a> ParamBuilder<'a> {
    /// Allocate a new empty builder. Returns Err on OOM.
    pub fn new() -> Result<Self, ErrorStack>;

    // Integer parameters — values are copied into builder-internal storage
    pub fn push_int(self, key: &CStr, val: i32)    -> Result<Self, ErrorStack>;
    pub fn push_uint(self, key: &CStr, val: u32)   -> Result<Self, ErrorStack>;
    pub fn push_uint64(self, key: &CStr, val: u64) -> Result<Self, ErrorStack>;
    pub fn push_size(self, key: &CStr, val: usize) -> Result<Self, ErrorStack>;

    // Octet string — copies val into builder-internal storage
    pub fn push_octet_slice(self, key: &CStr, val: &[u8]) -> Result<Self, ErrorStack>;

    // Octet string — stores a pointer into val (zero-copy)
    // The lifetime of the resulting Params<'b> is narrowed to 'b ≤ 'a
    pub fn push_octet_ptr<'b>(self, key: &CStr, val: &'b [u8])
        -> Result<ParamBuilder<'b>, ErrorStack>
    where
        'a: 'b;

    // UTF-8 string — copies val into builder-internal storage
    pub fn push_utf8_string(self, key: &CStr, val: &CStr) -> Result<Self, ErrorStack>;

    // UTF-8 string — accepts a &'static CStr; copies in practice (see notes)
    pub fn push_utf8_ptr(self, key: &CStr, val: &'static CStr) -> Result<Self, ErrorStack>;

    /// Finalise and return the OSSL_PARAM array. Consumes the builder.
    pub fn build(self) -> Result<Params<'a>, ErrorStack>;
}
```

## `Params<'a>`

```rust
pub struct Params<'a> { /* OSSL_PARAM* */ }
```

`Params` is `Send + Sync`. Pass it to any OpenSSL function that accepts `const OSSL_PARAM[]`.
The lifetime `'a` covers any borrowed slice stored via `push_octet_ptr`.

## Copy vs. Pointer Reference

| Method | Copies data? | Use when |
|--------|-------------|---------|
| `push_octet_slice` | **Yes** | Slice may be dropped before `Params` is consumed |
| `push_octet_ptr`   | No | Slice is guaranteed to outlive `Params` |
| `push_utf8_string` | **Yes** | Short runtime strings |
| `push_utf8_ptr`    | No (intent) | `'static` string literals like `c"oaep"` |
| `push_int/uint/…`  | n/a | Integer values always copied |

> **Note on `push_utf8_ptr`**: The underlying C function
> `OSSL_PARAM_BLD_push_utf8_ptr` is not reliably available across OpenSSL builds.
> This method falls back to `push_utf8_string`, which copies. The `'static`
> signature documents intent; the copy of a short literal is negligible.

## RSA-OAEP Example

```rust
use native_ossl::params::ParamBuilder;

let oaep = ParamBuilder::new()?
    .push_utf8_ptr(c"pad-mode",    c"oaep")?
    .push_utf8_ptr(c"oaep-digest", c"SHA-256")?
    .build()?;

let mut enc = PkeyEncryptCtx::new(&pub_key, Some(&oaep))?;
```

## AEAD Tag Length Example

```rust
// AES-128-CCM requires the tag length to be set before any data
let tag_params = ParamBuilder::new()?
    .push_size(c"tag-len", 16)?
    .build()?;

let mut enc = AeadEncryptCtx::new(&alg, &key, &nonce, Some(&tag_params))?;
```

## Design Notes

- **`ParamBuilder::new()` returns `Result`** — unlike typical builders, `OSSL_PARAM_BLD`
  can fail to allocate immediately. Always propagate with `?`.
- **Builder consumes `self` on each push** — if a push fails, the builder is dropped and
  the error returned. There is no way to recover a partially-constructed builder.
- **`build()` uses `mem::forget`** — to prevent double-free after transferring the raw
  pointer to `OSSL_PARAM_BLD_to_param`.
- **`OSSL_PARAM_END` is automatic** — `OSSL_PARAM_BLD_to_param` appends the terminator.
  Never add it manually.
