# KDF — Key Derivation Functions

## OpenSSL Model

Key derivation in OpenSSL 3.x is performed via the **`EVP_KDF` API** (not `EVP_PKEY_CTX`).
`EVP_KDF_CTX` is fetched by algorithm name and parameterised with an `OSSL_PARAM` array.

Relevant header: `/usr/include/openssl/kdf.h`

```c
EVP_KDF     *EVP_KDF_fetch(OSSL_LIB_CTX *libctx, const char *algorithm,
                            const char *properties);
void         EVP_KDF_free(EVP_KDF *kdf);

EVP_KDF_CTX *EVP_KDF_CTX_new(EVP_KDF *kdf);
void         EVP_KDF_CTX_free(EVP_KDF_CTX *ctx);

int          EVP_KDF_derive(EVP_KDF_CTX *ctx, unsigned char *key, size_t keylen,
                             const OSSL_PARAM params[]);
```

## Rust Types

### `KdfAlg` — algorithm descriptor

```rust
pub struct KdfAlg {
    ptr: *mut sys::EVP_KDF,
}

impl KdfAlg {
    /// Fetch by name from the global default library context.
    /// Common names: `c"HKDF"`, `c"PBKDF2"`, `c"SCRYPT"`, `c"TLS13-KDF"`.
    pub fn fetch(name: &CStr) -> Result<Self, ErrorStack>;
}

impl Drop for KdfAlg { /* EVP_KDF_free */ }
unsafe impl Send for KdfAlg {}
unsafe impl Sync for KdfAlg {}
```

### `KdfCtx` — derivation context

```rust
pub struct KdfCtx {
    ptr: *mut sys::EVP_KDF_CTX,
}

impl KdfCtx {
    pub fn new(alg: &KdfAlg) -> Result<Self, ErrorStack>;

    /// Derive key material.  Parameters are supplied at call time.
    pub fn derive(&mut self, out: &mut [u8], params: &Params<'_>) -> Result<(), ErrorStack>;
}

impl Drop for KdfCtx { /* EVP_KDF_CTX_free */ }
unsafe impl Send for KdfCtx {}
```

### `HkdfMode`

```rust
#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub enum HkdfMode {
    #[default]
    ExtractAndExpand,  // RFC 5869 §2 two-step (default)
    ExtractOnly,       // output is the PRK
    ExpandOnly,        // input must already be a PRK
}
```

`HkdfMode` maps to the `EVP_KDF_HKDF_MODE_*` integer constants via an internal
`as_uint()` helper (not an `as` cast — avoids integer truncation risk).

## Typed Builders

All builders hold borrowed slices (`&'a [u8]`) and are consumed by `derive` / `derive_to_vec`.

### `HkdfBuilder<'a>`

```rust
pub struct HkdfBuilder<'a> {
    digest: &'a DigestAlg,
    key:    Option<&'a [u8]>,
    salt:   Option<&'a [u8]>,
    info:   Option<&'a [u8]>,
    mode:   HkdfMode,
}

impl<'a> HkdfBuilder<'a> {
    pub fn new(digest: &'a DigestAlg) -> Self;   // no allocation
    pub fn key(self, key: &'a [u8])   -> Self;
    pub fn salt(self, salt: &'a [u8]) -> Self;
    pub fn info(self, info: &'a [u8]) -> Self;
    pub fn mode(self, mode: HkdfMode) -> Self;

    /// Derive into caller-provided buffer.
    pub fn derive(self, out: &mut [u8]) -> Result<(), ErrorStack>;
    /// Derive `len` bytes into a fresh `Vec<u8>`.
    pub fn derive_to_vec(self, len: usize) -> Result<Vec<u8>, ErrorStack>;
}
```

**Internal flow**: `derive` fetches `KdfAlg::fetch(c"HKDF")`, builds a `Params` with
`push_utf8_string(c"digest")`, `push_uint(c"mode")`, and `push_octet_slice` for
key/salt/info, then calls `KdfCtx::new(&alg)?.derive(out, &params)`.

### `Pbkdf2Builder<'a>`

```rust
pub struct Pbkdf2Builder<'a> {
    digest:     &'a DigestAlg,
    password:   &'a [u8],
    salt:       &'a [u8],
    iterations: u32,
}

impl<'a> Pbkdf2Builder<'a> {
    pub fn new(digest: &'a DigestAlg, password: &'a [u8], salt: &'a [u8]) -> Self;
    pub fn iterations(self, n: u32) -> Self;

    pub fn derive(self, out: &mut [u8]) -> Result<(), ErrorStack>;
    pub fn derive_to_vec(self, len: usize) -> Result<Vec<u8>, ErrorStack>;
}
```

Parameters pushed as `push_octet_slice` for password/salt (copies), `push_uint` for
iterations, `push_utf8_string` for digest name.

### `ScryptParams`

Cost parameters for scrypt are grouped into a named struct rather than individual
builder methods, making it harder to accidentally omit one.

```rust
pub struct ScryptParams {
    pub n: u64,   // CPU/memory cost; must be a power of 2
    pub r: u32,   // block size factor
    pub p: u32,   // parallelization factor
}

impl Default for ScryptParams {
    fn default() -> Self {
        ScryptParams { n: 16384, r: 8, p: 1 }  // OWASP-recommended minimums
    }
}
```

### `ScryptBuilder<'a>`

```rust
pub struct ScryptBuilder<'a> {
    password: &'a [u8],
    salt:     &'a [u8],
    params:   ScryptParams,
}

impl<'a> ScryptBuilder<'a> {
    pub fn new(password: &'a [u8], salt: &'a [u8]) -> Self;  // uses ScryptParams::default()
    pub fn params(self, params: ScryptParams) -> Self;

    pub fn derive(self, out: &mut [u8]) -> Result<(), ErrorStack>;
    pub fn derive_to_vec(self, len: usize) -> Result<Vec<u8>, ErrorStack>;
}
```

## Algorithm Name Reference

| Builder / type      | `EVP_KDF` name | RFC / Standard    |
|---------------------|----------------|-------------------|
| `HkdfBuilder`       | `c"HKDF"`      | RFC 5869          |
| `Pbkdf2Builder`     | `c"PBKDF2"`    | PKCS #5 / RFC 8018|
| `ScryptBuilder`     | `c"SCRYPT"`    | RFC 7914          |
| (direct `KdfCtx`)   | `c"TLS13-KDF"` | RFC 8446          |
| (direct `KdfCtx`)   | `c"SSKDF"`     | NIST SP 800-56Cr2 |
| (direct `KdfCtx`)   | `c"X963KDF"`   | ANSI X9.63        |

For algorithms without a typed builder, use `KdfAlg::fetch` + `KdfCtx` directly.

## Design Notes

- **`EVP_KDF` not `EVP_PKEY_CTX`**: earlier planning assumed `EVP_PKEY_CTX` in derive
  mode. The implementation uses the purpose-built `EVP_KDF` API, which has a cleaner
  parameter interface and is the recommended path in OpenSSL 3.x.
- **Builders are `!Clone`** — consumed by `derive`.  Create a new builder for each
  derivation to prevent accidental parameter reuse.
- **No context stored in builder** — builders hold only borrowed slices and a
  reference to the digest algorithm.  `KdfAlg` and `KdfCtx` are created inside
  `derive()` and freed when it returns.  This avoids any lifetime entanglement between
  the builder and the EVP context.
- **`ScryptParams` grouping** — scrypt has three interdependent cost parameters;
  grouping them prevents the easy mistake of passing them in wrong order.
- **`HkdfMode::as_uint()`** — mode is converted to `u32` via a `match` expression,
  not an `as` cast. OpenSSL mode constants are `0`, `1`, `2` and are passed via
  `push_uint(c"mode", mode.as_uint())`.
- **PBKDF2 minimum iteration count**: RFC 2898 recommends ≥ 1000; NIST recommends ≥
  10000 for password hashing. No minimum is enforced by this wrapper; callers choose.
- **SCRYPT memory limit**: the `maxmem_bytes` parameter defaults to OpenSSL's built-in
  limit (32 MiB). This wrapper does not expose it; the default is sufficient for the
  standard N/r/p defaults. Increase `N` gradually within the default memory budget.
