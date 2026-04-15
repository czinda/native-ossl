# Library Context (`OSSL_LIB_CTX`)

## OpenSSL Model

`OSSL_LIB_CTX` is OpenSSL 3.x's mechanism for isolating multiple library
instances inside a single process.  Each context has its own:

- **Provider registry** — load FIPS, default, legacy, or custom providers independently
- **DRBG hierarchy** — separate random-number generators per context
- **Configuration** — different `openssl.cnf` files per context
- **Algorithm cache** — `EVP_*_fetch` results are cached per context

The global default context is used when `NULL` is passed to any `_ex` function.
This is sufficient for most applications.  An explicit `OSSL_LIB_CTX` is needed when:

1. Running a FIPS-validated operation set alongside non-FIPS operations in the same process
2. Isolating library configuration between independently operating components
3. Testing — spin up a context, configure it, tear it down without affecting global state

Relevant header: `/usr/include/openssl/crypto.h`

```c
OSSL_LIB_CTX *OSSL_LIB_CTX_new(void);
void          OSSL_LIB_CTX_free(OSSL_LIB_CTX *ctx);
// No public up_ref — Rust Arc manages lifetime.

int OSSL_LIB_CTX_load_config(OSSL_LIB_CTX *ctx, const char *config_file);

// Provider loading
OSSL_PROVIDER *OSSL_PROVIDER_load(OSSL_LIB_CTX *libctx, const char *name);
OSSL_PROVIDER *OSSL_PROVIDER_try_load(OSSL_LIB_CTX *libctx, const char *name, int retain_fallbacks);
int            OSSL_PROVIDER_unload(OSSL_PROVIDER *prov);
int            OSSL_PROVIDER_available(OSSL_LIB_CTX *libctx, const char *name);

// Every *_fetch and *_new_ex function also takes OSSL_LIB_CTX *:
EVP_CIPHER *EVP_CIPHER_fetch(OSSL_LIB_CTX *, const char *algorithm, const char *properties);
EVP_MD     *EVP_MD_fetch    (OSSL_LIB_CTX *, const char *algorithm, const char *properties);
EVP_MAC    *EVP_MAC_fetch   (OSSL_LIB_CTX *, const char *algorithm, const char *properties);
EVP_RAND   *EVP_RAND_fetch  (OSSL_LIB_CTX *, const char *algorithm, const char *properties);
EVP_PKEY_CTX *EVP_PKEY_CTX_new_from_name(OSSL_LIB_CTX *, const char *name, const char *propq);
SSL_CTX    *SSL_CTX_new_ex  (OSSL_LIB_CTX *, const char *propq, const SSL_METHOD *);
X509       *X509_new_ex     (OSSL_LIB_CTX *, const char *propq);
```

## Rust Types

### `LibCtx` — isolated library context

`OSSL_LIB_CTX` has no public `up_ref`, so it cannot be managed with OpenSSL's own
reference counting.  Rust `Arc<LibCtx>` serves the same purpose: the context is freed
(via `OSSL_LIB_CTX_free`) only when the last `Arc` clone is dropped.

Algorithm descriptors and keys fetched from a non-default context store a clone of the
`Arc<LibCtx>` to guarantee the context outlives them.

```rust
pub struct LibCtx {
    ptr: *mut sys::OSSL_LIB_CTX,
}

impl LibCtx {
    /// Create a new, empty library context.
    pub fn new() -> Result<Self, ErrorStack>;

    /// Load an OpenSSL configuration file into this context.
    /// Equivalent to OSSL_LIB_CTX_load_config.
    pub fn load_config(&mut self, path: &Path) -> Result<(), ErrorStack>;

    /// Load a named provider (e.g. "fips", "default", "base", "legacy").
    /// Returns the loaded provider; drop it to unload.
    pub fn load_provider(&mut self, name: &CStr) -> Result<Provider, ErrorStack>;

    /// Check whether a provider is available (loaded) in this context.
    pub fn provider_available(&self, name: &CStr) -> bool;

    pub(crate) fn as_ptr(&self) -> *mut sys::OSSL_LIB_CTX;
}

impl Drop for LibCtx {
    fn drop(&mut self) {
        // SAFETY: ptr is non-null (invariant from new()); no other Rust code
        // holds a raw pointer to this context because all dependents hold an
        // Arc<LibCtx> which keeps this object alive.
        unsafe { sys::OSSL_LIB_CTX_free(self.ptr) };
    }
}

unsafe impl Send for LibCtx {}
unsafe impl Sync for LibCtx {}
```

### `Provider` — loaded provider handle

```rust
pub struct Provider {
    ptr: *mut sys::OSSL_PROVIDER,
}

impl Drop for Provider {
    fn drop(&mut self) {
        // SAFETY: ptr is non-null; OSSL_PROVIDER_unload is idempotent.
        unsafe { sys::OSSL_PROVIDER_unload(self.ptr) };
    }
}
```

`Provider` does not implement `Clone` — each `Provider` represents a distinct load.
Multiple loads of the same provider name return distinct handles that each unload
independently (OpenSSL tracks a reference count internally).

## Pattern: `fetch` vs `fetch_in`

Every algorithm type that wraps a fetchable C object exposes two constructors:

```rust
/// Fetch from the global default context (NULL libctx).
pub fn fetch(name: &CStr, props: Option<&CStr>) -> Result<Self, ErrorStack>;

/// Fetch from an explicit library context.
/// The `Arc` is cloned and stored internally so the context outlives this value.
pub fn fetch_in(ctx: &Arc<LibCtx>, name: &CStr, props: Option<&CStr>) -> Result<Self, ErrorStack>;
```

Internally, each algorithm descriptor stores `Option<Arc<LibCtx>>`:

```rust
pub struct CipherAlg {
    ptr: *mut EVP_CIPHER,
    // Keeps the LibCtx alive while this descriptor exists.
    // None = global default context.
    _ctx: Option<Arc<LibCtx>>,
}
```

For operations that create sub-contexts from an existing key or algorithm (e.g.
`EVP_PKEY_CTX_new_from_pkey`), the stored `_ctx` is passed through automatically.
The caller never needs to re-supply the `LibCtx` after the initial fetch.

## Usage Examples

```rust
// ── Default context (most applications) ──────────────────────────────────
let alg = CipherAlg::fetch(c"AES-256-GCM", None)?;
let key = KeygenCtx::new(c"RSA")?.generate()?;

// ── Explicit context (FIPS isolation) ────────────────────────────────────
let fips_ctx = Arc::new(LibCtx::new()?);
// Must load both "fips" (validated algorithms) and "base" (encoders/decoders).
let _fips_prov = fips_ctx.load_provider(c"fips")?;
let _base_prov = fips_ctx.load_provider(c"base")?;

// All subsequent fetches and operations use the FIPS provider.
let alg = CipherAlg::fetch_in(&fips_ctx, c"AES-256-GCM", None)?;
// Key loading uses from_pem_in (PEM_read_bio_PrivateKey_ex) to bind to fips_ctx:
let key = Pkey::<Private>::from_pem_in(&fips_ctx, &key_pem)?;
let cert = X509::from_pem_in(&fips_ctx, &cert_pem)?;

// ctx is kept alive by the Arc clones inside alg, key, cert.
// Operations on these values automatically use fips_ctx.
let mut enc = AeadEncryptCtx::new(&alg, &session_key, &nonce, None)?;
```

## Design Notes

- **`Arc<LibCtx>` is the sharing primitive** because `OSSL_LIB_CTX` has no public
  `up_ref`.  Rust's reference counting replaces OpenSSL's.
- **Provider lifetimes**: A `Provider` handle must be kept alive for as long as any
  object fetched from its context is in use.  The idiomatic pattern is to store
  `_prov: Provider` in the same struct that holds `Arc<LibCtx>`.
- **Global default is always safe**: Passing `NULL` to OpenSSL is well-defined and uses
  the process-wide default context, which auto-loads the "default" provider.
- **FIPS + base**: The FIPS provider does not include encoders or decoders (PEM, DER).
  Always load "base" alongside "fips" to enable `from_pem`/`to_der` operations.
- **`propq`**: Most callers pass `None` for property queries.  FIPS-enforced selection
  can also be achieved via the `fips=yes` property string on individual `fetch` calls
  rather than a separate context.
