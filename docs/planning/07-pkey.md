# EVP_PKEY — Asymmetric Keys and Operations

## OpenSSL Model

Asymmetric key operations all go through `EVP_PKEY` (the key object) and `EVP_PKEY_CTX`
(the operation context). OpenSSL 3.x uses `EVP_PKEY_CTX` for generation, signing,
verification, key derivation, and encryption.

Relevant sections of `/usr/include/openssl/evp.h`:

```c
// Key lifecycle
void EVP_PKEY_free(EVP_PKEY *pkey);
int  EVP_PKEY_up_ref(EVP_PKEY *pkey);  // returns 1 on success

// Key properties (no context needed)
int  EVP_PKEY_get_bits(const EVP_PKEY *pkey);           // key size in bits
int  EVP_PKEY_get_security_bits(const EVP_PKEY *pkey);  // security level in bits
int  EVP_PKEY_is_a(const EVP_PKEY *pkey, const char *name); // type check
int  EVP_PKEY_eq(const EVP_PKEY *a, const EVP_PKEY *b);     // public component equality

// Context lifecycle (no up_ref — exclusive ownership)
EVP_PKEY_CTX *EVP_PKEY_CTX_new_from_name(OSSL_LIB_CTX *libctx,
                                           const char *name, const char *propq);
EVP_PKEY_CTX *EVP_PKEY_CTX_new_from_pkey(OSSL_LIB_CTX *libctx,
                                           EVP_PKEY *pkey, const char *propq);
void          EVP_PKEY_CTX_free(EVP_PKEY_CTX *ctx);

// Context parameters
int EVP_PKEY_CTX_set_params(EVP_PKEY_CTX *ctx, const OSSL_PARAM params[]);
int EVP_PKEY_CTX_get_params(EVP_PKEY_CTX *ctx, OSSL_PARAM params[]);

// Key generation
int EVP_PKEY_keygen_init(EVP_PKEY_CTX *ctx);
int EVP_PKEY_keygen(EVP_PKEY_CTX *ctx, EVP_PKEY **ppkey);

// Signing / verification (with digest via EVP_MD_CTX)
int EVP_DigestSignInit_ex(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx,
                           const char *mdname, OSSL_LIB_CTX *libctx,
                           const char *props, EVP_PKEY *pkey,
                           const OSSL_PARAM params[]);
int EVP_DigestSignUpdate(EVP_MD_CTX *ctx, const void *data, size_t dsize);
int EVP_DigestSignFinal(EVP_MD_CTX *ctx, unsigned char *sigret, size_t *siglen);
int EVP_DigestSign(EVP_MD_CTX *ctx, unsigned char *sigret, size_t *siglen,
                   const unsigned char *tbs, size_t tbslen);  // one-shot
int EVP_DigestVerifyInit_ex(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx,
                             const char *mdname, OSSL_LIB_CTX *libctx,
                             const char *props, EVP_PKEY *pkey,
                             const OSSL_PARAM params[]);
int EVP_DigestVerifyUpdate(EVP_MD_CTX *ctx, const void *data, size_t dsize);
int EVP_DigestVerifyFinal(EVP_MD_CTX *ctx, const unsigned char *sig, size_t siglen);
int EVP_DigestVerify(EVP_MD_CTX *ctx, const unsigned char *sigret, size_t siglen,
                     const unsigned char *tbs, size_t tbslen);  // one-shot

// Key derivation (ECDH, X25519, X448, DH)
int EVP_PKEY_derive_init(EVP_PKEY_CTX *ctx);
int EVP_PKEY_derive_set_peer(EVP_PKEY_CTX *ctx, EVP_PKEY *peer);
int EVP_PKEY_derive(EVP_PKEY_CTX *ctx, unsigned char *key, size_t *keylen);

// RSA-OAEP / RSA-PKCS1 encryption
int EVP_PKEY_encrypt_init(EVP_PKEY_CTX *ctx);
int EVP_PKEY_encrypt(EVP_PKEY_CTX *ctx, unsigned char *out, size_t *outlen,
                     const unsigned char *in, size_t inlen);
int EVP_PKEY_decrypt_init(EVP_PKEY_CTX *ctx);
int EVP_PKEY_decrypt(EVP_PKEY_CTX *ctx, unsigned char *out, size_t *outlen,
                     const unsigned char *in, size_t inlen);

// KEM
int EVP_PKEY_encapsulate_init(EVP_PKEY_CTX *ctx, const OSSL_PARAM params[]);
int EVP_PKEY_encapsulate(EVP_PKEY_CTX *ctx,
                          unsigned char *wrappedkey, size_t *wrappedkeylen,
                          unsigned char *genkey, size_t *genkeylen);
int EVP_PKEY_decapsulate_init(EVP_PKEY_CTX *ctx, const OSSL_PARAM params[]);
int EVP_PKEY_decapsulate(EVP_PKEY_CTX *ctx,
                          unsigned char *unwrappedkey, size_t *unwrappedkeylen,
                          const unsigned char *wrappedkey, size_t wrappedkeylen);

// DER / PEM I/O
EVP_PKEY *PEM_read_bio_PrivateKey(BIO *bp, EVP_PKEY **x, pem_password_cb *cb, void *u);
EVP_PKEY *PEM_read_bio_PrivateKey_ex(BIO *bp, EVP_PKEY **x, pem_password_cb *cb, void *u,
                                      OSSL_LIB_CTX *libctx, const char *propq);
int        PEM_write_bio_PrivateKey(BIO *bp, const EVP_PKEY *key, ...);
EVP_PKEY *PEM_read_bio_PUBKEY(BIO *bp, EVP_PKEY **x, pem_password_cb *cb, void *u);
int        PEM_write_bio_PUBKEY(BIO *bp, const EVP_PKEY *key);
EVP_PKEY *d2i_PrivateKey_bio(BIO *bp, EVP_PKEY **a);
EVP_PKEY *d2i_PUBKEY_bio(BIO *bp, EVP_PKEY **a);
int        i2d_PUBKEY(const EVP_PKEY *a, unsigned char **out);
```

## Key Visibility Typestate

```rust
/// Marker for a key that carries only public-key material.
pub struct Public;
/// Marker for a key that carries both public and private material.
pub struct Private;
/// Marker for DH/DSA key parameters (no key material).
pub struct Params;

/// Sealed trait hierarchy for compile-time visibility enforcement.
mod sealed {
    pub trait HasParams {}
    impl HasParams for super::Public {}
    impl HasParams for super::Private {}
    impl HasParams for super::Params {}

    pub trait HasPublic: HasParams {}
    impl HasPublic for super::Public {}
    impl HasPublic for super::Private {}

    pub trait HasPrivate: HasPublic {}
    impl HasPrivate for super::Private {}
}

// Public re-exports (blanket impls over sealed traits)
pub trait HasParams: sealed::HasParams {}
impl<T: sealed::HasParams> HasParams for T {}

pub trait HasPublic: sealed::HasPublic {}
impl<T: sealed::HasPublic> HasPublic for T {}

pub trait HasPrivate: sealed::HasPrivate {}
impl<T: sealed::HasPrivate> HasPrivate for T {}
```

### `Pkey<T>` — key container

```rust
pub struct Pkey<T> {
    ptr: *mut sys::EVP_PKEY,
    _role: PhantomData<T>,
    // NOTE: no LibCtx stored — operations use whichever context the key was
    // created with internally.  LibCtx awareness is enforced at load time via
    // from_pem_in / PEM_read_bio_PrivateKey_ex.
}

impl<T: HasParams> Pkey<T> {
    /// Key size in bits (e.g. 2048 for RSA-2048, 256 for P-256 / Ed25519).
    pub fn bits(&self) -> u32;
    /// Security level in bits.
    pub fn security_bits(&self) -> u32;
    /// Check algorithm type by name (e.g. `c"RSA"`, `c"EC"`, `c"ED25519"`).
    pub fn is_a(&self, name: &CStr) -> bool;
    /// Compare the public components of two keys for equality (`EVP_PKEY_eq`).
    /// Returns `true` if both keys carry identical public-key material.
    /// Both `self` and `other` must satisfy `HasPublic`.
    pub fn public_eq<U: HasPublic>(&self, other: &Pkey<U>) -> bool
    where T: HasPublic;

    /// Export public key as DER (SubjectPublicKeyInfo).
    pub fn public_key_to_der(&self) -> Result<Vec<u8>, ErrorStack>
    where T: HasPublic;
}

impl<T> Clone for Pkey<T> { /* EVP_PKEY_up_ref */ }
impl<T> Drop for Pkey<T>  { /* EVP_PKEY_free */ }
unsafe impl<T> Send for Pkey<T> {}
unsafe impl<T> Sync for Pkey<T> {}
```

**`Pkey<Private>` can be used wherever `Pkey<Public>` is needed** via the
`HasPublic: HasParams` trait hierarchy. There is no `as_public()` downcast method;
use `From<Pkey<Private>> for Pkey<Public>` which calls `EVP_PKEY_up_ref`:

```rust
impl From<Pkey<Private>> for Pkey<Public> {
    fn from(k: Pkey<Private>) -> Self { /* EVP_PKEY_up_ref + transmute marker */ }
}
```

## Key Loading / Serialization

### Private key

```rust
impl Pkey<Private> {
    /// Load from PEM bytes (PKCS#8 or traditional format).
    pub fn from_pem(pem: &[u8]) -> Result<Self, ErrorStack>;

    /// Load from PEM using an explicit library context.
    /// Uses `PEM_read_bio_PrivateKey_ex` so algorithm fetch uses `ctx`'s providers.
    pub fn from_pem_in(ctx: &Arc<LibCtx>, pem: &[u8]) -> Result<Self, ErrorStack>;

    /// Load from DER bytes (PKCS#8 or traditional, auto-detected).
    /// Uses `d2i_PrivateKey_bio` via a `MemBioBuf` — no byte copy.
    pub fn from_der(der: &[u8]) -> Result<Self, ErrorStack>;

    /// Serialize to PEM (PKCS#8 `BEGIN PRIVATE KEY`).
    pub fn to_pem(&self) -> Result<Vec<u8>, ErrorStack>;
}
```

**`from_pem_in` for `Pkey<Public>` is not implemented** — `PEM_read_bio_PUBKEY_ex`
does not exist in OpenSSL 3.5. Use `from_pem` and pass the libctx through the
private key load instead.

### Public key

```rust
impl Pkey<Public> {
    /// Load from PEM (SubjectPublicKeyInfo or RSA public key format).
    pub fn from_pem(pem: &[u8]) -> Result<Self, ErrorStack>;

    /// Load from DER (SubjectPublicKeyInfo).
    pub fn from_der(der: &[u8]) -> Result<Self, ErrorStack>;

    /// Serialize to PEM.
    pub fn to_pem(&self) -> Result<Vec<u8>, ErrorStack>;
}
```

Both `from_der` methods take `&[u8]` — they use `MemBioBuf` internally (backed by
`BIO_new_mem_buf`), which reads directly from the caller's slice without copying.
There is **no `&mut &[u8]` cursor API** — the wrapper consumes the entire slice.

## Key Generation

```rust
/// Context for generating asymmetric key pairs (`EVP_PKEY_CTX` in keygen mode).
pub struct KeygenCtx {
    ptr: *mut sys::EVP_PKEY_CTX,
}

impl KeygenCtx {
    /// Create a keygen context for the named algorithm.
    ///
    /// Calls `EVP_PKEY_CTX_new_from_name` with `libctx=NULL` (global default),
    /// then `EVP_PKEY_keygen_init`.
    ///
    /// Common names: `c"RSA"`, `c"EC"`, `c"ED25519"`, `c"X25519"`, `c"ML-KEM-768"`.
    pub fn new(name: &CStr) -> Result<Self, ErrorStack>;

    /// Configure parameters before keygen (e.g. RSA bits, EC curve name).
    pub fn set_params(&mut self, params: &Params<'_>) -> Result<(), ErrorStack>;

    /// Generate a new key pair.
    pub fn generate(&mut self) -> Result<Pkey<Private>, ErrorStack>;
}

impl Drop for KeygenCtx { /* EVP_PKEY_CTX_free */ }
```

**No `new_in(ctx)` or convenience constructors**: There is no `generate_rsa()`,
`generate_ed25519()`, etc. Use `KeygenCtx::new(c"ED25519")?.generate()` directly.
For RSA with a specific bit length, call `ctx.set_params(...)` with
`OSSL_PKEY_PARAM_RSA_BITS` before `generate()`.

## Signing and Verification

### `SignInit<'a>` — init parameters

```rust
/// Parameters for creating a [`Signer`] or [`Verifier`].
#[derive(Default)]
pub struct SignInit<'a> {
    /// Digest algorithm, or `None` for pre-hashed / EdDSA one-shot mode.
    /// Resolved to a C string name via `OBJ_nid2sn` at init time.
    pub digest: Option<&'a DigestAlg>,
    /// Optional parameters (e.g. RSA PSS salt length).
    pub params: Option<&'a Params<'a>>,
}
```

`SignInit::default()` sets both fields to `None`, appropriate for Ed25519 / Ed448.

### `Signer` — streaming DigestSign

```rust
/// Streaming `DigestSign` context.
///
/// Internally holds an `EVP_MD_CTX` (as a `DigestCtx`) and an owned clone of
/// the private key.  No lifetime parameter — the key is kept alive via `_key`.
pub struct Signer {
    ctx: DigestCtx,
    _key: Pkey<Private>,
}

impl Signer {
    /// Create a signer from a private key and init parameters.
    ///
    /// Calls `EVP_DigestSignInit_ex`; the digest name (if any) is looked up
    /// with `OBJ_nid2sn`.  Ed25519 requires `digest = None`.
    pub fn new(key: &Pkey<Private>, init: &SignInit<'_>) -> Result<Self, ErrorStack>;

    /// Feed data into the hash. May be called multiple times.
    pub fn update(&mut self, data: &[u8]) -> Result<(), ErrorStack>;

    /// Finalise and return the signature as a `Vec<u8>`.
    ///
    /// Calls `EVP_DigestSignFinal` twice: first with `sigret=NULL` to query
    /// the required size, then again to write the signature.
    ///
    /// Not supported by pure one-shot algorithms such as Ed25519 — use
    /// `sign_oneshot` for those.
    pub fn finish(&mut self) -> Result<Vec<u8>, ErrorStack>;

    /// One-shot sign over `data` (`EVP_DigestSign`).
    ///
    /// Required for algorithms that do not support streaming (Ed25519, Ed448).
    pub fn sign_oneshot(&mut self, data: &[u8]) -> Result<Vec<u8>, ErrorStack>;
}
```

### `Verifier` — streaming DigestVerify

```rust
/// Streaming `DigestVerify` context.
///
/// Mirrors `Signer`: holds a `DigestCtx` and an owned `Pkey<Public>`.
pub struct Verifier {
    ctx: DigestCtx,
    _key: Pkey<Public>,
}

impl Verifier {
    pub fn new(key: &Pkey<Public>, init: &SignInit<'_>) -> Result<Self, ErrorStack>;

    pub fn update(&mut self, data: &[u8]) -> Result<(), ErrorStack>;

    /// Verify `signature` against all data fed via `update`.
    ///
    /// Returns `Ok(true)` if valid, `Ok(false)` if the signature is incorrect,
    /// or `Err` on a fatal OpenSSL error (algorithm mismatch, corrupted context, etc.).
    pub fn verify(&mut self, signature: &[u8]) -> Result<bool, ErrorStack>;

    /// One-shot verify `signature` over `data` (`EVP_DigestVerify`).
    ///
    /// Returns `Ok(true)` / `Ok(false)` / `Err` with the same semantics as `verify`.
    pub fn verify_oneshot(&mut self, data: &[u8], signature: &[u8]) -> Result<bool, ErrorStack>;
}
```

## Key Derivation: `DeriveCtx`

For ECDH, X25519, X448, DH:

```rust
/// Asymmetric key-agreement context (`EVP_PKEY_CTX` in derive mode).
pub struct DeriveCtx {
    ptr: *mut sys::EVP_PKEY_CTX,
}

impl DeriveCtx {
    /// Create from a private key.  Calls `EVP_PKEY_derive_init`.
    pub fn new(key: &Pkey<Private>) -> Result<Self, ErrorStack>;

    /// Set the peer's public key.
    pub fn set_peer(&mut self, peer: &Pkey<Public>) -> Result<(), ErrorStack>;

    /// Query the shared secret length (call `EVP_PKEY_derive` with `key=NULL`).
    pub fn derive_len(&mut self) -> Result<usize, ErrorStack>;

    /// Derive the shared secret into `out`. Returns bytes written.
    pub fn derive(&mut self, out: &mut [u8]) -> Result<usize, ErrorStack>;
}

impl Drop for DeriveCtx { /* EVP_PKEY_CTX_free */ }
```

No lifetime parameter — `DeriveCtx` does not borrow the key; the caller keeps the
key alive independently.

## RSA Encryption: `PkeyEncryptCtx` / `PkeyDecryptCtx`

```rust
/// RSA asymmetric encryption context.
pub struct PkeyEncryptCtx {
    ptr: *mut sys::EVP_PKEY_CTX,
}

impl PkeyEncryptCtx {
    /// Create from a public key.  `params` is applied after init if `Some`.
    ///
    /// Typical use for RSA-OAEP:
    /// ```ignore
    /// let oaep = ParamBuilder::new()?
    ///     .push_utf8_string(c"pad-mode",    c"oaep")?
    ///     .push_utf8_string(c"oaep-digest", c"SHA-256")?
    ///     .build()?;
    /// let ctx = PkeyEncryptCtx::new(&pub_key, Some(&oaep))?;
    /// ```
    pub fn new(key: &Pkey<Public>, params: Option<&Params<'_>>) -> Result<Self, ErrorStack>;

    /// Query the ciphertext length for a given plaintext length.
    pub fn encrypt_len(&mut self, plaintext_len: usize) -> Result<usize, ErrorStack>;

    /// Encrypt `plaintext` into `ciphertext`. Returns bytes written.
    pub fn encrypt(&mut self, plaintext: &[u8], ciphertext: &mut [u8]) -> Result<usize, ErrorStack>;

    /// Set parameters (e.g. padding mode after construction).
    pub fn set_params(&mut self, params: &Params<'_>) -> Result<(), ErrorStack>;
}

impl Drop for PkeyEncryptCtx { /* EVP_PKEY_CTX_free */ }

/// RSA asymmetric decryption context.
pub struct PkeyDecryptCtx {
    ptr: *mut sys::EVP_PKEY_CTX,
}

impl PkeyDecryptCtx {
    /// Create from a private key.  `params` is applied after init if `Some`.
    pub fn new(key: &Pkey<Private>, params: Option<&Params<'_>>) -> Result<Self, ErrorStack>;

    /// Decrypt `ciphertext` into `plaintext`. Returns bytes written.
    pub fn decrypt(&mut self, ciphertext: &[u8], plaintext: &mut [u8]) -> Result<usize, ErrorStack>;

    /// Set parameters.
    pub fn set_params(&mut self, params: &Params<'_>) -> Result<(), ErrorStack>;
}

impl Drop for PkeyDecryptCtx { /* EVP_PKEY_CTX_free */ }
```

Neither `PkeyEncryptCtx` nor `PkeyDecryptCtx` have a lifetime parameter — they do not
borrow the key. `PkeyEncryptCtx::new` takes `&Pkey<Public>` specifically (not a generic
`T: HasPublic`), because `EVP_PKEY_CTX_new_from_pkey` is called with the global default
libctx (`NULL`).

## ML-KEM Key Encapsulation: `EncapCtx` / `DecapCtx`

ML-KEM (FIPS 203) uses `EVP_PKEY_encapsulate` / `EVP_PKEY_decapsulate`.

```rust
/// KEM encapsulation output.
pub struct EncapResult {
    /// Wrapped key (encoded ciphertext / encapsulated key).
    pub wrapped_key: Vec<u8>,
    /// Shared secret (the plaintext that the recipient will recover).
    pub shared_secret: Vec<u8>,
}

/// KEM encapsulation context (uses recipient's public key).
pub struct EncapCtx {
    ptr: *mut sys::EVP_PKEY_CTX,
}

impl EncapCtx {
    /// Create from the recipient's public key.
    /// Calls `EVP_PKEY_encapsulate_init`.
    pub fn new(key: &Pkey<Public>) -> Result<Self, ErrorStack>;

    /// Generate a fresh shared secret and its encapsulation.
    ///
    /// Calls `EVP_PKEY_encapsulate` twice: first with null buffers to query
    /// sizes, then again to fill.  Both outputs are returned as owned `Vec<u8>`.
    pub fn encapsulate(&mut self) -> Result<EncapResult, ErrorStack>;
}

impl Drop for EncapCtx { /* EVP_PKEY_CTX_free */ }

/// KEM decapsulation context (uses recipient's private key).
pub struct DecapCtx {
    ptr: *mut sys::EVP_PKEY_CTX,
}

impl DecapCtx {
    /// Create from the recipient's private key.
    /// Calls `EVP_PKEY_decapsulate_init`.
    pub fn new(key: &Pkey<Private>) -> Result<Self, ErrorStack>;

    /// Recover the shared secret from a wrapped key.
    ///
    /// Calls `EVP_PKEY_decapsulate` twice (size query then fill).
    /// Returns the shared secret as a `Vec<u8>`.
    pub fn decapsulate(&mut self, wrapped_key: &[u8]) -> Result<Vec<u8>, ErrorStack>;
}

impl Drop for DecapCtx { /* EVP_PKEY_CTX_free */ }
```

No lifetime parameters on `EncapCtx` or `DecapCtx` — they do not borrow the key.

## Design Notes

- **No convenience constructors**: There are no `generate_rsa()`, `generate_ed25519()`,
  or similar shorthand methods on `Pkey<Private>`.  Use `KeygenCtx::new(name)?.generate()`.
- **`Signer`/`Verifier` hold owned key** via `_key: Pkey<T>` — no lifetime parameter.
  The key is cloned (via `EVP_PKEY_up_ref`) at `new()` time and released on drop.
- **`Signer` holds `DigestCtx`** — `EVP_DigestSignInit_ex` initialises an `EVP_MD_CTX`,
  not a standalone `EVP_PKEY_CTX`. The `DigestCtx` wrapper is reused here.
- **`Signer::finish` always allocates** — there is no `finish_len` / `finish_to_vec` split;
  `finish` queries the size then writes into a `Vec<u8>` internally.
- **`Verifier::verify` returns `Result<bool>`** — not `Result<()>`. `Ok(false)` means
  the signature was well-formed but incorrect; `Err` means a fatal operational error.
- **`DeriveCtx`/`EncapCtx`/`DecapCtx` do not borrow the key** — callers keep the key
  alive independently.
- **`EncapCtx::encapsulate` allocates internally** — both output buffers are returned
  as `Vec<u8>` inside `EncapResult`, not written into caller-supplied slices.
- **`from_der` takes `&[u8]`** (not `&mut &[u8]`) — uses `MemBioBuf` (BIO_new_mem_buf)
  internally, which reads the whole slice without advancing a cursor.
- **`from_pem_in` is only on `Pkey<Private>`** — uses `PEM_read_bio_PrivateKey_ex`.
  No `PEM_read_bio_PUBKEY_ex` exists in OpenSSL 3.5.
- **`SignInit` digest resolved via `OBJ_nid2sn`** — the `DigestAlg` NID is converted
  to its short name (e.g. `"SHA256"`) at init time and passed as `mdname` to
  `EVP_DigestSignInit_ex`.  `NULL` is passed for EdDSA / one-shot algorithms.
