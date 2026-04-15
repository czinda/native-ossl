# Cipher — Symmetric Encryption and Decryption

## OpenSSL Model

Symmetric operations use:
- `EVP_CIPHER` — algorithm descriptor (fetched once, reusable)
- `EVP_CIPHER_CTX` — stateful context (no `up_ref`; exclusive ownership)

Relevant section of `/usr/include/openssl/evp.h`:

```c
// Algorithm lifecycle
EVP_CIPHER *EVP_CIPHER_fetch(OSSL_LIB_CTX *ctx, const char *algorithm,
                             const char *properties);
void        EVP_CIPHER_free(EVP_CIPHER *cipher);
int         EVP_CIPHER_up_ref(EVP_CIPHER *cipher);

// Algorithm properties
int EVP_CIPHER_get_key_length(const EVP_CIPHER *cipher);   // bytes
int EVP_CIPHER_get_iv_length(const EVP_CIPHER *cipher);    // bytes (0 if no IV)
int EVP_CIPHER_get_block_size(const EVP_CIPHER *cipher);   // bytes
unsigned long EVP_CIPHER_get_flags(const EVP_CIPHER *cipher);

// Context lifecycle
EVP_CIPHER_CTX *EVP_CIPHER_CTX_new(void);
void            EVP_CIPHER_CTX_free(EVP_CIPHER_CTX *c);
// No up_ref — exclusive ownership only

// Initialisation
int EVP_EncryptInit_ex2(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *type,
                        const unsigned char *key, const unsigned char *iv,
                        const OSSL_PARAM params[]);
int EVP_DecryptInit_ex2(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *type,
                        const unsigned char *key, const unsigned char *iv,
                        const OSSL_PARAM params[]);

// Streaming
int EVP_EncryptUpdate(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl,
                      const unsigned char *in, int inl);
int EVP_DecryptUpdate(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl,
                      const unsigned char *in, int inl);

// Finalise (handles padding / authentication tag)
int EVP_EncryptFinal_ex(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl);
int EVP_DecryptFinal_ex(EVP_CIPHER_CTX *ctx, unsigned char *outm, int *outl);

// Dynamic parameter access (after init)
int EVP_CIPHER_CTX_set_params(EVP_CIPHER_CTX *ctx, const OSSL_PARAM params[]);
int EVP_CIPHER_CTX_get_params(EVP_CIPHER_CTX *ctx, OSSL_PARAM params[]);
```

## Rust Types

### Marker types for direction

```rust
pub struct Encrypt;
pub struct Decrypt;

mod sealed { pub trait Direction {} }
impl sealed::Direction for Encrypt {}
impl sealed::Direction for Decrypt {}
```

Using a sealed trait prevents external types from implementing `Direction`, ensuring
that only `CipherCtx<Encrypt>` and `CipherCtx<Decrypt>` exist.

### `CipherAlg` — algorithm descriptor

```rust
pub struct CipherAlg {
    ptr: *mut EVP_CIPHER,
}

impl CipherAlg {
    /// Fetch from the global default library context.
    pub fn fetch(name: &CStr, props: Option<&CStr>) -> Result<Self, ErrorStack>;

    /// Fetch from an explicit library context.
    /// The `Arc` is cloned and stored so the context outlives this descriptor.
    pub fn fetch_in(
        ctx: &Arc<LibCtx>,
        name: &CStr,
        props: Option<&CStr>,
    ) -> Result<Self, ErrorStack>;

    /// Expected key length in bytes (e.g. 32 for AES-256).
    pub fn key_len(&self) -> usize;

    /// Expected IV length in bytes (0 for ECB mode).
    pub fn iv_len(&self) -> usize;

    /// Block size (1 for stream ciphers; 16 for AES).
    pub fn block_size(&self) -> usize;

    /// Raw OpenSSL flags for this cipher (`EVP_CIPHER_get_flags`).
    /// Includes `EVP_CIPH_FLAG_AEAD_CIPHER = 0x0020_0000` for AEAD modes.
    pub fn flags(&self) -> u64;

    /// Return `true` if this is an AEAD cipher (GCM, CCM, ChaCha20-Poly1305).
    /// Checks `flags() & EVP_CIPH_FLAG_AEAD_CIPHER`.
    pub fn is_aead(&self) -> bool;

    /// Create an encryption context.
    ///
    /// **`key` and `iv` are always copied** into OpenSSL's internal context state
    /// by `EVP_EncryptInit_ex2`.  This is unavoidable: OpenSSL must own the key
    /// material independently so it can schedule and zeroize it on `EVP_CIPHER_CTX_free`.
    /// The `key` and `iv` slices may be dropped immediately after this call.
    pub fn encrypt(&self, key: &[u8], iv: &[u8],
                   params: Option<&Params<'_>>) -> Result<CipherCtx<Encrypt>, ErrorStack>;

    /// Create a decryption context.  Same key/IV copy semantics as `encrypt`.
    pub fn decrypt(&self, key: &[u8], iv: &[u8],
                   params: Option<&Params<'_>>) -> Result<CipherCtx<Decrypt>, ErrorStack>;

    pub(crate) fn as_ptr(&self) -> *const EVP_CIPHER;
}

impl Clone for CipherAlg { /* EVP_CIPHER_up_ref */ }
impl Drop for CipherAlg { /* EVP_CIPHER_free */ }
unsafe impl Send for CipherAlg {}
unsafe impl Sync for CipherAlg {}
```

### `CipherCtx<Dir>` — stateful context

```rust
pub struct CipherCtx<Dir> {
    ptr: *mut EVP_CIPHER_CTX,
    _dir: PhantomData<Dir>,
}

impl<Dir: sealed::Direction> CipherCtx<Dir> {
    /// Update: feed `input` into the cipher; write to `output`.
    ///
    /// `output` must be at least `input.len() + block_size - 1` bytes.
    /// Returns the number of bytes written.
    /// Zero-copy: reads from caller's input slice; writes into caller's output slice.
    pub fn update(&mut self, input: &[u8], output: &mut [u8]) -> Result<usize, ErrorStack>;

    /// Update with allocation: when output buffer size is not known in advance.
    pub fn update_to_vec(&mut self, input: &[u8]) -> Result<Vec<u8>, ErrorStack>;

    /// Finalise the operation (flush padding / verify auth tag).
    /// Returns the number of bytes written to `output`.
    /// For AEAD decryption this is where authentication failure surfaces.
    pub fn finalize(&mut self, output: &mut [u8]) -> Result<usize, ErrorStack>;

    /// Set dynamic parameters (e.g. GCM tag length, AAD for AEAD).
    pub fn set_params(&mut self, params: &Params<'_>) -> Result<(), ErrorStack>;

    /// Query context parameters.
    pub fn get_params(&self, params: &mut Params<'_>) -> Result<(), ErrorStack>;
}

impl Drop for CipherCtx<Encrypt> { /* EVP_CIPHER_CTX_free */ }
impl Drop for CipherCtx<Decrypt> { /* EVP_CIPHER_CTX_free */ }
```

**Why `CipherCtx<Encrypt>` and `CipherCtx<Decrypt>` are separate**: OpenSSL has distinct
`EVP_EncryptUpdate` and `EVP_DecryptUpdate` functions, and calling the wrong one on a
context is undefined behaviour. The type parameter enforces the right call site.

## AEAD (GCM, CCM, ChaCha20-Poly1305)

AEAD modes require additional steps for the authentication tag and associated data.
These are exposed as methods available only on AEAD algorithms (detected via flags at
context creation):

```rust
pub struct AeadEncryptCtx(CipherCtx<Encrypt>);

impl AeadEncryptCtx {
    /// Create an AEAD encryption context.
    ///
    /// # Panics
    ///
    /// Panics if `alg.is_aead()` is false (i.e. `EVP_CIPH_FLAG_AEAD_CIPHER` not set).
    /// This check happens at runtime — use `alg.is_aead()` to guard if needed.
    pub fn new(
        alg: &CipherAlg,
        key: &[u8],
        iv: &[u8],
        params: Option<&Params<'_>>,
    ) -> Result<Self, ErrorStack>;

    /// Set additional authenticated data (AAD). Call before first update.
    /// Zero-copy from caller's slice.
    pub fn set_aad(&mut self, aad: &[u8]) -> Result<(), ErrorStack>;

    /// Feed `input` into the cipher; writes into caller-supplied `output`.
    /// Returns the number of bytes written.
    pub fn update(&mut self, input: &[u8], output: &mut [u8]) -> Result<usize, ErrorStack>;

    /// Flush any remaining bytes. For GCM this is typically a no-op that writes
    /// 0 bytes, but must be called to advance the context into tag-ready state.
    pub fn finalize(&mut self, output: &mut [u8]) -> Result<usize, ErrorStack>;

    /// Retrieve the authentication tag after `finalize`. `tag` must be 16 bytes
    /// for GCM (EVP_CTRL_GCM_GET_TAG).
    pub fn tag(&self, tag: &mut [u8]) -> Result<(), ErrorStack>;
}

pub struct AeadDecryptCtx(CipherCtx<Decrypt>);

impl AeadDecryptCtx {
    /// Create an AEAD decryption context. Same AEAD-flag check as the encrypt side.
    pub fn new(
        alg: &CipherAlg,
        key: &[u8],
        iv: &[u8],
        params: Option<&Params<'_>>,
    ) -> Result<Self, ErrorStack>;

    /// Set AAD before first update.
    pub fn set_aad(&mut self, aad: &[u8]) -> Result<(), ErrorStack>;

    /// Feed `input` into the cipher.
    pub fn update(&mut self, input: &[u8], output: &mut [u8]) -> Result<usize, ErrorStack>;

    /// Set the expected authentication tag before finalize.
    pub fn set_tag(&mut self, tag: &[u8]) -> Result<(), ErrorStack>;

    /// Finalize: returns Err if tag verification fails.
    pub fn finalize(&mut self, output: &mut [u8]) -> Result<usize, ErrorStack>;
}
```

The GCM tag is set/retrieved via `EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, ...)`.

## Common Algorithm Names

| Algorithm          | OpenSSL name string         | Key (bytes) | IV (bytes) | Notes         |
|--------------------|-----------------------------|-------------|------------|---------------|
| AES-128-CBC        | `c"AES-128-CBC"`            | 16          | 16         | PKCS7 padding |
| AES-256-CBC        | `c"AES-256-CBC"`            | 32          | 16         | PKCS7 padding |
| AES-128-GCM        | `c"AES-128-GCM"`            | 16          | 12         | AEAD          |
| AES-256-GCM        | `c"AES-256-GCM"`            | 32          | 12         | AEAD          |
| AES-256-CTR        | `c"AES-256-CTR"`            | 32          | 16         | Stream mode   |
| ChaCha20-Poly1305  | `c"ChaCha20-Poly1305"`      | 32          | 12         | AEAD          |
| AES-256-XTS        | `c"AES-256-XTS"`            | 64          | 16         | Disk enc.     |
| AES-128-CCM        | `c"AES-128-CCM"`            | 16          | 7-13       | AEAD          |

## Usage Examples

```rust
let alg = CipherAlg::fetch(c"AES-256-GCM", None)?;
assert_eq!(alg.key_len(), 32);
assert_eq!(alg.iv_len(), 12);
assert!(alg.is_aead());

// Encryption — use AeadEncryptCtx::new directly
let mut enc = AeadEncryptCtx::new(&alg, &key, &iv, None)?;
enc.set_aad(b"additional data")?;
let mut ciphertext = vec![0u8; plaintext.len()];
let n = enc.update(plaintext, &mut ciphertext)?;
enc.finalize(&mut ciphertext[n..])?;
let mut tag = [0u8; 16];
enc.tag(&mut tag)?;

// Decryption — use AeadDecryptCtx::new directly
let mut dec = AeadDecryptCtx::new(&alg, &key, &iv, None)?;
dec.set_aad(b"additional data")?;
dec.set_tag(&tag)?;
let mut plaintext_out = vec![0u8; ciphertext.len()];
let n = dec.update(&ciphertext, &mut plaintext_out)?;
dec.finalize(&mut plaintext_out[n..])?;
```

## Design Notes

- **Output buffer sizing**: The caller provides the output buffer. For safety,
  `update` requires `output.len() >= input.len() + block_size - 1`. If the caller
  does not know the output size, `update_to_vec` allocates correctly sized storage.
- **`finalize` returns bytes**: Even for stream ciphers (where `finalize` writes 0
  bytes), returning the count avoids special-casing at call sites.
- **Padding**: CBC mode uses PKCS#7 padding by default. To disable: set the
  `EVP_CIPHER_CTX_set_padding(ctx, 0)` flag via `set_params`. CTR and GCM modes have
  no padding.
- **Re-init**: Call `set_params` with a new key/IV via `OSSL_CIPHER_PARAM_*` constants
  to re-use a context for a new message without re-fetching the algorithm.
- **EVP_CIPHER_CTX_copy**: Not wrapped — use a fresh context instead. Unlike digest
  contexts, cipher context copying is rarely needed.
