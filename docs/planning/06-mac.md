# MAC — Message Authentication Codes

## OpenSSL Model

MAC operations use:
- `EVP_MAC` — algorithm descriptor (fetched, reference-counted)
- `EVP_MAC_CTX` — stateful context (no `up_ref`; exclusive ownership; supports `dup`)

Relevant section of `/usr/include/openssl/evp.h`:

```c
// Algorithm lifecycle
EVP_MAC *EVP_MAC_fetch(OSSL_LIB_CTX *ctx, const char *algorithm,
                       const char *properties);
void     EVP_MAC_free(EVP_MAC *mac);
int      EVP_MAC_up_ref(EVP_MAC *mac);

// Context lifecycle
EVP_MAC_CTX *EVP_MAC_CTX_new(EVP_MAC *mac);
void         EVP_MAC_CTX_free(EVP_MAC_CTX *ctx);
EVP_MAC_CTX *EVP_MAC_CTX_dup(const EVP_MAC_CTX *src);  // deep copy of state

// Streaming
int    EVP_MAC_init(EVP_MAC_CTX *ctx, const unsigned char *key, size_t keylen,
                    const OSSL_PARAM params[]);
int    EVP_MAC_update(EVP_MAC_CTX *ctx, const unsigned char *data, size_t datalen);
int    EVP_MAC_final(EVP_MAC_CTX *ctx, unsigned char *out, size_t *outl,
                     size_t outsize);
int    EVP_MAC_finalXOF(EVP_MAC_CTX *ctx, unsigned char *out, size_t outsize);

// Properties
size_t EVP_MAC_CTX_get_mac_size(EVP_MAC_CTX *ctx);  // after init
size_t EVP_MAC_CTX_get_block_size(EVP_MAC_CTX *ctx);

// Borrowed accessor
const EVP_MAC *EVP_MAC_CTX_get0_mac(const EVP_MAC_CTX *ctx);
```

## MAC Algorithm Families

### HMAC

Hash-based MAC. Requires specifying the underlying digest via parameter:

```c
// Init with digest name via OSSL_PARAM
OSSL_PARAM params[] = {
    OSSL_PARAM_utf8_string("digest", "SHA2-256", 0),
    OSSL_PARAM_END
};
EVP_MAC_init(ctx, key, keylen, params);
```

### CMAC

Cipher-based MAC (AES-CMAC). Requires specifying the underlying cipher:

```c
OSSL_PARAM params[] = {
    OSSL_PARAM_utf8_string("cipher", "AES-256-CBC", 0),
    OSSL_PARAM_END
};
```

### KMAC-128 / KMAC-256

SHA-3-based MAC with XOF output. Uses `EVP_MAC_finalXOF` for variable output length.

### Poly1305 / SipHash

Stream MAC algorithms; no sub-algorithm parameter needed.

## Rust Types

### `MacAlg` — algorithm descriptor

```rust
pub struct MacAlg {
    ptr: *mut EVP_MAC,
}

impl MacAlg {
    /// Fetch from the global default library context.
    pub fn fetch(name: &CStr, props: Option<&CStr>) -> Result<Self, ErrorStack>;

    /// Fetch from an explicit library context.
    /// The `Arc` is cloned and stored so the context outlives this descriptor.
    pub fn fetch_in(
        ctx: &Arc<LibCtx>,
        name: &CStr,
        props: Option<&CStr>,
    ) -> Result<Self, ErrorStack>;

    pub(crate) fn as_ptr(&self) -> *const EVP_MAC;
}

impl Clone for MacAlg { /* EVP_MAC_up_ref */ }
impl Drop for MacAlg { /* EVP_MAC_free */ }
unsafe impl Send for MacAlg {}
unsafe impl Sync for MacAlg {}
```

### `MacCtx` — stateful context

```rust
pub struct MacCtx {
    ptr: *mut EVP_MAC_CTX,
}

impl MacCtx {
    pub(crate) fn new(alg: &MacAlg) -> Result<Self, ErrorStack>;

    /// Initialise (or re-initialise) the context with a key and optional params.
    ///
    /// **`key` is always copied** into the MAC context state by `EVP_MAC_init`.
    /// HMAC additionally pads the key into IPAD/OPAD; CMAC schedules it into a
    /// key schedule.  The copy is unavoidable — OpenSSL must own the key material
    /// for correct zeroization on `EVP_MAC_CTX_free`.  The slice may be dropped
    /// immediately after this call.
    pub fn init(&mut self, key: &[u8], params: Option<&Params<'_>>) -> Result<(), ErrorStack>;

    /// Feed data into the ongoing MAC computation.
    pub fn update(&mut self, data: &[u8]) -> Result<(), ErrorStack>;

    /// Finalise the MAC. `out` must be at least `self.mac_size()` bytes.
    /// Returns the number of bytes written.
    pub fn finish(&mut self, out: &mut [u8]) -> Result<usize, ErrorStack>;

    /// Finalise with variable output length (XOF MACs: KMAC-128, KMAC-256).
    pub fn finish_xof(&mut self, out: &mut [u8]) -> Result<(), ErrorStack>;

    /// Expected MAC output length (in bytes). Available after init.
    pub fn mac_size(&self) -> usize;

    /// Fork the current mid-stream state into a new context.
    pub fn fork(&self) -> Result<MacCtx, ErrorStack>;
}

impl Drop for MacCtx {
    fn drop(&mut self) { unsafe { EVP_MAC_CTX_free(self.ptr) }; }
}
```

## High-Level Builders

Because HMAC always requires a digest parameter and CMAC always requires a cipher
parameter, dedicated builders provide a cleaner API than raw `MacCtx`:

### `HmacCtx`

```rust
pub struct HmacCtx(MacCtx);

impl HmacCtx {
    /// Create an HMAC context bound to a specific digest algorithm.
    /// The digest name is passed as a parameter to EVP_MAC_init.
    pub fn new(digest: &DigestAlg, key: &[u8]) -> Result<Self, ErrorStack>;

    pub fn update(&mut self, data: &[u8]) -> Result<(), ErrorStack>;
    pub fn finish(&mut self, out: &mut [u8]) -> Result<usize, ErrorStack>;
    pub fn finish_to_vec(&mut self) -> Result<Vec<u8>, ErrorStack>;
    pub fn mac_size(&self) -> usize;

    /// One-shot HMAC
    pub fn oneshot(digest: &DigestAlg, key: &[u8], data: &[u8],
                   out: &mut [u8]) -> Result<usize, ErrorStack>;
}
```

### `CmacCtx`

```rust
pub struct CmacCtx(MacCtx);

impl CmacCtx {
    pub fn new(cipher: &CipherAlg, key: &[u8]) -> Result<Self, ErrorStack>;
    pub fn update(&mut self, data: &[u8]) -> Result<(), ErrorStack>;
    pub fn finish(&mut self, out: &mut [u8]) -> Result<usize, ErrorStack>;
}
```

## Usage Examples

```rust
// HMAC-SHA-256
let alg = MacAlg::fetch(c"HMAC", None)?;
let digest = DigestAlg::fetch(c"SHA2-256", None)?;
let hmac = HmacCtx::new(&digest, &key)?;
hmac.update(data)?;
let mut mac = [0u8; 32];
hmac.finish(&mut mac)?;

// One-shot HMAC
let digest = DigestAlg::fetch(c"SHA2-256", None)?;
let mut mac = [0u8; 32];
HmacCtx::oneshot(&digest, &key, data, &mut mac)?;

// KMAC-256 (XOF, variable output)
let alg = MacAlg::fetch(c"KMAC256", None)?;
let mut ctx = MacCtx::new(&alg)?;
ctx.init(&key, None)?;
ctx.update(data)?;
let mut out = vec![0u8; 64];   // caller chooses output length
ctx.finish_xof(&mut out)?;

// Fork mid-stream (two different message suffixes)
let mut ctx = MacCtx::new(&alg)?;
ctx.init(&key, None)?;
ctx.update(b"common prefix")?;
let mut fork = ctx.fork()?;
ctx.update(b" A")?;
fork.update(b" B")?;
```

## Common Algorithm Names

| MAC type           | OpenSSL name string | Sub-algorithm param        |
|--------------------|---------------------|----------------------------|
| HMAC               | `c"HMAC"`           | `digest` = `c"SHA2-256"`   |
| CMAC               | `c"CMAC"`           | `cipher` = `c"AES-256-CBC"`|
| GMAC               | `c"GMAC"`           | `cipher` = `c"AES-256-GCM"`|
| KMAC-128           | `c"KMAC128"`        | none                       |
| KMAC-256           | `c"KMAC256"`        | none                       |
| Poly1305           | `c"POLY1305"`       | none                       |
| SipHash            | `c"SIPHASH"`        | none                       |

## Design Notes

- **Key at `init`, not construction**: OpenSSL passes the key to `EVP_MAC_init`, not
  `EVP_MAC_CTX_new`. The `init` method on `MacCtx` accepts the key as a `&[u8]`; this
  is passed directly to OpenSSL without copying.
- **`fork` vs `clone`**: `EVP_MAC_CTX_dup` performs a deep copy of the entire context
  state. This is named `fork` (not `clone`) to signal that it is an explicit, potentially
  expensive operation.
- **KMAC customisation string**: KMAC-128/256 supports an optional customisation string
  via `OSSL_MAC_PARAM_CUSTOM`. Pass it through `Params<'_>` at `init` time.
- **`mac_size` after `init`**: For some algorithms, `EVP_MAC_CTX_get_mac_size` only
  returns a meaningful value after `EVP_MAC_init`. Call `init` first.
- **GMAC**: This is GCM used as a pure MAC (no plaintext encryption). Use `CipherAlg`
  with `AES-*-GCM` for GMAC; the MAC is the authentication tag.
