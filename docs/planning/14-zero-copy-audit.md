# Zero-Copy Audit

A systematic record of what copies data, what does not, and why.

---

## What is zero-copy here

"Zero-copy" means no intermediate byte buffer is allocated between the caller's
memory and OpenSSL's C API.  It does **not** mean OpenSSL never copies — OpenSSL
always builds its own internal representations of keys, certificates, and algorithm
state.  The goal is to eliminate unnecessary Rust-side copies before or after the C
call boundary.

---

## Tier 1 — Fully zero-copy (input and output)

These APIs pass the caller's buffer pointer directly to OpenSSL and write back into
caller-provided memory.  No intermediate allocation occurs on the Rust side.

| API | C function | Notes |
|-----|-----------|-------|
| `DigestCtx::update(data: &[u8])` | `EVP_DigestUpdate` | read from caller slice |
| `DigestCtx::finish(out: &mut [u8])` | `EVP_DigestFinal_ex` | write into caller slice |
| `DigestAlg::oneshot(data, out: &mut [u8])` | `EVP_Digest` | single-call path |
| `CipherCtx::update(input, output: &mut [u8])` | `EVP_EncryptUpdate` / `EVP_DecryptUpdate` | both slices caller-provided |
| `CipherCtx::finalize(output: &mut [u8])` | `EVP_EncryptFinal_ex` | caller slice |
| `AeadEncryptCtx::set_aad(aad: &[u8])` | `EVP_EncryptUpdate(out=NULL)` | processed in-place, not stored |
| `AeadEncryptCtx::tag(tag: &mut [u8])` | `EVP_CIPHER_CTX_ctrl GCM_GET_TAG` | write into caller |
| `AeadDecryptCtx::set_tag(tag: &[u8])` | `EVP_CIPHER_CTX_ctrl GCM_SET_TAG` | read from caller |
| `MacCtx::update(data: &[u8])` | `EVP_MAC_update` | read from caller |
| `MacCtx::finish(out: &mut [u8])` | `EVP_MAC_final` | write into caller |
| `Signer::update(data: &[u8])` | `EVP_DigestSignUpdate` | read from caller |
| `Signer::finish(out: &mut [u8])` | `EVP_DigestSignFinal` | write into caller |
| `Verifier::update(data: &[u8])` | `EVP_DigestVerifyUpdate` | read from caller |
| `Verifier::verify(sig: &[u8])` | `EVP_DigestVerifyFinal` | read from caller |
| `DeriveCtx::derive(out: &mut [u8])` | `EVP_PKEY_derive` | write into caller |
| `PkeyEncryptCtx::encrypt(pt, ct: &mut [u8])` | `EVP_PKEY_encrypt` | read pt, write ct |
| `PkeyDecryptCtx::decrypt(ct, pt: &mut [u8])` | `EVP_PKEY_decrypt` | read ct, write pt |
| `EncapCtx::encapsulate() -> EncapResult` | `EVP_PKEY_encapsulate` | allocates two Vec outputs internally |
| `DecapCtx::decapsulate(ct) -> Vec<u8>` | `EVP_PKEY_decapsulate` | reads ct, allocates ss Vec |
| `Rand::fill(buf: &mut [u8])` | `RAND_bytes` | write into caller |
| `RandCtx::generate(out, req)` | `EVP_RAND_generate` | write into caller |
| `X509::from_der(der: &[u8])` | `d2i_X509` | reads from caller's slice via local ptr; no cursor advancement |
| `X509::to_der(&self) -> Vec<u8>` | `i2d_X509` | length query then writes into owned Vec |
| `Pkey::<Private>::from_der(der: &[u8])` | `d2i_PrivateKey_bio` via `MemBioBuf` | reads from caller's slice |
| `Pkey::<Public>::from_der(der: &[u8])` | `d2i_PUBKEY_bio` via `MemBioBuf` | reads from caller's slice |
| `Pkey::public_key_to_der(&self) -> Vec<u8>` | `i2d_PUBKEY` | length query then writes into owned Vec |
| `KdfBuilder::derive(out: &mut [u8])` | `EVP_KDF_derive` | write into caller |
| `HkdfBuilder` key/salt/info fields | `OSSL_PARAM_BLD_push_octet_slice` (copy) or `push_octet_ptr` (zero-copy) | builder borrows &[u8] |

---

## Tier 2 — Unavoidable copies (document, do not try to fix)

OpenSSL must own copies of this data for security reasons (key scheduling, zeroization
on free, constant-time access).  These copies happen inside C and cannot be eliminated
without bypassing OpenSSL's security model.

| API | What copies | Why unavoidable |
|-----|------------|-----------------|
| `CipherAlg::encrypt(key, iv, …)` | `EVP_EncryptInit_ex2` copies key + IV into context state | Key scheduling; context must own the material for `EVP_CIPHER_CTX_free` zeroization |
| `CipherAlg::decrypt(key, iv, …)` | Same | Same |
| `AeadEncryptCtx::new(key, iv, …)` | Same | Same |
| `AeadDecryptCtx::new(key, iv, …)` | Same | Same |
| `MacCtx::init(key, …)` | `EVP_MAC_init` copies key; HMAC pads into IPAD/OPAD; CMAC schedules key | MAC context owns key schedule |
| `HkdfBuilder::derive` | `EVP_PKEY_derive` copies key/salt/info into KDF state | KDF expands material; intermediate values are secret |
| `Pbkdf2Builder::derive` | Password + salt copied into PBKDF2 iteration state | Same |
| `ScryptBuilder::derive` | Password + salt + large working memory allocated by OpenSSL | SCRYPT requires large scratch space |
| `X509::from_der` / `from_pem` | `d2i_X509` / `PEM_read_bio_X509` build an ASN.1 object tree | Parsed structure is OpenSSL's own representation |
| `Pkey::from_der` / `from_pem` | `d2i_*` builds BIGNUM fields for RSA, EC point for EC, etc. | Key material managed by OpenSSL for constant-time ops |
| `SslCtx::set_certificate` | `SSL_CTX_use_certificate` increments X509 refcount; no deep copy | Zero-copy at the Rust level; OpenSSL shares the X509 object |
| `SslCtx::set_private_key` | `SSL_CTX_use_PrivateKey` increments EVP_PKEY refcount | Same |

---

## Tier 3 — Allocating convenience variants (caller opt-in)

These variants allocate a `Vec<u8>` and are explicitly opt-in.  The primary zero-copy
`&mut [u8]` path always exists alongside them.

| Allocating variant | Zero-copy primary | When to prefer allocating |
|-------------------|-------------------|--------------------------|
| `DigestCtx::finish_to_vec()` | `finish(out: &mut [u8])` | Output size unknown at call site |
| `MacCtx::finish_to_vec()` | `finish(out: &mut [u8])` | Same |
| `Signer::finish_to_vec()` | `finish(out: &mut [u8])` | Signature size varies by algorithm |
| `DeriveCtx::derive_to_vec()` | `derive(out: &mut [u8])` | Secret length not known in advance |
| `KdfBuilder::derive_to_vec(len)` | `derive(out: &mut [u8])` | Caller doesn't have a preallocated buffer |
| `Rand::bytes(n)` | `Rand::fill(buf: &mut [u8])` | Convenience when buffer size is dynamic |
| `X509::to_der()` | `to_der_into(out: &mut &mut [u8])` | Small cert, convenience is fine |
| `Pkey::to_der()` | `to_der_into(out: &mut &mut [u8])` | Same |

---

## Tier 4 — PEM output (always allocates via MemBio, two paths)

PEM encoding writes through OpenSSL's BIO layer.  Two paths exist:

```rust
// Path A — allocating (convenient for most callers):
let pem: Vec<u8> = cert.to_pem()?;

// Path B — zero-copy view into BIO's buffer (no Vec allocation):
let mut bio = MemBio::new()?;   // writable BIO owns its internal buffer
cert.to_pem_bio(&mut bio)?;
let pem: &[u8] = bio.data();    // borrowed slice, valid until next write or drop
socket.write_all(pem)?;
// drop(bio) — buffer freed here
```

`Path B` avoids the `Vec::from_slice` copy when the PEM bytes only need to outlive the
`MemBio`.  Applicable to `X509::to_pem_bio`, `Pkey::public_key_to_pem_bio`,
`Pkey::private_key_to_pem_bio`.

---

## ParamBuilder: copy vs pointer — decision table

`OSSL_PARAM_BLD` has two octet-string functions:

| Method | C function | Copies? | Use when |
|--------|-----------|---------|----------|
| `push_octet_slice(key, val: &[u8])` | `push_octet_string` | Yes | `val` may be dropped before `Params` is consumed |
| `push_octet_ptr(key, val: &'a [u8])` | `push_octet_ptr` | No | `val` lifetime `'a` is guaranteed to outlive `Params` |
| `push_utf8_string(key, val: &CStr)` | `push_utf8_string` | Yes | Short runtime strings |
| `push_utf8_ptr(key, val: &'a CStr)` | `push_utf8_ptr` | No | `'static` CStr literals (algorithm names, mode names) |

**KDF builders** store `&'a [u8]` for key/salt/password/info and use `push_octet_ptr`
at `derive()` time — zero-copy parameter assembly.

**The encrypt-demo OAEP parameters** use `push_utf8_ptr` (values are `'static`
literals `c"oaep"`, `c"SHA-256"`):

```rust
let oaep_params = ParamBuilder::new()
    .push_utf8_ptr(c"pad-mode",    c"oaep")?    // 'static — no copy
    .push_utf8_ptr(c"oaep-digest", c"SHA-256")? // 'static — no copy
    .build()?;
```

---

## Removed API: `Pkey::derive` high-level helper

The former convenience method `Pkey<T: HasPublic>::derive(&self, peer) -> Vec<u8>` has
been removed.  It silently allocated (first called `EVP_PKEY_derive` with `key=NULL`
to size, then called again to fill a freshly allocated `Vec`).  The explicit path using
`DeriveCtx` makes the sizing query and the buffer choice visible at the call site:

```rust
// Explicit — caller controls allocation:
let mut ctx = DeriveCtx::new(&priv_key)?;
ctx.set_peer(&peer_pub_key)?;
let len = ctx.derive_len()?;
let mut secret = vec![0u8; len];
ctx.derive(&mut secret)?;
// — or — pass a stack buffer if len is known to be small:
let mut secret = [0u8; 32];
ctx.derive(&mut secret)?;
```
