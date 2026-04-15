# Operations Map: Common Tasks → OpenSSL APIs → Rust Types

This document maps typical cryptographic operations to the OpenSSL C API sequence they
use and the Rust types in `native-ossl` that wrap them.

---

## Hashing

### Compute a SHA-256 hash

| Layer     | Detail                                                            |
|-----------|-------------------------------------------------------------------|
| C API     | `EVP_MD_fetch` → `EVP_DigestInit_ex2` → `EVP_DigestUpdate` (×N) → `EVP_DigestFinal_ex` → `EVP_MD_CTX_free` → `EVP_MD_free` |
| Rust type | `DigestAlg::fetch(c"SHA2-256", None)?` + `DigestCtx`             |
| One-shot  | `alg.digest(data, &mut out)?`                                    |
| Stream    | `ctx.update(chunk)?` (multiple) + `ctx.finish(&mut out)?`        |

### Compute SHA-3-512 hash

| Layer     | Detail                                                            |
|-----------|-------------------------------------------------------------------|
| C API     | `EVP_MD_fetch("SHA3-512")` + same EVP_Digest* sequence           |
| Rust type | `DigestAlg::fetch(c"SHA3-512", None)?`                           |

### Compute SHAKE-256 (XOF, variable output)

| Layer     | Detail                                                            |
|-----------|-------------------------------------------------------------------|
| C API     | `EVP_MD_fetch("SHAKE256")` → `EVP_DigestInit_ex2` → `EVP_DigestUpdate` → `EVP_DigestFinalXOF` |
| Rust type | `DigestAlg::fetch(c"SHAKE256", None)?` → `ctx.finish_xof(&mut out)?` (output length = slice length) |

---

## Message Authentication

### HMAC-SHA-256

| Layer     | Detail                                                            |
|-----------|-------------------------------------------------------------------|
| C API     | `EVP_MAC_fetch("HMAC")` → `EVP_MAC_CTX_new` → `EVP_MAC_init(key, {digest="SHA2-256"})` → `EVP_MAC_update` → `EVP_MAC_final` |
| Rust type | `HmacCtx::new(&digest_alg, &key)?`                               |
| One-shot  | `HmacCtx::oneshot(&digest_alg, &key, data, &mut out)?`           |

### AES-256-CMAC

| Layer     | Detail                                                            |
|-----------|-------------------------------------------------------------------|
| C API     | `EVP_MAC_fetch("CMAC")` → `EVP_MAC_CTX_new` → `EVP_MAC_init(key, {cipher="AES-256-CBC"})` → update → final |
| Rust type | `CmacCtx::new(&cipher_alg, &key)?`                               |

### KMAC-256 (variable output)

| Layer     | Detail                                                            |
|-----------|-------------------------------------------------------------------|
| C API     | `EVP_MAC_fetch("KMAC256")` → init(key) → update → `EVP_MAC_finalXOF` |
| Rust type | `MacCtx::new(&kmac_alg)?` → `init(key, None)?` → `finish_xof(&mut out)?` |

---

## Symmetric Encryption / Decryption

### AES-256-GCM encrypt

| Layer    | Detail                                                             |
|----------|--------------------------------------------------------------------|
| C API    | `EVP_CIPHER_fetch("AES-256-GCM")` → `EVP_EncryptInit_ex2(key, iv)` → set AAD → `EVP_EncryptUpdate` → `EVP_EncryptFinal_ex` → get tag |
| Rust type| `AeadEncryptCtx::new(&alg, &key, &iv, None)?` → `set_aad`→ `update` → `finalize` → `tag` |

### AES-256-GCM decrypt + verify

| Layer    | Detail                                                             |
|----------|--------------------------------------------------------------------|
| C API    | `EVP_DecryptInit_ex2(key, iv)` → set AAD → `EVP_DecryptUpdate` → set tag → `EVP_DecryptFinal_ex` (returns 0 on tag mismatch) |
| Rust type| `AeadDecryptCtx::new(&alg, &key, &iv, None)?` → `set_aad` → `update` → `set_tag` → `finalize` (returns `Err` on mismatch) |

### ChaCha20-Poly1305 encrypt

| Layer    | Detail                                                             |
|----------|--------------------------------------------------------------------|
| C API    | `EVP_CIPHER_fetch("ChaCha20-Poly1305")` + same AEAD sequence      |
| Rust type| `CipherAlg::fetch(c"ChaCha20-Poly1305", None)?`                   |

### AES-256-CBC encrypt (streaming)

| Layer    | Detail                                                             |
|----------|--------------------------------------------------------------------|
| C API    | `EVP_EncryptInit_ex2(key, iv)` → `EVP_EncryptUpdate` (×N) → `EVP_EncryptFinal_ex` (adds PKCS7 padding) |
| Rust type| `CipherAlg::fetch(c"AES-256-CBC", None)?.encrypt(&key, &iv, None)?` |

---

## Asymmetric Keys

### Generate RSA-4096 key pair

| Layer    | Detail                                                             |
|----------|--------------------------------------------------------------------|
| C API    | `EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL)` → `EVP_PKEY_keygen_init` → set `rsa_keygen_bits=4096` → `EVP_PKEY_keygen` |
| Rust type| `let mut kgen = KeygenCtx::new(c"RSA")?; kgen.set_params(&rsa_bits_params)?; kgen.generate()?` |

### Generate ECDSA P-384 key pair

| Layer    | Detail                                                             |
|----------|--------------------------------------------------------------------|
| C API    | `EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL)` → `EVP_PKEY_keygen_init` → set `group="P-384"` → `EVP_PKEY_keygen` |
| Rust type| `let mut kgen = KeygenCtx::new(c"EC")?; kgen.set_params(&curve_params)?; kgen.generate()?` |

### Generate Ed25519 key pair

| Layer    | Detail                                                             |
|----------|--------------------------------------------------------------------|
| C API    | `EVP_PKEY_CTX_new_from_name(NULL, "ED25519", NULL)` → `EVP_PKEY_keygen_init` → `EVP_PKEY_keygen` |
| Rust type| `KeygenCtx::new(c"ED25519")?.generate()?`                         |

### Generate X25519 key pair (for ECDH)

| Layer    | Detail                                                             |
|----------|--------------------------------------------------------------------|
| C API    | `EVP_PKEY_CTX_new_from_name(NULL, "X25519", NULL)` → keygen       |
| Rust type| `KeygenCtx::new(c"X25519")?.generate()?`                          |

### Load private key from PEM

| Layer    | Detail                                                             |
|----------|--------------------------------------------------------------------|
| C API    | `BIO_new_mem_buf(pem, len)` → `PEM_read_bio_PrivateKey(bio, ...)` |
| Rust type| `Pkey::<Private>::from_pem(pem_bytes)?`                           |

### Load public key from DER (SubjectPublicKeyInfo)

| Layer    | Detail                                                             |
|----------|--------------------------------------------------------------------|
| C API    | `d2i_PUBKEY_bio(bio, ...)` via MemBioBuf                          |
| Rust type| `Pkey::<Public>::from_der(der_bytes)?`                            |

### Export private key to PKCS#8 PEM

| Layer    | Detail                                                             |
|----------|--------------------------------------------------------------------|
| C API    | `PEM_write_bio_PrivateKey(bio, pkey, ...)` via MemBio              |
| Rust type| `pkey.to_pem()?`                                                  |

---

## Digital Signatures

### RSA-PSS sign with SHA-256

| Layer    | Detail                                                             |
|----------|--------------------------------------------------------------------|
| C API    | `EVP_MD_CTX_new` → `EVP_DigestSignInit_ex(ctx, &pctx, "SHA2-256", ...)` → set PSS padding params → `EVP_DigestSignUpdate` → `EVP_DigestSignFinal` |
| Rust type| `let init = SignInit { digest: Some(&sha256), params: Some(&pss_params) };` `Signer::new(&pkey, &init)?` → `signer.update(data)?` → `signer.finish()?` |

### ECDSA sign with SHA-256

| Layer    | Detail                                                             |
|----------|--------------------------------------------------------------------|
| C API    | Same `EVP_DigestSign*` sequence with SHA-256 digest               |
| Rust type| `let init = SignInit { digest: Some(&sha256), params: None };` `Signer::new(&pkey, &init)?` → `update` → `finish` |

### Ed25519 sign (prehash disabled, pure EdDSA)

| Layer    | Detail                                                             |
|----------|--------------------------------------------------------------------|
| C API    | `EVP_DigestSignInit_ex(ctx, NULL, NULL, ...)` (no digest for pure EdDSA) → `EVP_DigestSign(ctx, sig, &siglen, msg, msglen)` one-shot |
| Rust type| `Signer::new(&pkey, &SignInit::default())?` → `signer.sign_oneshot(data)?` |

### ECDSA verify

| Layer    | Detail                                                             |
|----------|--------------------------------------------------------------------|
| C API    | `EVP_DigestVerifyInit_ex` → `EVP_DigestVerifyUpdate` → `EVP_DigestVerifyFinal` (returns 1=ok, 0=invalid, <0=error) |
| Rust type| `Verifier::new(&pub_key, &init)?` → `verifier.update(data)?` → `verifier.verify(sig)?` returns `Ok(bool)` |

### ML-DSA-65 sign (post-quantum)

| Layer    | Detail                                                             |
|----------|--------------------------------------------------------------------|
| C API    | `EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-65", NULL)` → keygen → sign via `EVP_DigestSign*` |
| Rust type| `KeygenCtx::new(c"ML-DSA-65")?.generate()?` → `Signer::new(&key, &SignInit::default())?` → `sign_oneshot(data)?` |

---

## Key Agreement / Derivation

### ECDH with P-256 (raw shared secret)

| Layer    | Detail                                                             |
|----------|--------------------------------------------------------------------|
| C API    | `EVP_PKEY_CTX_new_from_pkey(libctx, my_pkey, NULL)` → `EVP_PKEY_derive_init` → `EVP_PKEY_derive_set_peer(peer_pkey)` → `EVP_PKEY_derive(NULL, &len)` → `EVP_PKEY_derive(out, &len)` |
| Rust type| `let mut ctx = DeriveCtx::new(&my_priv_key)?; ctx.set_peer(&peer_pub)?; let len = ctx.derive_len()?; ctx.derive(&mut out)?` |

### X25519 key agreement

| Layer    | Detail                                                             |
|----------|--------------------------------------------------------------------|
| C API    | Same derive sequence with X25519 keys                              |
| Rust type| Same as ECDH: `DeriveCtx::new(&x25519_priv)?` → `set_peer` → `derive` |

### HKDF (extract + expand)

| Layer    | Detail                                                             |
|----------|--------------------------------------------------------------------|
| C API    | `EVP_KDF_fetch(NULL, "HKDF", NULL)` → `EVP_KDF_CTX_new(kdf)` → `EVP_KDF_derive(ctx, out, outlen, params[])` with `{mode, digest, key, salt, info}` |
| Rust type| `HkdfBuilder::new(&sha256_alg).key(&ikm).salt(&salt).info(&info).derive(&mut okm)?` |

### PBKDF2 (password hashing)

| Layer    | Detail                                                             |
|----------|--------------------------------------------------------------------|
| C API    | `EVP_KDF_fetch(NULL, "PBKDF2", NULL)` → `EVP_KDF_CTX_new(kdf)` → `EVP_KDF_derive(ctx, out, outlen, params[])` with `{pass, salt, iter, digest}` |
| Rust type| `Pbkdf2Builder::new(&sha256_alg, &pw, &salt).iterations(100_000).derive(&mut out)?` |

### SCRYPT

| Layer    | Detail                                                             |
|----------|--------------------------------------------------------------------|
| C API    | `EVP_KDF_fetch(NULL, "SCRYPT", NULL)` → `EVP_KDF_CTX_new(kdf)` → `EVP_KDF_derive(ctx, out, outlen, params[])` with `{pass, salt, n, r, p}` |
| Rust type| `ScryptBuilder::new(&pw, &salt).params(ScryptParams { n: 32768, r: 8, p: 1 }).derive(&mut out)?` |

---

## RSA Encryption

### RSA-OAEP encrypt with SHA-256

| Layer    | Detail                                                             |
|----------|--------------------------------------------------------------------|
| C API    | `EVP_PKEY_CTX_new_from_pkey(libctx, pub_pkey, NULL)` → `EVP_PKEY_encrypt_init` → set `{pad-mode=OAEP, oaep-digest=SHA2-256}` → `EVP_PKEY_encrypt(NULL, &len)` → `EVP_PKEY_encrypt(out, &len)` |
| Rust type| `PkeyEncryptCtx::new(&pub_key, Some(&oaep_params))?.encrypt(&plaintext, &mut out)?` |

### RSA-OAEP decrypt

| Layer    | Detail                                                             |
|----------|--------------------------------------------------------------------|
| C API    | `EVP_PKEY_CTX_new_from_pkey(libctx, priv_pkey, NULL)` → `EVP_PKEY_decrypt_init` → set padding → `EVP_PKEY_decrypt` |
| Rust type| `PkeyDecryptCtx::new(&priv_key, Some(&oaep_params))?.decrypt(&ciphertext, &mut out)?` |

---

## X.509 Certificates

### Load certificate from PEM (zero-copy)

| Layer    | Detail                                                             |
|----------|--------------------------------------------------------------------|
| C API    | `BIO_new_mem_buf(pem, len)` → `PEM_read_bio_X509(bio, NULL, NULL, NULL)` |
| Rust type| `X509::from_pem(pem_bytes)?` (internally uses `MemBioBuf`)        |

### Load certificate from DER

| Layer    | Detail                                                             |
|----------|--------------------------------------------------------------------|
| C API    | `d2i_X509(NULL, &ptr, len)` — ptr is a local variable inside the wrapper |
| Rust type| `X509::from_der(der_bytes)?`                                       |

### Verify certificate signature

| Layer    | Detail                                                             |
|----------|--------------------------------------------------------------------|
| C API    | `X509_verify(cert, issuer_pubkey)` → returns 1 (valid) / 0 (invalid) |
| Rust type| `cert.verify(&issuer_pubkey)?`                                     |

### Build and sign a certificate

| Layer    | Detail                                                             |
|----------|--------------------------------------------------------------------|
| C API    | `X509_new` → `X509_set_version` → `X509_set_serialNumber` → set subject/issuer → `X509_set_pubkey` → `X509_sign(cert, pkey, digest)` |
| Rust type| `X509Builder::new()?.set_version(2)?.set_serial_number(1)?.set_subject_name(&name_owned)?.set_public_key(&pub_key)?.sign(&ca_key, Some(&sha256))?.build()` |

---

## TLS

### TLS 1.3 client connection

| Layer    | Detail                                                             |
|----------|--------------------------------------------------------------------|
| C API    | `SSL_CTX_new(TLS_client_method)` → configure → `SSL_new(ctx)` → `SSL_set_bio(rbio, wbio)` → `SSL_connect` → `SSL_write` / `SSL_read` → `SSL_shutdown` |
| Rust type| `SslCtx::new_client()?` → configure ctx → `ctx.new_ssl()?` → `ssl.set_bio_duplex(bio)` → `ssl.connect()?` |

### TLS 1.2 server (minimal)

| Layer    | Detail                                                             |
|----------|--------------------------------------------------------------------|
| C API    | `SSL_CTX_new(TLS_server_method)` → `SSL_CTX_use_certificate` → `SSL_CTX_use_PrivateKey` → per-connection: `SSL_new` → `SSL_accept` |
| Rust type| `SslCtx::new_server()?` → `ctx.use_certificate(&cert)?` → `ctx.use_private_key(&key)?` → `ctx.new_ssl()?` → `ssl.accept()?` |

### Session resumption (TLS 1.2)

| Layer    | Detail                                                             |
|----------|--------------------------------------------------------------------|
| C API    | After first connection: `SSL_get1_session(ssl)` → second connection: `SSL_set_session(ssl2, sess)` → `SSL_connect` |
| Rust type| `ssl.get1_session()` returns `Option<SslSession>` → `ssl2.set_session(&session)?` |

---

## Random Numbers

### Fill buffer with random bytes

| Layer    | Detail                                                             |
|----------|--------------------------------------------------------------------|
| C API    | `RAND_bytes(buf, len)` → returns 1 on success                     |
| Rust type| `Rand::fill(&mut buf)?`                                            |

### Generate key material (private randomness)

| Layer    | Detail                                                             |
|----------|--------------------------------------------------------------------|
| C API    | `RAND_priv_bytes(buf, len)`                                        |
| Rust type| `Rand::fill_private(&mut key)?`                                   |

---

## Summary: API Pattern Reference

| Pattern                        | OpenSSL convention                        | Rust convention           |
|--------------------------------|-------------------------------------------|---------------------------|
| Fetch an algorithm             | `EVP_X_fetch(ctx, name, props)` → owns   | `XAlg::fetch(name, props)?` |
| Create a stateful context      | `EVP_X_CTX_new(alg)` → exclusive         | `alg.new_context()?`      |
| Stream data                    | `EVP_X_Update(ctx, ptr, len)`             | `ctx.update(&[u8])?`      |
| Finalise                       | `EVP_X_Final(ctx, out, &outlen)`          | `ctx.finish(&mut buf)?`   |
| Query size without context     | `EVP_X_get_size(alg)` → int              | `alg.output_len() -> usize` |
| Set key-value params           | `EVP_X_CTX_set_params(ctx, params[])`     | `ctx.set_params(&params)?` |
| Borrowed getter                | `EVP_X_get0_Y(ctx)` → const*             | `ctx.y() -> &Y` (lifetime) |
| Owned getter                   | `EVP_X_get1_Y(ctx)` → refcounted         | `ctx.y_owned()? -> Y`     |
| Reference count share          | `EVP_X_up_ref(obj)` → int                | `obj.clone()` or `Arc<X>` |
| Free                           | `EVP_X_free(ptr)`                         | `Drop::drop`              |
| Error check                    | return 0 or NULL                          | `Result::Err(ErrorStack)` |
