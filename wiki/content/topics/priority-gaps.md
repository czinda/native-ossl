# Priority Gaps — Bound-but-not-wrapped Functions

**Last updated:** 2026-04-18

These 61 functions are already bound at the FFI level in `native-ossl-sys` but have no
idiomatic safe Rust API in `native-ossl`. They are the **highest-value contribution targets**
because the hardest part (writing the bindgen allowlist entry and verifying the C signature)
is already done.

## EVP Digest — 1 gap

| Function | Notes |
|----------|-------|
| `EVP_MD_CTX_get0_md` | Returns the `EVP_MD` associated with a live context — useful for introspection (e.g., getting the algorithm from a context returned by another API) |

## EVP Cipher — 1 gap

| Function | Notes |
|----------|-------|
| `EVP_CIPHER_CTX_get_params` | Retrieve params from a cipher context; needed to expose AEAD tag-length queries without going through `EVP_CIPHER_CTX_ctrl` |

## EVP MAC — 2 gaps

| Function | Notes |
|----------|-------|
| `EVP_MAC_CTX_get0_mac` | Returns the algorithm object for an active MAC context |
| `EVP_MAC_CTX_get_block_size` | Block size of the MAC (useful for HMAC-based protocols that need to know the underlying hash block size) |

## EVP KDF — 1 gap

| Function | Notes |
|----------|-------|
| `EVP_KDF_CTX_set_params` | Set parameters on an existing KDF context; currently `native-ossl` rebuilds contexts instead of re-parameterising them |

## EVP RAND — 1 gap

| Function | Notes |
|----------|-------|
| `EVP_RAND_get_params` | Retrieve the current DRBG parameters (strength, reseed counter, etc.) |

## EVP PKEY — 4 gaps

| Function | Notes |
|----------|-------|
| `EVP_PKEY_CTX_get_params` | Read parameters from a pkey context — needed for algorithms that negotiate parameters during keygen |
| `EVP_PKEY_get_size` | Maximum signature/ciphertext size for this key — already bound, widely needed (e.g., to size output buffers before signing) |
| `EVP_PKEY_paramgen_init` | Initialise a context for parameter generation (e.g., DH/DSA domain parameters) |
| `EVP_PKEY_paramgen` | Generate key parameters — prerequisite for DH/DSA key generation |

## BIO — 7 gaps

BIO is notably under-wrapped: only 9 of 16 bound functions are exposed through the Rust API.
The 7 missing functions suggest that BIO chains and raw I/O are used internally in `native-ossl`
but not surfaced as public API (e.g., used inside `ssl.rs` for TLS I/O plumbing but not
exported to callers).

| Function | Notes |
|----------|-------|
| `BIO_read` | Basic synchronous read — bound but likely used only internally |
| `BIO_read_ex` | Read with exact-length semantics and bytes-read output |
| `BIO_write` | Basic synchronous write |
| `BIO_push` | Chain two BIOs together |
| `BIO_pop` | Remove a BIO from a chain |
| `BIO_next` | Walk a BIO chain |
| `BIO_find_type` | Search a BIO chain for a specific BIO type |

**Recommendation:** expose `BIO_read`/`BIO_write`/`BIO_push`/`BIO_pop` as part of a public
`Bio` API for users who need to interact with TLS `BIO_pair` chains directly.

## X.509 Certificates — 7 gaps

| Function | Notes |
|----------|-------|
| `X509_new_ex` | Construct a new cert in a specific `OSSL_LIB_CTX` — needed for FIPS-aware cert building |
| `X509_get_serialNumber` | Mutable accessor for serial (vs `get0` read-only variant already wrapped) |
| `X509_get0_pubkey` | Borrow the embedded public key without increasing refcount — already bound, should be wrapped alongside `get_pubkey` |
| `X509_get_ext_d2i` | Decode an extension by NID directly to a typed struct — cleaner than the raw extension API |
| `X509_NAME_oneline` | Legacy one-line DN formatter; useful for logging |
| `X509_CRL_new` | Already in the CRL subsystem gap too; see X.509 CRL section |
| `X509_CRL_new_ex` | As above with lib-ctx |

## X.509 CRL — 4 gaps

| Function | Notes |
|----------|-------|
| `X509_CRL_new` | Construct a new CRL object in-memory |
| `X509_CRL_new_ex` | As above, OSSL_LIB_CTX-aware |
| `d2i_X509_CRL_bio` | Decode DER CRL from a BIO — already bound, natural pair to `i2d_X509_CRL_bio` |
| `i2d_X509_CRL_bio` | Encode CRL to DER into a BIO |

**Note:** `X509_CRL_new` and `X509_CRL_new_ex` appear in both the X.509 main and CRL subsystem
counts due to overlapping grouping. They represent a single work item.

## OCSP — 6 gaps

The OCSP module is partially implemented. Several constructor/accessor functions are bound but
not yet exposed:

| Function | Notes |
|----------|-------|
| `OCSP_BASICRESP_new` | Construct a new basic response (needed for OCSP responder, not just client) |
| `OCSP_CERTID_new` | Construct a cert ID without an issuer cert (lower-level than `OCSP_cert_to_id`) |
| `OCSP_RESPONSE_new` | Construct a new OCSP response object |
| `OCSP_resp_find` | Find a single response in a basic response matching a cert ID |
| `OCSP_resp_get0` | Get a `OCSP_SINGLERESP` by index from a basic response |
| `OCSP_single_get0_status` | Extract revocation status from a single response |

## PKCS#12 — 1 gap

| Function | Notes |
|----------|-------|
| `PKCS12_new` | Allocate an empty PKCS#12 structure; `d2i_PKCS12_bio` is the more common entry point but this is needed for constructing PFX from scratch |

## ASN.1 / OBJ — 3 gaps

| Function | Notes |
|----------|-------|
| `ASN1_TIME_to_tm` | Convert ASN.1 time to C `struct tm` — already bound; needed for timestamp arithmetic in certificate validation |
| `OBJ_sn2nid` | Convert short OID name (e.g., `"sha256"`) to NID — **wrapped** in PR #5 as `nid_from_short_name` |
| `OBJ_txt2nid` | Convert dotted OID string to NID — **wrapped** in PR #5 as `nid_from_text` |

> **Note:** `OBJ_nid2sn` and `OBJ_nid2ln` are **wrapped** in PR #7 as `nid_to_short_name`
> and `nid_to_long_name`. These complete the NID round-trip and enable the provider-aware
> key comparison pattern `pkey.is_a(nid_to_short_name(pknid)?)`. See
> [[topics/sigalg-determination]] and [[concepts/provider-key-nid-comparison]].

## TLS/SSL — 3 gaps

| Function | Notes |
|----------|-------|
| `SSL_CTX_load_verify_locations` | Load CA trust anchors from a file or directory path |
| `SSL_get_peer_cert_chain` | Retrieve the full peer certificate chain (not just the leaf) |
| `SSL_get_session` | Get the current SSL_SESSION (borrow, no refcount bump) — `SSL_get1_session` already wrapped |

## RAND (legacy) — 1 gap

| Function | Notes |
|----------|-------|
| `RAND_get0_primary` | Access the primary DRBG instance (complementary to `get0_public`/`get0_private` which are wrapped) |

## Summary by effort

**Resolved since last report** (wrapped in PRs #4, #5, #7, and #8):
- `EVP_MD_CTX_get0_md` → `DigestCtx::alg()` (PR #4)
- `OBJ_sn2nid` → `nid_from_short_name()`, `OBJ_txt2nid` → `nid_from_text()` (PR #5)
- `X509_get_serialNumber` → `X509::serial_number_bytes()` (PR #5)
- `X509_get0_pubkey` → `X509::public_key_is_a()` / `X509::public_key_bits()` (PR #5)
- `OBJ_nid2sn` → `nid_to_short_name()`, `OBJ_nid2ln` → `nid_to_long_name()` (PR #7)
- `EVP_PKEY_get_size` → `Pkey::max_output_size()` (PR #8)
- `ASN1_TIME_to_tm` → `X509::not_before_tm()` / `not_after_tm()` (PR #8)
- `RAND_get0_primary` → `RandCtx::primary()` (PR #8)

**Low effort, high value** — all resolved in PR #8:
- `EVP_PKEY_get_size` → `Pkey::max_output_size() -> usize`
- `ASN1_TIME_to_tm` → `X509::not_before_tm()` / `X509::not_after_tm()` returning `BrokenDownTime`
- `RAND_get0_primary` → `RandCtx::primary() -> Result<GlobalRandCtx>` (`#[cfg(ossl320)]`)

**Newly identified — not yet bound** (needed for provider-aware certificate inspection):
- `X509_get_signature_info` — splits signature algorithm into mdnid + pknid + secbits
- `EVP_PKEY_get_default_digest_name` — hash-on-sign detection for Ed25519 / ML-DSA

**Medium effort** (need new wrapper types or builder patterns):
- BIO chain API (7 functions) — expose as public `Bio` methods
- OCSP constructor/accessor functions (6) — extend `ocsp.rs`
- `EVP_PKEY_paramgen_init` + `EVP_PKEY_paramgen` — add `ParamgenCtx` to `pkey.rs`

**Higher effort** (new concepts in the Rust API):
- `EVP_KDF_CTX_set_params` — re-parameterisation pattern
- `PKCS12_new` — PKCS#12 builder
- `d2i_X509_CRL_bio` / `i2d_X509_CRL_bio` — CRL I/O via BIO

## Related pages

- [[topics/coverage-overview]] — full per-subsystem statistics
- [[sources/gap-report-2026-04-18]] — raw data source
