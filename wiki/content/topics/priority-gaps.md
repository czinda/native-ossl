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

## EVP MAC — 0 gaps

> **All EVP MAC gaps resolved in PR #9.**
> `EVP_MAC_CTX_get0_mac` → `MacCtx::alg()`, `EVP_MAC_CTX_get_block_size` → `MacCtx::block_size()`.

## EVP KDF — 1 gap

| Function | Notes |
|----------|-------|
| `EVP_KDF_CTX_set_params` | Set parameters on an existing KDF context; currently `native-ossl` rebuilds contexts instead of re-parameterising them |

## EVP RAND — 0 gaps

> **Resolved in PR #10.** `EVP_RAND_get_params` → `RandAlg::params_strength() -> Result<u32, ErrorStack>`.

## EVP PKEY — 4 gaps

| Function | Notes |
|----------|-------|
| `EVP_PKEY_CTX_get_params` | Read parameters from a pkey context — needed for algorithms that negotiate parameters during keygen |
| `EVP_PKEY_paramgen_init` | Initialise a context for parameter generation (e.g., DH/DSA domain parameters) |
| `EVP_PKEY_paramgen` | Generate key parameters — prerequisite for DH/DSA key generation |

## BIO — 0 gaps

> **All BIO gaps resolved in PR #12.**
> `BIO_read`, `BIO_read_ex`, `BIO_write`, `BIO_push`, `BIO_pop`, `BIO_next`, `BIO_find_type`
> exposed as `Bio::read`, `read_ex`, `write`, `push`, `pop`; `BorrowedBio<'a>` for `next` and
> `find_type`. New guide page at `docs/src/guide/bio.md`.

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

## OCSP — 0 gaps

> **All OCSP gaps resolved in PR #13.**
> Constructors: `OcspBasicResp::new()`, `OcspCertId::new()`, `OcspResponse::new()`.
> Accessors: `OcspBasicResp::get_response()`, `find_response()`; `BorrowedOcspSingleResp::status()`
> returning `SingleRespStatus` with new `OcspRevokeReason` enum (RFC 5280 reason codes).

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

## TLS/SSL — 2 gaps

| Function | Notes |
|----------|-------|
| `SSL_CTX_load_verify_locations` | Load CA trust anchors from a file or directory path — needed by `SslCtxBuilder<Client>::ca_bundle_file()` |
| `SSL_get_peer_cert_chain` | Retrieve the full peer certificate chain (not just the leaf) |

> **`SSL_get_session` resolved in PR #11** — `Ssl::session() -> Option<BorrowedSslSession<'_>>` using `ManuallyDrop` + `PhantomData` lifetime pattern.

## RAND (legacy) — 0 gaps

> **`RAND_get0_primary` resolved in PR #8** — `RandCtx::primary() -> Result<GlobalRandCtx>` (`#[cfg(ossl320)]`).

## Summary by effort

**Resolved since last report** (wrapped in PRs #4–#13):
- `EVP_MD_CTX_get0_md` → `DigestCtx::alg()` (PR #4)
- `OBJ_sn2nid` → `nid_from_short_name()`, `OBJ_txt2nid` → `nid_from_text()` (PR #5)
- `X509_get_serialNumber` → `X509::serial_number_bytes()` (PR #5)
- `X509_get0_pubkey` → `X509::public_key_is_a()` / `X509::public_key_bits()` (PR #5)
- `OBJ_nid2sn` → `nid_to_short_name()`, `OBJ_nid2ln` → `nid_to_long_name()` (PR #7)
- `EVP_PKEY_get_size` → `Pkey::max_output_size()` (PR #8)
- `ASN1_TIME_to_tm` → `X509::not_before_tm()` / `not_after_tm()` (PR #8)
- `RAND_get0_primary` → `RandCtx::primary()` (PR #8)
- `EVP_MAC_CTX_get_block_size` → `MacCtx::block_size()` (PR #9)
- `EVP_MAC_CTX_get0_mac` → `MacCtx::alg()` (PR #9)
- `EVP_RAND_get_params` → `RandAlg::params_strength()` (PR #10)
- `SSL_get_session` → `Ssl::session()` + `BorrowedSslSession<'_>` (PR #11)
- `BIO_read`, `BIO_read_ex`, `BIO_write`, `BIO_push`, `BIO_pop`, `BIO_next`, `BIO_find_type` → full public `Bio` API + `BorrowedBio<'a>` (PR #12)
- `OCSP_BASICRESP_new`, `OCSP_CERTID_new`, `OCSP_RESPONSE_new`, `OCSP_resp_find`, `OCSP_resp_get0`, `OCSP_single_get0_status` → OCSP responder API + `BorrowedOcspSingleResp<'a>` + `OcspRevokeReason` (PR #13)

**Newly identified — not yet bound** (needed for provider-aware certificate inspection):
- `X509_get_signature_info` — splits signature algorithm into mdnid + pknid + secbits
- `EVP_PKEY_get_default_digest_name` — hash-on-sign detection for Ed25519 / ML-DSA

**New ergonomics layer — PR #14:**
- `SslCtxBuilder<Server>` / `SslCtxBuilder<Client>` — typestate fluent builder (sealed `Role` trait, `mem::forget` ownership transfer in `build()`, `alpn_protos_list(&[&str])`, `verify_hostname` on builder + `Ssl::set_verify_hostname` per-connection). New FFI bindings: `SSL_CTX_load_verify_locations`, `SSL_CTX_set1_host`, `SSL_CTX_set_alpn_protos`, `SSL_set1_host`.

**Remaining bound-but-unwrapped gaps:**
- `EVP_CIPHER_CTX_get_params` — AEAD tag-length queries
- `EVP_KDF_CTX_set_params` — re-parameterisation pattern
- `EVP_PKEY_CTX_get_params` — read keygen-negotiated params
- `EVP_PKEY_paramgen_init` + `EVP_PKEY_paramgen` — DH/DSA parameter generation
- `SSL_CTX_load_verify_locations` — needed by `SslCtxBuilder<Client>::ca_bundle_file()`
- `SSL_get_peer_cert_chain` — full peer cert chain retrieval
- `X509_new_ex`, `X509_get_ext_d2i`, `X509_NAME_oneline` — X.509 cert construction/formatting
- `X509_CRL_new`, `X509_CRL_new_ex`, `d2i_X509_CRL_bio`, `i2d_X509_CRL_bio` — CRL I/O
- `PKCS12_new` — PKCS#12 builder

## Related pages

- [[topics/coverage-overview]] — full per-subsystem statistics
- [[sources/gap-report-2026-04-18]] — raw data source
