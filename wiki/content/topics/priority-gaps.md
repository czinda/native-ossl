# Priority Gaps — Bound-but-not-wrapped Functions

**Last updated:** 2026-04-18 (re-analysed against current main)

These functions are already bound at the FFI level in `native-ossl-sys` but have no
idiomatic safe Rust API in `native-ossl`. They are the **highest-value contribution targets**
because the hardest part (writing the bindgen allowlist entry and verifying the C signature)
is already done.

## EVP Digest — 2 gaps (version-gated)

> **`EVP_MD_CTX_get0_md` is already wrapped** as `DigestCtx::alg()` (PR #4, merged) — previous count was stale.

| Function | Notes |
|----------|-------|
| `EVP_MD_CTX_serialize` | Serialize a live mid-computation digest context to opaque bytes — enables forked/parallel hashing or checkpoint resumption (`#[cfg(ossl_v400)]`) |
| `EVP_MD_CTX_deserialize` | Restore a serialized context (`#[cfg(ossl_v400)]`) |

## EVP Cipher — 0 gaps

> **Resolved in PR #17.** `EVP_CIPHER_CTX_get_params` → `CipherCtx::get_params()`, `aead_tag_len()`, `key_len()`, `iv_len()`.

## EVP MAC — 0 gaps

> **All EVP MAC gaps resolved in PR #9.**
> `EVP_MAC_CTX_get0_mac` → `MacCtx::alg()`, `EVP_MAC_CTX_get_block_size` → `MacCtx::block_size()`.

## EVP KDF — 0 gaps

> **Resolved in PR #18.** `EVP_KDF_CTX_set_params` → `KdfCtx::set_params()`, `EVP_KDF_CTX_get_params` → `KdfCtx::get_params()`, `EVP_KDF_CTX_get_kdf_size` → `KdfCtx::size()`.

## EVP RAND — 0 gaps

> **Resolved in PR #10.** `EVP_RAND_get_params` → `RandAlg::params_strength() -> Result<u32, ErrorStack>`.

## EVP PKEY — 0 gaps

> **Resolved in PR #19.** `EVP_PKEY_CTX_get_params` → `PkeyCtx::get_params()`, `EVP_PKEY_CTX_set_params` → `PkeyCtx::set_params()`, plus `PkeyCtx::security_bits()` convenience getter. Note: on OpenSSL 3.5, keygen contexts expose very few gettable params; `get_params` is most useful on sign/verify contexts.

> **Intentionally deferred:** `EVP_PKEY_paramgen_init` and `EVP_PKEY_paramgen` generate DH/DSA domain parameters — not keys. TLS 1.3 removed finite-field DHE; NIST FIPS 186-5 retired DSA for new key generation; ECDH/ECDSA and post-quantum algorithms have no domain parameters. No DH/DSA usage exists anywhere in the native-ossl codebase. Implementation would require a new `ParamgenCtx` typestate (high effort) for a feature with near-zero real-world need in a modern-algorithm crate. Add only if a concrete user request arrives.

## BIO — 0 gaps

> **All BIO gaps resolved in PR #12.**
> `BIO_read`, `BIO_read_ex`, `BIO_write`, `BIO_push`, `BIO_pop`, `BIO_next`, `BIO_find_type`
> exposed as `Bio::read`, `read_ex`, `write`, `push`, `pop`; `BorrowedBio<'a>` for `next` and
> `find_type`. New guide page at `docs/src/guide/bio.md`.

## X.509 Certificates — 4 gaps

> **Resolved in PR #16:** `X509_new_ex` → `X509::new_in(&Arc<LibCtx>)`, `X509_NAME_oneline` → `X509Name::to_oneline()`, `X509_get_ext_d2i` → `X509::extension_der(nid)` (DER bytes via `X509_get_ext_by_NID` chain).

| Function | Notes |
|----------|-------|
| `X509_get_serialNumber` | Mutable accessor for serial (vs `get0` read-only variant already wrapped) |
| `X509_get0_pubkey` | Borrow the embedded public key without increasing refcount — already bound, should be wrapped alongside `get_pubkey` |
| `X509_CRL_new` | Already in the CRL subsystem gap too; see X.509 CRL section |
| `X509_CRL_new_ex` | As above with lib-ctx |

## X.509 CRL — 2 gaps

> **`d2i_X509_CRL_bio` and `i2d_X509_CRL_bio` are already wrapped** as `X509Crl::from_der()` and `X509Crl::to_der()` on main — previous count was stale. `X509Crl` also has `from_pem`, `to_pem`, `issuer()`, `last_update()`, `next_update()`, `verify()`.

| Function | Notes |
|----------|-------|
| `X509_CRL_new` | Allocate an empty CRL object for building a CRL from scratch |
| `X509_CRL_new_ex` | As above, OSSL_LIB_CTX-aware (for FIPS builds) |

## OCSP — 0 gaps

> **All OCSP gaps resolved in PR #13.**
> Constructors: `OcspBasicResp::new()`, `OcspCertId::new()`, `OcspResponse::new()`.
> Accessors: `OcspBasicResp::get_response()`, `find_response()`; `BorrowedOcspSingleResp::status()`
> returning `SingleRespStatus` with new `OcspRevokeReason` enum (RFC 5280 reason codes).

## PKCS#12 — 1 gap

| Function | Notes |
|----------|-------|
| `PKCS12_new` | Allocate an empty PKCS#12 structure; `d2i_PKCS12_bio` is the more common entry point but this is needed for constructing PFX from scratch |

## BIO — 2 gaps

> **BIO read/write/chain gaps resolved in PR #12.** Two getters remain unbound:

| Function | Notes |
|----------|-------|
| `BIO_pending` | Bytes available to read from a BIO now — essential for non-blocking I/O pump loops |
| `BIO_wpending` | Bytes buffered in the write path — companion to `BIO_pending` |

## EVP RAND — 1 gap

> **`EVP_RAND_get_params` resolved in PR #10.** Setter still missing:

| Function | Notes |
|----------|-------|
| `EVP_RAND_set_params` | Configure a DRBG after instantiation (reseed interval, additional input length, nonce); symmetric with the already-wrapped `get_params` |

## OSSL_PARAM in-place setters — 5 gaps

> **Builder and getters are well-covered.** The in-place mutation family is missing:

| Function | Notes |
|----------|-------|
| `OSSL_PARAM_set_int` | Overwrite an int value in an existing param array element in-place |
| `OSSL_PARAM_set_uint` | As above for unsigned int |
| `OSSL_PARAM_set_size_t` | As above for size_t |
| `OSSL_PARAM_get_long` | Getter for C `long` — the only missing member of the get family |
| `OSSL_PARAM_modified` | Returns whether OpenSSL filled in a param after `get_params` — detect unpopulated entries |

## EVP PKEY key I/O — 3 gaps

> **PEM and basic DER I/O is wrapped.** LibCtx-aware loaders and legacy encoder are missing:

| Function | Notes |
|----------|-------|
| `d2i_AutoPrivateKey_ex` | LibCtx-aware private key DER load with format auto-detection; FIPS-safe complement to `Pkey::from_der` |
| `d2i_PUBKEY_ex` | LibCtx-aware SubjectPublicKeyInfo DER load |
| `i2d_PrivateKey` | Encode private key to legacy raw-key DER (not PKCS#8); needed for interop with older protocols |

## SSL — 1 gap

| Function | Notes |
|----------|-------|
| `X509_VERIFY_PARAM_set_hostflags` | Set hostname verification flags (e.g. `X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS`); companion to the already-wrapped `set1_host` |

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

## TLS/SSL — 0 gaps

> **All TLS/SSL gaps resolved.**
> `SSL_get_session` → `Ssl::session()` (PR #11); `SSL_CTX_load_verify_locations` bound and used by `SslCtxBuilder<Client>::ca_bundle_file()` (PR #14); `SSL_get_peer_cert_chain` → `Ssl::peer_cert_chain()` (PR #15).

## RAND (legacy) — 0 gaps

> **`RAND_get0_primary` resolved in PR #8** — `RandCtx::primary() -> Result<GlobalRandCtx>` (`#[cfg(ossl320)]`).

## Summary by effort

**Resolved since last report** (wrapped in PRs #4–#16, #9–#14 merged):
- `EVP_MD_CTX_get0_md` → `DigestCtx::alg()` (PR #4)
- `OBJ_sn2nid` → `nid_from_short_name()`, `OBJ_txt2nid` → `nid_from_text()` (PR #5)
- `X509_get_serialNumber` → `X509::serial_number_bytes()` (PR #5)
- `X509_get0_pubkey` → `X509::public_key_is_a()` / `X509::public_key_bits()` (PR #5)
- `OBJ_nid2sn` → `nid_to_short_name()`, `OBJ_nid2ln` → `nid_to_long_name()` (PR #7)
- `EVP_PKEY_get_size` → `Pkey::max_output_size()` (PR #8)
- `ASN1_TIME_to_tm` → `X509::not_before_tm()` / `not_after_tm()` (PR #8)
- `RAND_get0_primary` → `RandCtx::primary()` (PR #8)
- `EVP_MAC_CTX_get_block_size` → `MacCtx::block_size()` (PR #9, merged)
- `EVP_MAC_CTX_get0_mac` → `MacCtx::alg()` (PR #9, merged)
- `EVP_RAND_get_params` → `RandAlg::params_strength()` (PR #10, merged)
- `SSL_get_session` → `Ssl::session()` + `BorrowedSslSession<'_>` (PR #11, merged)
- `BIO_read`, `BIO_read_ex`, `BIO_write`, `BIO_push`, `BIO_pop`, `BIO_next`, `BIO_find_type` → full public `Bio` API + `BorrowedBio<'a>` (PR #12, merged)
- `OCSP_BASICRESP_new`, `OCSP_CERTID_new`, `OCSP_RESPONSE_new`, `OCSP_resp_find`, `OCSP_resp_get0`, `OCSP_single_get0_status` → OCSP responder API + `BorrowedOcspSingleResp<'a>` + `OcspRevokeReason` (PR #13, merged)
- `SSL_CTX_load_verify_locations`, `SSL_CTX_set1_host`, `SSL_CTX_set_alpn_protos`, `SSL_set1_host` → `SslCtxBuilder<Client>` methods (PR #14, merged)
- `SSL_get_peer_cert_chain` → `Ssl::peer_cert_chain()` (PR #15, open)
- `X509_new_ex` → `X509::new_in()`, `X509_NAME_oneline` → `X509Name::to_oneline()`, `X509_get_ext_d2i` → `X509::extension_der()` (PR #16, open)

**Newly identified — not yet bound** (needed for provider-aware certificate inspection):
- `X509_get_signature_info` — splits signature algorithm into mdnid + pknid + secbits
- `EVP_PKEY_get_default_digest_name` — hash-on-sign detection for Ed25519 / ML-DSA

**New ergonomics layer — PR #14 (merged):**
- `SslCtxBuilder<Server>` / `SslCtxBuilder<Client>` — typestate fluent builder

**Stale entries resolved (confirmed on current main):**
- `EVP_MD_CTX_get0_md` → already `DigestCtx::alg()` (PR #4)
- `X509_get_serialNumber` (mutable) → already `X509::serial_number_bytes()` (PR #5)
- `X509_get0_pubkey` (borrow) → already `X509::public_key_is_a()` / `public_key_bits()` (PR #5)
- `d2i_X509_CRL_bio` / `i2d_X509_CRL_bio` → already `X509Crl::from_der()` / `to_der()` (main)

**Remaining bound-but-unwrapped gaps (current):**
- `EVP_MD_CTX_serialize` / `EVP_MD_CTX_deserialize` — digest checkpoint/fork (`ossl_v400`)
- `OSSL_PARAM_set_int/uint/size_t`, `get_long`, `modified` — param in-place mutation
- `BIO_pending`, `BIO_wpending` — BIO I/O availability checks
- `EVP_RAND_set_params` — DRBG post-instantiation configuration
- `d2i_AutoPrivateKey_ex`, `d2i_PUBKEY_ex`, `i2d_PrivateKey` — LibCtx-aware key I/O
- `X509_CRL_new`, `X509_CRL_new_ex` — CRL from-scratch constructors
- `PKCS12_new` — PKCS#12 bare constructor
- `X509_VERIFY_PARAM_set_hostflags` — hostname check flag control

**Not yet bound (require build.rs entry before wrapping):**
- `X509_get_signature_info` — splits cert sig alg into mdnid + pknid + secbits
- `EVP_PKEY_get_default_digest_name` — mandated hash detection for Ed25519/ML-DSA
- `EVP_KDF_CTX_get_params` / `EVP_KDF_CTX_get_kdf_size` — KDF context param read-back

**Intentionally deferred (not planned):**
- `EVP_PKEY_paramgen_init` + `EVP_PKEY_paramgen` — DH/DSA domain parameter generation; TLS 1.3 dropped FFDHE, NIST FIPS 186-5 retired DSA, no DH/DSA use in codebase; add only on explicit user request

## Related pages

- [[topics/coverage-overview]] — full per-subsystem statistics
- [[sources/gap-report-2026-04-18]] — raw data source
