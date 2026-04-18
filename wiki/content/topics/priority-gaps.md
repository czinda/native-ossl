# Priority Gaps — Bound-but-not-wrapped Functions

**Last updated:** 2026-04-18 (updated after PRs #20–#27 merged)

These functions are already bound at the FFI level in `native-ossl-sys` but have no
idiomatic safe Rust API in `native-ossl`. They are the **highest-value contribution targets**
because the hardest part (writing the bindgen allowlist entry and verifying the C signature)
is already done.

## EVP Digest — 0 gaps

> **All EVP Digest gaps resolved.**
> `EVP_MD_CTX_get0_md` → `DigestCtx::alg()` (PR #4); `EVP_MD_CTX_serialize` / `EVP_MD_CTX_deserialize` → `DigestCtx::serialize()` / `DigestCtx::deserialize()` (PR #27, `#[cfg(ossl_v400)]`).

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

## X.509 Certificates — 0 gaps

> **All X.509 certificate gaps resolved.**
> `X509_new_ex` → `X509::new_in()` (PR #16); `X509_NAME_oneline` → `X509Name::to_oneline()` (PR #16); `X509_get_ext_d2i` → `X509::extension_der()` (PR #16); `X509_get_serialNumber` / `X509_get0_pubkey` → `X509::serial_number_bytes()` / `X509::public_key_is_a()` (PR #5); `X509_get_signature_info` → `X509::signature_info()` returning `SignatureInfo { md_nid, pk_nid, security_bits }` (PR #21).

## X.509 CRL — 0 gaps

> **All X.509 CRL gaps resolved.**
> `X509_CRL_new` → `X509Crl::new()`, `X509_CRL_new_ex` → `X509Crl::new_in()` (PR #22).

## OCSP — 0 gaps

> **All OCSP gaps resolved in PR #13.**
> Constructors: `OcspBasicResp::new()`, `OcspCertId::new()`, `OcspResponse::new()`.
> Accessors: `OcspBasicResp::get_response()`, `find_response()`; `BorrowedOcspSingleResp::status()`
> returning `SingleRespStatus` with new `OcspRevokeReason` enum (RFC 5280 reason codes).

## PKCS#12 — 0 gaps

> **Resolved in PR #22.** `PKCS12_new` → `Pkcs12::new()`.

## BIO — 0 gaps

> **All BIO gaps resolved.**
> `BIO_pending` → `Bio::pending()`, `BIO_wpending` → `Bio::wpending()` (PR #22, via `BIO_ctrl` with codes 10/13 since both are C macros).

## EVP RAND — 0 gaps

> **All EVP RAND gaps resolved.**
> `EVP_RAND_get_params` → `RandAlg::params_strength()` (PR #10); `EVP_RAND_CTX_set_params` → `RandCtx::set_params()` (PR #24; note: `EVP_RAND_set_params` does not exist — correct symbol is `EVP_RAND_CTX_set_params`).

## OSSL_PARAM in-place setters — 0 gaps

> **All OSSL_PARAM gaps resolved in PR #23.**
> `OSSL_PARAM_set_int` → `Params::set_int()`, `OSSL_PARAM_set_uint` → `Params::set_uint()`, `OSSL_PARAM_set_size_t` → `Params::set_size()`, `OSSL_PARAM_get_long` → `Params::get_long()`, `OSSL_PARAM_modified` → `Params::was_modified()`.

## EVP PKEY key I/O — 0 gaps

> **All EVP PKEY key I/O gaps resolved in PR #25.**
> `d2i_AutoPrivateKey_ex` → `Pkey::<Private>::from_der_in()`, `d2i_PUBKEY_ex` → `Pkey::<Public>::from_der_in()`, `i2d_PrivateKey` → `Pkey::to_der_legacy()`.

## SSL — 0 gaps

> **All SSL gaps resolved.**
> `X509_VERIFY_PARAM_set_hostflags` → `SslCtxBuilder::<Client>::verify_hostname_flags()` with new `HostnameFlags` newtype (PR #26); `EVP_PKEY_get_default_digest_name` → `Pkey::default_digest_name()` (PR #20).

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

**All identified bound-but-not-wrapped gaps are now resolved (PRs #4–#27 merged).**

| PR | Functions wrapped | Module |
|----|-------------------|--------|
| #4 | `EVP_MD_CTX_get0_md` → `DigestCtx::alg()` | digest |
| #5 | `OBJ_sn2nid/txt2nid`, `X509_get_serialNumber`, `X509_get0_pubkey` | x509/obj |
| #7 | `OBJ_nid2sn`, `OBJ_nid2ln` | obj |
| #8 | `EVP_PKEY_get_size`, `ASN1_TIME_to_tm`, `RAND_get0_primary` | pkey/x509/rand |
| #9 | `EVP_MAC_CTX_get0_mac`, `EVP_MAC_CTX_get_block_size` | mac |
| #10 | `EVP_RAND_get_params` | rand |
| #11 | `SSL_get_session` → `Ssl::session()` + `BorrowedSslSession<'_>` | ssl |
| #12 | `BIO_read/write/push/pop/next/find_type/CTRL_INFO` | bio |
| #13 | `OCSP_BASICRESP_new`, `OCSP_CERTID_new`, `OCSP_RESPONSE_new`, resp accessors | ocsp |
| #14 | `SSL_CTX_load_verify_locations`, `SSL_CTX_set1_host`, `SSL_CTX_set_alpn_protos` | ssl |
| #15 | `SSL_get_peer_cert_chain` → `Ssl::peer_cert_chain()` | ssl |
| #16 | `X509_new_ex`, `X509_NAME_oneline`, `X509_get_ext_d2i` | x509 |
| #17 | `EVP_CIPHER_CTX_get_params` → `CipherCtx::get_params/aead_tag_len/key_len/iv_len` | cipher |
| #18 | `EVP_KDF_CTX_get_params`, `EVP_KDF_CTX_get_kdf_size` | kdf |
| #19 | `EVP_PKEY_CTX_get_params`, `EVP_PKEY_CTX_set_params` | pkey |
| #20 | `EVP_PKEY_get_default_digest_name` → `Pkey::default_digest_name()` | pkey |
| #21 | `X509_get_signature_info` → `X509::signature_info()` | x509 |
| #22 | `BIO_pending/wpending`, `X509_CRL_new/new_ex`, `PKCS12_new` | bio/x509/pkcs12 |
| #23 | `OSSL_PARAM_set_int/uint/size_t`, `get_long`, `modified` | params |
| #24 | `EVP_RAND_CTX_set_params` → `RandCtx::set_params()` | rand |
| #25 | `d2i_AutoPrivateKey_ex`, `d2i_PUBKEY_ex`, `i2d_PrivateKey` | pkey |
| #26 | `X509_VERIFY_PARAM_set_hostflags` → `verify_hostname_flags()` + `HostnameFlags` | ssl |
| #27 | `EVP_MD_CTX_serialize/deserialize` (`#[cfg(ossl_v400)]`) | digest |

**Intentionally deferred (not planned):**
- `EVP_PKEY_paramgen_init` + `EVP_PKEY_paramgen` — DH/DSA domain parameter generation; TLS 1.3 dropped FFDHE, NIST FIPS 186-5 retired DSA, no DH/DSA use in codebase; add only on explicit user request

## Related pages

- [[topics/coverage-overview]] — full per-subsystem statistics
- [[sources/gap-report-2026-04-18]] — raw data source
