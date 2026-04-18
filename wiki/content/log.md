# Wiki Ingest Log

Append-only record of ingests, queries, and updates.

<!-- wiki-ingest appends entries here -->

## [2026-04-18] merge | PRs #20–#27 merged — all bound-but-not-wrapped gaps resolved

- Pages updated: [[topics/priority-gaps]]
- PRs merged: #20 (`Pkey::default_digest_name`), #21 (`X509::signature_info`), #22 (`Bio::pending/wpending`, `X509Crl::new/new_in`, `Pkcs12::new`), #23 (Params in-place setters), #24 (`RandCtx::set_params`), #25 (`Pkey::from_der_in`, `to_der_legacy`), #26 (`HostnameFlags`, `verify_hostname_flags`), #27 (`DigestCtx::serialize/deserialize`, ossl_v400)
- Key finding: Every function in the `bound-not-used.list` that had reasonable wrapping value is now covered. The only remaining item in the intentionally-deferred list is `EVP_PKEY_paramgen_init/paramgen` (DH/DSA domain params, not planned).

## [2026-04-18] analysis | Re-analysis of bound-but-not-wrapped gaps against current main

- Pages updated: [[topics/priority-gaps]]
- Key finding: Fresh grep of native-ossl/src/ revealed several wiki entries were stale: `EVP_MD_CTX_get0_md` already wrapped as `DigestCtx::alg()` (PR #4); `d2i_X509_CRL_bio` / `i2d_X509_CRL_bio` already wrapped as `X509Crl::from_der/to_der`; `X509_get_serialNumber` and `X509_get0_pubkey` already wrapped. New gaps identified: 5 OSSL_PARAM in-place setters, `BIO_pending`/`BIO_wpending`, `EVP_RAND_set_params`, LibCtx-aware key I/O trio, `EVP_MD_CTX_serialize/deserialize` (ossl_v400), `X509_VERIFY_PARAM_set_hostflags`. Three functions not yet in allowlist: `X509_get_signature_info`, `EVP_PKEY_get_default_digest_name`, `EVP_KDF_CTX_get_params/get_kdf_size`.

## [2026-04-18] decision | Defer EVP_PKEY_paramgen_init + EVP_PKEY_paramgen

- Pages updated: [[topics/priority-gaps]]
- Key finding: DH/DSA domain parameter generation is not worth implementing. TLS 1.3 removed finite-field DHE; NIST FIPS 186-5 retired DSA for new key generation; ECDH/ECDSA/post-quantum algorithms have no domain parameters. Zero DH/DSA usage found in native-ossl codebase. Implementation cost is high (new `ParamgenCtx` typestate). EVP PKEY gap count updated to 0; paramgen functions moved to intentionally-deferred list.

## [2026-04-18] wrap | Params-related gaps: cipher, kdf, pkey (PRs #17–#19, open)

- Pages updated: [[topics/priority-gaps]]
- Key finding: All three OSSL_PARAM getter/setter gaps closed. PR #17: `CipherCtx::get_params`, `aead_tag_len`, `key_len`, `iv_len` (no new FFI bindings needed). PR #18: `KdfCtx::set_params`, `get_params`, `size` (added `EVP_KDF_CTX_get_params` and `EVP_KDF_CTX_get_kdf_size` to allowlist). PR #19: `PkeyCtx::get_params`, `set_params`, `security_bits` — investigation found that on OpenSSL 3.5, keygen contexts expose very few gettable params; `get_params` is most useful on sign/verify operation contexts (RSA exposes `pad-mode`, `digest`, etc.). Common getter pattern across all three: `ParamBuilder::new()?.push_xxx(key, 0)?.build()? → call get_params(params.as_mut_ptr()) → params.get_xxx(key)?`.

## [2026-04-18] wrap | SSL_get_peer_cert_chain → Ssl::peer_cert_chain (PR #15, open)

- Pages updated: [[topics/priority-gaps]]
- Key finding: `Ssl::peer_cert_chain() -> Option<Vec<X509>>` using the existing `OPENSSL_sk_num`/`OPENSSL_sk_value` + `X509_up_ref` stack-iteration pattern (same as `X509StoreCtx::chain` in x509.rs — no new build.rs changes needed). OpenSSL server-side quirk: `SSL_get_peer_cert_chain` omits the client leaf from the chain; `peer_certificate()` is still needed to obtain the leaf on the server side.

## [2026-04-18] wrap | X509_NAME_oneline, X509_new_ex, extension_der (PR #16, open)

- Pages updated: [[topics/priority-gaps]]
- Key finding: Three X.509 wrappers in 3 commits. `X509Name::to_oneline()` calls `CRYPTO_free` (not `OPENSSL_free` which is a C macro bindgen can't bind — `CRYPTO_free` added to allowlist). `X509::new_in(&Arc<LibCtx>)` for FIPS-aware cert construction. `X509::extension_der(nid) -> Option<&[u8]>` via `X509_get_ext_by_NID` + `X509_EXTENSION_get_data` + `ASN1_STRING_get0_data` (zero-copy borrowed slice) rather than the opaque `void*` return of `X509_get_ext_d2i`.

## [2026-04-18] feat | SslCtxBuilder<R> typestate builder for server and client TLS contexts (PR #14)

- Pages updated: [[topics/priority-gaps]]
- Key finding: New `SslCtxBuilder<Server>` / `SslCtxBuilder<Client>` fluent builder layered on top of the existing `SslCtx` (which is unchanged). Sealed `Role` trait with `Server`/`Client` markers gates role-specific methods at compile time. Builder holds `SSL_CTX*` exclusively; `Drop` handles early-return safety; `mem::forget` in `build()` transfers ownership to `SslCtx` without double-free. Includes `alpn_protos_list(&[&str])` convenience alongside raw `alpn_protocols(&[u8])`, context-level `verify_hostname()` on `SslCtxBuilder<Client>`, and per-connection `Ssl::set_verify_hostname()` for multi-host clients. New FFI bindings added: `SSL_CTX_load_verify_locations`, `SSL_CTX_set1_host`, `SSL_CTX_set_alpn_protos`, `SSL_set1_host`.

## [2026-04-18] wrap | Parallel batch PRs #10–#13: RAND/SSL/BIO/OCSP medium gaps

- Pages updated: [[topics/priority-gaps]]
- Key finding: Four parallel agents closed 16 more bound-but-unwrapped functions. `RandAlg::params_strength()` (PR #10) reads algorithm-level DRBG strength via OSSL_PARAM pattern. `Ssl::session()` (PR #11) adds a zero-refcount-bump borrowed session view using `ManuallyDrop` + `PhantomData` lifetime. `Bio` public read/write/chain API (PR #12, 7 functions, `BorrowedBio<'a>`) and new `docs/src/guide/bio.md`. OCSP responder API (PR #13, 6 functions) including `OcspRevokeReason` enum with RFC 5280 reason codes and `BorrowedOcspSingleResp<'a>` lifetime-safe accessor.

## [2026-04-18] wrap | EVP MAC CTX getters: EVP_MAC_CTX_get_block_size + EVP_MAC_CTX_get0_mac (PR #9)

- Pages updated: [[topics/priority-gaps]]
- Key finding: Both EVP MAC gaps closed. `MacCtx::block_size()` exposes the underlying hash block size (64 for SHA-256, 128 for SHA-512) — useful for HMAC IPAD/OPAD buffer alignment. `MacCtx::alg()` returns an independently-owned `MacAlg` via the `get0` + `up_ref` ownership pattern, identical to `DigestCtx::alg()`.

## [2026-04-18] wrap | Low-effort getters: EVP_PKEY_get_size, ASN1_TIME_to_tm, RAND_get0_primary (PR #8)

- Pages updated: [[topics/priority-gaps]]
- Key finding: All three low-effort, high-value gaps closed. `Pkey::max_output_size()` for buffer sizing before signing; `X509::not_before_tm()` / `not_after_tm()` returning a new `BrokenDownTime` struct for timestamp arithmetic without a datetime crate; `RandCtx::primary()` completing the global DRBG accessor trio alongside `public()` and `private_global()`.

## [2026-04-18] wrap | OBJ_nid2sn + OBJ_nid2ln → nid_to_short/long_name (PR #7)

- Pages updated: [[topics/priority-gaps]], [[topics/sigalg-determination]], [[concepts/provider-key-nid-comparison]]
- Key finding: `OBJ_nid2sn` was already FFI-bound and used internally; exposing it as `nid_to_short_name` closes the critical gap in the provider-aware `EVP_PKEY_is_a` pattern. `OBJ_nid2ln` newly bound and exposed as `nid_to_long_name`. Both return `&'static CStr` — no allocation, pointer into OpenSSL's static OBJ table.

## [2026-04-18] ingest | Provider-based Key NID Comparison — OpenSSL upstream notes

- Summary page: [[sources/provider-nid-comparison-2026-04-18]]
- Pages created: [[concepts/provider-key-nid-comparison]], [[topics/sigalg-determination]]
- Pages updated: [[topics/priority-gaps]], [[index.md]]
- Key finding: `EVP_PKEY_get_base_id()` silently returns 0 for all provider-based keys (ML-DSA, ML-KEM, SLH-DSA); the correct comparison is `EVP_PKEY_is_a(pkey, OBJ_nid2sn(nid))` — the just-wrapped `X509::public_key_is_a` is already the right API, but `OBJ_nid2sn` (NID→name) and `X509_get_signature_info` are still missing and needed for the full digest-determination procedure.

## [2026-04-18] ingest | OpenSSL ↔ native-ossl API Gap Report

- Summary page: [[sources/gap-report-2026-04-18]]
- Pages created: [[topics/coverage-overview]], [[topics/priority-gaps]]
- Pages updated: [[index.md]]
- Key finding: 61 functions are bound in `native-ossl-sys` but have no idiomatic Rust wrapper — BIO (7), X.509 (7), and OCSP (6) are the largest clusters; these are the highest-value contribution targets since the FFI plumbing already exists.
