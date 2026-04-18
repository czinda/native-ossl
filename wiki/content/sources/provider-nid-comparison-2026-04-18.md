---
title: Provider-based Key NID Comparison — OpenSSL upstream notes
date: 2026-04-18
---

# Provider-based Key NID Comparison — OpenSSL upstream notes

**Source:** OpenSSL branch `add-sigalg-explanation` (`~/src/upstream/openssl`)
**Date ingested:** 2026-04-18
**Type:** upstream documentation patch (man pages + reference implementation)
**Files:** `doc/man3/EVP_PKEY_is_a.pod`, `doc/man3/X509_get0_signature.pod`,
           `doc/man3/EVP_PKEY_get_default_digest_nid.pod`, `test/sigalg_print.c`

## Summary

For provider-based post-quantum algorithms (ML-DSA, ML-KEM, SLH-DSA),
`EVP_PKEY_get_base_id()` returns `NID_undef` (0) and `EVP_PKEY_get_id()` returns
-1, making NID comparisons impossible for these key types. The correct pattern is
`EVP_PKEY_is_a(pkey, OBJ_nid2sn(nid))`, which resolves by algorithm name through
the provider and works for both legacy and provider-based algorithms. The source also
documents the complete 3-step procedure for determining the digest algorithm of a
certificate signature, with special handling for hash-on-sign schemes (Ed25519, ML-DSA,
SLH-DSA) and KEM certificates where the subject key differs from the signing key.

## Key Takeaways

- **Never use `EVP_PKEY_get_base_id()` or `EVP_PKEY_get_id()` for provider-based keys** — both return sentinel values that make NID comparisons silently wrong.
- **Use `EVP_PKEY_is_a(pkey, OBJ_nid2sn(pknid))`** — the name-based comparison works for all algorithm families.
- **`X509_get_signature_info()` `pknid` is the *signer's* key NID**, not the subject's — for CA-signed KEM certs these differ.
- **Hash-on-sign detection**: `mdnid == NID_undef` from `X509_get_signature_info()` means no external digest; confirmed by `EVP_PKEY_get_default_digest_name()` returning 2 + `"UNDEF"`.
- **KEM cert sub-case**: calling `EVP_PKEY_get_default_digest_name()` on an ML-KEM key returns -2 (unsupported). Use `EVP_PKEY_is_a()` to detect the mismatch first, then skip the query.
- **`OBJ_nid2sn` is the missing link** in native-ossl for the full comparison pattern — it converts the NID from `X509_get_signature_info()` to a short name for `EVP_PKEY_is_a()`.

## Entities mentioned

- `EVP_PKEY_is_a` — the correct provider-aware key type comparison function; already wrapped in `native-ossl` as `Pkey::is_a()` and `X509::public_key_is_a()`
- `OBJ_nid2sn` — NID → short name; inverse of the newly-wrapped `OBJ_sn2nid`; not yet wrapped in native-ossl
- `X509_get_signature_info` — splits certificate signature algorithm into digest NID + key NID + security bits; not yet bound in `native-ossl-sys`
- `EVP_PKEY_get_default_digest_name` — confirms hash-on-sign; not yet wrapped
- ML-DSA, ML-KEM, SLH-DSA — post-quantum algorithms that are provider-based and affected by the NID trap

## Concepts introduced or relied on

- [[concepts/provider-key-nid-comparison]] — the NID trap and the `EVP_PKEY_is_a` + `OBJ_nid2sn` workaround
- [[topics/sigalg-determination]] — the full 3-step procedure for extracting digest algorithm from a certificate

## Connections to existing wiki

- Validates [[topics/priority-gaps]] `X509::public_key_is_a` (PR #5) — exactly the function needed for provider-aware comparison via `X509_get0_pubkey`
- Identifies `OBJ_nid2sn` as a high-value gap not yet in the bound list — needed to complete the NID→name→`EVP_PKEY_is_a` round-trip
- Identifies `X509_get_signature_info` as an unbound function blocking the full digest-determination procedure in safe Rust

## Open questions

- Should `OBJ_nid2sn` be bound in `native-ossl-sys` and then wrapped? It is the natural companion to the already-wrapped `OBJ_sn2nid` and `OBJ_txt2nid`.
- Should `X509_get_signature_info` be added to the FFI allowlist? It is the entry point for the digest-determination procedure and enables all downstream algorithm introspection.
- Should `EVP_PKEY_get_default_digest_name` be wrapped? It is needed for the hash-on-sign confirmation step.
