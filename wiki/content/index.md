# native-ossl API Coverage Wiki — Index

This wiki tracks OpenSSL public API coverage in the native-ossl Rust crate.
Regenerate data and re-ingest with:

```
bash wiki/scripts/update-wiki.sh
/wiki-ingest wiki/openssl-origin/gap-report.md --wiki wiki/content
```

Last updated: 2026-04-18

## Sources

- [[sources/gap-report-2026-04-18]] — OpenSSL 3.5.5 vs native-ossl 0.1.2 gap analysis (auto-generated, 2026-04-18)
- [[sources/provider-nid-comparison-2026-04-18]] — Provider-based key NID comparison: the NID trap, EVP_PKEY_is_a pattern, and full sigalg determination procedure

## Topics

- [[topics/coverage-overview]] — Per-subsystem API coverage table and top-level statistics
- [[topics/priority-gaps]] — Bound-but-not-wrapped functions and newly identified unbound gaps
- [[topics/sigalg-determination]] — Full 3-step procedure for determining certificate signature digest algorithm

## Concepts

- [[concepts/provider-key-nid-comparison]] — Why EVP_PKEY_get_base_id fails for provider-based keys and the EVP_PKEY_is_a + OBJ_nid2sn workaround

## Quick queries

```
/wiki-query "what BIO functions are bound but not wrapped?" --wiki wiki/content
/wiki-query "which OCSP functions need wrapping?" --wiki wiki/content
/wiki-query "overall coverage summary" --wiki wiki/content
/wiki-query "what is the EVP PKEY gap?" --wiki wiki/content
/wiki-query "what SSL_CTX functions are missing?" --wiki wiki/content
```
