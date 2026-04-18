# OpenSSL API Coverage Overview

**Last updated:** 2026-04-18
**OpenSSL:** 3.5.5 | **native-ossl:** 0.1.2

## What "coverage" means here

native-ossl has two coverage layers:

1. **FFI bound** — symbols listed in `native-ossl-sys/build.rs` `allowlist_function` /
   `allowlist_item` calls. These become raw `unsafe extern "C"` bindings via bindgen.
2. **Rust wrapped** — the subset of bound symbols actually called from `native-ossl/src/*.rs`.
   These are behind a safe, idiomatic Rust API.

The gap between (1) and (2) is the *bound-but-not-wrapped* set: FFI plumbing exists, the safe
Rust layer is missing.

## Top-level numbers (2026-04-18)

| Metric | Count |
|--------|------:|
| OpenSSL 3.5.5 public API (non-deprecated) | 5,446 |
| Bound in `native-ossl-sys` | 378 (~7%) |
| Wrapped in `native-ossl` | 333 (~6%) |
| **Bound-but-not-wrapped** | **61** |
| Completely unbound | 5,092 |

The ~7% figure is intentional. native-ossl targets the **EVP API layer** — a coherent,
provider-agnostic subset of OpenSSL that covers symmetric crypto, digests, MACs, KDFs,
randomness, asymmetric keys, and PKI. The remaining 93% is largely:

- Legacy C-level APIs superseded by EVP
- Low-level internals (ASN.1 codec details, BN arithmetic beyond what EVP needs)
- Rarely-used subsystems (SCTP datagram BIOs, CMS, PKCS#7, DSA, DH)
- Platform-specific networking APIs in BIO

## Per-subsystem table

| Subsystem | OpenSSL | Bound | Used | Unbound | Bound·not·wrapped |
|-----------|--------:|------:|-----:|--------:|------------------:|
| EVP Digest (hash) | 49 | 15 | 14 | 34 | 1 |
| EVP Cipher (symmetric) | 78 | 19 | 18 | 59 | 1 |
| EVP MAC (HMAC/CMAC) | 28 | 14 | 12 | 14 | 2 |
| EVP KDF | 24 | 6 | 5 | 18 | 1 |
| EVP RAND | 30 | 10 | 9 | 20 | 1 |
| EVP PKEY (asymmetric) | 277 | 50 | 46 | 227 | 4 |
| EVP SIGNATURE (vtable) | 11 | 3 | 3 | 8 | 0 |
| BIO (I/O) | 188 | 16 | 9 | 172 | **7** |
| X.509 Certificates | 687 | 60 | 53 | 627 | **7** |
| X.509 CRL | 61 | 12 | 8 | 49 | 4 |
| X.509 Store / Verify | 117 | 11 | 11 | 106 | 0 |
| OCSP | 140 | 20 | 14 | 120 | **6** |
| PKCS#12 | 92 | 5 | 4 | 87 | 1 |
| ASN.1 / OBJ | 257 | 12 | 9 | 245 | 3 |
| TLS/SSL | 537 | 35 | 32 | 502 | 3 |
| RAND (legacy) | 23 | 5 | 4 | 18 | 1 |
| BigNum | 191 | 5 | 4 | 186 | 1 |
| Error handling | 43 | 12 | 10 | 31 | 2 |
| OSSL_PARAM | 80 | 26 | 21 | 54 | 5 |
| Library Context / Providers | 32 | 5 | 5 | 27 | 0 |
| PEM encoding | 102 | 11 | 11 | 91 | 0 |
| PKCS#7 / PKCS#8 | 216 | 5 | 4 | 211 | 1 |
| OPENSSL_STACK | 25 | 6 | 5 | 19 | 1 |
| CRYPTO / OPENSSL utilities | 185 | 8 | 7 | 177 | 1 |

## Subsystems fully wrapped (bound = used, gap = 0)

- EVP SIGNATURE (vtable) — 3/3
- X.509 Store / Verify — 11/11
- Library Context / Providers — 5/5
- PEM encoding — 11/11

## Subsystems with the largest absolute API gap

These have the most unbound functions but low strategic priority because they
cover legacy or specialized C-level APIs:

| Subsystem | Unbound |
|-----------|--------:|
| X.509 Certificates | 627 |
| TLS/SSL | 502 |
| EVP PKEY | 227 |
| PKCS#7 / PKCS#8 | 211 |
| BigNum | 186 |
| BIO (I/O) | 172 |

## How to refresh this data

```bash
bash wiki/scripts/update-wiki.sh
# then re-ingest:
# /wiki-ingest wiki/openssl-origin/gap-report.md --wiki wiki/content
```

## Related pages

- [[topics/priority-gaps]] — the 61 bound-but-not-wrapped functions (actionable next steps)
- [[sources/gap-report-2026-04-18]] — raw source for this data
