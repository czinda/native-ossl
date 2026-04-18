# Provider Key NID Comparison

## Definition

The problem of comparing an OpenSSL `EVP_PKEY`'s algorithm against a NID (numeric
identifier) obtained from certificate inspection functions. For post-quantum,
provider-based algorithms (ML-DSA, ML-KEM, SLH-DSA), the traditional NID-based
comparison APIs silently return wrong answers, requiring a name-based workaround.

## The NID trap

`EVP_PKEY_get_base_id()` and `EVP_PKEY_get_id()` return `NID_undef` (0) and -1
respectively for **all provider-based keys**, regardless of the actual algorithm.
Code that uses these for comparison:

```c
/* WRONG for provider-based keys */
if (EVP_PKEY_get_base_id(pkey) == pknid) { ... }
```

will silently give the wrong answer for ML-DSA, ML-KEM, SLH-DSA, and any future
provider-defined algorithm. The comparison evaluates to `0 == pknid`, which is only
true when `pknid` happens to be `NID_undef`.

## The correct pattern

Use `EVP_PKEY_is_a()` with `OBJ_nid2sn(nid)` to convert the NID to a short name
first:

```c
/* Correct for both legacy and provider-based keys */
if (EVP_PKEY_is_a(pkey, OBJ_nid2sn(pknid))) { ... }
```

`EVP_PKEY_is_a()` resolves the comparison by algorithm name through the provider
dispatch table. `OBJ_nid2sn()` converts the NID to a short name string (e.g.
`NID_sha256` → `"SHA256"`, a ML-DSA NID → `"ML-DSA-65"`).

## In native-ossl (Rust)

The `EVP_PKEY_is_a` check is available through:
- `Pkey::is_a(alg: &CStr) -> bool` — on an owned `Pkey<T>`
- `X509::public_key_is_a(alg: &CStr) -> bool` — on a certificate, via `X509_get0_pubkey`

`OBJ_nid2sn` is now wrapped as `nid_to_short_name(nid: i32) -> Option<&'static CStr>`
(PR #7), completing the NID round-trip. The full pattern in Rust:

```rust
// Full provider-aware comparison in Rust (once OBJ_nid2sn is wrapped):
let pknid: i32 = /* from X509_get_signature_info */;
let short_name = nid_to_short_name(pknid)?;  // OBJ_nid2sn
if cert.public_key_is_a(short_name) {         // EVP_PKEY_is_a via X509_get0_pubkey
    // subject key matches the signing algorithm
}
```

## Key properties

| Function | Legacy keys | Provider-based keys |
|----------|-------------|---------------------|
| `EVP_PKEY_get_base_id()` | Returns correct NID | Returns `NID_undef` (0) — **broken** |
| `EVP_PKEY_get_id()` | Returns correct NID | Returns -1 — **broken** |
| `EVP_PKEY_is_a(name)` | Works correctly | Works correctly |

## Relationship to other concepts

- Used in [[topics/sigalg-determination]] — step 3b relies on this pattern to detect KEM certs
- `OBJ_nid2sn` is the inverse of the already-wrapped `nid_from_short_name` (`OBJ_sn2nid`)

## Sources

- [[sources/provider-nid-comparison-2026-04-18]] — upstream OpenSSL documentation patch documenting this pattern
