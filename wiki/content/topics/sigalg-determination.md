# Certificate Signature Algorithm Determination

**Last updated:** 2026-04-18

How to reliably determine the digest algorithm used to sign an X.509 certificate,
handling both classic (RSA, ECDSA) and post-quantum (Ed25519, ML-DSA, SLH-DSA, KEM)
certificate types.

## Background

Two distinct algorithm families exist:

- **External digest** (RSA, ECDSA): a separate, configurable digest (e.g. SHA-256)
  is used as the hash input to the signing operation.
- **Hash-on-sign** (Ed25519, ML-DSA, SLH-DSA): the message is absorbed internally;
  there is no separate digest step and no configurable hash algorithm.

Additionally, **KEM certificates** (e.g. ML-KEM subject key signed by an ML-DSA CA)
introduce a third complication: the subject's public key type differs from the signing
algorithm's key type.

## The 3-step procedure

### Step 1 — Get the raw signature OID

```c
X509_get0_signature(NULL, &alg, cert);
X509_ALGOR_get0(&aobj, NULL, NULL, alg);
OBJ_obj2txt(oid_str,  sizeof(oid_str),  aobj, 1); /* dotted decimal */
OBJ_obj2txt(text_str, sizeof(text_str), aobj, 0); /* human-readable */
```

### Step 2 — Split into components

```c
int mdnid, pknid, secbits;
uint32_t flags;
X509_get_signature_info(cert, &mdnid, &pknid, &secbits, &flags);
```

| Field | Meaning |
|-------|---------|
| `mdnid` | NID of the external digest (`NID_undef` if none — hash-on-sign) |
| `pknid` | NID of the **signer's** key algorithm — may differ from subject's key |
| `secbits` | Effective security strength in bits |
| `flags` | `X509_SIG_INFO_VALID`, `X509_SIG_INFO_TLS` |

If `mdnid != NID_undef`: the digest is identified — done.

### Step 3 — Handle hash-on-sign (`mdnid == NID_undef`)

Two sub-cases based on whether the subject key matches the signing algorithm.
**Use `EVP_PKEY_is_a()`, not `EVP_PKEY_get_base_id()`** — the latter returns 0 for
all provider-based keys (see [[concepts/provider-key-nid-comparison]]).

#### 3a — Subject key matches the signing algorithm

Self-signed cert, or cert where subject and signer use the same key type.

```c
char mdname[64] = "";
int rc = EVP_PKEY_get_default_digest_name(pkey, mdname, sizeof(mdname));
/* rc == 2 && strcmp(mdname, "UNDEF") == 0  →  confirmed hash-on-sign */
```

`EVP_PKEY_get_default_digest_name` return codes:

| Return | `mdname` | Meaning |
|--------|----------|---------|
| 2 | `"UNDEF"` | Hash-on-sign; no external digest |
| 2 | name | Mandatory digest |
| 1 | name | Advisory digest (others allowed) |
| -2 | — | Not a signing key (e.g. KEM) — indicates case 3b |

#### 3b — Subject key differs from the signing algorithm (KEM cert)

Subject holds ML-KEM; issuer signed with ML-DSA. Detect with the provider-aware check:

```c
EVP_PKEY *pkey = X509_get0_pubkey(cert);
if (!EVP_PKEY_is_a(pkey, OBJ_nid2sn(pknid))) {
    /* KEM cert — pkey is not a signing key */
    /* mdnid == NID_undef already answered: no external digest */
    /* do NOT call EVP_PKEY_get_default_digest_name — returns -2 */
}
```

## Complete reference implementation

```c
EVP_PKEY *pkey = X509_get0_pubkey(cert);

if (X509_get_signature_info(cert, &mdnid, &pknid, &secbits, &flags)) {
    if (mdnid != NID_undef) {
        /* External digest — fully identified */
        printf("Digest: %s (NID %d)\n", OBJ_nid2ln(mdnid), mdnid);
    } else if (!EVP_PKEY_is_a(pkey, OBJ_nid2sn(pknid))) {
        /* KEM cert: signing key != subject key; already know: hash-on-sign */
        printf("Digest: none (hash-on-sign, internal to signing algorithm)\n");
    } else {
        /* Self-signed or same key family: query the key */
        char mdname[64] = "";
        int rc = EVP_PKEY_get_default_digest_name(pkey, mdname, sizeof(mdname));
        if (rc == 2 && strcmp(mdname, "UNDEF") == 0)
            printf("Digest: none (hash-on-sign)\n");
        else if (rc > 0)
            printf("Digest: %s%s\n", mdname,
                   rc == 2 ? " [mandatory]" : " [advisory]");
    }
}
```

Source: `test/sigalg_print.c` in OpenSSL branch `add-sigalg-explanation`.

## Status in native-ossl

| Function | Status | Notes |
|----------|--------|-------|
| `X509_get0_pubkey` | **Wrapped** (PR #5) as `public_key_is_a` / `public_key_bits` | Step 3 key fetch |
| `EVP_PKEY_is_a` | **Wrapped** as `Pkey::is_a` and `X509::public_key_is_a` | Core comparison |
| `OBJ_nid2sn` | **Wrapped** (PR #7) as `nid_to_short_name` | Converts `pknid` → name for `EVP_PKEY_is_a` |
| `OBJ_sn2nid` | **Wrapped** (PR #5) as `nid_from_short_name` | Inverse direction |
| `X509_get_signature_info` | **Not bound** in `native-ossl-sys` | Entry point for Step 2 |
| `EVP_PKEY_get_default_digest_name` | **Not bound** | Step 3a hash-on-sign confirmation |

To implement the full procedure in safe Rust, two things remain:
1. ~~Bind and wrap `OBJ_nid2sn` → `nid_to_short_name(i32) -> Option<&'static CStr>`~~ **Done (PR #7)**
2. Bind `X509_get_signature_info` in `native-ossl-sys/build.rs` and wrap it
3. Bind and wrap `EVP_PKEY_get_default_digest_name`

## Related pages

- [[concepts/provider-key-nid-comparison]] — the NID trap and the `EVP_PKEY_is_a` workaround
- [[topics/priority-gaps]] — bound-but-not-wrapped functions; `OBJ_nid2sn` should be added
- [[sources/provider-nid-comparison-2026-04-18]] — upstream documentation source
