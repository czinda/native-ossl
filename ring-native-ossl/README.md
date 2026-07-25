# ring-native-ossl

A [`ring`](https://crates.io/crates/ring)-compatible API backed by
[`native-ossl`](../native-ossl) (OpenSSL).

`ring-native-ossl` provides the same module structure and types as `ring`, but
every operation is performed by the system OpenSSL library. This lets code
written against the `ring` API run on platforms or in environments where the
system OpenSSL (including FIPS-validated builds) must be used instead of
`ring`'s vendored BoringSSL.

## Supported APIs

| Module | Coverage |
|--------|----------|
| `digest` | SHA-1, SHA-256, SHA-384, SHA-512 |
| `hmac` | HMAC with SHA-256, SHA-384, SHA-512; keys zeroed on drop |
| `hkdf` | HKDF extract / expand over SHA-256, SHA-384, SHA-512 |
| `aead` | AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 |
| `agreement` | X25519, P-256, P-384 ECDH |
| `signature` | ECDSA (P-256, P-384), Ed25519, RSA-PSS, RSA-PKCS1 |
| `rand` | `SecureRandom` via `RAND_bytes` |

## Requirements

- **OpenSSL 3.0.7+** (system install)
- **Rust 1.77+**
- `pkg-config`

## Usage

```toml
[dependencies]
ring-native-ossl = { version = "0.2" }
```

```rust
use ring_native_ossl::{digest, hmac, rand::SystemRandom};

let rng = SystemRandom::new();
let key = hmac::Key::generate(hmac::HMAC_SHA256, &rng)?;
let tag = hmac::sign(&key, b"hello world");
hmac::verify(&key, b"hello world", tag.as_ref())?;
```

## License

Apache-2.0. See [LICENSE](../LICENSE).
