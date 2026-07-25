# rustls-native-ossl

A [`rustls`](https://crates.io/crates/rustls) `CryptoProvider` backed by
[`native-ossl`](../native-ossl) (OpenSSL).

`rustls-native-ossl` plugs into rustls so that all cryptographic operations
(symmetric ciphers, key exchange, signatures, hashing) are performed by the
system OpenSSL library. This allows rustls-based applications to use
FIPS-validated OpenSSL builds, post-quantum algorithms (ML-KEM, ML-DSA), and
platform-native crypto without changing application code.

## Features

- **TLS 1.3** cipher suites: AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305
- **TLS 1.2** cipher suites (default `tls12` feature): ECDHE with AES-GCM and
  ChaCha20-Poly1305
- **Key exchange**: X25519, P-256, P-384
- **Signatures**: ECDSA (P-256, P-384), Ed25519, RSA-PSS, RSA-PKCS1
- **Certificate verification**: `OsslServerCertVerifier` and
  `OsslClientCertVerifier` route chain validation through OpenSSL's
  `X509_verify_cert`
- **Post-quantum**: ML-DSA-44/65/87 signing and verification for TLS 1.3
  (OpenSSL 3.3+)
- **rustls 0.23 and 0.24**: the `rustls-0-24` feature flag builds against the
  rustls 0.24 API while preserving backward compatibility with 0.23

## Requirements

- **OpenSSL 3.0.7+** (3.3+ for ML-DSA support)
- **Rust 1.77+**
- `pkg-config`

## Usage

```toml
[dependencies]
rustls-native-ossl = { version = "0.2" }
rustls = "0.23"
```

```rust
use rustls_native_ossl::default_provider;
use rustls::ClientConfig;
use std::sync::Arc;

let provider = default_provider();
let config = ClientConfig::builder_with_provider(Arc::new(provider))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_native_root_certs()
    .with_no_client_auth();
```

## Cargo features

| Feature | Default | Effect |
|---------|---------|--------|
| `tls12` | yes | Enable TLS 1.2 cipher suites |
| `rustls-0-24` | no | Build against rustls 0.24 API |

## License

Apache-2.0. See [LICENSE](../LICENSE).
