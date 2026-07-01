mod common;

use common::*;
use native_ossl::digest::DigestAlg;
use native_ossl::kdf::HkdfBuilder;
use native_ossl::pkey::{DecapCtx, EncapCtx, Pkey, Public};

// ── TLS 1.3 key type tests ─────────────────────────────────────────────────

#[test]
fn tls13_ed25519() {
    let key = generate_ed25519_keypair();
    let cert = build_self_signed_cert(b"ed25519-server", &key, None);
    let cert_der = cert_to_rustls_der(&cert);
    let key_der = key_to_rustls_pkcs8(&key);

    let provider = rustls_native_ossl::default_provider();
    let server_cfg = build_server_config(provider.clone(), cert_der.clone(), key_der);
    let client_cfg = build_client_config(provider, &cert_der);
    do_tls_handshake(server_cfg, client_cfg);
}

#[test]
fn tls13_ecdsa_p256() {
    let key = generate_ec_keypair(c"P-256");
    let digest = DigestAlg::fetch(c"SHA2-256", None).unwrap();
    let cert = build_self_signed_cert(b"p256-server", &key, Some(&digest));
    let cert_der = cert_to_rustls_der(&cert);
    let key_der = key_to_rustls_pkcs8(&key);

    let provider = rustls_native_ossl::default_provider();
    let server_cfg = build_server_config(provider.clone(), cert_der.clone(), key_der);
    let client_cfg = build_client_config(provider, &cert_der);
    do_tls_handshake(server_cfg, client_cfg);
}

#[test]
fn tls13_ecdsa_p384() {
    let key = generate_ec_keypair(c"P-384");
    let digest = DigestAlg::fetch(c"SHA2-384", None).unwrap();
    let cert = build_self_signed_cert(b"p384-server", &key, Some(&digest));
    let cert_der = cert_to_rustls_der(&cert);
    let key_der = key_to_rustls_pkcs8(&key);

    let provider = rustls_native_ossl::default_provider();
    let server_cfg = build_server_config(provider.clone(), cert_der.clone(), key_der);
    let client_cfg = build_client_config(provider, &cert_der);
    do_tls_handshake(server_cfg, client_cfg);
}

#[test]
fn tls13_rsa2048() {
    let key = generate_rsa_keypair(2048);
    let digest = DigestAlg::fetch(c"SHA2-256", None).unwrap();
    let cert = build_self_signed_cert(b"rsa-server", &key, Some(&digest));
    let cert_der = cert_to_rustls_der(&cert);
    let key_der = key_to_rustls_pkcs8(&key);

    let provider = rustls_native_ossl::default_provider();
    let server_cfg = build_server_config(provider.clone(), cert_der.clone(), key_der);
    let client_cfg = build_client_config(provider, &cert_der);
    do_tls_handshake(server_cfg, client_cfg);
}

// ── TLS 1.3 cipher suite isolation ──────────────────────────────────────────

#[test]
fn tls13_aes128gcm() {
    let key = generate_ed25519_keypair();
    let cert = build_self_signed_cert(b"aes128-server", &key, None);
    let cert_der = cert_to_rustls_der(&cert);
    let key_der = key_to_rustls_pkcs8(&key);

    let provider = custom_provider(
        vec![rustls_native_ossl::cipher_suite::TLS13_AES_128_GCM_SHA256],
        rustls_native_ossl::ALL_KX_GROUPS.to_vec(),
    );
    let server_cfg = build_server_config(provider.clone(), cert_der.clone(), key_der);
    let client_cfg = build_client_config(provider, &cert_der);
    do_tls_handshake(server_cfg, client_cfg);
}

#[test]
fn tls13_aes256gcm() {
    let key = generate_ed25519_keypair();
    let cert = build_self_signed_cert(b"aes256-server", &key, None);
    let cert_der = cert_to_rustls_der(&cert);
    let key_der = key_to_rustls_pkcs8(&key);

    let provider = custom_provider(
        vec![rustls_native_ossl::cipher_suite::TLS13_AES_256_GCM_SHA384],
        rustls_native_ossl::ALL_KX_GROUPS.to_vec(),
    );
    let server_cfg = build_server_config(provider.clone(), cert_der.clone(), key_der);
    let client_cfg = build_client_config(provider, &cert_der);
    do_tls_handshake(server_cfg, client_cfg);
}

#[test]
fn tls13_chacha20poly1305() {
    let key = generate_ed25519_keypair();
    let cert = build_self_signed_cert(b"chacha-server", &key, None);
    let cert_der = cert_to_rustls_der(&cert);
    let key_der = key_to_rustls_pkcs8(&key);

    let provider = custom_provider(
        vec![rustls_native_ossl::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256],
        rustls_native_ossl::ALL_KX_GROUPS.to_vec(),
    );
    let server_cfg = build_server_config(provider.clone(), cert_der.clone(), key_der);
    let client_cfg = build_client_config(provider, &cert_der);
    do_tls_handshake(server_cfg, client_cfg);
}

// ── TLS 1.3 key exchange group isolation ────────────────────────────────────

#[test]
fn tls13_kx_x25519() {
    let key = generate_ed25519_keypair();
    let cert = build_self_signed_cert(b"x25519-server", &key, None);
    let cert_der = cert_to_rustls_der(&cert);
    let key_der = key_to_rustls_pkcs8(&key);

    let provider = custom_provider(
        rustls_native_ossl::ALL_CIPHER_SUITES.to_vec(),
        vec![rustls_native_ossl::kx_group::X25519],
    );
    let server_cfg = build_server_config(provider.clone(), cert_der.clone(), key_der);
    let client_cfg = build_client_config(provider, &cert_der);
    do_tls_handshake(server_cfg, client_cfg);
}

#[test]
fn tls13_kx_secp256r1() {
    let key = generate_ed25519_keypair();
    let cert = build_self_signed_cert(b"p256kx-server", &key, None);
    let cert_der = cert_to_rustls_der(&cert);
    let key_der = key_to_rustls_pkcs8(&key);

    let provider = custom_provider(
        rustls_native_ossl::ALL_CIPHER_SUITES.to_vec(),
        vec![rustls_native_ossl::kx_group::SECP256R1],
    );
    let server_cfg = build_server_config(provider.clone(), cert_der.clone(), key_der);
    let client_cfg = build_client_config(provider, &cert_der);
    do_tls_handshake(server_cfg, client_cfg);
}

#[test]
fn tls13_kx_secp384r1() {
    let key = generate_ed25519_keypair();
    let cert = build_self_signed_cert(b"p384kx-server", &key, None);
    let cert_der = cert_to_rustls_der(&cert);
    let key_der = key_to_rustls_pkcs8(&key);

    let provider = custom_provider(
        rustls_native_ossl::ALL_CIPHER_SUITES.to_vec(),
        vec![rustls_native_ossl::kx_group::SECP384R1],
    );
    let server_cfg = build_server_config(provider.clone(), cert_der.clone(), key_der);
    let client_cfg = build_client_config(provider, &cert_der);
    do_tls_handshake(server_cfg, client_cfg);
}

// ── TLS 1.3 PQC tests ──────────────────────────────────────────────────────

#[test]
fn tls13_ml_dsa_44() {
    if !has_ml_dsa() {
        println!("SKIPPED: ML-DSA not available in this OpenSSL build");
        return;
    }
    let key = generate_ml_dsa_keypair(c"ML-DSA-44").unwrap();
    let cert = build_self_signed_cert(b"mldsa44-server", &key, None);
    let cert_der = cert_to_rustls_der(&cert);
    let key_der = key_to_rustls_pkcs8(&key);

    let provider = rustls_native_ossl::default_provider();
    let server_cfg = build_server_config(provider.clone(), cert_der.clone(), key_der);
    let client_cfg = build_client_config(provider, &cert_der);
    do_tls_handshake(server_cfg, client_cfg);
}

#[test]
fn tls13_ml_dsa_65() {
    if !has_ml_dsa() {
        println!("SKIPPED: ML-DSA not available in this OpenSSL build");
        return;
    }
    let key = generate_ml_dsa_keypair(c"ML-DSA-65").unwrap();
    let cert = build_self_signed_cert(b"mldsa65-server", &key, None);
    let cert_der = cert_to_rustls_der(&cert);
    let key_der = key_to_rustls_pkcs8(&key);

    let provider = rustls_native_ossl::default_provider();
    let server_cfg = build_server_config(provider.clone(), cert_der.clone(), key_der);
    let client_cfg = build_client_config(provider, &cert_der);
    do_tls_handshake(server_cfg, client_cfg);
}

#[test]
fn tls13_ml_dsa_87() {
    if !has_ml_dsa() {
        println!("SKIPPED: ML-DSA not available in this OpenSSL build");
        return;
    }
    let key = generate_ml_dsa_keypair(c"ML-DSA-87").unwrap();
    let cert = build_self_signed_cert(b"mldsa87-server", &key, None);
    let cert_der = cert_to_rustls_der(&cert);
    let key_der = key_to_rustls_pkcs8(&key);

    let provider = rustls_native_ossl::default_provider();
    let server_cfg = build_server_config(provider.clone(), cert_der.clone(), key_der);
    let client_cfg = build_client_config(provider, &cert_der);
    do_tls_handshake(server_cfg, client_cfg);
}

#[test]
fn tls13_ml_kem_application_layer() {
    if !has_ml_kem() {
        println!("SKIPPED: ML-KEM not available in this OpenSSL build");
        return;
    }
    let key = generate_ed25519_keypair();
    let cert = build_self_signed_cert(b"mlkem-server", &key, None);
    let cert_der = cert_to_rustls_der(&cert);
    let key_der = key_to_rustls_pkcs8(&key);

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();

    let server_cfg = build_server_config(
        rustls_native_ossl::default_provider(),
        cert_der.clone(),
        key_der,
    );
    let client_cfg = build_client_config(rustls_native_ossl::default_provider(), &cert_der);

    let server_handle = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().expect("accept");
        let conn = rustls::ServerConnection::new(server_cfg).expect("ServerConnection");
        #[cfg(not(feature = "rustls-0-24"))]
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        #[cfg(feature = "rustls-0-24")]
        let mut tls = common::TlsStream::new(conn, tcp);

        // Receive ML-KEM-768 public key from client
        let spki = recv_frame(&mut tls);
        let ml_kem_pub = Pkey::<Public>::from_der(&spki).expect("ML-KEM pub from_der");

        // Encapsulate
        let mut encap = EncapCtx::new(&ml_kem_pub).expect("EncapCtx");
        let result = encap.encapsulate().expect("encapsulate");

        // Send ciphertext back
        send_frame(&mut tls, &result.wrapped_key);

        // Derive hybrid key
        let digest = DigestAlg::fetch(c"SHA2-256", None).unwrap();
        HkdfBuilder::new(&digest)
            .key(&result.shared_secret)
            .info(b"test-hybrid-session")
            .derive_to_vec(32)
            .unwrap()
    });

    let tcp = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    let server_name = rustls::pki_types::ServerName::try_from("localhost")
        .unwrap()
        .to_owned();
    let conn = common::new_client_connection(client_cfg, server_name);
    #[cfg(not(feature = "rustls-0-24"))]
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    #[cfg(feature = "rustls-0-24")]
    let mut tls = common::TlsStream::new(conn, tcp);

    // Generate ML-KEM-768 keypair and send public key
    let ml_kem_priv = native_ossl::pkey::KeygenCtx::new(c"ML-KEM-768")
        .unwrap()
        .generate()
        .unwrap();
    let spki = ml_kem_priv.public_key_to_der().expect("public_key_to_der");
    send_frame(&mut tls, &spki);

    // Receive ciphertext and decapsulate
    let wrapped_key = recv_frame(&mut tls);
    let mut decap = DecapCtx::new(&ml_kem_priv).expect("DecapCtx");
    let shared_secret = decap.decapsulate(&wrapped_key).expect("decapsulate");

    // Derive hybrid key on client side
    let digest = DigestAlg::fetch(c"SHA2-256", None).unwrap();
    let client_key = HkdfBuilder::new(&digest)
        .key(&shared_secret)
        .info(b"test-hybrid-session")
        .derive_to_vec(32)
        .unwrap();

    let server_key = server_handle.join().expect("server thread");
    assert_eq!(client_key, server_key, "hybrid session keys must match");
}

// ── TLS 1.2 tests ───────────────────────────────────────────────────────────

#[cfg(feature = "tls12")]
#[test]
fn tls12_ecdhe_ecdsa_aes128gcm() {
    let key = generate_ec_keypair(c"P-256");
    let digest = DigestAlg::fetch(c"SHA2-256", None).unwrap();
    let cert = build_self_signed_cert(b"tls12-ecdsa-server", &key, Some(&digest));
    let cert_der = cert_to_rustls_der(&cert);
    let key_der = key_to_rustls_pkcs8(&key);

    let provider = custom_provider(
        vec![rustls_native_ossl::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256],
        rustls_native_ossl::ALL_KX_GROUPS.to_vec(),
    );
    let server_cfg = build_server_config_tls12(provider.clone(), cert_der.clone(), key_der);
    let client_cfg = build_client_config_tls12(provider, &cert_der);
    do_tls_handshake(server_cfg, client_cfg);
}

#[cfg(feature = "tls12")]
#[test]
fn tls12_ecdhe_ecdsa_aes256gcm() {
    let key = generate_ec_keypair(c"P-256");
    let digest = DigestAlg::fetch(c"SHA2-256", None).unwrap();
    let cert = build_self_signed_cert(b"tls12-ecdsa256-server", &key, Some(&digest));
    let cert_der = cert_to_rustls_der(&cert);
    let key_der = key_to_rustls_pkcs8(&key);

    let provider = custom_provider(
        vec![rustls_native_ossl::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384],
        rustls_native_ossl::ALL_KX_GROUPS.to_vec(),
    );
    let server_cfg = build_server_config_tls12(provider.clone(), cert_der.clone(), key_der);
    let client_cfg = build_client_config_tls12(provider, &cert_der);
    do_tls_handshake(server_cfg, client_cfg);
}

#[cfg(feature = "tls12")]
#[test]
fn tls12_ecdhe_ecdsa_chacha20() {
    let key = generate_ec_keypair(c"P-256");
    let digest = DigestAlg::fetch(c"SHA2-256", None).unwrap();
    let cert = build_self_signed_cert(b"tls12-ecdsa-chacha-server", &key, Some(&digest));
    let cert_der = cert_to_rustls_der(&cert);
    let key_der = key_to_rustls_pkcs8(&key);

    let provider = custom_provider(
        vec![rustls_native_ossl::cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256],
        rustls_native_ossl::ALL_KX_GROUPS.to_vec(),
    );
    let server_cfg = build_server_config_tls12(provider.clone(), cert_der.clone(), key_der);
    let client_cfg = build_client_config_tls12(provider, &cert_der);
    do_tls_handshake(server_cfg, client_cfg);
}

#[cfg(feature = "tls12")]
#[test]
fn tls12_ecdhe_rsa_aes128gcm() {
    let key = generate_rsa_keypair(2048);
    let digest = DigestAlg::fetch(c"SHA2-256", None).unwrap();
    let cert = build_self_signed_cert(b"tls12-rsa-server", &key, Some(&digest));
    let cert_der = cert_to_rustls_der(&cert);
    let key_der = key_to_rustls_pkcs8(&key);

    let provider = custom_provider(
        vec![rustls_native_ossl::cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        rustls_native_ossl::ALL_KX_GROUPS.to_vec(),
    );
    let server_cfg = build_server_config_tls12(provider.clone(), cert_der.clone(), key_der);
    let client_cfg = build_client_config_tls12(provider, &cert_der);
    do_tls_handshake(server_cfg, client_cfg);
}

#[cfg(feature = "tls12")]
#[test]
fn tls12_ecdhe_rsa_aes256gcm() {
    let key = generate_rsa_keypair(2048);
    let digest = DigestAlg::fetch(c"SHA2-256", None).unwrap();
    let cert = build_self_signed_cert(b"tls12-rsa256-server", &key, Some(&digest));
    let cert_der = cert_to_rustls_der(&cert);
    let key_der = key_to_rustls_pkcs8(&key);

    let provider = custom_provider(
        vec![rustls_native_ossl::cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384],
        rustls_native_ossl::ALL_KX_GROUPS.to_vec(),
    );
    let server_cfg = build_server_config_tls12(provider.clone(), cert_der.clone(), key_der);
    let client_cfg = build_client_config_tls12(provider, &cert_der);
    do_tls_handshake(server_cfg, client_cfg);
}

#[cfg(feature = "tls12")]
#[test]
fn tls12_ecdhe_rsa_chacha20() {
    let key = generate_rsa_keypair(2048);
    let digest = DigestAlg::fetch(c"SHA2-256", None).unwrap();
    let cert = build_self_signed_cert(b"tls12-rsa-chacha-server", &key, Some(&digest));
    let cert_der = cert_to_rustls_der(&cert);
    let key_der = key_to_rustls_pkcs8(&key);

    let provider = custom_provider(
        vec![rustls_native_ossl::cipher_suite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256],
        rustls_native_ossl::ALL_KX_GROUPS.to_vec(),
    );
    let server_cfg = build_server_config_tls12(provider.clone(), cert_der.clone(), key_der);
    let client_cfg = build_client_config_tls12(provider, &cert_der);
    do_tls_handshake(server_cfg, client_cfg);
}

// ── Client certificate authentication ───────────────────────────────────────

#[test]
fn tls13_client_auth_ed25519() {
    let server_key = generate_ed25519_keypair();
    let server_cert = build_self_signed_cert(b"auth-server", &server_key, None);
    let server_cert_der = cert_to_rustls_der(&server_cert);
    let server_key_der = key_to_rustls_pkcs8(&server_key);

    let client_key = generate_ed25519_keypair();
    let client_cert = build_self_signed_cert(b"auth-client", &client_key, None);
    let client_cert_der = cert_to_rustls_der(&client_cert);
    let client_key_der = key_to_rustls_pkcs8(&client_key);

    let provider = rustls_native_ossl::default_provider();
    let server_cfg = build_server_config_with_client_auth(
        provider.clone(),
        server_cert_der.clone(),
        server_key_der,
        &client_cert_der,
    );
    let client_cfg =
        build_client_config_with_cert(provider, &server_cert_der, client_cert_der, client_key_der);
    do_tls_handshake(server_cfg, client_cfg);
}

#[test]
fn tls13_client_auth_ecdsa_p256() {
    let digest = DigestAlg::fetch(c"SHA2-256", None).unwrap();

    let server_key = generate_ec_keypair(c"P-256");
    let server_cert = build_self_signed_cert(b"auth-server-ec", &server_key, Some(&digest));
    let server_cert_der = cert_to_rustls_der(&server_cert);
    let server_key_der = key_to_rustls_pkcs8(&server_key);

    let client_key = generate_ec_keypair(c"P-256");
    let client_cert = build_self_signed_cert(b"auth-client-ec", &client_key, Some(&digest));
    let client_cert_der = cert_to_rustls_der(&client_cert);
    let client_key_der = key_to_rustls_pkcs8(&client_key);

    let provider = rustls_native_ossl::default_provider();
    let server_cfg = build_server_config_with_client_auth(
        provider.clone(),
        server_cert_der.clone(),
        server_key_der,
        &client_cert_der,
    );
    let client_cfg =
        build_client_config_with_cert(provider, &server_cert_der, client_cert_der, client_key_der);
    do_tls_handshake(server_cfg, client_cfg);
}

#[test]
fn tls13_client_auth_rsa() {
    let digest = DigestAlg::fetch(c"SHA2-256", None).unwrap();

    let server_key = generate_rsa_keypair(2048);
    let server_cert = build_self_signed_cert(b"auth-server-rsa", &server_key, Some(&digest));
    let server_cert_der = cert_to_rustls_der(&server_cert);
    let server_key_der = key_to_rustls_pkcs8(&server_key);

    let client_key = generate_rsa_keypair(2048);
    let client_cert = build_self_signed_cert(b"auth-client-rsa", &client_key, Some(&digest));
    let client_cert_der = cert_to_rustls_der(&client_cert);
    let client_key_der = key_to_rustls_pkcs8(&client_key);

    let provider = rustls_native_ossl::default_provider();
    let server_cfg = build_server_config_with_client_auth(
        provider.clone(),
        server_cert_der.clone(),
        server_key_der,
        &client_cert_der,
    );
    let client_cfg =
        build_client_config_with_cert(provider, &server_cert_der, client_cert_der, client_key_der);
    do_tls_handshake(server_cfg, client_cfg);
}

#[test]
fn tls13_client_auth_ml_dsa_65() {
    if !has_ml_dsa() {
        println!("SKIPPED: ML-DSA not available in this OpenSSL build");
        return;
    }

    let server_key = generate_ml_dsa_keypair(c"ML-DSA-65").unwrap();
    let server_cert = build_self_signed_cert(b"auth-server-mldsa", &server_key, None);
    let server_cert_der = cert_to_rustls_der(&server_cert);
    let server_key_der = key_to_rustls_pkcs8(&server_key);

    let client_key = generate_ml_dsa_keypair(c"ML-DSA-65").unwrap();
    let client_cert = build_self_signed_cert(b"auth-client-mldsa", &client_key, None);
    let client_cert_der = cert_to_rustls_der(&client_cert);
    let client_key_der = key_to_rustls_pkcs8(&client_key);

    let provider = rustls_native_ossl::default_provider();
    let server_cfg = build_server_config_with_client_auth(
        provider.clone(),
        server_cert_der.clone(),
        server_key_der,
        &client_cert_der,
    );
    let client_cfg =
        build_client_config_with_cert(provider, &server_cert_der, client_cert_der, client_key_der);
    do_tls_handshake(server_cfg, client_cfg);
}

// ── Negative tests ──────────────────────────────────────────────────────────

#[test]
fn tls13_wrong_ca_rejected() {
    let server_key = generate_ed25519_keypair();
    let server_cert = build_self_signed_cert(b"real-server", &server_key, None);
    let server_cert_der = cert_to_rustls_der(&server_cert);
    let server_key_der = key_to_rustls_pkcs8(&server_key);

    // Client trusts a different CA
    let wrong_key = generate_ed25519_keypair();
    let wrong_cert = build_self_signed_cert(b"wrong-ca", &wrong_key, None);
    let wrong_cert_der = cert_to_rustls_der(&wrong_cert);

    let provider = rustls_native_ossl::default_provider();
    let server_cfg = build_server_config(provider.clone(), server_cert_der, server_key_der);
    let client_cfg = build_client_config(provider, &wrong_cert_der);
    do_tls_handshake_expect_failure(server_cfg, client_cfg);
}

#[test]
fn tls13_client_auth_rejected_when_untrusted() {
    let server_key = generate_ed25519_keypair();
    let server_cert = build_self_signed_cert(b"auth-reject-server", &server_key, None);
    let server_cert_der = cert_to_rustls_der(&server_cert);
    let server_key_der = key_to_rustls_pkcs8(&server_key);

    // Server trusts a different CA for client certs
    let trusted_client_key = generate_ed25519_keypair();
    let trusted_client_cert =
        build_self_signed_cert(b"trusted-client-ca", &trusted_client_key, None);
    let trusted_client_cert_der = cert_to_rustls_der(&trusted_client_cert);

    // Client presents a cert signed by a different key
    let untrusted_client_key = generate_ed25519_keypair();
    let untrusted_client_cert =
        build_self_signed_cert(b"untrusted-client", &untrusted_client_key, None);
    let untrusted_client_cert_der = cert_to_rustls_der(&untrusted_client_cert);
    let untrusted_client_key_der = key_to_rustls_pkcs8(&untrusted_client_key);

    let provider = rustls_native_ossl::default_provider();
    let server_cfg = build_server_config_with_client_auth(
        provider.clone(),
        server_cert_der.clone(),
        server_key_der,
        &trusted_client_cert_der,
    );
    let client_cfg = build_client_config_with_cert(
        provider,
        &server_cert_der,
        untrusted_client_cert_der,
        untrusted_client_key_der,
    );
    do_tls_handshake_expect_failure(server_cfg, client_cfg);
}

// ── Framing helpers for ML-KEM test ─────────────────────────────────────────

fn send_frame(w: &mut dyn std::io::Write, data: &[u8]) {
    let len = u32::try_from(data.len()).expect("frame too large");
    w.write_all(&len.to_be_bytes()).unwrap();
    w.write_all(data).unwrap();
    w.flush().unwrap();
}

fn recv_frame(r: &mut dyn std::io::Read) -> Vec<u8> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf).unwrap();
    let len = u32::from_be_bytes(len_buf) as usize;
    assert!(len <= 4 * 1024 * 1024, "frame too large: {len}");
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).unwrap();
    buf
}
