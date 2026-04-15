use bindgen::callbacks::{IntKind, ParseCallbacks};
use std::path::PathBuf;

/// `OPENSSL_VERSION_NUMBER` is a hex integer macro of the form 0xMNN00PPSL.
/// We parse it in `int_macro` to enforce the minimum version floor.
#[derive(Debug)]
struct OsslCallbacks;

impl ParseCallbacks for OsslCallbacks {
    fn int_macro(&self, name: &str, value: i64) -> Option<IntKind> {
        if name == "OPENSSL_VERSION_NUMBER" {
            // 3.0.7 = 0x3000_0070
            assert!(
                value >= 0x3000_0070,
                "native-ossl requires OpenSSL >= 3.0.7; \
                 found OPENSSL_VERSION_NUMBER = {value:#010x}"
            );
            // ossl307 is always true at our 3.0.7 minimum floor.
            println!("cargo::rustc-cfg=ossl307");
            println!("cargo::metadata=OSSL307=1");
            // 3.2.0 = 0x3020_0000 — EVP_PKEY_sign_message_*, encapsulate/decapsulate,
            //                        RAND_get0_public/private
            if value >= 0x3020_0000 {
                println!("cargo::rustc-cfg=ossl320");
                println!("cargo::metadata=OSSL320=1");
            }
            // 3.5.0 = 0x3050_0000 — EVP_KDF_* SSH/KBKDF builders
            if value >= 0x3050_0000 {
                println!("cargo::rustc-cfg=ossl350");
                println!("cargo::metadata=OSSL350=1");
            }
            // 4.0.0 = 0x4000_0000 — EVP_MD_CTX_serialize/deserialize
            if value >= 0x4000_0000 {
                println!("cargo::rustc-cfg=ossl400");
                println!("cargo::metadata=OSSL400=1");
            }
        }
        None
    }

    // Detect algorithm-presence string macros from <openssl/core_names.h>.
    // These are defined as string constants when the corresponding algorithm
    // family is compiled into the installed OpenSSL.
    fn str_macro(&self, name: &str, _value: &[u8]) {
        match name {
            "OSSL_PKEY_PARAM_SLH_DSA_SEED" => {
                println!("cargo::rustc-cfg=ossl_slhdsa");
                println!("cargo::metadata=OSSL_SLHDSA=1");
            }
            "OSSL_PKEY_PARAM_ML_DSA_SEED" => {
                println!("cargo::rustc-cfg=ossl_mldsa");
                println!("cargo::metadata=OSSL_MLDSA=1");
            }
            "OSSL_PKEY_PARAM_ML_KEM_SEED" => {
                println!("cargo::rustc-cfg=ossl_mlkem");
                println!("cargo::metadata=OSSL_MLKEM=1");
            }
            _ => {}
        }
    }

    // Detect function-like macros.
    fn func_macro(&self, name: &str, _value: &[&[u8]]) {
        if name == "OSSL_PARAM_clear_free" {
            println!("cargo::rustc-cfg=param_clear_free");
            println!("cargo::metadata=PARAM_CLEAR_FREE=1");
        }
    }
}

// ── Allowlist helpers — one per API group ────────────────────────────────────

fn allow_error_param_syms(mut b: bindgen::Builder) -> bindgen::Builder {
    b = b.allowlist_item("OPENSSL_VERSION_NUMBER");

    for sym in [
        "ERR_get_error_all",
        "ERR_peek_error",
        "ERR_clear_error",
        "ERR_error_string",
        "ERR_reason_error_string",
        "ERR_lib_error_string",
        "ERR_set_mark",
        "ERR_pop_to_mark",
        "OSSL_ERR_STATE_new",
        "OSSL_ERR_STATE_save",
        "OSSL_ERR_STATE_restore",
        "OSSL_ERR_STATE_free",
    ] {
        b = b.allowlist_function(sym);
    }
    for sym in ["ERR_GET_LIB", "ERR_GET_REASON", "ERR_GET_RFLAGS"] {
        b = b.allowlist_item(sym);
    }
    b = b.allowlist_type("ERR_STATE");

    for sym in [
        "OSSL_PARAM_BLD_new",
        "OSSL_PARAM_BLD_free",
        "OSSL_PARAM_BLD_push_int",
        "OSSL_PARAM_BLD_push_uint",
        "OSSL_PARAM_BLD_push_size_t",
        "OSSL_PARAM_BLD_push_utf8_string",
        "OSSL_PARAM_BLD_push_octet_string",
        "OSSL_PARAM_BLD_push_octet_ptr",
        "OSSL_PARAM_BLD_push_uint64",
        "OSSL_PARAM_BLD_to_param",
        "OSSL_PARAM_free",
        "OSSL_PARAM_get_int",
        "OSSL_PARAM_get_uint",
        "OSSL_PARAM_get_size_t",
        "OSSL_PARAM_get_octet_string_ptr",
        "OSSL_PARAM_get_utf8_string_ptr",
        "OSSL_PARAM_set_int",
        "OSSL_PARAM_set_uint",
        "OSSL_PARAM_set_size_t",
        "OSSL_PARAM_get_int64",
        "OSSL_PARAM_get_uint64",
        "OSSL_PARAM_get_long",
        "OSSL_PARAM_get_BN",
        "OSSL_PARAM_BLD_push_BN",
        "OSSL_PARAM_modified",
        "OSSL_PARAM_locate",
        "OPENSSL_cleanse",
    ] {
        b = b.allowlist_item(sym);
    }
    b.allowlist_type("OSSL_PARAM").allowlist_type("OSSL_PARAM_BLD")
}

fn allow_bio_libctx_syms(mut b: bindgen::Builder) -> bindgen::Builder {
    for sym in [
        "BIO_new",
        "BIO_free",
        "BIO_free_all",
        "BIO_up_ref",
        "BIO_s_mem",
        "BIO_new_mem_buf",
        // BIO_get_mem_data is a C macro; expose BIO_ctrl instead.
        "BIO_ctrl",
        "BIO_read",
        "BIO_read_ex",
        "BIO_write",
        "BIO_write_ex",
        "BIO_pending",
        "BIO_wpending",
        "BIO_push",
        "BIO_pop",
        "BIO_next",
        "BIO_find_type",
        // BIO_CTRL_INFO is enum value 3; include the whole BIO_CTRL enum.
        "BIO_CTRL_INFO",
        "BIO_new_bio_pair",
    ] {
        b = b.allowlist_item(sym);
    }
    b = b
        .allowlist_type("BIO")
        .allowlist_type("BIO_METHOD")
        .allowlist_type("BUF_MEM");

    for sym in [
        "OSSL_LIB_CTX_new",
        "OSSL_LIB_CTX_free",
        "OSSL_PROVIDER_load",
        "OSSL_PROVIDER_unload",
        "OSSL_PROVIDER_available",
    ] {
        b = b.allowlist_item(sym);
    }
    b.allowlist_type("OSSL_LIB_CTX").allowlist_type("OSSL_PROVIDER")
}

fn allow_digest_cipher_syms(mut b: bindgen::Builder) -> bindgen::Builder {
    for sym in [
        "EVP_MD_fetch",
        "EVP_MD_free",
        "EVP_MD_up_ref",
        "EVP_MD_get_size",
        "EVP_MD_get_block_size",
        "EVP_MD_get_type",
        "EVP_MD_CTX_new",
        "EVP_MD_CTX_free",
        "EVP_MD_CTX_copy_ex",
        "EVP_DigestInit_ex2",
        "EVP_DigestUpdate",
        "EVP_DigestFinal_ex",
        "EVP_DigestFinalXOF",
        "EVP_Digest",
        "EVP_MD_CTX_get0_md",
        // Available in OpenSSL >= 4.0.0; guarded by #[cfg(ossl400)] in native-ossl.
        "EVP_MD_CTX_serialize",
        "EVP_MD_CTX_deserialize",
    ] {
        b = b.allowlist_item(sym);
    }
    b = b.allowlist_type("EVP_MD").allowlist_type("EVP_MD_CTX");

    for sym in [
        "EVP_CIPHER_fetch",
        "EVP_CIPHER_free",
        "EVP_CIPHER_up_ref",
        "EVP_CIPHER_get_key_length",
        "EVP_CIPHER_get_iv_length",
        "EVP_CIPHER_get_block_size",
        "EVP_CIPHER_get_flags",
        "EVP_CIPHER_CTX_new",
        "EVP_CIPHER_CTX_free",
        "EVP_CIPHER_CTX_get_block_size",
        "EVP_EncryptInit_ex2",
        "EVP_EncryptUpdate",
        "EVP_EncryptFinal_ex",
        "EVP_DecryptInit_ex2",
        "EVP_DecryptUpdate",
        "EVP_DecryptFinal_ex",
        "EVP_CIPHER_CTX_set_params",
        "EVP_CIPHER_CTX_get_params",
        "EVP_CIPHER_CTX_ctrl",
        "EVP_CTRL_GCM_GET_TAG",
        "EVP_CTRL_GCM_SET_TAG",
        "EVP_CTRL_CCM_GET_TAG",
        "EVP_CTRL_CCM_SET_TAG",
    ] {
        b = b.allowlist_item(sym);
    }
    b.allowlist_type("EVP_CIPHER").allowlist_type("EVP_CIPHER_CTX")
}

fn allow_mac_rand_syms(mut b: bindgen::Builder) -> bindgen::Builder {
    for sym in [
        "EVP_MAC_fetch",
        "EVP_MAC_free",
        "EVP_MAC_up_ref",
        "EVP_MAC_CTX_new",
        "EVP_MAC_CTX_free",
        "EVP_MAC_CTX_dup",
        "EVP_MAC_init",
        "EVP_MAC_update",
        "EVP_MAC_final",
        "EVP_MAC_finalXOF",
        "EVP_MAC_CTX_get_mac_size",
        "EVP_MAC_CTX_get_block_size",
        "EVP_MAC_CTX_get0_mac",
        "EVP_MAC_get0_name",
    ] {
        b = b.allowlist_item(sym);
    }
    b = b.allowlist_type("EVP_MAC").allowlist_type("EVP_MAC_CTX");

    for sym in [
        "EVP_RAND_fetch",
        "EVP_RAND_free",
        "EVP_RAND_CTX_new",
        "EVP_RAND_CTX_free",
        "EVP_RAND_CTX_up_ref",
        "EVP_RAND_generate",
        "EVP_RAND_instantiate",
        "EVP_RAND_set_params",
        "EVP_RAND_get_params",
        "EVP_RAND_get_strength",
        "EVP_RAND_get_state",
        "RAND_bytes",
        "RAND_priv_bytes",
        "RAND_get0_primary",
        "RAND_get0_public",
        "RAND_get0_private",
    ] {
        b = b.allowlist_item(sym);
    }
    b.allowlist_type("EVP_RAND").allowlist_type("EVP_RAND_CTX")
}

fn allow_pkey_syms(mut b: bindgen::Builder) -> bindgen::Builder {
    for sym in [
        "EVP_PKEY_free",
        "EVP_PKEY_up_ref",
        "EVP_PKEY_get_bits",
        "EVP_PKEY_get_security_bits",
        "EVP_PKEY_is_a",
        "EVP_PKEY_get_params",
        "EVP_PKEY_eq",
        "d2i_PrivateKey_bio",
        "d2i_PUBKEY_bio",
        "d2i_AutoPrivateKey_ex",
        "d2i_PUBKEY_ex",
        "i2d_PrivateKey",
        "i2d_PUBKEY",
        "PEM_read_bio_PrivateKey",
        "PEM_read_bio_PrivateKey_ex",
        "PEM_write_bio_PrivateKey",
        "PEM_read_bio_PUBKEY",
        "PEM_read_bio_PUBKEY_ex",
        "PEM_write_bio_PUBKEY",
    ] {
        b = b.allowlist_item(sym);
    }
    b = b.allowlist_type("EVP_PKEY");

    for sym in [
        "EVP_PKEY_CTX_free",
        "EVP_PKEY_CTX_new_from_name",
        "EVP_PKEY_CTX_new_from_pkey",
        "EVP_PKEY_CTX_set_params",
        "EVP_PKEY_CTX_get_params",
        "EVP_PKEY_keygen_init",
        "EVP_PKEY_keygen",
        "EVP_PKEY_paramgen_init",
        "EVP_PKEY_paramgen",
        "EVP_PKEY_derive_init",
        "EVP_PKEY_derive_set_peer",
        "EVP_PKEY_derive",
        "EVP_PKEY_encrypt_init",
        "EVP_PKEY_encrypt",
        "EVP_PKEY_decrypt_init",
        "EVP_PKEY_decrypt",
        "EVP_PKEY_encapsulate_init",
        "EVP_PKEY_encapsulate",
        "EVP_PKEY_decapsulate_init",
        "EVP_PKEY_decapsulate",
        "EVP_DigestSignInit_ex",
        "EVP_DigestSignUpdate",
        "EVP_DigestSignFinal",
        "EVP_DigestSign",
        "EVP_DigestVerifyInit_ex",
        "EVP_DigestVerifyUpdate",
        "EVP_DigestVerifyFinal",
        "EVP_DigestVerify",
        "EVP_PKEY_fromdata_init",
        "EVP_PKEY_fromdata",
        "EVP_PKEY_todata",
        // Raw (no-digest) sign / verify.
        "EVP_PKEY_sign_init",
        "EVP_PKEY_verify_init",
        "EVP_PKEY_sign",
        "EVP_PKEY_verify",
        // Message-based sign / verify (OpenSSL 3.2+, always present at our 3.5 floor).
        "EVP_PKEY_sign_message_init",
        "EVP_PKEY_verify_message_init",
        "EVP_PKEY_sign_message_update",
        "EVP_PKEY_verify_message_update",
        "EVP_PKEY_sign_message_final",
        "EVP_PKEY_verify_message_final",
        "EVP_PKEY_CTX_set_signature",
    ] {
        b = b.allowlist_item(sym);
    }
    b.allowlist_type("EVP_PKEY_CTX")
}

fn allow_kdf_syms(mut b: bindgen::Builder) -> bindgen::Builder {
    for sym in [
        "EVP_KDF_fetch",
        "EVP_KDF_free",
        "EVP_KDF_CTX_new",
        "EVP_KDF_CTX_free",
        "EVP_KDF_derive",
        "EVP_KDF_CTX_set_params",
        "EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND",
        "EVP_KDF_HKDF_MODE_EXTRACT_ONLY",
        "EVP_KDF_HKDF_MODE_EXPAND_ONLY",
    ] {
        b = b.allowlist_item(sym);
    }
    b.allowlist_type("EVP_KDF").allowlist_type("EVP_KDF_CTX")
}

fn allow_bignum_syms(mut b: bindgen::Builder) -> bindgen::Builder {
    for sym in [
        "BN_bin2bn",
        "BN_bn2bin",
        "BN_bn2nativepad",
        "BN_num_bits",
        "BN_free",
    ] {
        b = b.allowlist_function(sym);
    }
    b.allowlist_type("BIGNUM")
}

fn allow_signature_syms(mut b: bindgen::Builder) -> bindgen::Builder {
    for sym in [
        "EVP_SIGNATURE_fetch",
        "EVP_SIGNATURE_free",
        "EVP_SIGNATURE_up_ref",
    ] {
        b = b.allowlist_item(sym);
    }
    b.allowlist_type("EVP_SIGNATURE")
}

fn allow_x509_syms(mut b: bindgen::Builder) -> bindgen::Builder {
    for sym in [
        "X509_new",
        "X509_new_ex",
        "X509_free",
        "X509_up_ref",
        "d2i_X509",
        "i2d_X509",
        "PEM_read_bio_X509",
        "PEM_write_bio_X509",
        "X509_get_subject_name",
        "X509_get_issuer_name",
        "X509_get0_pubkey",
        "X509_get_pubkey",
        "X509_get0_serialNumber",
        "X509_get_serialNumber",
        "X509_get0_notBefore",
        "X509_get0_notAfter",
        "X509_verify",
        "X509_self_signed",
        "X509_get_ext_count",
        "X509_get_ext",
        "X509_get_ext_by_NID",
        "X509_get_ext_d2i",
        "X509_NAME_entry_count",
        "X509_NAME_get_entry",
        "X509_NAME_oneline",
        "X509_NAME_ENTRY_get_object",
        "X509_NAME_ENTRY_get_data",
        "X509_cmp_time",
        "ASN1_TIME_to_tm",
        "ASN1_INTEGER_get_int64",
        "X509_set_version",
        "X509_set_serialNumber",
        "X509_set_subject_name",
        "X509_set_issuer_name",
        "X509_set_pubkey",
        "X509_sign",
        "X509_NAME_new",
        "X509_NAME_add_entry_by_txt",
        "OBJ_nid2sn",
        "OBJ_obj2nid",
        "OBJ_txt2nid",
        "OBJ_sn2nid",
        "X509_EXTENSION_get_object",
        "X509_EXTENSION_get_critical",
        "X509_EXTENSION_get_data",
        "X509_NAME_print_ex",
        "X509_NAME_free",
        "ASN1_STRING_get0_data",
        "ASN1_STRING_length",
        "ASN1_TIME_print",
        "X509_gmtime_adj",
        "X509_getm_notBefore",
        "X509_getm_notAfter",
        "ASN1_INTEGER_new",
        "ASN1_INTEGER_free",
        "ASN1_INTEGER_set_int64",
    ] {
        b = b.allowlist_item(sym);
    }
    b.allowlist_type("X509")
        .allowlist_type("X509_NAME")
        .allowlist_type("X509_NAME_ENTRY")
        .allowlist_type("ASN1_TIME")
        .allowlist_type("ASN1_INTEGER")
        .allowlist_type("X509_EXTENSION")
        .allowlist_type("GENERAL_NAME")
        .allowlist_type("GENERAL_NAMES")
        .allowlist_type("ASN1_STRING")
        .allowlist_type("ASN1_OCTET_STRING")
}

fn allow_ssl_syms(mut b: bindgen::Builder) -> bindgen::Builder {
    for sym in [
        "SSL_CTX_new",
        "SSL_CTX_free",
        "SSL_CTX_up_ref",
        "SSL_CTX_ctrl",
        "SSL_ctrl",
        "TLS_method",
        "TLS_client_method",
        "TLS_server_method",
        "SSL_CTX_set_cipher_list",
        "SSL_CTX_set_ciphersuites",
        "SSL_CTX_use_certificate",
        "SSL_CTX_use_PrivateKey",
        "SSL_CTX_check_private_key",
        "SSL_CTX_load_verify_locations",
        "SSL_CTX_set_default_verify_paths",
        "SSL_CTX_set_verify",
        "SSL_CTX_set_session_cache_mode",
        "SSL_new",
        "SSL_free",
        "SSL_set_bio",
        "SSL_set_connect_state",
        "SSL_set_accept_state",
        "SSL_connect",
        "SSL_accept",
        "SSL_do_handshake",
        "SSL_read_ex",
        "SSL_write_ex",
        "SSL_shutdown",
        "SSL_get_error",
        "SSL_get0_peer_certificate",
        "SSL_get_peer_cert_chain",
        "SSL_get_session",
        "SSL_get1_session",
        "SSL_set_session",
        "SSL_SESSION_up_ref",
        "SSL_SESSION_free",
    ] {
        b = b.allowlist_item(sym);
    }
    b.allowlist_type("SSL_CTX")
        .allowlist_type("SSL")
        .allowlist_type("SSL_SESSION")
        .allowlist_type("SSL_METHOD")
}

fn allow_x509_advanced_syms(mut b: bindgen::Builder) -> bindgen::Builder {
    // OPENSSL_STACK — raw stack primitives needed to iterate STACK_OF(X509).
    for sym in [
        "OPENSSL_sk_num",
        "OPENSSL_sk_value",
        "OPENSSL_sk_pop_free",
        "OPENSSL_sk_free",
        "OPENSSL_sk_new_null",
        "OPENSSL_sk_push",
    ] {
        b = b.allowlist_function(sym);
    }
    b = b.allowlist_type("OPENSSL_STACK");

    // X509_STORE — trust store
    for sym in [
        "X509_STORE_new",
        "X509_STORE_free",
        "X509_STORE_up_ref",
        "X509_STORE_add_cert",
        "X509_STORE_add_crl",
        "X509_STORE_set_flags",
        "X509_STORE_CTX_new",
        "X509_STORE_CTX_free",
        "X509_STORE_CTX_init",
        "X509_STORE_CTX_get_error",
        "X509_STORE_CTX_get0_chain",
        "X509_verify_cert",
    ] {
        b = b.allowlist_item(sym);
    }
    b = b.allowlist_type("X509_STORE").allowlist_type("X509_STORE_CTX");

    // X509_CRL — certificate revocation list
    for sym in [
        "X509_CRL_new",
        "X509_CRL_new_ex",
        "X509_CRL_free",
        "X509_CRL_up_ref",
        "PEM_read_bio_X509_CRL",
        "PEM_write_bio_X509_CRL",
        "d2i_X509_CRL_bio",
        "i2d_X509_CRL_bio",
        "X509_CRL_get_issuer",
        "X509_CRL_get0_lastUpdate",
        "X509_CRL_get0_nextUpdate",
        "X509_CRL_verify",
    ] {
        b = b.allowlist_item(sym);
    }
    b = b.allowlist_type("X509_CRL");

    // PKCS12 — PFX bundles
    for sym in [
        "PKCS12_new",
        "PKCS12_free",
        "d2i_PKCS12_bio",
        "i2d_PKCS12_bio",
        "PKCS12_parse",
        "PKCS12_create_ex",
    ] {
        b = b.allowlist_item(sym);
    }
    b = b.allowlist_type("PKCS12");

    // OCSP — certificate status
    for sym in [
        "OCSP_REQUEST_new",
        "OCSP_REQUEST_free",
        "d2i_OCSP_REQUEST",
        "i2d_OCSP_REQUEST",
        "OCSP_RESPONSE_new",
        "OCSP_RESPONSE_free",
        "d2i_OCSP_RESPONSE",
        "i2d_OCSP_RESPONSE",
        "OCSP_response_status",
        "OCSP_response_get1_basic",
        "OCSP_BASICRESP_new",
        "OCSP_BASICRESP_free",
        "OCSP_basic_verify",
        // SingleResponse / CERTID layer
        "OCSP_CERTID_new",
        "OCSP_CERTID_free",
        "OCSP_CERTID_dup",
        "OCSP_cert_to_id",
        "OCSP_request_add0_id",
        "OCSP_resp_count",
        "OCSP_resp_get0",
        "OCSP_resp_find",
        "OCSP_resp_find_status",
        "OCSP_single_get0_status",
        "OCSP_check_validity",
    ] {
        b = b.allowlist_item(sym);
    }
    b.allowlist_type("OCSP_REQUEST")
        .allowlist_type("OCSP_RESPONSE")
        .allowlist_type("OCSP_BASICRESP")
        .allowlist_type("OCSP_CERTID")
        .allowlist_type("OCSP_SINGLERESP")
}

// ── fips-provider second bindgen pass ────────────────────────────────────────

/// Generates `fips_bindings.rs` by including non-public OpenSSL headers that
/// expose the `EVP_SIGNATURE` vtable struct, `evp_pkey_st` internals, PROV_CTX
/// helpers, and `ossl_prov_*` functions required by a FIPS provider.
///
/// Requires the `OPENSSL_SOURCE_DIR` environment variable to point to the root
/// of the OpenSSL source tree (the directory containing `crypto/`, `include/`,
/// and `providers/`).  The installed public headers (from pkg-config) are still
/// used for types like `OSSL_PARAM` and `BIO`.
fn build_fips_bindings(lib: &pkg_config::Library, out_dir: &PathBuf) {
    let source_dir = std::env::var("OPENSSL_SOURCE_DIR").unwrap_or_else(|_| {
        panic!(
            "OPENSSL_SOURCE_DIR must be set when building with the fips-provider feature.\n\
             Point it at the root of the OpenSSL source tree, e.g.:\n\
             OPENSSL_SOURCE_DIR=/path/to/openssl cargo build --features fips-provider"
        )
    });
    println!("cargo:rerun-if-env-changed=OPENSSL_SOURCE_DIR");

    let source_path = std::path::PathBuf::from(&source_dir);
    // source_path/include contains crypto/evp.h, internal/provider.h, etc.
    let source_include = source_path.join("include");
    // source_path/crypto/evp contains evp_local.h
    let evp_local_dir = source_path.join("crypto").join("evp");
    // source_path/providers/common/include contains prov/providercommon.h and prov/provider_ctx.h
    let prov_common_include = source_path.join("providers").join("common").join("include");

    let fips_wrapper = out_dir.join("fips_wrapper.h");
    std::fs::write(
        &fips_wrapper,
        b"/* Non-public OpenSSL headers for fips-provider feature */\n\
          /* Intentionally NOT defining FIPS_MODULE: native-ossl wraps the */\n\
          /* system libcrypto, so EVP_PKEY structs use the full (non-FIPS) layout. */\n\
          #include <openssl/evp.h>\n\
          #include <crypto/evp.h>\n\
          #include <openssl/fips_names.h>\n\
          #include <internal/provider.h>\n\
          #include <evp_local.h>\n\
          #include <prov/providercommon.h>\n\
          #include <prov/provider_ctx.h>\n\
          #include <openssl/self_test.h>\n\
          int OSSL_provider_init_int(\n\
              const OSSL_CORE_HANDLE *handle,\n\
              const OSSL_DISPATCH *in,\n\
              const OSSL_DISPATCH **out,\n\
              void **provctx);\n",
    )
    .expect("failed to write fips_wrapper.h");

    let fips_bindings = bindgen::Builder::default()
        .header(fips_wrapper.to_str().unwrap())
        .layout_tests(false)
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()))
        // System installed OpenSSL includes (for public types like OSSL_PARAM).
        .clang_args(lib.include_paths.iter().map(|p| format!("-I{}", p.display())))
        // OpenSSL source tree include directories.
        .clang_arg(format!("-I{}", source_include.display()))
        .clang_arg(format!("-I{}", evp_local_dir.display()))
        .clang_arg(format!("-I{}", prov_common_include.display()))
        // Non-opaque EVP_SIGNATURE vtable struct (from evp_local.h).
        .allowlist_type("evp_signature_st")
        // Non-opaque EVP_PKEY struct (from crypto/evp.h) — full layout, no FIPS_MODULE.
        .allowlist_type("evp_pkey_st")
        // PROV_CTX struct (from prov/provider_ctx.h).
        .allowlist_type("prov_ctx_st")
        // Internal provider lifecycle and state helpers.
        .allowlist_function("ossl_prov_is_running")
        .allowlist_function("ossl_set_error_state")
        .allowlist_function("ossl_prov_ctx_new")
        .allowlist_function("ossl_prov_ctx_free")
        .allowlist_function("ossl_prov_ctx_set0_handle")
        .allowlist_function("ossl_prov_ctx_set0_libctx")
        .allowlist_function("ossl_prov_ctx_get0_libctx")
        .allowlist_function("ossl_prov_ctx_get0_handle")
        // FIPS self-test constant (from openssl/self_test.h).
        .allowlist_var("OSSL_SELF_TEST_TYPE_PCT")
        // FIPS provider entry point (only meaningful for FIPS provider builds).
        .allowlist_function("OSSL_provider_init_int")
        .generate()
        .expect("bindgen failed to generate fips bindings");

    fips_bindings
        .write_to_file(out_dir.join("fips_bindings.rs"))
        .expect("failed to write fips_bindings.rs");
}

// ── Entry point ───────────────────────────────────────────────────────────────

fn main() {
    let lib = pkg_config::Config::new()
        .atleast_version("3.0.7")
        .probe("openssl")
        .expect("openssl >= 3.0.7 not found via pkg-config");

    for path in &lib.include_paths {
        println!("cargo:include={}", path.display());
    }
    println!("cargo:rustc-link-lib=ssl");
    println!("cargo:rustc-link-lib=crypto");
    println!("cargo:rerun-if-changed=build.rs");
    // Declare all cfg flags emitted by OsslCallbacks so rustc doesn't warn on them.
    println!("cargo::rustc-check-cfg=cfg(ossl307,ossl320,ossl350,ossl400,ossl_slhdsa,ossl_mldsa,ossl_mlkem,param_clear_free)");

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR not set"));

    // When the fips-provider feature is active, perform a second bindgen pass
    // against the non-public OpenSSL headers to expose EVP_SIGNATURE vtable
    // internals, PROV_CTX helpers, and ossl_prov_* functions needed by a FIPS
    // provider implementation.
    if std::env::var("CARGO_FEATURE_FIPS_PROVIDER").is_ok() {
        build_fips_bindings(&lib, &out_dir);
    }

    let wrapper_header = out_dir.join("wrapper.h");
    std::fs::write(
        &wrapper_header,
        b"#include <openssl/evp.h>\n\
          #include <openssl/bio.h>\n\
          #include <openssl/x509.h>\n\
          #include <openssl/x509_vfy.h>\n\
          #include <openssl/ssl.h>\n\
          #include <openssl/rand.h>\n\
          #include <openssl/kdf.h>\n\
          #include <openssl/err.h>\n\
          #include <openssl/param_build.h>\n\
          #include <openssl/core_names.h>\n\
          #include <openssl/crypto.h>\n\
          #include <openssl/provider.h>\n\
          #include <openssl/pkcs12.h>\n\
          #include <openssl/ocsp.h>\n\
          #include <openssl/stack.h>\n",
    )
    .expect("failed to write wrapper.h");

    let mut builder = bindgen::Builder::default()
        .header(wrapper_header.to_str().unwrap())
        .parse_callbacks(Box::new(OsslCallbacks))
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()))
        .layout_tests(false)
        .clang_args(
            lib.include_paths
                .iter()
                .map(|p| format!("-I{}", p.display())),
        );

    builder = allow_error_param_syms(builder);
    builder = allow_bio_libctx_syms(builder);
    builder = allow_digest_cipher_syms(builder);
    builder = allow_mac_rand_syms(builder);
    builder = allow_pkey_syms(builder);
    builder = allow_bignum_syms(builder);
    builder = allow_signature_syms(builder);
    builder = allow_kdf_syms(builder);
    builder = allow_x509_syms(builder);
    builder = allow_x509_advanced_syms(builder);
    builder = allow_ssl_syms(builder);

    let bindings = builder
        .generate()
        .expect("bindgen failed to generate bindings");
    bindings
        .write_to_file(out_dir.join("ossl_bindings.rs"))
        .expect("failed to write ossl_bindings.rs");
}
