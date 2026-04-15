//! encrypt-demo
//!
//! Loads a PEM certificate and matching private key, then encrypts an in-memory
//! payload using hybrid encryption:
//!
//!   • AES-256-GCM encrypts the payload with an ephemeral session key.
//!   • RSA-OAEP (SHA-256) wraps the session key using the certificate's public key.
//!
//! The recipient decrypts by unwrapping the session key with the matching private
//! key, then decrypting the payload with AES-256-GCM and verifying the tag.
//!
//! Usage:
//!   cargo run -- cert.pem key.pem encrypted.bin [--fips]
//!
//! The optional --fips flag creates an isolated OSSL_LIB_CTX that loads only the
//! FIPS and base providers, demonstrating multi-context usage.
//!
//! Output file layout:
//!
//!   ┌──────────────────────────────────────────────────────────────┐
//!   │  4 B   big-endian u32     wrapped_key_len                    │
//!   │  N B                      RSA-OAEP wrapped AES-256 session key│
//!   │ 12 B                      AES-GCM nonce (96-bit)             │
//!   │ 16 B                      AES-GCM authentication tag         │
//!   │  M B                      AES-GCM ciphertext                 │
//!   └──────────────────────────────────────────────────────────────┘

use std::{env, fs, io::Write as _, sync::Arc};

use native_ossl::{
    cipher::{AeadEncryptCtx, CipherAlg},
    lib_ctx::LibCtx,
    params::ParamBuilder,
    pkey::{Pkey, PkeyEncryptCtx, Private},
    rand::Rand,
    x509::X509,
};

// ── Constants ────────────────────────────────────────────────────────────────

const AES_KEY_LEN:   usize = 32; // AES-256
const GCM_NONCE_LEN: usize = 12; // 96-bit IV — recommended for GCM
const GCM_TAG_LEN:   usize = 16; // 128-bit authentication tag

// ── Entry point ──────────────────────────────────────────────────────────────

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().collect();

    let (cert_path, key_path, out_path, use_fips) = match args.as_slice() {
        [_, cert, key, out] => (cert.as_str(), key.as_str(), out.as_str(), false),
        [_, cert, key, out, flag] if flag == "--fips" => {
            (cert.as_str(), key.as_str(), out.as_str(), true)
        }
        _ => {
            eprintln!("usage: {} <cert.pem> <key.pem> <out.bin> [--fips]", args[0]);
            std::process::exit(1);
        }
    };

    // ── Library context setup ────────────────────────────────────────────────
    //
    // OpenSSL 3.x self-initialises on the first API call: the global default
    // context loads the "default" provider automatically.  No explicit init is
    // required for most applications.
    //
    // An explicit OSSL_LIB_CTX is needed when:
    //   • Running FIPS-validated operations in isolation from non-FIPS ones.
    //   • Loading a non-standard configuration file for one component only.
    //   • Testing — spinning up a context with a known configuration, tearing it
    //     down after the test, without affecting the global default state.

    let lib_ctx: Option<Arc<LibCtx>> = if use_fips {
        let ctx = Arc::new(LibCtx::new()?);

        // FIPS provider: validated algorithm implementations.
        // Base provider: encoders / decoders (PEM, DER).  The FIPS provider
        // does not include these, so "base" must always accompany "fips".
        let _fips = ctx.load_provider(c"fips")?;
        let _base = ctx.load_provider(c"base")?;

        // _fips and _base are stored here so they stay alive for the duration
        // of the program.  Dropping a Provider handle unloads it immediately.
        // In a real application they would be kept in a long-lived struct.
        std::mem::forget(_fips); // demo only — normally store in a struct field
        std::mem::forget(_base);

        println!("Using isolated FIPS library context");
        Some(ctx)
    } else {
        println!("Using global default library context");
        None
    };

    let payload = b"Sensitive payload that must be protected at rest.";

    encrypt_to_file(lib_ctx.as_ref(), cert_path, key_path, payload, out_path)?;
    Ok(())
}

// ── Core logic ───────────────────────────────────────────────────────────────

/// Load the keypair, encrypt `plaintext`, write the packet to `out_path`.
///
/// `lib_ctx` is `None` to use the global default context, or `Some(&ctx)` to
/// use an explicit context (e.g. one with only the FIPS provider loaded).
/// Every `fetch_in` / `from_pem_in` call clones the `Arc` internally so the
/// context stays alive for as long as the returned value is in scope.
fn encrypt_to_file(
    lib_ctx: Option<&Arc<LibCtx>>,
    cert_path: &str,
    key_path: &str,
    plaintext: &[u8],
    out_path: &str,
) -> Result<(), Box<dyn std::error::Error>> {

    // ── 1. Load and validate the keypair ─────────────────────────────────────

    let cert_pem = fs::read(cert_path)?;
    let key_pem  = fs::read(key_path)?;

    // When lib_ctx is Some, from_pem_in uses the libctx for key operations
    // (private key loading uses PEM_read_bio_PrivateKey_ex).  Certificate PEM
    // parsing is provider-agnostic so from_pem_in delegates to from_pem there.
    let cert = match lib_ctx {
        Some(ctx) => X509::from_pem_in(ctx, &cert_pem)?,
        None      => X509::from_pem(&cert_pem)?,
    };

    let priv_key: Pkey<Private> = match lib_ctx {
        Some(ctx) => Pkey::<Private>::from_pem_in(ctx, &key_pem)?,
        None      => Pkey::<Private>::from_pem(&key_pem)?,
    };

    // Extract the public key from the certificate (owned, increments ref count).
    let pub_key = cert.public_key()?;

    // Verify the certificate and private key are a matched pair.
    // public_eq wraps EVP_PKEY_eq and compares public components only.
    if !priv_key.public_eq(&pub_key) {
        return Err(format!(
            "{cert_path} and {key_path} are not a matched keypair"
        ).into());
    }

    // ── 2. Generate an ephemeral AES-256-GCM session key and nonce ───────────

    // Rand::fill uses RAND_bytes from the default (public) DRBG.
    // With an isolated LibCtx the DRBG hierarchy is also isolated — the FIPS
    // context has its own seeded DRBG independent of the global one.
    let mut session_key = [0u8; AES_KEY_LEN];
    let mut nonce       = [0u8; GCM_NONCE_LEN];
    Rand::fill(&mut session_key)?;
    Rand::fill(&mut nonce)?;

    // ── 3. Encrypt the payload with AES-256-GCM ──────────────────────────────

    // fetch_in stores a clone of the Arc so the LibCtx outlives gcm_alg.
    let gcm_alg = match lib_ctx {
        Some(ctx) => CipherAlg::fetch_in(ctx, c"AES-256-GCM", None)?,
        None      => CipherAlg::fetch(c"AES-256-GCM", None)?,
    };

    // AeadEncryptCtx wraps CipherCtx<Encrypt> and adds tag() / set_aad().
    // The type parameter prevents calling tag() on a non-AEAD context.
    let mut gcm = AeadEncryptCtx::new(&gcm_alg, &session_key, &nonce, None)?;

    // update() reads from `plaintext` and writes directly into `ciphertext`
    // without an intermediate copy.  GCM output length equals input length.
    let mut ciphertext = vec![0u8; plaintext.len()];
    let n = gcm.update(plaintext, &mut ciphertext)?;
    let m = gcm.finalize(&mut ciphertext[n..])?;
    ciphertext.truncate(n + m);

    // tag() is only valid after finalize().
    let mut tag = [0u8; GCM_TAG_LEN];
    gcm.tag(&mut tag)?;

    // ── 4. Wrap the session key with RSA-OAEP / SHA-256 ──────────────────────

    // ParamBuilder borrows the c-string literals; no heap allocation until build().
    let oaep_params = ParamBuilder::new()?
        .push_utf8_string(c"pad-mode",    c"oaep")?
        .push_utf8_string(c"oaep-digest", c"SHA-256")?
        .build()?;

    // PkeyEncryptCtx::new calls EVP_PKEY_CTX_new_from_pkey, which inherits
    // the LibCtx stored inside pub_key (set when the cert was loaded via
    // from_pem_in).  Passing params here sets RSA-OAEP mode during init.
    let mut wrap_ctx = PkeyEncryptCtx::new(&pub_key, Some(&oaep_params))?;

    // Query the exact output size before allocating (P6 — query before create).
    let wrapped_cap = wrap_ctx.encrypt_len(AES_KEY_LEN)?;
    let mut wrapped_key = vec![0u8; wrapped_cap];
    let wrapped_n = wrap_ctx.encrypt(&session_key, &mut wrapped_key)?;
    wrapped_key.truncate(wrapped_n);

    // ── 5. Serialise and write ────────────────────────────────────────────────

    write_packet(out_path, &wrapped_key, &nonce, &tag, &ciphertext)?;

    let total = 4 + wrapped_key.len() + GCM_NONCE_LEN + GCM_TAG_LEN + ciphertext.len();
    println!(
        "{out_path}: {total} B  \
         ({} B RSA-OAEP key | {GCM_NONCE_LEN} B nonce | {GCM_TAG_LEN} B tag | {} B ciphertext)",
        wrapped_key.len(),
        ciphertext.len(),
    );

    Ok(())
}

/// Write the hybrid-encryption packet to `path`.
fn write_packet(
    path: &str,
    wrapped_key: &[u8],
    nonce: &[u8],
    tag: &[u8],
    ciphertext: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    let key_len = u32::try_from(wrapped_key.len())?;
    let mut f = fs::File::create(path)?;
    f.write_all(&key_len.to_be_bytes())?;
    f.write_all(wrapped_key)?;
    f.write_all(nonce)?;
    f.write_all(tag)?;
    f.write_all(ciphertext)?;
    Ok(())
}
