//! FIPS provider helpers.
//!
//! [`is_running`] is always available — it uses the public
//! `OSSL_PROVIDER_available` API and requires no special feature flag.
//! It is the only function needed by ordinary code that runs in FIPS mode
//! but does not implement a FIPS provider itself.
//!
//! Items under `#[cfg(feature = "fips-provider")]` are only compiled when
//! the `fips-provider` cargo feature is enabled.  They require non-public
//! OpenSSL headers (vtable access, `prov_ctx` helpers, `ossl_prov_is_running`,
//! etc.) and are only meaningful when you are implementing a FIPS provider.

use std::sync::Arc;
use native_ossl_sys as sys;

/// Returns `true` if the FIPS provider is loaded and available in the given
/// library context.
///
/// Pass `None` to query the default (process-wide) library context.
///
/// Uses `OSSL_PROVIDER_available` — no `fips-provider` feature required.
///
/// # Example
///
/// ```ignore
/// use native_ossl::fips;
/// if fips::is_running(None) {
///     println!("Running in FIPS mode");
/// }
/// ```
pub fn is_running(libctx: Option<&Arc<crate::lib_ctx::LibCtx>>) -> bool {
    let lctx = libctx.map_or(std::ptr::null_mut(), |c| c.as_ptr());
    unsafe { sys::OSSL_PROVIDER_available(lctx, c"fips".as_ptr()) != 0 }
}

// ── fips-provider — internal provider APIs ────────────────────────────────────

// Items below are compiled only with the `fips-provider` feature.
// They require non-public OpenSSL headers.  Enable the feature only when
// building a FIPS provider implementation.
//
// TODO: implement ProviderSignatureCtx, prov_ctx_set_handle,
//       prov_ctx_get_libctx, set_error_state — these require:
//   - OPENSSL_SOURCE_DIR env var pointing to the OpenSSL source tree
//   - native-ossl-sys/build.rs to include crypto/evp.h, evp_local.h,
//     prov/provider_ctx.h, internal/provider.h, openssl/self_test.h
//   - Non-opaque EVP_SIGNATURE, EVP_PKEY, PROV_CTX bindgen output
