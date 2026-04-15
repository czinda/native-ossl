//! OCSP — Online Certificate Status Protocol (`RFC 2560` / `RFC 6960`).
//!
//! Provides [`OcspRequest`] and [`OcspResponse`] wrappers for encoding and
//! decoding OCSP messages.
//!
//! # Typical flow
//!
//! 1. Build an `OcspRequest` (currently a bare request; use `OCSP_cert_to_id`
//!    via raw FFI to add certificate IDs).
//! 2. Serialize with [`OcspRequest::to_der`] and send to the OCSP responder.
//! 3. Receive the DER response and parse with [`OcspResponse::from_der`].
//! 4. Check [`OcspResponse::status`] for the overall response status.

use crate::error::ErrorStack;
use native_ossl_sys as sys;

// ── OCSP status codes ─────────────────────────────────────────────────────────

/// OCSP response status (RFC 6960 §4.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OcspResponseStatus {
    /// `successful` (0) — Response is valid.
    Successful,
    /// `malformedRequest` (1) — Server could not parse the request.
    MalformedRequest,
    /// `internalError` (2) — Server internal error.
    InternalError,
    /// `tryLater` (3) — Server is busy.
    TryLater,
    /// `sigRequired` (5) — Signing required by policy.
    SigRequired,
    /// `unauthorized` (6) — Unauthorized.
    Unauthorized,
    /// Unknown status code.
    Unknown(i32),
}

impl From<i32> for OcspResponseStatus {
    fn from(v: i32) -> Self {
        match v {
            0 => Self::Successful,
            1 => Self::MalformedRequest,
            2 => Self::InternalError,
            3 => Self::TryLater,
            5 => Self::SigRequired,
            6 => Self::Unauthorized,
            n => Self::Unknown(n),
        }
    }
}

// ── OcspRequest ───────────────────────────────────────────────────────────────

/// An OCSP request (`OCSP_REQUEST*`).
///
/// Use [`OcspRequest::new`] to create an empty request, then encode it with
/// [`OcspRequest::to_der`].
pub struct OcspRequest {
    ptr: *mut sys::OCSP_REQUEST,
}

unsafe impl Send for OcspRequest {}

impl Drop for OcspRequest {
    fn drop(&mut self) {
        unsafe { sys::OCSP_REQUEST_free(self.ptr) };
    }
}

impl OcspRequest {
    /// Create a new, empty OCSP request.
    ///
    /// # Errors
    pub fn new() -> Result<Self, ErrorStack> {
        let ptr = unsafe { sys::OCSP_REQUEST_new() };
        if ptr.is_null() {
            return Err(ErrorStack::drain());
        }
        Ok(OcspRequest { ptr })
    }

    /// Decode an OCSP request from DER bytes.
    ///
    /// # Errors
    pub fn from_der(der: &[u8]) -> Result<Self, ErrorStack> {
        let mut ptr = std::ptr::null_mut::<sys::OCSP_REQUEST>();
        let mut p = der.as_ptr();
        let len = i64::try_from(der.len()).unwrap_or(i64::MAX);
        let result = unsafe {
            sys::d2i_OCSP_REQUEST(
                std::ptr::addr_of_mut!(ptr),
                std::ptr::addr_of_mut!(p),
                len,
            )
        };
        if result.is_null() {
            return Err(ErrorStack::drain());
        }
        Ok(OcspRequest { ptr })
    }

    /// Encode the OCSP request to DER bytes.
    ///
    /// # Errors
    pub fn to_der(&self) -> Result<Vec<u8>, ErrorStack> {
        let len = unsafe { sys::i2d_OCSP_REQUEST(self.ptr, std::ptr::null_mut()) };
        if len < 0 {
            return Err(ErrorStack::drain());
        }
        let mut buf = vec![0u8; len as usize];
        let mut out_ptr = buf.as_mut_ptr();
        let written = unsafe {
            sys::i2d_OCSP_REQUEST(self.ptr, std::ptr::addr_of_mut!(out_ptr))
        };
        if written < 0 {
            return Err(ErrorStack::drain());
        }
        buf.truncate(written as usize);
        Ok(buf)
    }
}

// ── OcspResponse ──────────────────────────────────────────────────────────────

/// An OCSP response (`OCSP_RESPONSE*`).
///
/// Decode from DER with [`OcspResponse::from_der`].
pub struct OcspResponse {
    ptr: *mut sys::OCSP_RESPONSE,
}

unsafe impl Send for OcspResponse {}

impl Drop for OcspResponse {
    fn drop(&mut self) {
        unsafe { sys::OCSP_RESPONSE_free(self.ptr) };
    }
}

impl OcspResponse {
    /// Decode an OCSP response from DER bytes.
    ///
    /// # Errors
    pub fn from_der(der: &[u8]) -> Result<Self, ErrorStack> {
        let mut ptr = std::ptr::null_mut::<sys::OCSP_RESPONSE>();
        let mut p = der.as_ptr();
        let len = i64::try_from(der.len()).unwrap_or(i64::MAX);
        let result = unsafe {
            sys::d2i_OCSP_RESPONSE(
                std::ptr::addr_of_mut!(ptr),
                std::ptr::addr_of_mut!(p),
                len,
            )
        };
        if result.is_null() {
            return Err(ErrorStack::drain());
        }
        Ok(OcspResponse { ptr })
    }

    /// Encode the OCSP response to DER bytes.
    ///
    /// # Errors
    pub fn to_der(&self) -> Result<Vec<u8>, ErrorStack> {
        let len = unsafe { sys::i2d_OCSP_RESPONSE(self.ptr, std::ptr::null_mut()) };
        if len < 0 {
            return Err(ErrorStack::drain());
        }
        let mut buf = vec![0u8; len as usize];
        let mut out_ptr = buf.as_mut_ptr();
        let written = unsafe {
            sys::i2d_OCSP_RESPONSE(self.ptr, std::ptr::addr_of_mut!(out_ptr))
        };
        if written < 0 {
            return Err(ErrorStack::drain());
        }
        buf.truncate(written as usize);
        Ok(buf)
    }

    /// Overall OCSP response status.
    ///
    /// Returns [`OcspResponseStatus::Successful`] if the server accepted the
    /// request (note: this does *not* mean the certificate status is good —
    /// check the individual `SingleResponse` for that).
    #[must_use]
    pub fn status(&self) -> OcspResponseStatus {
        OcspResponseStatus::from(unsafe { sys::OCSP_response_status(self.ptr) })
    }

    /// Verify the response signature against `store` using the certificates
    /// bundled in the basic response.
    ///
    /// `flags` is passed directly to `OCSP_basic_verify` (use 0 for defaults).
    ///
    /// # Errors
    pub fn basic_verify(
        &self,
        store: &crate::x509::X509Store,
        flags: u64,
    ) -> Result<bool, ErrorStack> {
        let basic = unsafe { sys::OCSP_response_get1_basic(self.ptr) };
        if basic.is_null() {
            return Err(ErrorStack::drain());
        }
        struct BasicResp(*mut sys::OCSP_BASICRESP);
        impl Drop for BasicResp {
            fn drop(&mut self) {
                unsafe { sys::OCSP_BASICRESP_free(self.0) };
            }
        }
        let _guard = BasicResp(basic);

        match unsafe {
            sys::OCSP_basic_verify(basic, std::ptr::null_mut(), store.as_ptr(), flags)
        } {
            1 => Ok(true),
            0 => Ok(false),
            _ => Err(ErrorStack::drain()),
        }
    }

    /// Build a minimal `OCSP_RESPONSE` (status = successful, no basic response)
    /// and return it as DER. Used for testing only.
    #[cfg(test)]
    fn new_successful_der() -> Vec<u8> {
        // Build an OCSP_RESPONSE with status=0 (successful) and no responseBytes.
        // This is the minimal valid DER: SEQUENCE { INTEGER 0 }
        // OcspResponse ::= SEQUENCE { responseStatus OCSPResponseStatus }
        // OCSPResponseStatus ::= ENUMERATED { ... }
        // DER: 30 03 0A 01 00  (SEQUENCE, 3 bytes, ENUMERATED, 1 byte, 0)
        vec![0x30, 0x03, 0x0A, 0x01, 0x00]
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ocsp_request_new_and_to_der() {
        let req = OcspRequest::new().unwrap();
        let der = req.to_der().unwrap();
        // An empty OCSP request has a minimal DER encoding.
        assert!(!der.is_empty());
    }

    #[test]
    fn ocsp_request_der_roundtrip() {
        let req = OcspRequest::new().unwrap();
        let der = req.to_der().unwrap();
        let req2 = OcspRequest::from_der(&der).unwrap();
        let der2 = req2.to_der().unwrap();
        assert_eq!(der, der2);
    }

    #[test]
    fn ocsp_response_status_decode() {
        // Minimal DER: SEQUENCE { ENUMERATED 0 } → status = successful
        let der = OcspResponse::new_successful_der();
        let resp = OcspResponse::from_der(&der).unwrap();
        assert_eq!(resp.status(), OcspResponseStatus::Successful);
    }

    #[test]
    fn ocsp_response_der_roundtrip() {
        let der = OcspResponse::new_successful_der();
        let resp = OcspResponse::from_der(&der).unwrap();
        let der2 = resp.to_der().unwrap();
        assert_eq!(der, der2);
    }
}
