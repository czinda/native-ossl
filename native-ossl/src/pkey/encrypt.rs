use super::{sys, ErrorStack, Pkey, Private, Public};

// ── PkeyEncryptCtx / PkeyDecryptCtx ──────────────────────────────────────────

/// RSA asymmetric encryption context.
pub struct PkeyEncryptCtx {
    ptr: *mut sys::EVP_PKEY_CTX,
}

// SAFETY: `EVP_PKEY_CTX` is not thread-safe for concurrent access, but
// `PkeyEncryptCtx` owns its context exclusively and all mutating methods take
// `&mut self`, enforcing single-caller access.
unsafe impl Send for PkeyEncryptCtx {}

impl std::fmt::Debug for PkeyEncryptCtx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PkeyEncryptCtx").finish_non_exhaustive()
    }
}

impl PkeyEncryptCtx {
    /// Create an encryption context from a public key.
    ///
    /// `params` is applied immediately after init if `Some`.  Typical use:
    /// ```ignore
    /// let oaep = ParamBuilder::new()?.push_utf8_string(c"pad-mode", c"oaep")?.build()?;
    /// let ctx = PkeyEncryptCtx::new(&pub_key, Some(&oaep))?;
    /// ```
    ///
    /// # Errors
    pub fn new(
        key: &Pkey<Public>,
        params: Option<&crate::params::Params<'_>>,
    ) -> Result<Self, ErrorStack> {
        let ptr = unsafe {
            sys::EVP_PKEY_CTX_new_from_pkey(std::ptr::null_mut(), key.as_ptr(), std::ptr::null())
        };
        if ptr.is_null() {
            return Err(ErrorStack::drain());
        }
        crate::ossl_call!(sys::EVP_PKEY_encrypt_init(ptr)).map_err(|e| {
            unsafe { sys::EVP_PKEY_CTX_free(ptr) };
            e
        })?;
        if let Some(p) = params {
            crate::ossl_call!(sys::EVP_PKEY_CTX_set_params(ptr, p.as_ptr())).map_err(|e| {
                unsafe { sys::EVP_PKEY_CTX_free(ptr) };
                e
            })?;
        }
        Ok(PkeyEncryptCtx { ptr })
    }

    /// Configure parameters (e.g. RSA padding mode).
    ///
    /// # Errors
    pub fn set_params(&mut self, params: &crate::params::Params<'_>) -> Result<(), ErrorStack> {
        crate::ossl_call!(sys::EVP_PKEY_CTX_set_params(self.ptr, params.as_ptr()))
    }

    /// Encrypt `plaintext` into `ciphertext`.
    ///
    /// Returns the number of bytes written.
    ///
    /// # Errors
    pub fn encrypt(
        &mut self,
        plaintext: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<usize, ErrorStack> {
        let mut outlen = ciphertext.len();
        crate::ossl_call!(sys::EVP_PKEY_encrypt(
            self.ptr,
            ciphertext.as_mut_ptr(),
            std::ptr::addr_of_mut!(outlen),
            plaintext.as_ptr(),
            plaintext.len()
        ))?;
        Ok(outlen)
    }

    /// Query the ciphertext length for a given plaintext length.
    ///
    /// # Errors
    pub fn encrypt_len(&mut self, plaintext_len: usize) -> Result<usize, ErrorStack> {
        let mut outlen: usize = 0;
        crate::ossl_call!(sys::EVP_PKEY_encrypt(
            self.ptr,
            std::ptr::null_mut(),
            std::ptr::addr_of_mut!(outlen),
            std::ptr::null(),
            plaintext_len
        ))?;
        Ok(outlen)
    }
}

impl Drop for PkeyEncryptCtx {
    fn drop(&mut self) {
        unsafe { sys::EVP_PKEY_CTX_free(self.ptr) };
    }
}

/// RSA asymmetric decryption context.
pub struct PkeyDecryptCtx {
    ptr: *mut sys::EVP_PKEY_CTX,
}

// SAFETY: `EVP_PKEY_CTX` is not thread-safe for concurrent access, but
// `PkeyDecryptCtx` owns its context exclusively and all mutating methods take
// `&mut self`, enforcing single-caller access.
unsafe impl Send for PkeyDecryptCtx {}

impl std::fmt::Debug for PkeyDecryptCtx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PkeyDecryptCtx").finish_non_exhaustive()
    }
}

impl PkeyDecryptCtx {
    /// Create a decryption context from a private key.
    ///
    /// `params` is applied immediately after init if `Some`.
    ///
    /// # Errors
    pub fn new(
        key: &Pkey<Private>,
        params: Option<&crate::params::Params<'_>>,
    ) -> Result<Self, ErrorStack> {
        let ptr = unsafe {
            sys::EVP_PKEY_CTX_new_from_pkey(std::ptr::null_mut(), key.as_ptr(), std::ptr::null())
        };
        if ptr.is_null() {
            return Err(ErrorStack::drain());
        }
        crate::ossl_call!(sys::EVP_PKEY_decrypt_init(ptr)).map_err(|e| {
            unsafe { sys::EVP_PKEY_CTX_free(ptr) };
            e
        })?;
        if let Some(p) = params {
            crate::ossl_call!(sys::EVP_PKEY_CTX_set_params(ptr, p.as_ptr())).map_err(|e| {
                unsafe { sys::EVP_PKEY_CTX_free(ptr) };
                e
            })?;
        }
        Ok(PkeyDecryptCtx { ptr })
    }

    /// Configure parameters.
    ///
    /// # Errors
    pub fn set_params(&mut self, params: &crate::params::Params<'_>) -> Result<(), ErrorStack> {
        crate::ossl_call!(sys::EVP_PKEY_CTX_set_params(self.ptr, params.as_ptr()))
    }

    /// Query the plaintext length for a given ciphertext length.
    ///
    /// # Errors
    pub fn decrypt_len(&mut self, ciphertext_len: usize) -> Result<usize, ErrorStack> {
        let mut outlen: usize = 0;
        crate::ossl_call!(sys::EVP_PKEY_decrypt(
            self.ptr,
            std::ptr::null_mut(),
            std::ptr::addr_of_mut!(outlen),
            std::ptr::null(),
            ciphertext_len
        ))?;
        Ok(outlen)
    }

    /// Decrypt `ciphertext` into `plaintext`.
    ///
    /// Returns the number of bytes written.
    ///
    /// # Errors
    pub fn decrypt(
        &mut self,
        ciphertext: &[u8],
        plaintext: &mut [u8],
    ) -> Result<usize, ErrorStack> {
        let mut outlen = plaintext.len();
        crate::ossl_call!(sys::EVP_PKEY_decrypt(
            self.ptr,
            plaintext.as_mut_ptr(),
            std::ptr::addr_of_mut!(outlen),
            ciphertext.as_ptr(),
            ciphertext.len()
        ))?;
        Ok(outlen)
    }
}

impl Drop for PkeyDecryptCtx {
    fn drop(&mut self) {
        unsafe { sys::EVP_PKEY_CTX_free(self.ptr) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pkey::KeygenCtx;

    #[test]
    fn rsa_oaep_encrypt_decrypt_round_trip() {
        let priv_key = KeygenCtx::new(c"RSA").unwrap().generate().unwrap();
        let pub_key = Pkey::<Public>::from(priv_key.clone());

        let oaep_params = crate::params::ParamBuilder::new()
            .unwrap()
            .push_utf8_string(c"pad-mode", c"oaep")
            .unwrap()
            .build()
            .unwrap();

        let mut enc = PkeyEncryptCtx::new(&pub_key, Some(&oaep_params)).unwrap();
        let plaintext = b"secret message";
        let ct_len = enc.encrypt_len(plaintext.len()).unwrap();
        let mut ciphertext = vec![0u8; ct_len];
        let written = enc.encrypt(plaintext, &mut ciphertext).unwrap();
        ciphertext.truncate(written);
        assert!(!ciphertext.is_empty());

        let mut dec = PkeyDecryptCtx::new(&priv_key, Some(&oaep_params)).unwrap();
        let pt_len = dec.decrypt_len(ciphertext.len()).unwrap();
        let mut recovered = vec![0u8; pt_len];
        let written = dec.decrypt(&ciphertext, &mut recovered).unwrap();
        recovered.truncate(written);
        assert_eq!(&recovered, plaintext);
    }
}
