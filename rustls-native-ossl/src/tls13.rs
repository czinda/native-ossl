//! TLS 1.3 AEAD cipher suite implementations.
//!
//! Implements `Tls13AeadAlgorithm` for AES-128-GCM, AES-256-GCM, and
//! ChaCha20-Poly1305.  The nonce for each record is the XOR of the traffic
//! IV and the 64-bit sequence number, as specified in RFC 8446 section 5.3.
//! HKDF key derivation uses `HkdfUsingHmac` built from the per-suite HMAC.

use native_ossl::cipher::{AeadDecryptCtx, AeadEncryptCtx, CipherAlg};
use native_ossl::util::SecretBuf;
use rustls::crypto::cipher::{
    make_tls13_aad, AeadKey, InboundOpaqueMessage, Iv, MessageDecrypter, MessageEncrypter, Nonce,
    Tls13AeadAlgorithm, UnsupportedOperationError,
};
use rustls::crypto::cipher::{
    InboundPlainMessage, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload,
};
use rustls::crypto::tls13::HkdfUsingHmac;
use rustls::{
    CipherSuite, CipherSuiteCommon, ConnectionTrafficSecrets, Error, SupportedCipherSuite,
    Tls13CipherSuite,
};
use std::ffi::CStr;

use crate::hash::{SHA256, SHA384};
use crate::hmac::{HMAC_SHA256, HMAC_SHA384};

// ── HKDF providers (HkdfUsingHmac wraps our HMAC) ────────────────────────────

static HKDF_SHA256: HkdfUsingHmac<'static> = HkdfUsingHmac(&HMAC_SHA256);
static HKDF_SHA384: HkdfUsingHmac<'static> = HkdfUsingHmac(&HMAC_SHA384);

// ── Cipher suite statics ──────────────────────────────────────────────────────

/// TLS 1.3 — AES-256-GCM-SHA384.
pub static TLS13_AES_256_GCM_SHA384: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_AES_256_GCM_SHA384,
            hash_provider: &SHA384,
            confidentiality_limit: 1 << 24,
        },
        hkdf_provider: &HKDF_SHA384,
        aead_alg: &OsslTls13Aead {
            cipher_name: c"AES-256-GCM",
            variant: AeadVariant::Aes256Gcm,
            key_len: 32,
            tag_len: 16,
        },
        quic: None,
    });

/// TLS 1.3 — AES-128-GCM-SHA256.
pub static TLS13_AES_128_GCM_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
            hash_provider: &SHA256,
            confidentiality_limit: 1 << 24,
        },
        hkdf_provider: &HKDF_SHA256,
        aead_alg: &OsslTls13Aead {
            cipher_name: c"AES-128-GCM",
            variant: AeadVariant::Aes128Gcm,
            key_len: 16,
            tag_len: 16,
        },
        quic: None,
    });

/// TLS 1.3 — ChaCha20-Poly1305-SHA256.
pub static TLS13_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            hash_provider: &SHA256,
            confidentiality_limit: u64::MAX,
        },
        hkdf_provider: &HKDF_SHA256,
        aead_alg: &OsslTls13Aead {
            cipher_name: c"ChaCha20-Poly1305",
            variant: AeadVariant::Chacha20Poly1305,
            key_len: 32,
            tag_len: 16,
        },
        quic: None,
    });

// ── AEAD algorithm descriptor ─────────────────────────────────────────────────

#[derive(Clone, Copy)]
enum AeadVariant {
    Aes128Gcm,
    Aes256Gcm,
    Chacha20Poly1305,
}

struct OsslTls13Aead {
    cipher_name: &'static CStr,
    variant: AeadVariant,
    key_len: usize,
    tag_len: usize,
}

impl Tls13AeadAlgorithm for OsslTls13Aead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        let cipher_alg = CipherAlg::fetch(self.cipher_name, None)
            .unwrap_or_else(|e| panic!("CipherAlg::fetch failed: {e}"));
        Box::new(OsslTls13Encrypter {
            cipher_alg,
            key: SecretBuf::from_slice(key.as_ref()),
            iv,
            tag_len: self.tag_len,
        })
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        let cipher_alg = CipherAlg::fetch(self.cipher_name, None)
            .unwrap_or_else(|e| panic!("CipherAlg::fetch failed: {e}"));
        Box::new(OsslTls13Decrypter {
            cipher_alg,
            key: SecretBuf::from_slice(key.as_ref()),
            iv,
            tag_len: self.tag_len,
        })
    }

    fn key_len(&self) -> usize {
        self.key_len
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(match self.variant {
            AeadVariant::Aes128Gcm => ConnectionTrafficSecrets::Aes128Gcm { key, iv },
            AeadVariant::Aes256Gcm => ConnectionTrafficSecrets::Aes256Gcm { key, iv },
            AeadVariant::Chacha20Poly1305 => ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv },
        })
    }

    fn fips(&self) -> bool {
        false
    }
}

// ── Encrypter ─────────────────────────────────────────────────────────────────

struct OsslTls13Encrypter {
    cipher_alg: CipherAlg,
    key: SecretBuf,
    iv: Iv,
    tag_len: usize,
}

impl MessageEncrypter for OsslTls13Encrypter {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let nonce = Nonce::new(&self.iv, seq);
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let aad = make_tls13_aad(total_len);

        // Collect plaintext + content-type byte into a contiguous buffer.
        let mut plaintext = Vec::with_capacity(msg.payload.len() + 1);
        msg.payload.copy_to_vec(&mut plaintext);
        plaintext.push(msg.typ.into());

        let mut enc = AeadEncryptCtx::new(&self.cipher_alg, self.key.as_ref(), &nonce.0, None)
            .map_err(|e| Error::General(format!("AeadEncryptCtx::new: {e}")))?;

        enc.set_aad(&aad)
            .map_err(|e| Error::General(format!("set_aad: {e}")))?;

        let mut ciphertext = vec![0u8; plaintext.len()];
        enc.update(&plaintext, &mut ciphertext)
            .map_err(|_| Error::EncryptError)?;

        let mut fin_buf = [0u8; 0];
        enc.finalize(&mut fin_buf)
            .map_err(|_| Error::EncryptError)?;

        let mut tag = vec![0u8; self.tag_len];
        enc.tag(&mut tag).map_err(|_| Error::EncryptError)?;

        let mut payload = PrefixedPayload::with_capacity(total_len);
        payload.extend_from_slice(&ciphertext);
        payload.extend_from_slice(&tag);

        Ok(OutboundOpaqueMessage::new(
            rustls::ContentType::ApplicationData,
            rustls::ProtocolVersion::TLSv1_2,
            payload,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + self.tag_len
    }
}

// ── Decrypter ─────────────────────────────────────────────────────────────────

struct OsslTls13Decrypter {
    cipher_alg: CipherAlg,
    key: SecretBuf,
    iv: Iv,
    tag_len: usize,
}

impl MessageDecrypter for OsslTls13Decrypter {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let payload = &mut msg.payload;
        if payload.len() < self.tag_len {
            return Err(Error::DecryptError);
        }

        let nonce = Nonce::new(&self.iv, seq);
        let aad = make_tls13_aad(payload.len());

        // Split ciphertext from tag.
        let tag_start = payload.len() - self.tag_len;
        let tag = payload[tag_start..].to_vec();
        let ciphertext = payload[..tag_start].to_vec();

        let mut dec = AeadDecryptCtx::new(&self.cipher_alg, self.key.as_ref(), &nonce.0, None)
            .map_err(|e| Error::General(format!("AeadDecryptCtx::new: {e}")))?;

        dec.set_aad(&aad)
            .map_err(|e| Error::General(format!("set_aad: {e}")))?;
        dec.set_tag(&tag).map_err(|_| Error::DecryptError)?;

        let mut plaintext = vec![0u8; ciphertext.len()];
        dec.update(&ciphertext, &mut plaintext)
            .map_err(|_| Error::DecryptError)?;

        let mut fin_buf = [0u8; 0];
        dec.finalize(&mut fin_buf)
            .map_err(|_| Error::DecryptError)?;

        payload.truncate(plaintext.len());
        payload.copy_from_slice(&plaintext);

        msg.into_tls13_unpadded_message()
    }
}
