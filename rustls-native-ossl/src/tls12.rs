//! TLS 1.2 AEAD cipher suite implementations, enabled by the `tls12` feature.
//!
//! Implements `Tls12AeadAlgorithm` for AES-128-GCM, AES-256-GCM, and
//! ChaCha20-Poly1305.  For GCM suites the nonce follows RFC 5246: a 4-byte
//! implicit salt from the key block is combined with an 8-byte explicit nonce
//! carried in each TLS record.  For ChaCha20-Poly1305 the full 12-byte nonce
//! is derived from the base IV and the record sequence number.

use native_ossl::cipher::{AeadDecryptCtx, AeadEncryptCtx, CipherAlg};
use native_ossl::util::SecretBuf;
use rustls::crypto::cipher::{
    make_tls12_aad, AeadKey, Iv, KeyBlockShape, MessageDecrypter, MessageEncrypter, Nonce,
    Tls12AeadAlgorithm, UnsupportedOperationError, NONCE_LEN,
};
use rustls::crypto::tls12::PrfUsingHmac;
use rustls::{CipherSuiteCommon, ConnectionTrafficSecrets, Error, Tls12CipherSuite};

use crate::compat::{CipherSuite, KeyExchangeAlgorithm, SignatureScheme};

#[cfg(not(feature = "rustls-0-24"))]
use {
    rustls::crypto::cipher::{
        InboundOpaqueMessage, InboundPlainMessage, OutboundOpaqueMessage, OutboundPlainMessage,
        PrefixedPayload,
    },
    rustls::SupportedCipherSuite,
};

#[cfg(feature = "rustls-0-24")]
use rustls::crypto::cipher::{EncodedMessage, InboundOpaque, OutboundOpaque, OutboundPlain};

const MAX_FRAGMENT_LEN: usize = 16384;
use std::ffi::CStr;

use crate::hash::{SHA256, SHA384};
use crate::hmac::{HMAC_SHA256, HMAC_SHA384};

// ── Signature scheme lists ────────────────────────────────────────────────────

static TLS12_ECDSA_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::ED25519,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ECDSA_NISTP256_SHA256,
];

static TLS12_RSA_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PKCS1_SHA512,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA256,
];

// ── AES-GCM algorithm descriptor ─────────────────────────────────────────────

struct OsslGcm {
    cipher_name: &'static CStr,
    key_len: usize,
}

const GCM_FIXED_IV_LEN: usize = 4;
const GCM_EXPLICIT_NONCE_LEN: usize = 8;
const GCM_TAG_LEN: usize = 16;
const GCM_OVERHEAD: usize = GCM_EXPLICIT_NONCE_LEN + GCM_TAG_LEN;

impl Tls12AeadAlgorithm for OsslGcm {
    fn encrypter(
        &self,
        key: AeadKey,
        write_iv: &[u8],
        explicit: &[u8],
    ) -> Box<dyn MessageEncrypter> {
        let iv = gcm_iv(write_iv, explicit);
        let cipher_alg = CipherAlg::fetch(self.cipher_name, None)
            .unwrap_or_else(|e| panic!("CipherAlg::fetch failed: {e}"));
        Box::new(OsslGcmEncrypter {
            cipher_alg,
            key: SecretBuf::from_slice(key.as_ref()),
            iv,
        })
    }

    fn decrypter(&self, key: AeadKey, iv: &[u8]) -> Box<dyn MessageDecrypter> {
        debug_assert_eq!(iv.len(), GCM_FIXED_IV_LEN);
        let mut salt = [0u8; GCM_FIXED_IV_LEN];
        salt.copy_from_slice(iv);
        let cipher_alg = CipherAlg::fetch(self.cipher_name, None)
            .unwrap_or_else(|e| panic!("CipherAlg::fetch failed: {e}"));
        Box::new(OsslGcmDecrypter {
            cipher_alg,
            key: SecretBuf::from_slice(key.as_ref()),
            salt,
        })
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        KeyBlockShape {
            enc_key_len: self.key_len,
            fixed_iv_len: GCM_FIXED_IV_LEN,
            explicit_nonce_len: GCM_EXPLICIT_NONCE_LEN,
        }
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        write_iv: &[u8],
        explicit: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        let iv = gcm_iv(write_iv, explicit);
        match self.key_len {
            16 => Ok(ConnectionTrafficSecrets::Aes128Gcm { key, iv }),
            32 => Ok(ConnectionTrafficSecrets::Aes256Gcm { key, iv }),
            _ => Err(UnsupportedOperationError),
        }
    }
}

fn gcm_iv(write_iv: &[u8], explicit: &[u8]) -> Iv {
    debug_assert_eq!(write_iv.len(), GCM_FIXED_IV_LEN);
    debug_assert_eq!(explicit.len(), GCM_EXPLICIT_NONCE_LEN);
    let mut iv = [0u8; NONCE_LEN];
    iv[..GCM_FIXED_IV_LEN].copy_from_slice(write_iv);
    iv[GCM_FIXED_IV_LEN..].copy_from_slice(explicit);
    crate::compat::iv_from_slice(&iv)
}

struct OsslGcmEncrypter {
    cipher_alg: CipherAlg,
    key: SecretBuf,
    iv: Iv,
}

impl OsslGcmEncrypter {
    fn encrypt_inner(
        &mut self,
        payload_len: usize,
        plaintext_fn: impl FnOnce(&mut Vec<u8>),
        seq: u64,
        typ: crate::compat::ContentType,
        version: crate::compat::ProtocolVersion,
    ) -> Result<(Nonce, Vec<u8>, Vec<u8>), Error> {
        let nonce = Nonce::new(&self.iv, seq);
        let aad = make_tls12_aad(seq, typ, version, payload_len);

        let mut plaintext = Vec::with_capacity(payload_len);
        plaintext_fn(&mut plaintext);

        let mut enc = AeadEncryptCtx::new(
            &self.cipher_alg,
            self.key.as_ref(),
            crate::compat::nonce_bytes(&nonce),
            None,
        )
        .map_err(|e| Error::General(format!("AeadEncryptCtx::new: {e}")))?;
        enc.set_aad(&aad)
            .map_err(|e| Error::General(format!("set_aad: {e}")))?;

        let mut ciphertext = vec![0u8; plaintext.len()];
        enc.update(&plaintext, &mut ciphertext).map_err(|e| {
            log::debug!("TLS 1.2 encrypt update: {e}");
            Error::EncryptError
        })?;
        let mut fin = [0u8; 0];
        enc.finalize(&mut fin).map_err(|e| {
            log::debug!("TLS 1.2 encrypt finalize: {e}");
            Error::EncryptError
        })?;
        let mut tag = vec![0u8; GCM_TAG_LEN];
        enc.tag(&mut tag).map_err(|e| {
            log::debug!("TLS 1.2 encrypt tag: {e}");
            Error::EncryptError
        })?;

        Ok((nonce, ciphertext, tag))
    }
}

#[cfg(not(feature = "rustls-0-24"))]
impl MessageEncrypter for OsslGcmEncrypter {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let (nonce, ciphertext, tag) = self.encrypt_inner(
            msg.payload.len(),
            |buf| msg.payload.copy_to_vec(buf),
            seq,
            msg.typ,
            msg.version,
        )?;

        let mut payload = PrefixedPayload::with_capacity(total_len);
        payload.extend_from_slice(&crate::compat::nonce_bytes(&nonce)[GCM_FIXED_IV_LEN..]);
        payload.extend_from_slice(&ciphertext);
        payload.extend_from_slice(&tag);

        Ok(OutboundOpaqueMessage::new(msg.typ, msg.version, payload))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + GCM_OVERHEAD
    }
}

#[cfg(feature = "rustls-0-24")]
impl MessageEncrypter for OsslGcmEncrypter {
    fn encrypt(
        &mut self,
        msg: EncodedMessage<OutboundPlain<'_>>,
        seq: u64,
    ) -> Result<EncodedMessage<OutboundOpaque>, Error> {
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let (nonce, ciphertext, tag) = self.encrypt_inner(
            msg.payload.len(),
            |buf| msg.payload.copy_to_vec(buf),
            seq,
            msg.typ,
            msg.version,
        )?;

        let mut payload = OutboundOpaque::with_capacity(total_len);
        payload.extend_from_slice(&crate::compat::nonce_bytes(&nonce)[GCM_FIXED_IV_LEN..]);
        payload.extend_from_slice(&ciphertext);
        payload.extend_from_slice(&tag);

        Ok(EncodedMessage::new(msg.typ, msg.version, payload))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + GCM_OVERHEAD
    }
}

struct OsslGcmDecrypter {
    cipher_alg: CipherAlg,
    key: SecretBuf,
    salt: [u8; GCM_FIXED_IV_LEN],
}

impl OsslGcmDecrypter {
    fn decrypt_payload(
        &mut self,
        payload: &[u8],
        seq: u64,
        typ: crate::compat::ContentType,
        version: crate::compat::ProtocolVersion,
    ) -> Result<Vec<u8>, Error> {
        if payload.len() < GCM_OVERHEAD {
            return Err(Error::DecryptError);
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce[..GCM_FIXED_IV_LEN].copy_from_slice(&self.salt);
        nonce[GCM_FIXED_IV_LEN..].copy_from_slice(&payload[..GCM_EXPLICIT_NONCE_LEN]);

        let plain_len = payload.len() - GCM_OVERHEAD;
        let aad = make_tls12_aad(seq, typ, version, plain_len);
        let ciphertext = &payload[GCM_EXPLICIT_NONCE_LEN..payload.len() - GCM_TAG_LEN];
        let tag = &payload[payload.len() - GCM_TAG_LEN..];

        let mut dec = AeadDecryptCtx::new(&self.cipher_alg, self.key.as_ref(), &nonce, None)
            .map_err(|e| Error::General(format!("AeadDecryptCtx::new: {e}")))?;
        dec.set_aad(&aad)
            .map_err(|e| Error::General(format!("set_aad: {e}")))?;
        dec.set_tag(tag).map_err(|e| {
            log::debug!("TLS 1.2 decrypt set_tag: {e}");
            Error::DecryptError
        })?;

        let mut plaintext = vec![0u8; ciphertext.len()];
        dec.update(ciphertext, &mut plaintext).map_err(|e| {
            log::debug!("TLS 1.2 decrypt update: {e}");
            Error::DecryptError
        })?;
        let mut fin = [0u8; 0];
        dec.finalize(&mut fin).map_err(|e| {
            log::debug!("TLS 1.2 decrypt finalize: {e}");
            Error::DecryptError
        })?;

        if plaintext.len() > MAX_FRAGMENT_LEN {
            return Err(Error::PeerSentOversizedRecord);
        }

        Ok(plaintext)
    }
}

#[cfg(not(feature = "rustls-0-24"))]
impl MessageDecrypter for OsslGcmDecrypter {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let plaintext = self.decrypt_payload(&msg.payload, seq, msg.typ, msg.version)?;
        let payload = &mut msg.payload;
        payload.truncate(plaintext.len());
        payload.copy_from_slice(&plaintext);
        Ok(msg.into_plain_message())
    }
}

#[cfg(feature = "rustls-0-24")]
impl MessageDecrypter for OsslGcmDecrypter {
    fn decrypt<'a>(
        &mut self,
        mut msg: EncodedMessage<InboundOpaque<'a>>,
        seq: u64,
    ) -> Result<EncodedMessage<&'a [u8]>, Error> {
        let plaintext = self.decrypt_payload(&msg.payload, seq, msg.typ, msg.version)?;
        let payload = &mut msg.payload;
        payload.truncate(plaintext.len());
        payload.copy_from_slice(&plaintext);
        Ok(msg.into_plain_message())
    }
}

// ── ChaCha20-Poly1305 ─────────────────────────────────────────────────────────

struct OsslChaCha20Poly1305;

const CHACHA_TAG_LEN: usize = 16;

impl Tls12AeadAlgorithm for OsslChaCha20Poly1305 {
    fn encrypter(&self, key: AeadKey, iv: &[u8], _extra: &[u8]) -> Box<dyn MessageEncrypter> {
        let cipher_alg = CipherAlg::fetch(c"ChaCha20-Poly1305", None)
            .unwrap_or_else(|e| panic!("CipherAlg::fetch failed: {e}"));
        Box::new(OsslChaChaEncrypter {
            cipher_alg,
            key: SecretBuf::from_slice(key.as_ref()),
            iv: crate::compat::iv_from_slice(iv),
        })
    }

    fn decrypter(&self, key: AeadKey, iv: &[u8]) -> Box<dyn MessageDecrypter> {
        let cipher_alg = CipherAlg::fetch(c"ChaCha20-Poly1305", None)
            .unwrap_or_else(|e| panic!("CipherAlg::fetch failed: {e}"));
        Box::new(OsslChaChaDecrypter {
            cipher_alg,
            key: SecretBuf::from_slice(key.as_ref()),
            iv: crate::compat::iv_from_slice(iv),
        })
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        KeyBlockShape {
            enc_key_len: 32,
            fixed_iv_len: NONCE_LEN,
            explicit_nonce_len: 0,
        }
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: &[u8],
        _explicit: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Chacha20Poly1305 {
            key,
            iv: crate::compat::iv_from_slice(iv),
        })
    }
}

struct OsslChaChaEncrypter {
    cipher_alg: CipherAlg,
    key: SecretBuf,
    iv: Iv,
}

impl OsslChaChaEncrypter {
    fn encrypt_inner(
        &mut self,
        payload_len: usize,
        plaintext_fn: impl FnOnce(&mut Vec<u8>),
        seq: u64,
        typ: crate::compat::ContentType,
        version: crate::compat::ProtocolVersion,
    ) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let nonce = Nonce::new(&self.iv, seq);
        let aad = make_tls12_aad(seq, typ, version, payload_len);

        let mut plaintext = Vec::with_capacity(payload_len);
        plaintext_fn(&mut plaintext);

        let mut enc = AeadEncryptCtx::new(
            &self.cipher_alg,
            self.key.as_ref(),
            crate::compat::nonce_bytes(&nonce),
            None,
        )
        .map_err(|e| Error::General(format!("AeadEncryptCtx::new: {e}")))?;
        enc.set_aad(&aad)
            .map_err(|e| Error::General(format!("set_aad: {e}")))?;

        let mut ciphertext = vec![0u8; plaintext.len()];
        enc.update(&plaintext, &mut ciphertext).map_err(|e| {
            log::debug!("TLS 1.2 ChaCha encrypt update: {e}");
            Error::EncryptError
        })?;
        let mut fin = [0u8; 0];
        enc.finalize(&mut fin).map_err(|e| {
            log::debug!("TLS 1.2 ChaCha encrypt finalize: {e}");
            Error::EncryptError
        })?;
        let mut tag = vec![0u8; CHACHA_TAG_LEN];
        enc.tag(&mut tag).map_err(|e| {
            log::debug!("TLS 1.2 ChaCha encrypt tag: {e}");
            Error::EncryptError
        })?;

        Ok((ciphertext, tag))
    }
}

#[cfg(not(feature = "rustls-0-24"))]
impl MessageEncrypter for OsslChaChaEncrypter {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let (ciphertext, tag) = self.encrypt_inner(
            msg.payload.len(),
            |buf| msg.payload.copy_to_vec(buf),
            seq,
            msg.typ,
            msg.version,
        )?;

        let mut payload = PrefixedPayload::with_capacity(total_len);
        payload.extend_from_slice(&ciphertext);
        payload.extend_from_slice(&tag);

        Ok(OutboundOpaqueMessage::new(msg.typ, msg.version, payload))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + CHACHA_TAG_LEN
    }
}

#[cfg(feature = "rustls-0-24")]
impl MessageEncrypter for OsslChaChaEncrypter {
    fn encrypt(
        &mut self,
        msg: EncodedMessage<OutboundPlain<'_>>,
        seq: u64,
    ) -> Result<EncodedMessage<OutboundOpaque>, Error> {
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let (ciphertext, tag) = self.encrypt_inner(
            msg.payload.len(),
            |buf| msg.payload.copy_to_vec(buf),
            seq,
            msg.typ,
            msg.version,
        )?;

        let mut payload = OutboundOpaque::with_capacity(total_len);
        payload.extend_from_slice(&ciphertext);
        payload.extend_from_slice(&tag);

        Ok(EncodedMessage::new(msg.typ, msg.version, payload))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + CHACHA_TAG_LEN
    }
}

struct OsslChaChaDecrypter {
    cipher_alg: CipherAlg,
    key: SecretBuf,
    iv: Iv,
}

impl OsslChaChaDecrypter {
    fn decrypt_payload(
        &mut self,
        payload: &[u8],
        seq: u64,
        typ: crate::compat::ContentType,
        version: crate::compat::ProtocolVersion,
    ) -> Result<Vec<u8>, Error> {
        if payload.len() < CHACHA_TAG_LEN {
            return Err(Error::DecryptError);
        }
        let plain_len = payload.len() - CHACHA_TAG_LEN;
        let nonce = Nonce::new(&self.iv, seq);
        let aad = make_tls12_aad(seq, typ, version, plain_len);
        let ciphertext = &payload[..plain_len];
        let tag = &payload[plain_len..];

        let mut dec = AeadDecryptCtx::new(
            &self.cipher_alg,
            self.key.as_ref(),
            crate::compat::nonce_bytes(&nonce),
            None,
        )
        .map_err(|e| Error::General(format!("AeadDecryptCtx::new: {e}")))?;
        dec.set_aad(&aad)
            .map_err(|e| Error::General(format!("set_aad: {e}")))?;
        dec.set_tag(tag).map_err(|e| {
            log::debug!("TLS 1.2 decrypt set_tag: {e}");
            Error::DecryptError
        })?;

        let mut plaintext = vec![0u8; ciphertext.len()];
        dec.update(ciphertext, &mut plaintext).map_err(|e| {
            log::debug!("TLS 1.2 decrypt update: {e}");
            Error::DecryptError
        })?;
        let mut fin = [0u8; 0];
        dec.finalize(&mut fin).map_err(|e| {
            log::debug!("TLS 1.2 decrypt finalize: {e}");
            Error::DecryptError
        })?;

        if plaintext.len() > MAX_FRAGMENT_LEN {
            return Err(Error::PeerSentOversizedRecord);
        }

        Ok(plaintext)
    }
}

#[cfg(not(feature = "rustls-0-24"))]
impl MessageDecrypter for OsslChaChaDecrypter {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let plaintext = self.decrypt_payload(&msg.payload, seq, msg.typ, msg.version)?;
        let payload = &mut msg.payload;
        payload.truncate(plaintext.len());
        payload.copy_from_slice(&plaintext);
        Ok(msg.into_plain_message())
    }
}

#[cfg(feature = "rustls-0-24")]
impl MessageDecrypter for OsslChaChaDecrypter {
    fn decrypt<'a>(
        &mut self,
        mut msg: EncodedMessage<InboundOpaque<'a>>,
        seq: u64,
    ) -> Result<EncodedMessage<&'a [u8]>, Error> {
        let plaintext = self.decrypt_payload(&msg.payload, seq, msg.typ, msg.version)?;
        let payload = &mut msg.payload;
        payload.truncate(plaintext.len());
        payload.copy_from_slice(&plaintext);
        Ok(msg.into_plain_message())
    }
}

// ── TLS 1.2 cipher suite statics ─────────────────────────────────────────────

static AES128_GCM: OsslGcm = OsslGcm {
    cipher_name: c"AES-128-GCM",
    key_len: 16,
};
static AES256_GCM: OsslGcm = OsslGcm {
    cipher_name: c"AES-256-GCM",
    key_len: 32,
};

// ── 0.23: SupportedCipherSuite wrappers ─────────────────────────────────────

#[cfg(not(feature = "rustls-0-24"))]
pub static TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256_SUITE);

#[cfg(not(feature = "rustls-0-24"))]
pub static TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384_SUITE);

#[cfg(not(feature = "rustls-0-24"))]
pub static TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256_SUITE);

#[cfg(not(feature = "rustls-0-24"))]
pub static TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256_SUITE);

#[cfg(not(feature = "rustls-0-24"))]
pub static TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384_SUITE);

#[cfg(not(feature = "rustls-0-24"))]
pub static TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256_SUITE);

// ── Cipher suite struct instances ───────────────────────────────────────────

pub static TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256_SUITE: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        hash_provider: &SHA256,
        confidentiality_limit: 1 << 24,
    },
    #[cfg(feature = "rustls-0-24")]
    protocol_version: rustls::version::TLS12_VERSION,
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: TLS12_ECDSA_SCHEMES,
    aead_alg: &AES128_GCM,
    prf_provider: &PrfUsingHmac(&HMAC_SHA256),
};

pub static TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384_SUITE: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        hash_provider: &SHA384,
        confidentiality_limit: 1 << 24,
    },
    #[cfg(feature = "rustls-0-24")]
    protocol_version: rustls::version::TLS12_VERSION,
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: TLS12_ECDSA_SCHEMES,
    aead_alg: &AES256_GCM,
    prf_provider: &PrfUsingHmac(&HMAC_SHA384),
};

pub static TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256_SUITE: Tls12CipherSuite =
    Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            hash_provider: &SHA256,
            confidentiality_limit: u64::MAX,
        },
        #[cfg(feature = "rustls-0-24")]
        protocol_version: rustls::version::TLS12_VERSION,
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: TLS12_ECDSA_SCHEMES,
        aead_alg: &OsslChaCha20Poly1305,
        prf_provider: &PrfUsingHmac(&HMAC_SHA256),
    };

pub static TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256_SUITE: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        hash_provider: &SHA256,
        confidentiality_limit: 1 << 24,
    },
    #[cfg(feature = "rustls-0-24")]
    protocol_version: rustls::version::TLS12_VERSION,
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: TLS12_RSA_SCHEMES,
    aead_alg: &AES128_GCM,
    prf_provider: &PrfUsingHmac(&HMAC_SHA256),
};

pub static TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384_SUITE: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        hash_provider: &SHA384,
        confidentiality_limit: 1 << 24,
    },
    #[cfg(feature = "rustls-0-24")]
    protocol_version: rustls::version::TLS12_VERSION,
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: TLS12_RSA_SCHEMES,
    aead_alg: &AES256_GCM,
    prf_provider: &PrfUsingHmac(&HMAC_SHA384),
};

pub static TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256_SUITE: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        hash_provider: &SHA256,
        confidentiality_limit: u64::MAX,
    },
    #[cfg(feature = "rustls-0-24")]
    protocol_version: rustls::version::TLS12_VERSION,
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: TLS12_RSA_SCHEMES,
    aead_alg: &OsslChaCha20Poly1305,
    prf_provider: &PrfUsingHmac(&HMAC_SHA256),
};
