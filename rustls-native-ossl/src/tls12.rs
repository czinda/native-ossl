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
    make_tls12_aad, AeadKey, InboundOpaqueMessage, Iv, KeyBlockShape, MessageDecrypter,
    MessageEncrypter, Nonce, Tls12AeadAlgorithm, UnsupportedOperationError, NONCE_LEN,
};
use rustls::crypto::cipher::{
    InboundPlainMessage, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload,
};
use rustls::crypto::tls12::PrfUsingHmac;
use rustls::crypto::KeyExchangeAlgorithm;
use rustls::{CipherSuite, Error, SignatureScheme};
use rustls::{CipherSuiteCommon, ConnectionTrafficSecrets, SupportedCipherSuite, Tls12CipherSuite};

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
    Iv::new(iv)
}

struct OsslGcmEncrypter {
    cipher_alg: CipherAlg,
    key: SecretBuf,
    iv: Iv,
}

impl MessageEncrypter for OsslGcmEncrypter {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let nonce = Nonce::new(&self.iv, seq);
        let aad = make_tls12_aad(seq, msg.typ, msg.version, msg.payload.len());

        let mut plaintext = Vec::with_capacity(msg.payload.len());
        msg.payload.copy_to_vec(&mut plaintext);

        let mut enc = AeadEncryptCtx::new(&self.cipher_alg, self.key.as_ref(), &nonce.0, None)
            .map_err(|e| Error::General(format!("AeadEncryptCtx::new: {e}")))?;
        enc.set_aad(&aad)
            .map_err(|e| Error::General(format!("set_aad: {e}")))?;

        let mut ciphertext = vec![0u8; plaintext.len()];
        enc.update(&plaintext, &mut ciphertext)
            .map_err(|_| Error::EncryptError)?;
        let mut fin = [0u8; 0];
        enc.finalize(&mut fin).map_err(|_| Error::EncryptError)?;
        let mut tag = vec![0u8; GCM_TAG_LEN];
        enc.tag(&mut tag).map_err(|_| Error::EncryptError)?;

        let mut payload = PrefixedPayload::with_capacity(total_len);
        payload.extend_from_slice(&nonce.0[GCM_FIXED_IV_LEN..]); // explicit nonce (8 bytes)
        payload.extend_from_slice(&ciphertext);
        payload.extend_from_slice(&tag);

        Ok(OutboundOpaqueMessage::new(msg.typ, msg.version, payload))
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

impl MessageDecrypter for OsslGcmDecrypter {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let payload = &msg.payload;
        if payload.len() < GCM_OVERHEAD {
            return Err(Error::DecryptError);
        }
        // Reconstruct 12-byte nonce: 4-byte salt + 8-byte explicit nonce from record.
        let mut nonce = [0u8; NONCE_LEN];
        nonce[..GCM_FIXED_IV_LEN].copy_from_slice(&self.salt);
        nonce[GCM_FIXED_IV_LEN..].copy_from_slice(&payload[..GCM_EXPLICIT_NONCE_LEN]);

        let plain_len = payload.len() - GCM_OVERHEAD;
        let aad = make_tls12_aad(seq, msg.typ, msg.version, plain_len);
        let ciphertext = payload[GCM_EXPLICIT_NONCE_LEN..payload.len() - GCM_TAG_LEN].to_vec();
        let tag = payload[payload.len() - GCM_TAG_LEN..].to_vec();

        let mut dec = AeadDecryptCtx::new(&self.cipher_alg, self.key.as_ref(), &nonce, None)
            .map_err(|e| Error::General(format!("AeadDecryptCtx::new: {e}")))?;
        dec.set_aad(&aad)
            .map_err(|e| Error::General(format!("set_aad: {e}")))?;
        dec.set_tag(&tag).map_err(|_| Error::DecryptError)?;

        let mut plaintext = vec![0u8; ciphertext.len()];
        dec.update(&ciphertext, &mut plaintext)
            .map_err(|_| Error::DecryptError)?;
        let mut fin = [0u8; 0];
        dec.finalize(&mut fin).map_err(|_| Error::DecryptError)?;

        if plaintext.len() > MAX_FRAGMENT_LEN {
            return Err(Error::PeerSentOversizedRecord);
        }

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
            iv: Iv::copy(iv),
        })
    }

    fn decrypter(&self, key: AeadKey, iv: &[u8]) -> Box<dyn MessageDecrypter> {
        let cipher_alg = CipherAlg::fetch(c"ChaCha20-Poly1305", None)
            .unwrap_or_else(|e| panic!("CipherAlg::fetch failed: {e}"));
        Box::new(OsslChaChaDecrypter {
            cipher_alg,
            key: SecretBuf::from_slice(key.as_ref()),
            iv: Iv::copy(iv),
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
            iv: Iv::new(iv.try_into().map_err(|_| UnsupportedOperationError)?),
        })
    }
}

struct OsslChaChaEncrypter {
    cipher_alg: CipherAlg,
    key: SecretBuf,
    iv: Iv,
}

impl MessageEncrypter for OsslChaChaEncrypter {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let nonce = Nonce::new(&self.iv, seq);
        let aad = make_tls12_aad(seq, msg.typ, msg.version, msg.payload.len());

        let mut plaintext = Vec::with_capacity(msg.payload.len());
        msg.payload.copy_to_vec(&mut plaintext);

        let mut enc = AeadEncryptCtx::new(&self.cipher_alg, self.key.as_ref(), &nonce.0, None)
            .map_err(|e| Error::General(format!("AeadEncryptCtx::new: {e}")))?;
        enc.set_aad(&aad)
            .map_err(|e| Error::General(format!("set_aad: {e}")))?;

        let mut ciphertext = vec![0u8; plaintext.len()];
        enc.update(&plaintext, &mut ciphertext)
            .map_err(|_| Error::EncryptError)?;
        let mut fin = [0u8; 0];
        enc.finalize(&mut fin).map_err(|_| Error::EncryptError)?;
        let mut tag = vec![0u8; CHACHA_TAG_LEN];
        enc.tag(&mut tag).map_err(|_| Error::EncryptError)?;

        let mut payload = PrefixedPayload::with_capacity(total_len);
        payload.extend_from_slice(&ciphertext);
        payload.extend_from_slice(&tag);

        Ok(OutboundOpaqueMessage::new(msg.typ, msg.version, payload))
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

impl MessageDecrypter for OsslChaChaDecrypter {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let payload = &msg.payload;
        if payload.len() < CHACHA_TAG_LEN {
            return Err(Error::DecryptError);
        }
        let plain_len = payload.len() - CHACHA_TAG_LEN;
        let nonce = Nonce::new(&self.iv, seq);
        let aad = make_tls12_aad(seq, msg.typ, msg.version, plain_len);
        let ciphertext = payload[..plain_len].to_vec();
        let tag = payload[plain_len..].to_vec();

        let mut dec = AeadDecryptCtx::new(&self.cipher_alg, self.key.as_ref(), &nonce.0, None)
            .map_err(|e| Error::General(format!("AeadDecryptCtx::new: {e}")))?;
        dec.set_aad(&aad)
            .map_err(|e| Error::General(format!("set_aad: {e}")))?;
        dec.set_tag(&tag).map_err(|_| Error::DecryptError)?;

        let mut plaintext = vec![0u8; ciphertext.len()];
        dec.update(&ciphertext, &mut plaintext)
            .map_err(|_| Error::DecryptError)?;
        let mut fin = [0u8; 0];
        dec.finalize(&mut fin).map_err(|_| Error::DecryptError)?;

        if plaintext.len() > MAX_FRAGMENT_LEN {
            return Err(Error::PeerSentOversizedRecord);
        }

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

pub static TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            hash_provider: &SHA256,
            confidentiality_limit: 1 << 24,
        },
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: TLS12_ECDSA_SCHEMES,
        aead_alg: &AES128_GCM,
        prf_provider: &PrfUsingHmac(&HMAC_SHA256),
    });

pub static TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            hash_provider: &SHA384,
            confidentiality_limit: 1 << 24,
        },
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: TLS12_ECDSA_SCHEMES,
        aead_alg: &AES256_GCM,
        prf_provider: &PrfUsingHmac(&HMAC_SHA384),
    });

pub static TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            hash_provider: &SHA256,
            confidentiality_limit: u64::MAX,
        },
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: TLS12_ECDSA_SCHEMES,
        aead_alg: &OsslChaCha20Poly1305,
        prf_provider: &PrfUsingHmac(&HMAC_SHA256),
    });

pub static TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            hash_provider: &SHA256,
            confidentiality_limit: 1 << 24,
        },
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: TLS12_RSA_SCHEMES,
        aead_alg: &AES128_GCM,
        prf_provider: &PrfUsingHmac(&HMAC_SHA256),
    });

pub static TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            hash_provider: &SHA384,
            confidentiality_limit: 1 << 24,
        },
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: TLS12_RSA_SCHEMES,
        aead_alg: &AES256_GCM,
        prf_provider: &PrfUsingHmac(&HMAC_SHA384),
    });

pub static TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            hash_provider: &SHA256,
            confidentiality_limit: u64::MAX,
        },
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: TLS12_RSA_SCHEMES,
        aead_alg: &OsslChaCha20Poly1305,
        prf_provider: &PrfUsingHmac(&HMAC_SHA256),
    });
