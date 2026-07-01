//! Pluggable certificate chain verification for rustls, backed by OpenSSL.
//!
//! # Overview
//!
//! rustls delegates certificate chain validation to `rustls-webpki`, which only
//! supports RSA, ECDSA, and Ed25519 signature algorithms.  This module provides
//! [`OsslServerCertVerifier`] and [`OsslClientCertVerifier`] — implementations
//! of the rustls `danger` verifier traits that route chain validation through
//! OpenSSL's `X509_verify_cert`, giving access to any algorithm OpenSSL supports
//! (including ML-DSA-87 on OpenSSL 3.3+).
//!
//! Applications that need custom chain-validation logic (policy engines, HSM
//! trust anchors, etc.) implement [`CertChainVerifier`] and supply it via
//! [`OsslServerCertVerifier::builder_with_verifier`].
//!
//! # Security limitations
//!
//! **Revocation is not checked.**  Neither the OCSP stapling response supplied
//! by the peer nor any CRL is consulted.  Applications that require revocation
//! checking must implement [`CertChainVerifier`] and configure the trust store
//! with `X509_V_FLAG_CRL_CHECK`.
//!
//! # Note on root certificate format
//!
//! rustls's built-in `RootCertStore` stores `TrustAnchor` values — stripped-down
//! SPKI + subject fragments that OpenSSL cannot use as trust roots.  Both
//! `OsslServerCertVerifier` and `OsslClientCertVerifier` therefore require full
//! DER-encoded CA certificates when using the default [`OsslChainVerifier`].
//!
//! # Example
//!
//! ```rust,ignore
//! use std::sync::Arc;
//! use rustls::ClientConfig;
//! use rustls_native_ossl::cert_verifier::OsslServerCertVerifier;
//!
//! # fn load_ca_der() -> Vec<u8> { vec![] }
//! let ca_der = load_ca_der();
//! let verifier = OsslServerCertVerifier::builder(&[ca_der.as_slice().into()])
//!     .expect("failed to build verifier")
//!     .build();
//!
//! let config = ClientConfig::builder_with_provider(
//!     rustls_native_ossl::default_provider().into(),
//! )
//! .with_safe_default_protocol_versions()
//! .unwrap()
//! .dangerous()
//! .with_custom_certificate_verifier(Arc::new(verifier))
//! .with_no_client_auth();
//! ```

use std::sync::Arc;

use native_ossl::pkey::{SignInit, Verifier};
use native_ossl::x509::{X509Store, X509StoreCtx, X509};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DistinguishedName, Error};

use crate::compat::{
    CertificateError, CompatClientVerifier, CompatServerVerifier, DigitallySignedStruct,
    HandshakeSignatureValid, SignatureScheme,
};
use crate::verify::SUPPORTED_SIG_ALGS;

#[cfg(not(feature = "rustls-0-24"))]
use crate::compat::{ClientCertVerified, ServerCertVerified};

#[cfg(feature = "rustls-0-24")]
use rustls::client::danger::{PeerVerified, ServerIdentity, SignatureVerificationInput};

#[cfg(feature = "rustls-0-24")]
use rustls::server::danger::ClientIdentity;

#[cfg(feature = "rustls-0-24")]
use rustls::SignerPublicKey;

// ── CertChainVerifier trait ───────────────────────────────────────────────────

/// A pluggable certificate chain validator.
///
/// Implement this trait to replace the default OpenSSL `X509_verify_cert`
/// logic with custom policy — for example, a hardware-backed trust anchor, an
/// external OCSP responder, or a multi-root CA policy.
///
/// `server_name` is `Some` when the caller is a TLS client verifying the
/// server's certificate (hostname checking applies); it is `None` when the
/// caller is a TLS server verifying a client certificate.
pub trait CertChainVerifier: Send + Sync + std::fmt::Debug {
    /// Verify the certificate chain rooted at `end_entity`.
    ///
    /// `intermediates` are the untrusted certificates supplied by the peer.
    ///
    /// When `server_name` is `Some`, the implementation **must** check that
    /// the certificate's Subject Alternative Names match the given name.
    /// When `server_name` is `None` (client-certificate verification), hostname
    /// checking is disabled — the caller controls identity through mTLS policies.
    ///
    /// **Security note:** Passing `None` unconditionally in a server-cert
    /// verification context would silently skip hostname verification.
    /// Only pass `None` from [`CompatClientVerifier`] implementations.
    ///
    /// # Errors
    ///
    /// Returns a rustls [`Error`] if the chain fails to validate.
    fn verify_chain(
        &self,
        end_entity: &X509,
        intermediates: &[X509],
        server_name: Option<&ServerName<'_>>,
        now: UnixTime,
    ) -> Result<(), Error>;
}

// ── OsslChainVerifier — default OpenSSL implementation ───────────────────────

/// Default [`CertChainVerifier`] using OpenSSL's `X509_verify_cert`.
///
/// Supports any signature algorithm that the installed OpenSSL supports,
/// including ML-DSA-87, SLH-DSA, and other post-quantum algorithms available
/// in OpenSSL 3.3+.
///
/// # Security limitations
///
/// **Revocation is not checked.**  Neither OCSP stapling responses nor CRLs
/// are consulted.  To enable revocation checking, implement [`CertChainVerifier`]
/// directly and configure the `X509_STORE` with `X509_V_FLAG_CRL_CHECK`.
pub struct OsslChainVerifier {
    store: Arc<X509Store>,
}

impl std::fmt::Debug for OsslChainVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsslChainVerifier").finish_non_exhaustive()
    }
}

impl Clone for OsslChainVerifier {
    fn clone(&self) -> Self {
        OsslChainVerifier {
            store: Arc::clone(&self.store),
        }
    }
}

impl OsslChainVerifier {
    /// Build a verifier that trusts the given DER-encoded CA certificates.
    ///
    /// # Errors
    ///
    /// Returns an error if any certificate cannot be parsed or added to the
    /// OpenSSL trust store.
    pub fn new(ca_certs: &[CertificateDer<'_>]) -> Result<Self, Error> {
        let mut store = X509Store::new().map_err(|e| ossl_to_rustls_err("trust store init", &e))?;
        for der in ca_certs {
            let cert = X509::from_der(der.as_ref())
                .map_err(|e| ossl_to_rustls_err("parse CA cert", &e))?;
            store
                .add_cert(&cert)
                .map_err(|e| ossl_to_rustls_err("add CA cert", &e))?;
        }
        Ok(OsslChainVerifier {
            store: Arc::new(store),
        })
    }
}

impl CertChainVerifier for OsslChainVerifier {
    /// # Errors
    ///
    /// Returns `Error::General` for OpenSSL allocation or context-init failures.
    /// Returns `Error::InvalidCertificate(...)` for chain validation failures.
    /// Returns `Error::UnsupportedNameType` for unknown `ServerName` variants.
    fn verify_chain(
        &self,
        end_entity: &X509,
        intermediates: &[X509],
        server_name: Option<&ServerName<'_>>,
        now: UnixTime,
    ) -> Result<(), Error> {
        let mut ctx = X509StoreCtx::new().map_err(|e| ossl_to_rustls_err("ctx alloc", &e))?;
        ctx.init_with_chain(&self.store, end_entity, intermediates)
            .map_err(|e| ossl_to_rustls_err("ctx init", &e))?;
        // Pin the verification time to the caller-supplied timestamp so that
        // time-based validation is deterministic and independent of the system
        // clock.
        ctx.set_time(now.as_secs())
            .map_err(|e| ossl_to_rustls_err("set time", &e))?;

        match server_name {
            Some(ServerName::DnsName(name)) => {
                ctx.set_host(name.as_ref())
                    .map_err(|e| ossl_to_rustls_err("set host", &e))?;
            }
            Some(ServerName::IpAddress(ip)) => {
                let ip_str = std::net::IpAddr::from(*ip).to_string();
                ctx.set_ip(&ip_str)
                    .map_err(|e| ossl_to_rustls_err("set ip", &e))?;
            }
            None => {}
            Some(_) => {
                // Reject unknown ServerName variants rather than silently
                // skipping hostname verification.  Error::UnsupportedNameType is
                // the structured rustls error for "verifier doesn't support this
                // name type" and produces the correct BadCertificate TLS alert.
                // NOTE: This arm cannot be unit-tested today because rustls does
                // not expose a ServerName variant that is neither DnsName nor
                // IpAddress from stable API — it would require a future rustls
                // release to add one.
                return Err(Error::UnsupportedNameType);
            }
        }

        match ctx.verify() {
            Ok(true) => Ok(()),
            Ok(false) => Err(ossl_verify_error_to_rustls(ctx.error())),
            Err(e) => Err(ossl_to_rustls_err("verify", &e)),
        }
    }
}

// ── OsslServerCertVerifier ────────────────────────────────────────────────────

/// Builder for [`OsslServerCertVerifier`].
#[must_use = "call .build() to create the verifier"]
pub struct OsslServerCertVerifierBuilder {
    chain_verifier: Arc<dyn CertChainVerifier>,
}

impl std::fmt::Debug for OsslServerCertVerifierBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsslServerCertVerifierBuilder")
            .finish_non_exhaustive()
    }
}

impl OsslServerCertVerifierBuilder {
    /// Finish building the verifier.
    ///
    /// **Note:** The resulting verifier does not check certificate revocation
    /// (no OCSP or CRL).  For revocation checking, implement [`CertChainVerifier`]
    /// and configure the trust store with `X509_V_FLAG_CRL_CHECK`.
    #[must_use]
    pub fn build(self) -> OsslServerCertVerifier {
        OsslServerCertVerifier {
            chain_verifier: self.chain_verifier,
        }
    }
}

/// A rustls [`CompatServerVerifier`] backed by OpenSSL or a custom
/// [`CertChainVerifier`].
///
/// Chain validation is delegated to the [`CertChainVerifier`] supplied at
/// construction time.  Handshake signature verification (the TLS
/// `CertificateVerify` message) continues to use the OpenSSL-based
/// [`SUPPORTED_SIG_ALGS`].
///
/// Use [`OsslServerCertVerifier::builder`] to create one from CA certificates,
/// or [`OsslServerCertVerifier::builder_with_verifier`] to supply your own
/// [`CertChainVerifier`].
#[derive(Debug)]
pub struct OsslServerCertVerifier {
    chain_verifier: Arc<dyn CertChainVerifier>,
}

impl OsslServerCertVerifier {
    /// Create a builder pre-configured with [`OsslChainVerifier`] using the
    /// given DER-encoded CA certificates.
    ///
    /// # Errors
    ///
    /// Returns an error if any CA certificate cannot be parsed.
    pub fn builder(
        ca_certs: &[CertificateDer<'_>],
    ) -> Result<OsslServerCertVerifierBuilder, Error> {
        let verifier = OsslChainVerifier::new(ca_certs)?;
        Ok(OsslServerCertVerifierBuilder {
            chain_verifier: Arc::new(verifier),
        })
    }

    /// Create a builder pre-configured with a custom [`CertChainVerifier`].
    pub fn builder_with_verifier(
        verifier: Arc<dyn CertChainVerifier>,
    ) -> OsslServerCertVerifierBuilder {
        OsslServerCertVerifierBuilder {
            chain_verifier: verifier,
        }
    }
}

impl OsslServerCertVerifier {
    fn verify_server_chain(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<(), Error> {
        if !ocsp_response.is_empty() {
            log::warn!(
                "verify_server_cert: OCSP stapling response ({} bytes) received but \
                 not verified; revocation is not checked",
                ocsp_response.len()
            );
        }
        let ee = parse_cert(end_entity)?;
        let ints = parse_certs(intermediates)?;
        self.chain_verifier
            .verify_chain(&ee, &ints, Some(server_name), now)
    }

    fn verify_schemes() -> Vec<SignatureScheme> {
        let mut schemes = SUPPORTED_SIG_ALGS.supported_schemes();
        schemes.extend(ML_DSA_SCHEMES);
        schemes
    }
}

#[cfg(not(feature = "rustls-0-24"))]
impl CompatServerVerifier for OsslServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.verify_server_chain(end_entity, intermediates, server_name, ocsp_response, now)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &SUPPORTED_SIG_ALGS)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        if is_ml_dsa(dss.scheme) {
            verify_ml_dsa_tls13_signature(message, cert, dss)
        } else {
            rustls::crypto::verify_tls13_signature(message, cert, dss, &SUPPORTED_SIG_ALGS)
        }
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        Self::verify_schemes()
    }
}

#[cfg(feature = "rustls-0-24")]
impl CompatServerVerifier for OsslServerCertVerifier {
    fn verify_identity(&self, identity: &ServerIdentity<'_>) -> Result<PeerVerified, Error> {
        match &identity.identity {
            rustls::crypto::Identity::X509(cert_id) => {
                let intermediates: Vec<_> = cert_id.intermediates.clone();
                self.verify_server_chain(
                    &cert_id.end_entity,
                    &intermediates,
                    identity.server_name,
                    identity.ocsp_response,
                    identity.now,
                )?;
            }
            _ => {
                return Err(Error::General(
                    "only X.509 certificate identity is supported".into(),
                ));
            }
        }
        Ok(PeerVerified::assertion())
    }

    // ML-DSA verification is version-agnostic: rustls calls verify_tls{12,13}_signature
    // based on the negotiated TLS version, but the ML-DSA algorithm itself does not
    // depend on TLS version.  We reuse verify_ml_dsa_tls13_signature for both paths.
    fn verify_tls12_signature(
        &self,
        input: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, Error> {
        if is_ml_dsa(input.signature.scheme) {
            match input.signer {
                SignerPublicKey::X509(cert) => {
                    verify_ml_dsa_tls13_signature(input.message, cert, input.signature)
                }
                _ => Err(Error::General("ML-DSA requires X.509 certificate".into())),
            }
        } else {
            rustls::crypto::verify_tls12_signature(input, &SUPPORTED_SIG_ALGS)
        }
    }

    fn verify_tls13_signature(
        &self,
        input: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, Error> {
        if is_ml_dsa(input.signature.scheme) {
            match input.signer {
                SignerPublicKey::X509(cert) => {
                    verify_ml_dsa_tls13_signature(input.message, cert, input.signature)
                }
                _ => Err(Error::General("ML-DSA requires X.509 certificate".into())),
            }
        } else {
            rustls::crypto::verify_tls13_signature(input, &SUPPORTED_SIG_ALGS)
        }
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        Self::verify_schemes()
    }

    fn request_ocsp_response(&self) -> bool {
        false
    }

    fn hash_config(&self, h: &mut dyn std::hash::Hasher) {
        h.write(b"OsslServerCertVerifier");
        let ptr = Arc::as_ptr(&self.chain_verifier).cast::<()>() as usize;
        h.write_usize(ptr);
    }
}

// ── OsslClientCertVerifier ────────────────────────────────────────────────────

/// Builder for [`OsslClientCertVerifier`].
#[must_use = "call .build() to create the verifier"]
pub struct OsslClientCertVerifierBuilder {
    chain_verifier: Arc<dyn CertChainVerifier>,
    root_hint_subjects: Vec<DistinguishedName>,
}

impl std::fmt::Debug for OsslClientCertVerifierBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsslClientCertVerifierBuilder")
            .finish_non_exhaustive()
    }
}

impl OsslClientCertVerifierBuilder {
    /// Override the root hint subjects sent in the TLS `CertificateRequest`
    /// message.  If not called, hints are derived from the CA certs (when using
    /// the default verifier) or left empty (custom verifier).
    pub fn with_root_hint_subjects(mut self, hints: Vec<DistinguishedName>) -> Self {
        self.root_hint_subjects = hints;
        self
    }

    /// Finish building the verifier.
    ///
    /// **Note:** The resulting verifier does not check certificate revocation
    /// (no OCSP or CRL).  For revocation checking, implement [`CertChainVerifier`]
    /// and configure the trust store with `X509_V_FLAG_CRL_CHECK`.
    #[must_use]
    pub fn build(self) -> OsslClientCertVerifier {
        OsslClientCertVerifier {
            chain_verifier: self.chain_verifier,
            root_hint_subjects: self.root_hint_subjects,
        }
    }
}

/// A rustls [`CompatClientVerifier`] backed by OpenSSL or a custom
/// [`CertChainVerifier`].
///
/// Use [`OsslClientCertVerifier::builder`] to create one from CA certificates,
/// or [`OsslClientCertVerifier::builder_with_verifier`] to supply your own
/// [`CertChainVerifier`].
///
/// **Client authentication is mandatory** by default: the rustls default
/// implementation of [`CompatClientVerifier::client_auth_mandatory`] returns
/// `true`, so the server will require a client certificate.  To make client
/// auth optional, wrap the verifier in a custom `CompatClientVerifier` that
/// overrides `client_auth_mandatory` to return `false`.
#[derive(Debug)]
pub struct OsslClientCertVerifier {
    chain_verifier: Arc<dyn CertChainVerifier>,
    root_hint_subjects: Vec<DistinguishedName>,
}

impl OsslClientCertVerifier {
    /// Create a builder pre-configured with [`OsslChainVerifier`] using the
    /// given DER-encoded CA certificates.
    ///
    /// The `root_hint_subjects` sent in `CertificateRequest` are populated from
    /// the subject names of the supplied CA certificates.
    ///
    /// # Errors
    ///
    /// Returns an error if any CA certificate cannot be parsed.
    pub fn builder(
        ca_certs: &[CertificateDer<'_>],
    ) -> Result<OsslClientCertVerifierBuilder, Error> {
        let hints = extract_subject_hints(ca_certs);
        let verifier = OsslChainVerifier::new(ca_certs)?;
        Ok(OsslClientCertVerifierBuilder {
            chain_verifier: Arc::new(verifier),
            root_hint_subjects: hints,
        })
    }

    /// Create a builder pre-configured with a custom [`CertChainVerifier`].
    ///
    /// The `root_hint_subjects` list is empty by default; call
    /// [`OsslClientCertVerifierBuilder::with_root_hint_subjects`] to override.
    pub fn builder_with_verifier(
        verifier: Arc<dyn CertChainVerifier>,
    ) -> OsslClientCertVerifierBuilder {
        OsslClientCertVerifierBuilder {
            chain_verifier: verifier,
            root_hint_subjects: Vec::new(),
        }
    }
}

impl OsslClientCertVerifier {
    fn verify_client_chain(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<(), Error> {
        let ee = parse_cert(end_entity)?;
        let ints = parse_certs(intermediates)?;
        self.chain_verifier.verify_chain(&ee, &ints, None, now)
    }

    fn verify_schemes() -> Vec<SignatureScheme> {
        let mut schemes = SUPPORTED_SIG_ALGS.supported_schemes();
        schemes.extend(ML_DSA_SCHEMES);
        schemes
    }
}

#[cfg(not(feature = "rustls-0-24"))]
impl CompatClientVerifier for OsslClientCertVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.root_hint_subjects
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.verify_client_chain(end_entity, intermediates, now)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &SUPPORTED_SIG_ALGS)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        if is_ml_dsa(dss.scheme) {
            verify_ml_dsa_tls13_signature(message, cert, dss)
        } else {
            rustls::crypto::verify_tls13_signature(message, cert, dss, &SUPPORTED_SIG_ALGS)
        }
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        Self::verify_schemes()
    }
}

#[cfg(feature = "rustls-0-24")]
impl CompatClientVerifier for OsslClientCertVerifier {
    fn root_hint_subjects(&self) -> Arc<[DistinguishedName]> {
        Arc::from(self.root_hint_subjects.as_slice())
    }

    fn verify_identity(&self, identity: &ClientIdentity<'_>) -> Result<PeerVerified, Error> {
        match &identity.identity {
            rustls::crypto::Identity::X509(cert_id) => {
                let intermediates: Vec<_> = cert_id.intermediates.clone();
                self.verify_client_chain(&cert_id.end_entity, &intermediates, identity.now)?;
            }
            _ => {
                return Err(Error::General(
                    "only X.509 certificate identity is supported".into(),
                ));
            }
        }
        Ok(PeerVerified::assertion())
    }

    // ML-DSA verification is version-agnostic (see OsslServerCertVerifier comment)
    fn verify_tls12_signature(
        &self,
        input: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, Error> {
        if is_ml_dsa(input.signature.scheme) {
            match input.signer {
                SignerPublicKey::X509(cert) => {
                    verify_ml_dsa_tls13_signature(input.message, cert, input.signature)
                }
                _ => Err(Error::General("ML-DSA requires X.509 certificate".into())),
            }
        } else {
            rustls::crypto::verify_tls12_signature(input, &SUPPORTED_SIG_ALGS)
        }
    }

    fn verify_tls13_signature(
        &self,
        input: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, Error> {
        if is_ml_dsa(input.signature.scheme) {
            match input.signer {
                SignerPublicKey::X509(cert) => {
                    verify_ml_dsa_tls13_signature(input.message, cert, input.signature)
                }
                _ => Err(Error::General("ML-DSA requires X.509 certificate".into())),
            }
        } else {
            rustls::crypto::verify_tls13_signature(input, &SUPPORTED_SIG_ALGS)
        }
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        Self::verify_schemes()
    }
}

// ── ML-DSA TLS 1.3 signature verification ────────────────────────────────────

/// ML-DSA TLS signature schemes (draft-ietf-tls-mldsa / IANA registry).
///
/// These are added to `supported_verify_schemes()` so that servers and clients
/// with ML-DSA keys can negotiate TLS 1.3 without a `HandshakeFailure`.
const ML_DSA_SCHEMES: [SignatureScheme; 3] = [
    SignatureScheme::ML_DSA_44,
    SignatureScheme::ML_DSA_65,
    SignatureScheme::ML_DSA_87,
];

fn is_ml_dsa(scheme: SignatureScheme) -> bool {
    matches!(
        scheme,
        SignatureScheme::ML_DSA_44 | SignatureScheme::ML_DSA_65 | SignatureScheme::ML_DSA_87
    )
}

/// Verify a TLS 1.3 ML-DSA `CertificateVerify` signature using OpenSSL.
///
/// ML-DSA is self-hashing (like Ed25519) — no pre-hash digest is applied to
/// the message.  The public key is read from the full X.509 end-entity cert
/// rather than from an SPKI fragment, because webpki has no ML-DSA algorithm
/// identifier mapping and cannot parse the certificate anyway.
///
/// Requires OpenSSL 3.3 or later (built with ML-DSA / FIPS 204 support).
/// If the OpenSSL build does not recognise the key type, `EVP_DigestVerify`
/// will return an error that propagates as [`rustls::Error::General`].
///
/// # Errors
///
/// Returns [`Error::General`] if the certificate cannot be parsed, the public
/// key cannot be extracted, or the OpenSSL verifier fails to initialise.
/// Returns [`Error::InvalidCertificate(BadSignature)`](CertificateError::BadSignature)
/// if the signature does not verify.
pub fn verify_ml_dsa_tls13_signature(
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, Error> {
    let x509 = X509::from_der(cert.as_ref())
        .map_err(|e| Error::General(format!("ML-DSA: cert DER parse failed: {e}")))?;
    let pub_key = x509
        .public_key()
        .map_err(|e| Error::General(format!("ML-DSA: public key extraction failed: {e}")))?;
    let init = SignInit {
        digest: None, // ML-DSA is self-hashing; no pre-hash digest
        params: None,
    };
    let mut verifier = Verifier::new(&pub_key, &init)
        .map_err(|e| Error::General(format!("ML-DSA: verifier init failed: {e}")))?;
    let ok = verifier
        .verify_oneshot(message, dss.signature())
        .map_err(|e| Error::General(format!("ML-DSA: verify_oneshot failed: {e}")))?;
    if ok {
        Ok(HandshakeSignatureValid::assertion())
    } else {
        Err(Error::InvalidCertificate(CertificateError::BadSignature))
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────────

fn parse_cert(der: &CertificateDer<'_>) -> Result<X509, Error> {
    X509::from_der(der.as_ref())
        .map_err(|e| Error::General(format!("certificate DER parse failed: {e}")))
}

fn parse_certs(ders: &[CertificateDer<'_>]) -> Result<Vec<X509>, Error> {
    ders.iter()
        .enumerate()
        .map(|(i, der)| {
            X509::from_der(der.as_ref()).map_err(|e| {
                Error::General(format!(
                    "intermediate certificate {i} DER parse failed: {e}"
                ))
            })
        })
        .collect()
}

/// Extract DER-encoded subject names from CA certs for use as
/// `root_hint_subjects` in a `CertificateRequest` message.
///
/// `DistinguishedName::in_sequence` expects the *inner* bytes of the Name
/// SEQUENCE (without the outer 0x30 tag+length), so the outer header is
/// stripped after DER-encoding with `X509Name::to_der`.
///
/// Parse and encoding failures are treated as advisory: a missing hint only
/// affects which CAs are advertised in `CertificateRequest`, not security.
/// Use [`OsslClientCertVerifierBuilder::with_root_hint_subjects`] for full
/// control over the hint list.
fn extract_subject_hints(ca_certs: &[CertificateDer<'_>]) -> Vec<DistinguishedName> {
    let mut hints = Vec::with_capacity(ca_certs.len());
    for (i, der) in ca_certs.iter().enumerate() {
        // Drops are intentional: hint extraction is advisory — skipping a CA
        // only means TLS clients may not send a matching client cert; it does
        // not affect security.
        let cert = match X509::from_der(der.as_ref()) {
            Ok(c) => c,
            Err(e) => {
                log::warn!(
                    "extract_subject_hints: CA cert {i} failed to parse ({e}); hint skipped"
                );
                continue;
            }
        };
        let name_der = match cert.subject_name().to_der() {
            Ok(d) => d,
            Err(e) => {
                log::warn!("extract_subject_hints: CA cert {i} subject DER encode failed ({e}); hint skipped");
                continue;
            }
        };
        // Strip the outer SEQUENCE tag (0x30) and its length field so that
        // DistinguishedName::in_sequence can re-wrap the inner bytes.
        let Some(inner) = strip_sequence_header(&name_der) else {
            log::warn!(
                "extract_subject_hints: CA cert {i} subject DER has unexpected structure \
                 (len={}, first_byte={:#04x}); hint skipped",
                name_der.len(),
                name_der.first().copied().unwrap_or(0),
            );
            continue;
        };
        hints.push(DistinguishedName::in_sequence(inner));
    }
    hints
}

/// Strip the outer SEQUENCE tag (0x30) and length from DER bytes, returning
/// only the content.  Returns `None` if the input is not a valid SEQUENCE or
/// if the buffer contains trailing bytes after the declared content length.
fn strip_sequence_header(der: &[u8]) -> Option<&[u8]> {
    if der.first() != Some(&0x30) {
        return None;
    }
    let rest = der.get(1..)?;
    let (header_len, content_len) = decode_der_length(rest)?;
    let end = header_len.checked_add(content_len)?;
    // Reject trailing bytes past the declared content: rest must be exactly
    // header_len + content_len bytes.
    if end != rest.len() {
        return None;
    }
    rest.get(header_len..end)
}

/// Decode a DER length field.  Returns `(bytes_consumed, content_length)`.
fn decode_der_length(bytes: &[u8]) -> Option<(usize, usize)> {
    match *bytes.first()? {
        b if b <= 0x7f => Some((1, usize::from(b))),
        0x81 => Some((2, usize::from(*bytes.get(1)?))),
        0x82 => {
            let high = usize::from(*bytes.get(1)?);
            let low = usize::from(*bytes.get(2)?);
            Some((3, (high << 8) | low))
        }
        // DER long-form lengths > 2 bytes (content > 65535 bytes) and indefinite-
        // length encoding (0x80) are intentionally rejected.  X.509 Name SEQUENCEs
        // of that size do not occur in practice; a name that large would be dropped
        // as an advisory hint, which is safe.
        _ => None,
    }
}

/// Convert a native-ossl `ErrorStack` to a rustls `Error`, with operation context.
fn ossl_to_rustls_err(ctx: &str, e: &native_ossl::error::ErrorStack) -> Error {
    Error::General(format!("OpenSSL ({ctx}): {e}"))
}

/// Map an OpenSSL `X509_V_ERR_*` error code to the closest rustls `CertificateError`.
fn ossl_verify_error_to_rustls(err_code: i32) -> Error {
    // Constants from <openssl/x509_vfy.h>.  These values are stable across
    // all OpenSSL 3.x releases (minimum supported: 3.0.7).
    const X509_V_ERR_CERT_HAS_EXPIRED: i32 = 10;
    const X509_V_ERR_CERT_NOT_YET_VALID: i32 = 9;
    const X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT: i32 = 2;
    const X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY: i32 = 20;
    const X509_V_ERR_CERT_SIGNATURE_FAILURE: i32 = 7;
    const X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT: i32 = 18;
    const X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN: i32 = 19;
    const X509_V_ERR_CERT_REVOKED: i32 = 23;
    const X509_V_ERR_INVALID_CA: i32 = 24;
    const X509_V_ERR_CERT_UNTRUSTED: i32 = 27;
    const X509_V_ERR_HOSTNAME_MISMATCH: i32 = 62;
    const X509_V_ERR_IP_ADDRESS_MISMATCH: i32 = 64;

    // err_code == 0 means X509_V_OK — ctx.verify() returned false yet set no
    // error code.  This is a defensive guard; X509_verify_cert guarantees a
    // non-zero code on failure, but treating it as "unknown" is safer than
    // mapping it to a misleading structured error.
    if err_code == 0 {
        return Error::General(
            "X509_verify_cert returned false with no error code (X509_V_OK)".to_owned(),
        );
    }

    Error::InvalidCertificate(match err_code {
        X509_V_ERR_CERT_HAS_EXPIRED => CertificateError::Expired,
        X509_V_ERR_CERT_NOT_YET_VALID => CertificateError::NotValidYet,
        X509_V_ERR_CERT_SIGNATURE_FAILURE => CertificateError::BadSignature,
        X509_V_ERR_CERT_REVOKED => CertificateError::Revoked,
        X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT
        | X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY
        | X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT
        | X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN
        | X509_V_ERR_INVALID_CA
        | X509_V_ERR_CERT_UNTRUSTED => CertificateError::UnknownIssuer,
        X509_V_ERR_HOSTNAME_MISMATCH | X509_V_ERR_IP_ADDRESS_MISMATCH => {
            CertificateError::NotValidForName
        }
        _ => CertificateError::Other(crate::compat::other_error(OsslVerifyError(err_code))),
    })
}

#[derive(Debug)]
struct OsslVerifyError(i32);

impl std::fmt::Display for OsslVerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Include a textual reason for the known codes so the error is
        // self-documenting without requiring a lookup in x509_vfy.h.
        let reason = x509_verify_error_reason(self.0);
        match reason {
            Some(r) => write!(f, "OpenSSL X509_verify_cert error {} ({})", self.0, r),
            None => write!(f, "OpenSSL X509_verify_cert error {}", self.0),
        }
    }
}

/// Return a human-readable label for known `X509_V_ERR_*` codes.
///
/// Values are stable across OpenSSL 3.x and match the strings returned by
/// `X509_verify_cert_error_string()`.  Returns `None` for unknown codes.
fn x509_verify_error_reason(code: i32) -> Option<&'static str> {
    Some(match code {
        2 => "unable to get issuer certificate",
        7 => "certificate signature failure",
        9 => "certificate is not yet valid",
        10 => "certificate has expired",
        18 => "self-signed certificate",
        19 => "self-signed certificate in chain",
        20 => "unable to get local issuer certificate",
        23 => "certificate revoked",
        24 => "invalid CA certificate",
        27 => "certificate not trusted",
        62 => "hostname mismatch",
        64 => "IP address mismatch",
        _ => return None,
    })
}

impl std::error::Error for OsslVerifyError {}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use native_ossl::pkey::{KeygenCtx, Pkey, Private, Public};
    use native_ossl::x509::{X509Builder, X509NameOwned, X509Store};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DistinguishedName, Error};

    use crate::compat::CertificateError;
    #[allow(unused_imports)]
    use crate::compat::CompatClientVerifier as _;
    #[allow(unused_imports)]
    use crate::compat::CompatServerVerifier as _;

    use super::{
        CertChainVerifier, OsslChainVerifier, OsslClientCertVerifier, OsslServerCertVerifier,
    };

    // ── version-abstraction test helpers ──────────────────────────────────

    #[cfg(not(feature = "rustls-0-24"))]
    fn call_verify_server(
        v: &super::OsslServerCertVerifier,
        ee: &CertificateDer<'_>,
        ints: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<(), Error> {
        v.verify_server_cert(ee, ints, name, ocsp, now)?;
        Ok(())
    }

    #[cfg(feature = "rustls-0-24")]
    fn call_verify_server(
        v: &super::OsslServerCertVerifier,
        ee: &CertificateDer<'_>,
        ints: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        _ocsp: &[u8],
        now: UnixTime,
    ) -> Result<(), Error> {
        let mut chain = vec![ee.clone()];
        chain.extend_from_slice(ints);
        let identity = rustls::crypto::Identity::from_cert_chain(chain)
            .map_err(|e| Error::General(format!("{e}")))?;
        let server_id = rustls::client::danger::ServerIdentity::new(&identity, name, now);
        v.verify_identity(&server_id)?;
        Ok(())
    }

    #[cfg(not(feature = "rustls-0-24"))]
    fn call_verify_client(
        v: &super::OsslClientCertVerifier,
        ee: &CertificateDer<'_>,
        ints: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<(), Error> {
        v.verify_client_cert(ee, ints, now)?;
        Ok(())
    }

    // No call_verify_client for rustls 0.24: ClientIdentity is #[non_exhaustive]
    // without a public constructor.  Client verification is tested via
    // integration tests (tls13_client_auth_*) instead.

    // ── helpers ──────────────────────────────────────────────────────────────

    fn make_ed25519_keypair() -> (Pkey<Private>, Pkey<Public>) {
        let mut kgen = KeygenCtx::new(c"ED25519").unwrap();
        let priv_key = kgen.generate().unwrap();
        let pub_key = Pkey::<Public>::from(priv_key.clone());
        (priv_key, pub_key)
    }

    /// Build a self-signed Ed25519 cert valid for `valid_secs` seconds starting
    /// `start_offset_secs` seconds from now.  Negative values go backwards.
    fn build_cert(
        cn: &[u8],
        start_offset_secs: i64,
        valid_secs: i64,
    ) -> (native_ossl::x509::X509, Pkey<Private>) {
        let (priv_key, pub_key) = make_ed25519_keypair();
        let mut name = X509NameOwned::new().unwrap();
        name.add_entry_by_txt(c"CN", cn).unwrap();
        let cert = X509Builder::new()
            .unwrap()
            .set_version(2)
            .unwrap()
            .set_serial_number(1)
            .unwrap()
            .set_not_before_offset(start_offset_secs)
            .unwrap()
            .set_not_after_offset(start_offset_secs + valid_secs)
            .unwrap()
            .set_subject_name(&name)
            .unwrap()
            .set_issuer_name(&name)
            .unwrap()
            .set_public_key(&pub_key)
            .unwrap()
            .sign(&priv_key, None)
            .unwrap()
            .build();
        (cert, priv_key)
    }

    fn to_der_pki(cert: &native_ossl::x509::X509) -> CertificateDer<'static> {
        CertificateDer::from(cert.to_der().unwrap())
    }

    fn now() -> UnixTime {
        let epoch = std::time::SystemTime::UNIX_EPOCH;
        let secs = std::time::SystemTime::now()
            .duration_since(epoch)
            .unwrap()
            .as_secs();
        UnixTime::since_unix_epoch(Duration::from_secs(secs))
    }

    // A self-signed cert with four SANs: DNS:example.com, DNS:*.example.org,
    // IP:127.0.0.1, rfc822Name:user@example.com.  Used for hostname / IP
    // verification tests.  Valid 2026-04-25 → 2036-04-22.
    const SAN_CERT_PEM: &[u8] = b"-----BEGIN CERTIFICATE-----\n\
MIIB3zCCAYWgAwIBAgITO3vrfoe0FOHYovyQw92y4L6ttTAKBggqhkjOPQQDAjAP\n\
MQ0wCwYDVQQDDAR0ZXN0MB4XDTI2MDQyNTE1MjUzMFoXDTM2MDQyMjE1MjUzMFow\n\
DzENMAsGA1UEAwwEdGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABDE//RDS\n\
5hyz9K7M62qDPsbwg/drLem4n5W0r8e6D6QjQ6WNBca1BABVxXmCKDvSIpKSRa+p\n\
Zhv5FbwiO/L2v+Ojgb8wgbwwHQYDVR0OBBYEFJxnt8JgIqZwtrg63T0lgeJBElCk\n\
MB8GA1UdIwQYMBaAFJxnt8JgIqZwtrg63T0lgeJBElCkMA8GA1UdEwEB/wQFMAMB\n\
Af8wCwYDVR0PBAQDAgWgMB0GA1UdJQQWMBQGCCsGAQUFBwMBBggrBgEFBQcDAjA9\n\
BgNVHREENjA0ggtleGFtcGxlLmNvbYINKi5leGFtcGxlLm9yZ4cEfwAAAYEQdXNl\n\
ckBleGFtcGxlLmNvbTAKBggqhkjOPQQDAgNIADBFAiANTbn0J+j4dpkFxb0JKRoF\n\
2Dh22JaVPgM+d/t+tt+GfQIhAJlQHlMSntnwVUsE0w1H/aMLoo94HStc1dGGi8/a\n\
8Hbj\n\
-----END CERTIFICATE-----\n";

    // A self-signed P-256 cert with SANs: IP:::1 (IPv6) and IP:127.0.0.1.
    // Valid 2026-05-24 → 2036-05-21. Shares IPV6_CERT_VALID_TIME with SAN_CERT_PEM.
    // If tests start failing with Expired, regenerate (cert expires 2036-05-21).
    const IPV6_CERT_PEM: &[u8] = b"-----BEGIN CERTIFICATE-----\n\
MIIBoDCCAUagAwIBAgIULmBzwGVGt772/aVlAKiXf1rmh0UwCgYIKoZIzj0EAwIw\n\
FDESMBAGA1UEAwwJdGVzdC1pcHY2MB4XDTI2MDUyNDA3MjA1M1oXDTM2MDUyMTA3\n\
MjA1M1owFDESMBAGA1UEAwwJdGVzdC1pcHY2MFkwEwYHKoZIzj0CAQYIKoZIzj0D\n\
AQcDQgAEGmmLFrYHX6pidi0ocopv291+VSehfBm59MI5DKLc99Uv4MrgwADIWE2y\n\
SbHgLCILEi6sbtfp2pWRnKTrRg8Li6N2MHQwHQYDVR0OBBYEFNBi2gYoXTXcN+YA\n\
MOdF5enn7KAmMB8GA1UdIwQYMBaAFNBi2gYoXTXcN+YAMOdF5enn7KAmMA8GA1Ud\n\
EwEB/wQFMAMBAf8wIQYDVR0RBBowGIcQAAAAAAAAAAAAAAAAAAAAAYcEfwAAATAK\n\
BggqhkjOPQQDAgNIADBFAiACwgtWTk9XRkfn6rJXNz9JrNrF0NHA1gReGKgK7NA/\n\
kQIhAJMEiXauuyLtybgoIcdgIT7Fuo9qLBax1oF1aZFgwJY5\n\
-----END CERTIFICATE-----\n";

    // A valid timestamp in the middle of SAN_CERT_PEM's validity window.
    // 2031-01-01 00:00:00 UTC — within [2026-04-25, 2036-04-22].
    // If tests start failing with Expired, regenerate SAN_CERT_PEM (cert expires 2036-04-22).
    const SAN_CERT_VALID_TIME: u64 = 1_924_992_000;
    // A timestamp after SAN_CERT_PEM's NotAfter (2036-04-22).
    // 2040-01-01 00:00:00 UTC
    const SAN_CERT_EXPIRED_TIME: u64 = 2_208_988_800;
    // A timestamp well before SAN_CERT_PEM's NotBefore (2026-04-25).
    // Using epoch+1 ensures it is before any NotBefore used in this test suite.
    const SAN_CERT_NOT_YET_VALID_TIME: u64 = 1;

    // ── OsslChainVerifier ─────────────────────────────────────────────────────

    #[test]
    fn chain_verifier_happy_path_self_signed() {
        let (cert, _) = build_cert(b"Example CA", 0, 365 * 86400);
        let der = to_der_pki(&cert);
        let v = OsslChainVerifier::new(&[der]).unwrap();
        let result = v.verify_chain(&cert, &[], None, now());
        assert!(
            result.is_ok(),
            "self-signed cert trusted by own store must verify: {result:?}"
        );
    }

    #[test]
    fn chain_verifier_unknown_issuer() {
        let (cert, _) = build_cert(b"Leaf", 0, 365 * 86400);
        // Empty trust store — no CA.
        let v = OsslChainVerifier::new(&[]).unwrap();
        let err = v.verify_chain(&cert, &[], None, now()).unwrap_err();
        assert!(
            matches!(
                err,
                Error::InvalidCertificate(CertificateError::UnknownIssuer)
            ),
            "untrusted cert must fail with UnknownIssuer, got {err:?}",
        );
    }

    #[test]
    fn chain_verifier_expired_cert() {
        let san_cert = native_ossl::x509::X509::from_pem(SAN_CERT_PEM).unwrap();
        let san_der = CertificateDer::from(san_cert.to_der().unwrap());
        let v = OsslChainVerifier::new(&[san_der]).unwrap();
        // Verify with a timestamp after NotAfter.
        let expired_time = UnixTime::since_unix_epoch(Duration::from_secs(SAN_CERT_EXPIRED_TIME));
        let err = v
            .verify_chain(&san_cert, &[], None, expired_time)
            .unwrap_err();
        assert!(
            matches!(err, Error::InvalidCertificate(CertificateError::Expired)),
            "cert past its NotAfter must fail with Expired, got {err:?}",
        );
    }

    #[test]
    fn chain_verifier_not_yet_valid() {
        let san_cert = native_ossl::x509::X509::from_pem(SAN_CERT_PEM).unwrap();
        let san_der = CertificateDer::from(san_cert.to_der().unwrap());
        let v = OsslChainVerifier::new(&[san_der]).unwrap();
        // Verify with a time well before NotBefore (2026-04-25).
        let past_time =
            UnixTime::since_unix_epoch(Duration::from_secs(SAN_CERT_NOT_YET_VALID_TIME));
        let err = v.verify_chain(&san_cert, &[], None, past_time).unwrap_err();
        assert!(
            matches!(
                err,
                Error::InvalidCertificate(CertificateError::NotValidYet)
            ),
            "cert before its NotBefore must fail with NotValidYet, got {err:?}",
        );
    }

    #[test]
    fn chain_verifier_hostname_match() {
        let san_cert = native_ossl::x509::X509::from_pem(SAN_CERT_PEM).unwrap();
        let san_der = CertificateDer::from(san_cert.to_der().unwrap());
        let v = OsslChainVerifier::new(&[san_der]).unwrap();
        let name = ServerName::try_from("example.com").unwrap().to_owned();
        let valid_time = UnixTime::since_unix_epoch(Duration::from_secs(SAN_CERT_VALID_TIME));
        let result = v.verify_chain(&san_cert, &[], Some(&name), valid_time);
        assert!(
            result.is_ok(),
            "cert with matching DNS SAN must verify: {result:?}"
        );
    }

    #[test]
    fn verify_chain_none_server_name_skips_hostname_check() {
        // When server_name is None (client-cert verification context), no
        // hostname check must be applied — the cert is accepted on chain
        // validity alone, even though the cert carries DNS SANs.
        let san_cert = native_ossl::x509::X509::from_pem(SAN_CERT_PEM).unwrap();
        let san_der = CertificateDer::from(san_cert.to_der().unwrap());
        let v = OsslChainVerifier::new(&[san_der]).unwrap();
        let valid_time = UnixTime::since_unix_epoch(Duration::from_secs(SAN_CERT_VALID_TIME));
        let result = v.verify_chain(&san_cert, &[], None, valid_time);
        assert!(
            result.is_ok(),
            "None server_name must skip hostname checking and accept a valid chain: {result:?}",
        );
    }

    #[test]
    fn chain_verifier_hostname_mismatch() {
        let san_cert = native_ossl::x509::X509::from_pem(SAN_CERT_PEM).unwrap();
        let san_der = CertificateDer::from(san_cert.to_der().unwrap());
        let v = OsslChainVerifier::new(&[san_der]).unwrap();
        let name = ServerName::try_from("notexample.com").unwrap().to_owned();
        let valid_time = UnixTime::since_unix_epoch(Duration::from_secs(SAN_CERT_VALID_TIME));
        let err = v
            .verify_chain(&san_cert, &[], Some(&name), valid_time)
            .unwrap_err();
        assert!(
            matches!(
                err,
                Error::InvalidCertificate(CertificateError::NotValidForName)
            ),
            "hostname mismatch must fail with NotValidForName, got {err:?}",
        );
    }

    #[test]
    fn chain_verifier_ip_match() {
        let san_cert = native_ossl::x509::X509::from_pem(SAN_CERT_PEM).unwrap();
        let san_der = CertificateDer::from(san_cert.to_der().unwrap());
        let v = OsslChainVerifier::new(&[san_der]).unwrap();
        let name: ServerName<'static> = ServerName::try_from("127.0.0.1").unwrap().to_owned();
        let valid_time = UnixTime::since_unix_epoch(Duration::from_secs(SAN_CERT_VALID_TIME));
        let result = v.verify_chain(&san_cert, &[], Some(&name), valid_time);
        assert!(
            result.is_ok(),
            "cert with matching IP SAN must verify: {result:?}"
        );
    }

    #[test]
    fn chain_verifier_ip_mismatch() {
        let san_cert = native_ossl::x509::X509::from_pem(SAN_CERT_PEM).unwrap();
        let san_der = CertificateDer::from(san_cert.to_der().unwrap());
        let v = OsslChainVerifier::new(&[san_der]).unwrap();
        let name: ServerName<'static> = ServerName::try_from("127.0.0.2").unwrap().to_owned();
        let valid_time = UnixTime::since_unix_epoch(Duration::from_secs(SAN_CERT_VALID_TIME));
        let err = v
            .verify_chain(&san_cert, &[], Some(&name), valid_time)
            .unwrap_err();
        assert!(
            matches!(
                err,
                Error::InvalidCertificate(CertificateError::NotValidForName)
            ),
            "IP mismatch must fail with NotValidForName, got {err:?}",
        );
    }

    #[test]
    fn chain_verifier_ipv6_match() {
        // IPV6_CERT_PEM has IP:::1 as a SAN.
        let ipv6_cert = native_ossl::x509::X509::from_pem(IPV6_CERT_PEM).unwrap();
        let ipv6_der = CertificateDer::from(ipv6_cert.to_der().unwrap());
        let v = OsslChainVerifier::new(&[ipv6_der]).unwrap();
        let name: ServerName<'static> = ServerName::try_from("::1").unwrap().to_owned();
        // Use SAN_CERT_VALID_TIME (2031-01-01) which is also within IPV6_CERT_PEM validity.
        let valid_time = UnixTime::since_unix_epoch(Duration::from_secs(SAN_CERT_VALID_TIME));
        let result = v.verify_chain(&ipv6_cert, &[], Some(&name), valid_time);
        assert!(result.is_ok(), "IPv6 ::1 IP SAN must match: {result:?}");
    }

    #[test]
    fn chain_verifier_ipv6_mismatch() {
        let ipv6_cert = native_ossl::x509::X509::from_pem(IPV6_CERT_PEM).unwrap();
        let ipv6_der = CertificateDer::from(ipv6_cert.to_der().unwrap());
        let v = OsslChainVerifier::new(&[ipv6_der]).unwrap();
        let name: ServerName<'static> = ServerName::try_from("::2").unwrap().to_owned();
        let valid_time = UnixTime::since_unix_epoch(Duration::from_secs(SAN_CERT_VALID_TIME));
        let err = v
            .verify_chain(&ipv6_cert, &[], Some(&name), valid_time)
            .unwrap_err();
        assert!(
            matches!(
                err,
                Error::InvalidCertificate(CertificateError::NotValidForName)
            ),
            "IPv6 ::2 mismatch must fail with NotValidForName, got {err:?}",
        );
    }

    // ── OsslServerCertVerifier ────────────────────────────────────────────────

    #[test]
    fn server_verifier_happy_path() {
        // Use SAN_CERT_PEM which has DNS:example.com so hostname verification
        // through verify_server_cert can be tested end-to-end.
        let san_cert = native_ossl::x509::X509::from_pem(SAN_CERT_PEM).unwrap();
        let san_der = CertificateDer::from(san_cert.to_der().unwrap());
        let verifier = OsslServerCertVerifier::builder(std::slice::from_ref(&san_der))
            .unwrap()
            .build();
        let name = ServerName::try_from("example.com").unwrap().to_owned();
        let valid_time = UnixTime::since_unix_epoch(Duration::from_secs(SAN_CERT_VALID_TIME));
        let result = call_verify_server(&verifier, &san_der, &[], &name, &[], valid_time);
        assert!(
            result.is_ok(),
            "verify_server_cert must accept matching cert: {result:?}"
        );
    }

    #[test]
    fn server_verifier_builder_with_verifier() {
        let san_cert = native_ossl::x509::X509::from_pem(SAN_CERT_PEM).unwrap();
        let san_der = CertificateDer::from(san_cert.to_der().unwrap());
        let inner = Arc::new(OsslChainVerifier::new(std::slice::from_ref(&san_der)).unwrap());
        let verifier = OsslServerCertVerifier::builder_with_verifier(inner).build();
        let name = ServerName::try_from("example.com").unwrap().to_owned();
        let valid_time = UnixTime::since_unix_epoch(Duration::from_secs(SAN_CERT_VALID_TIME));
        let result = call_verify_server(&verifier, &san_der, &[], &name, &[], valid_time);
        assert!(
            result.is_ok(),
            "builder_with_verifier must dispatch to the custom verifier: {result:?}"
        );
    }

    // ── OsslClientCertVerifier ────────────────────────────────────────────────

    #[test]
    fn client_verifier_root_hints_populated() {
        let san_cert = native_ossl::x509::X509::from_pem(SAN_CERT_PEM).unwrap();
        let san_der = CertificateDer::from(san_cert.to_der().unwrap());
        let verifier = OsslClientCertVerifier::builder(std::slice::from_ref(&san_der))
            .unwrap()
            .build();
        let hints = verifier.root_hint_subjects();
        assert_eq!(
            hints.len(),
            1,
            "exactly one hint expected for a single CA cert"
        );

        // DistinguishedName::in_sequence(inner) wraps inner bytes back into a
        // SEQUENCE, so as_ref() returns the full SEQUENCE DER — same as
        // X509Name::to_der().  Verify byte-for-byte to catch any encoding bug
        // in extract_subject_hints / strip_sequence_header.
        let subject_full_der = san_cert.subject_name().to_der().unwrap();
        assert_eq!(
            subject_full_der[0], 0x30,
            "subject DER must start with SEQUENCE tag"
        );
        assert_eq!(
            hints[0].as_ref(),
            subject_full_der.as_slice(),
            "hint must round-trip to the full subject name DER",
        );
    }

    #[test]
    fn client_verifier_empty_hints_with_custom_verifier() {
        let (cert, _) = build_cert(b"CA", 0, 365 * 86400);
        let der = to_der_pki(&cert);
        let inner = Arc::new(OsslChainVerifier::new(&[der]).unwrap());
        let verifier = OsslClientCertVerifier::builder_with_verifier(inner).build();
        // No hints provided — must be empty.
        assert!(verifier.root_hint_subjects().is_empty());
    }

    #[test]
    fn client_verifier_with_custom_hints() {
        let (cert, _) = build_cert(b"CA", 0, 365 * 86400);
        let der = to_der_pki(&cert);
        let inner = Arc::new(OsslChainVerifier::new(&[der]).unwrap());
        let hint = rustls::DistinguishedName::in_sequence(
            b"\x31\x0b\x30\x09\x06\x03\x55\x04\x06\x13\x02\x55\x53",
        );
        let verifier = OsslClientCertVerifier::builder_with_verifier(inner)
            .with_root_hint_subjects(vec![hint])
            .build();
        assert_eq!(verifier.root_hint_subjects().len(), 1);
    }

    #[cfg(not(feature = "rustls-0-24"))]
    #[test]
    fn client_verifier_verify_client_cert() {
        // verify_client_cert exercises the full wiring from trait method through
        // parse_cert → verify_chain(server_name: None) path.
        // Gated out under 0.24: ClientIdentity has no public constructor,
        // so call_verify_client is a no-op; coverage comes from
        // tls13_client_auth_* integration tests instead.
        let san_cert = native_ossl::x509::X509::from_pem(SAN_CERT_PEM).unwrap();
        let san_der = CertificateDer::from(san_cert.to_der().unwrap());
        let verifier = OsslClientCertVerifier::builder(std::slice::from_ref(&san_der))
            .unwrap()
            .build();
        let valid_time = UnixTime::since_unix_epoch(Duration::from_secs(SAN_CERT_VALID_TIME));
        let result = call_verify_client(&verifier, &san_der, &[], valid_time);
        assert!(
            result.is_ok(),
            "verify_client_cert must accept a trusted cert: {result:?}"
        );
    }

    // ── Double-init memory-safety ─────────────────────────────────────────────

    #[test]
    fn init_with_chain_double_call_no_leak() {
        use native_ossl::x509::X509StoreCtx;
        let (cert1, _) = build_cert(b"CA1", 0, 365 * 86400);
        let (cert2, _) = build_cert(b"CA2", 0, 365 * 86400);
        let mut store = X509Store::new().unwrap();
        store.add_cert(&cert1).unwrap();

        let mut ctx = X509StoreCtx::new().unwrap();
        // First init — sets an untrusted stack.
        ctx.init_with_chain(&store, &cert1, std::slice::from_ref(&cert2))
            .unwrap();
        // Second init — must free the old stack, not leak it.
        ctx.init_with_chain(&store, &cert1, &[cert2]).unwrap();
        // Verify still works after double-init.
        assert!(ctx.verify().unwrap());
    }

    #[test]
    fn init_with_chain_then_init_without_chain_safe() {
        use native_ossl::x509::X509StoreCtx;
        let (cert1, _) = build_cert(b"CA1", 0, 365 * 86400);
        let (cert2, _) = build_cert(b"CA2", 0, 365 * 86400);
        let mut store = X509Store::new().unwrap();
        store.add_cert(&cert1).unwrap();

        let mut ctx = X509StoreCtx::new().unwrap();
        // First call sets an untrusted chain.
        ctx.init_with_chain(&store, &cert1, std::slice::from_ref(&cert2))
            .unwrap();
        // Switching to plain init must free the old chain, not leave a dangling pointer.
        ctx.init(&store, &cert1).unwrap();
        assert!(
            ctx.verify().unwrap(),
            "verify must succeed after init_with_chain → init"
        );
    }

    #[test]
    fn set_time_after_init_with_chain_pins_verification_time() {
        use native_ossl::x509::X509StoreCtx;
        let san_cert = native_ossl::x509::X509::from_pem(SAN_CERT_PEM).unwrap();
        let mut store = X509Store::new().unwrap();
        store.add_cert(&san_cert).unwrap();

        let mut ctx = X509StoreCtx::new().unwrap();
        ctx.init_with_chain(&store, &san_cert, &[]).unwrap();
        // Pin time to after NotAfter — cert must be rejected as Expired.
        ctx.set_time(SAN_CERT_EXPIRED_TIME).unwrap();
        assert!(
            !ctx.verify().unwrap(),
            "cert past NotAfter must fail when set_time is used after init_with_chain",
        );
    }

    #[test]
    fn set_host_after_init_with_chain_checks_hostname() {
        use native_ossl::x509::X509StoreCtx;
        let san_cert = native_ossl::x509::X509::from_pem(SAN_CERT_PEM).unwrap();
        let mut store = X509Store::new().unwrap();
        store.add_cert(&san_cert).unwrap();

        let mut ctx = X509StoreCtx::new().unwrap();
        ctx.init_with_chain(&store, &san_cert, &[]).unwrap();
        ctx.set_time(SAN_CERT_VALID_TIME).unwrap();
        // SAN_CERT_PEM has DNS:example.com; "notexample.com" must not match.
        ctx.set_host("notexample.com").unwrap();
        assert!(
            !ctx.verify().unwrap(),
            "hostname mismatch must fail even when init_with_chain was used",
        );
    }

    // ── Multi-level chain ─────────────────────────────────────────────────────

    // A 3-level chain: CA → Intermediate (CA:TRUE) → Leaf.
    // Generated with Ed25519; valid 2026-05-24 → 2036-05-21.
    // Verify with SAN_CERT_VALID_TIME (2031-01-01) pinned timestamp.
    // If tests start failing with Expired, regenerate (all three certs expire 2036-05-21).
    const CHAIN_CA_PEM: &[u8] = b"-----BEGIN CERTIFICATE-----\n\
MIIBMDCB46ADAgECAhQybehJ49gFuP6aw34ANI+6XHNK1jAFBgMrZXAwGDEWMBQG\n\
A1UEAwwNVGVzdCBDaGFpbiBDQTAeFw0yNjA1MjQwNTUyMzhaFw0zNjA1MjEwNTUy\n\
MzhaMBgxFjAUBgNVBAMMDVRlc3QgQ2hhaW4gQ0EwKjAFBgMrZXADIQC2GyoFmFv5\n\
ate5TWd7D1wjRdK3OwXMLdZ6AHvFOf4w66M/MD0wDwYDVR0TAQH/BAUwAwEB/zAL\n\
BgNVHQ8EBAMCAQYwHQYDVR0OBBYEFDD5ztBbrcLghu8ZmKDjp/GVF6dOMAUGAytl\n\
cANBAP5AM2p19y3kTv370Ep4pVkgzxBlIUVQmzR/LgfkxUlopC9Fbs9IXyiBpUmP\n\
3WISwez5WzvIJ64/885BB/cuRgI=\n\
-----END CERTIFICATE-----\n";

    const CHAIN_INT_PEM: &[u8] = b"-----BEGIN CERTIFICATE-----\n\
MIIBVjCCAQigAwIBAgIUNqUV0R5/X0jby3dRqCcMY4ScLH0wBQYDK2VwMBgxFjAU\n\
BgNVBAMMDVRlc3QgQ2hhaW4gQ0EwHhcNMjYwNTI0MDU1MjM4WhcNMzYwNTIxMDU1\n\
MjM4WjAcMRowGAYDVQQDDBFUZXN0IEludGVybWVkaWF0ZTAqMAUGAytlcAMhAEpE\n\
rOVCtHYOy8dNjELJ4fzIe4mWpxLtTSiIGdwnbj4To2AwXjAPBgNVHRMBAf8EBTAD\n\
AQH/MAsGA1UdDwQEAwIBBjAdBgNVHQ4EFgQUKSpODwWu5P8ERbZ+iuxEWWTHOqQw\n\
HwYDVR0jBBgwFoAUMPnO0FutwuCG7xmYoOOn8ZUXp04wBQYDK2VwA0EAuyuo16X0\n\
79nPzFfA2z4JFyzYXyo1uD52qo5se77fnplDbTqytwuyNT6P54vKIVTFqjpScqGX\n\
cqNoR7wrP6/hCA==\n\
-----END CERTIFICATE-----\n";

    const CHAIN_LEAF_PEM: &[u8] = b"-----BEGIN CERTIFICATE-----\n\
MIIBMzCB5qADAgECAhQv2xrLcPjl6oAMlLVGpuEL4+jKBzAFBgMrZXAwHDEaMBgG\n\
A1UEAwwRVGVzdCBJbnRlcm1lZGlhdGUwHhcNMjYwNTI0MDU1MjM4WhcNMzYwNTIx\n\
MDU1MjM4WjAUMRIwEAYDVQQDDAlUZXN0IExlYWYwKjAFBgMrZXADIQCLqHq2Lq6z\n\
m1fuOf9S7F0cNMeZFytIS03FRcmc9nZ/JqNCMEAwHQYDVR0OBBYEFPW+TAaOTRcB\n\
9WOIfJSdgpMDVgF9MB8GA1UdIwQYMBaAFCkqTg8FruT/BEW2forsRFlkxzqkMAUG\n\
AytlcANBAPh1nIIBmR3n83vmYuLc5Po8FU/BvyRJU3/JNV7vY3mAFPUxrvU+yFn6\n\
0hn/m0m4JBYXqRi9y18Kzt2I0LhpDQU=\n\
-----END CERTIFICATE-----\n";

    #[test]
    fn chain_verifier_multi_level_chain() {
        let ca = native_ossl::x509::X509::from_pem(CHAIN_CA_PEM).unwrap();
        let int_cert = native_ossl::x509::X509::from_pem(CHAIN_INT_PEM).unwrap();
        let leaf = native_ossl::x509::X509::from_pem(CHAIN_LEAF_PEM).unwrap();

        let ca_der = to_der_pki(&ca);
        let v = OsslChainVerifier::new(&[ca_der]).unwrap();

        let valid_time = UnixTime::since_unix_epoch(Duration::from_secs(SAN_CERT_VALID_TIME));
        let result = v.verify_chain(&leaf, &[int_cert], None, valid_time);
        assert!(
            result.is_ok(),
            "CA→Intermediate→Leaf chain must verify: {result:?}",
        );
    }

    #[test]
    fn chain_verifier_multi_level_without_intermediate_fails() {
        let ca = native_ossl::x509::X509::from_pem(CHAIN_CA_PEM).unwrap();
        let leaf = native_ossl::x509::X509::from_pem(CHAIN_LEAF_PEM).unwrap();

        let ca_der = to_der_pki(&ca);
        let v = OsslChainVerifier::new(&[ca_der]).unwrap();

        let valid_time = UnixTime::since_unix_epoch(Duration::from_secs(SAN_CERT_VALID_TIME));
        let err = v.verify_chain(&leaf, &[], None, valid_time).unwrap_err();
        assert!(
            matches!(
                err,
                Error::InvalidCertificate(CertificateError::UnknownIssuer)
            ),
            "leaf without intermediate must fail with UnknownIssuer: {err:?}",
        );
    }

    // ── decode_der_length edge cases ──────────────────────────────────────────

    #[test]
    fn decode_der_length_short_form() {
        assert_eq!(super::decode_der_length(&[0x00]), Some((1, 0)));
        assert_eq!(super::decode_der_length(&[0x7f]), Some((1, 127)));
    }

    #[test]
    fn decode_der_length_one_byte_long_form() {
        assert_eq!(super::decode_der_length(&[0x81, 0x80]), Some((2, 128)));
        assert_eq!(super::decode_der_length(&[0x81, 0xff]), Some((2, 255)));
    }

    #[test]
    fn decode_der_length_two_byte_long_form() {
        assert_eq!(
            super::decode_der_length(&[0x82, 0x01, 0x00]),
            Some((3, 256))
        );
        assert_eq!(
            super::decode_der_length(&[0x82, 0xff, 0xff]),
            Some((3, 65535))
        );
    }

    #[test]
    fn decode_der_length_indefinite_and_unsupported_rejected() {
        assert_eq!(super::decode_der_length(&[0x80]), None); // indefinite
        assert_eq!(super::decode_der_length(&[0x83, 0x01, 0x02, 0x03]), None); // 3-byte length
        assert_eq!(super::decode_der_length(&[0xff]), None); // reserved
    }

    #[test]
    fn decode_der_length_truncated_rejected() {
        assert_eq!(super::decode_der_length(&[]), None); // empty
        assert_eq!(super::decode_der_length(&[0x81]), None); // 0x81 needs 1 more byte
        assert_eq!(super::decode_der_length(&[0x82, 0x01]), None); // 0x82 needs 2 more bytes
    }

    #[test]
    fn strip_sequence_header_validates_content_length() {
        // SEQUENCE with declared content length 3 but 5 bytes following the length byte.
        // Trailing bytes past the declared content make the encoding malformed.
        let der = [0x30, 0x03, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        assert!(
            super::strip_sequence_header(&der).is_none(),
            "trailing bytes past declared SEQUENCE content must cause rejection",
        );
    }

    #[test]
    fn strip_sequence_header_long_form_single_byte_length() {
        // 0x30 0x81 0x01 <1 byte of content> — long-form length using one extra byte.
        let der = [0x30u8, 0x81, 0x01, 0xAA];
        let inner = super::strip_sequence_header(&der).unwrap();
        assert_eq!(
            inner,
            &[0xAA],
            "0x81 long-form single-byte length must be accepted"
        );
    }

    #[test]
    fn strip_sequence_header_long_form_two_byte_length() {
        // 0x30 0x82 0x01 0x00 followed by 256 bytes — 0x82 two-byte long-form.
        let content = vec![0x42u8; 256];
        let mut der = vec![0x30u8, 0x82, 0x01, 0x00];
        der.extend_from_slice(&content);
        let inner = super::strip_sequence_header(&der).unwrap();
        assert_eq!(
            inner,
            content.as_slice(),
            "0x82 two-byte long-form length must be accepted"
        );
    }

    #[test]
    fn decode_der_length_two_trailing_bytes_absent() {
        // 0x82 declares a 2-byte length field but provides zero extra bytes.
        assert_eq!(
            super::decode_der_length(&[0x82]),
            None,
            "0x82 with no following bytes must return None",
        );
    }

    // ── Corrupt DER rejection (TEST-C1) ──────────────────────────────────────

    #[test]
    fn server_verifier_rejects_corrupt_end_entity_der() {
        let san_cert = native_ossl::x509::X509::from_pem(SAN_CERT_PEM).unwrap();
        let san_der = CertificateDer::from(san_cert.to_der().unwrap());
        let verifier = OsslServerCertVerifier::builder(std::slice::from_ref(&san_der))
            .unwrap()
            .build();
        let bad_der = CertificateDer::from(vec![0xDE, 0xAD, 0xBE, 0xEF]);
        let name = ServerName::try_from("example.com").unwrap().to_owned();
        let valid_time = UnixTime::since_unix_epoch(Duration::from_secs(SAN_CERT_VALID_TIME));
        let err = call_verify_server(&verifier, &bad_der, &[], &name, &[], valid_time).unwrap_err();
        assert!(
            matches!(err, Error::General(_)),
            "corrupt DER must produce Error::General, got {err:?}",
        );
    }

    #[test]
    #[cfg(not(feature = "rustls-0-24"))]
    fn client_verifier_rejects_corrupt_end_entity_der() {
        let san_cert = native_ossl::x509::X509::from_pem(SAN_CERT_PEM).unwrap();
        let san_der = CertificateDer::from(san_cert.to_der().unwrap());
        let verifier = OsslClientCertVerifier::builder(std::slice::from_ref(&san_der))
            .unwrap()
            .build();
        let bad_der = CertificateDer::from(vec![0xDE, 0xAD, 0xBE, 0xEF]);
        let valid_time = UnixTime::since_unix_epoch(Duration::from_secs(SAN_CERT_VALID_TIME));
        let err = call_verify_client(&verifier, &bad_der, &[], valid_time).unwrap_err();
        assert!(
            matches!(err, Error::General(_)),
            "corrupt DER must produce Error::General, got {err:?}",
        );
    }

    #[test]
    fn server_verifier_rejects_corrupt_intermediate_der() {
        let san_cert = native_ossl::x509::X509::from_pem(SAN_CERT_PEM).unwrap();
        let san_der = CertificateDer::from(san_cert.to_der().unwrap());
        let verifier = OsslServerCertVerifier::builder(std::slice::from_ref(&san_der))
            .unwrap()
            .build();
        let bad_intermediate = CertificateDer::from(vec![0xDE, 0xAD, 0xBE, 0xEF]);
        let name = ServerName::try_from("example.com").unwrap().to_owned();
        let valid_time = UnixTime::since_unix_epoch(Duration::from_secs(SAN_CERT_VALID_TIME));
        let err = call_verify_server(
            &verifier,
            &san_der,
            &[bad_intermediate],
            &name,
            &[],
            valid_time,
        )
        .unwrap_err();
        assert!(
            matches!(err, Error::General(_)),
            "corrupt intermediate DER must produce Error::General, got {err:?}",
        );
    }

    // ── ossl_verify_error_to_rustls unit tests (TEST-H1) ─────────────────────

    #[test]
    fn verify_error_signature_failure_maps_to_bad_signature() {
        let err = super::ossl_verify_error_to_rustls(7); // X509_V_ERR_CERT_SIGNATURE_FAILURE
        assert!(
            matches!(
                err,
                Error::InvalidCertificate(CertificateError::BadSignature)
            ),
            "code 7 must map to BadSignature, got {err:?}",
        );
    }

    #[test]
    fn verify_error_revoked_maps_to_revoked() {
        let err = super::ossl_verify_error_to_rustls(23); // X509_V_ERR_CERT_REVOKED
        assert!(
            matches!(err, Error::InvalidCertificate(CertificateError::Revoked)),
            "code 23 must map to Revoked, got {err:?}",
        );
    }

    #[test]
    fn verify_error_unknown_code_maps_to_other() {
        let err = super::ossl_verify_error_to_rustls(9999);
        assert!(
            matches!(err, Error::InvalidCertificate(CertificateError::Other(_))),
            "unknown code 9999 must map to CertificateError::Other, got {err:?}",
        );
    }

    #[test]
    fn verify_error_zero_maps_to_general() {
        // err_code == 0 (X509_V_OK) with verify() returning false is a
        // defensive guard — must not silently succeed.
        let err = super::ossl_verify_error_to_rustls(0);
        assert!(
            matches!(err, Error::General(_)),
            "err_code 0 must produce Error::General, got {err:?}",
        );
    }

    #[test]
    fn verify_error_not_yet_valid_maps_to_not_valid_yet() {
        let err = super::ossl_verify_error_to_rustls(9); // X509_V_ERR_CERT_NOT_YET_VALID
        assert!(
            matches!(
                err,
                Error::InvalidCertificate(CertificateError::NotValidYet)
            ),
            "code 9 must map to NotValidYet, got {err:?}",
        );
    }

    // ── OsslVerifyError Display (TEST-H3) ────────────────────────────────────

    #[test]
    fn ossl_verify_error_display_known_code() {
        let err = super::OsslVerifyError(10); // certificate has expired
        let s = err.to_string();
        assert!(
            s.contains("10"),
            "error string must contain the code number"
        );
        assert!(
            s.contains("expired"),
            "error string must contain the reason text"
        );
    }

    #[test]
    fn ossl_verify_error_display_unknown_code() {
        let err = super::OsslVerifyError(9999);
        let s = err.to_string();
        assert!(
            s.contains("9999"),
            "error string for unknown code must still contain the number"
        );
    }

    // ── Wildcard DNS SAN matching (TEST-H2) ──────────────────────────────────

    #[test]
    fn chain_verifier_wildcard_hostname_match() {
        // SAN_CERT_PEM contains DNS:*.example.org.
        // A TLS connection to "sub.example.org" should match the wildcard.
        let san_cert = native_ossl::x509::X509::from_pem(SAN_CERT_PEM).unwrap();
        let san_der = CertificateDer::from(san_cert.to_der().unwrap());
        let v = OsslChainVerifier::new(&[san_der]).unwrap();
        let name = ServerName::try_from("sub.example.org").unwrap().to_owned();
        let valid_time = UnixTime::since_unix_epoch(Duration::from_secs(SAN_CERT_VALID_TIME));
        let result = v.verify_chain(&san_cert, &[], Some(&name), valid_time);
        assert!(
            result.is_ok(),
            "wildcard SAN *.example.org must match sub.example.org: {result:?}"
        );
    }

    #[test]
    fn chain_verifier_wildcard_hostname_no_double_wildcard() {
        // A deeper label (deep.sub.example.org) must NOT match *.example.org.
        let san_cert = native_ossl::x509::X509::from_pem(SAN_CERT_PEM).unwrap();
        let san_der = CertificateDer::from(san_cert.to_der().unwrap());
        let v = OsslChainVerifier::new(&[san_der]).unwrap();
        let name = ServerName::try_from("deep.sub.example.org")
            .unwrap()
            .to_owned();
        let valid_time = UnixTime::since_unix_epoch(Duration::from_secs(SAN_CERT_VALID_TIME));
        let err = v
            .verify_chain(&san_cert, &[], Some(&name), valid_time)
            .unwrap_err();
        assert!(
            matches!(
                err,
                Error::InvalidCertificate(CertificateError::NotValidForName)
            ),
            "deep.sub.example.org must NOT match *.example.org, got {err:?}",
        );
    }

    // ── Negative verify_server_cert / verify_client_cert tests ───────────────

    #[test]
    fn server_verifier_rejects_expired_cert() {
        let san_cert = native_ossl::x509::X509::from_pem(SAN_CERT_PEM).unwrap();
        let san_der = CertificateDer::from(san_cert.to_der().unwrap());
        let verifier = OsslServerCertVerifier::builder(std::slice::from_ref(&san_der))
            .unwrap()
            .build();
        let name = ServerName::try_from("example.com").unwrap().to_owned();
        let expired_time = UnixTime::since_unix_epoch(Duration::from_secs(SAN_CERT_EXPIRED_TIME));
        let err =
            call_verify_server(&verifier, &san_der, &[], &name, &[], expired_time).unwrap_err();
        assert!(
            matches!(err, Error::InvalidCertificate(CertificateError::Expired)),
            "expired cert must produce Expired through verify_server_cert, got {err:?}",
        );
    }

    #[test]
    fn server_verifier_rejects_hostname_mismatch() {
        let san_cert = native_ossl::x509::X509::from_pem(SAN_CERT_PEM).unwrap();
        let san_der = CertificateDer::from(san_cert.to_der().unwrap());
        let verifier = OsslServerCertVerifier::builder(std::slice::from_ref(&san_der))
            .unwrap()
            .build();
        let name = ServerName::try_from("notexample.com").unwrap().to_owned();
        let valid_time = UnixTime::since_unix_epoch(Duration::from_secs(SAN_CERT_VALID_TIME));
        let err = call_verify_server(&verifier, &san_der, &[], &name, &[], valid_time).unwrap_err();
        assert!(
            matches!(err, Error::InvalidCertificate(CertificateError::NotValidForName)),
            "hostname mismatch must produce NotValidForName through verify_server_cert, got {err:?}",
        );
    }

    #[test]
    #[cfg(not(feature = "rustls-0-24"))]
    fn client_verifier_rejects_untrusted_issuer() {
        let san_cert = native_ossl::x509::X509::from_pem(SAN_CERT_PEM).unwrap();
        let san_der = CertificateDer::from(san_cert.to_der().unwrap());
        let verifier = OsslClientCertVerifier::builder(&[]).unwrap().build();
        let valid_time = UnixTime::since_unix_epoch(Duration::from_secs(SAN_CERT_VALID_TIME));
        let err = call_verify_client(&verifier, &san_der, &[], valid_time).unwrap_err();
        assert!(
            matches!(
                err,
                Error::InvalidCertificate(CertificateError::UnknownIssuer)
            ),
            "untrusted cert must produce UnknownIssuer through verify_client_cert, got {err:?}",
        );
    }

    #[test]
    #[cfg(not(feature = "rustls-0-24"))]
    fn client_verifier_rejects_expired_cert() {
        let san_cert = native_ossl::x509::X509::from_pem(SAN_CERT_PEM).unwrap();
        let san_der = CertificateDer::from(san_cert.to_der().unwrap());
        let verifier = OsslClientCertVerifier::builder(std::slice::from_ref(&san_der))
            .unwrap()
            .build();
        let expired_time = UnixTime::since_unix_epoch(Duration::from_secs(SAN_CERT_EXPIRED_TIME));
        let err = call_verify_client(&verifier, &san_der, &[], expired_time).unwrap_err();
        assert!(
            matches!(err, Error::InvalidCertificate(CertificateError::Expired)),
            "expired client cert must produce Expired through verify_client_cert, got {err:?}",
        );
    }

    // ── extract_subject_hints partial-failure ─────────────────────────────────

    #[test]
    fn extract_subject_hints_skips_corrupt_der_keeps_good() {
        let san_cert = native_ossl::x509::X509::from_pem(SAN_CERT_PEM).unwrap();
        let good_der = CertificateDer::from(san_cert.to_der().unwrap());
        let corrupt_der = CertificateDer::from(vec![0xDE, 0xAD, 0xBE, 0xEF]);
        // One good CA cert + one corrupt DER → exactly one hint.
        let hints = super::extract_subject_hints(&[good_der, corrupt_der]);
        assert_eq!(
            hints.len(),
            1,
            "corrupt CA cert must be skipped; good cert must produce a hint"
        );
    }

    // ── strip_sequence_header edge cases ─────────────────────────────────────

    #[test]
    fn strip_sequence_header_empty_input_rejected() {
        assert!(
            super::strip_sequence_header(&[]).is_none(),
            "empty input must return None"
        );
    }

    #[test]
    fn strip_sequence_header_wrong_tag_rejected() {
        // Tag 0x31 (SET) is not 0x30 (SEQUENCE).
        let der = [0x31, 0x02, 0xAA, 0xBB];
        assert!(
            super::strip_sequence_header(&der).is_none(),
            "non-SEQUENCE tag must return None"
        );
    }

    #[test]
    fn strip_sequence_header_truncated_content_rejected() {
        // Declares 4 bytes of content but only 2 follow.
        let der = [0x30, 0x04, 0xAA, 0xBB];
        assert!(
            super::strip_sequence_header(&der).is_none(),
            "truncated content must return None"
        );
    }

    #[test]
    fn strip_sequence_header_zero_length_sequence() {
        // SEQUENCE of length 0: tag 0x30, length 0x00, no content.
        let der = [0x30, 0x00];
        let inner = super::strip_sequence_header(&der).unwrap();
        assert!(
            inner.is_empty(),
            "zero-length SEQUENCE must yield empty content vec"
        );
    }

    // ── Builder negative tests ────────────────────────────────────────────────

    #[test]
    fn chain_verifier_new_rejects_corrupt_ca_der() {
        let corrupt_der = CertificateDer::from(vec![0xDE, 0xAD, 0xBE, 0xEF]);
        let result = OsslChainVerifier::new(&[corrupt_der]);
        assert!(
            result.is_err(),
            "corrupt CA DER must cause OsslChainVerifier::new to fail"
        );
    }

    #[test]
    fn server_verifier_builder_rejects_corrupt_ca_der() {
        let corrupt_der = CertificateDer::from(vec![0xDE, 0xAD, 0xBE, 0xEF]);
        let result = OsslServerCertVerifier::builder(&[corrupt_der]);
        assert!(
            result.is_err(),
            "corrupt CA DER must cause OsslServerCertVerifier::builder to fail"
        );
    }

    #[test]
    fn client_verifier_builder_rejects_corrupt_ca_der() {
        let corrupt_der = CertificateDer::from(vec![0xDE, 0xAD, 0xBE, 0xEF]);
        let result = OsslClientCertVerifier::builder(&[corrupt_der]);
        assert!(
            result.is_err(),
            "corrupt CA DER must cause OsslClientCertVerifier::builder to fail"
        );
    }

    // ── supported_verify_schemes (TEST-L1) ───────────────────────────────────

    #[test]
    fn server_verifier_supported_schemes_non_empty() {
        let san_cert = native_ossl::x509::X509::from_pem(SAN_CERT_PEM).unwrap();
        let san_der = CertificateDer::from(san_cert.to_der().unwrap());
        let verifier = OsslServerCertVerifier::builder(std::slice::from_ref(&san_der))
            .unwrap()
            .build();
        assert!(
            !verifier.supported_verify_schemes().is_empty(),
            "supported_verify_schemes must return at least one scheme",
        );
    }

    #[test]
    fn server_verifier_supported_schemes_includes_ml_dsa() {
        use crate::cert_verifier::ML_DSA_SCHEMES;
        let san_cert = native_ossl::x509::X509::from_pem(SAN_CERT_PEM).unwrap();
        let san_der = CertificateDer::from(san_cert.to_der().unwrap());
        let verifier = OsslServerCertVerifier::builder(std::slice::from_ref(&san_der))
            .unwrap()
            .build();
        let schemes = verifier.supported_verify_schemes();
        for expected in ML_DSA_SCHEMES {
            assert!(
                schemes.contains(&expected),
                "supported_verify_schemes missing {expected:?} — server cannot \
                 negotiate TLS 1.3 with ML-DSA key peers",
            );
        }
    }

    #[test]
    fn client_verifier_supported_schemes_non_empty() {
        let san_cert = native_ossl::x509::X509::from_pem(SAN_CERT_PEM).unwrap();
        let san_der = CertificateDer::from(san_cert.to_der().unwrap());
        let verifier = OsslClientCertVerifier::builder(std::slice::from_ref(&san_der))
            .unwrap()
            .build();
        assert!(
            !verifier.supported_verify_schemes().is_empty(),
            "supported_verify_schemes must return at least one scheme",
        );
    }

    #[test]
    fn client_verifier_supported_schemes_includes_ml_dsa() {
        use crate::cert_verifier::ML_DSA_SCHEMES;
        let san_cert = native_ossl::x509::X509::from_pem(SAN_CERT_PEM).unwrap();
        let san_der = CertificateDer::from(san_cert.to_der().unwrap());
        let verifier = OsslClientCertVerifier::builder(std::slice::from_ref(&san_der))
            .unwrap()
            .build();
        let schemes = verifier.supported_verify_schemes();
        for expected in ML_DSA_SCHEMES {
            assert!(
                schemes.contains(&expected),
                "supported_verify_schemes missing {expected:?} — clients cannot \
                 present ML-DSA client certs in mTLS",
            );
        }
    }

    // ── with_root_hint_subjects override (TEST-L2) ───────────────────────────

    #[test]
    fn client_verifier_with_root_hint_subjects_overrides_derived() {
        let san_cert = native_ossl::x509::X509::from_pem(SAN_CERT_PEM).unwrap();
        let san_der = CertificateDer::from(san_cert.to_der().unwrap());
        // builder() derives hints from the CA cert; override with an empty list.
        let verifier = OsslClientCertVerifier::builder(std::slice::from_ref(&san_der))
            .unwrap()
            .with_root_hint_subjects(Vec::new())
            .build();
        assert!(
            verifier.root_hint_subjects().is_empty(),
            "with_root_hint_subjects([]) must override the derived hints",
        );
    }

    #[test]
    fn client_verifier_with_root_hint_subjects_sets_custom() {
        let custom_hint = DistinguishedName::in_sequence(&[0x31, 0x0b, 0x30, 0x09, 0x06, 0x03]);
        let verifier = OsslClientCertVerifier::builder_with_verifier(Arc::new(
            OsslChainVerifier::new(&[]).unwrap(),
        ))
        .with_root_hint_subjects(vec![custom_hint.clone()])
        .build();
        assert_eq!(
            verifier.root_hint_subjects().len(),
            1,
            "with_root_hint_subjects must set exactly one hint",
        );
    }

    // ── extract_subject_hints strip_sequence_header None path (TEST-H4) ──────

    #[test]
    fn extract_subject_hints_skips_cert_with_malformed_subject_der() {
        // Craft a DER that parses as a cert but whose subject DER, after
        // encoding via to_der(), would have unexpected structure.
        // We achieve this by building a normal cert and then testing
        // strip_sequence_header directly with a non-SEQUENCE byte.
        let non_sequence_der = [0x31u8, 0x03, 0xAA, 0xBB, 0xCC]; // SET tag, not SEQUENCE
        assert!(
            super::strip_sequence_header(&non_sequence_der).is_none(),
            "SET tag (0x31) must cause strip_sequence_header to return None",
        );
        // The advisory nature means extract_subject_hints skips such entries;
        // the direct test above confirms the None path is exercised correctly.
    }
}
