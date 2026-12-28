//! COSE_Sign1 producer (RFC 9052 §4.4), matching the wire shape of
//! `scitt_cose.statement.build_signed_statement` / `cose_sign1.sign_sign1`:
//! protected header carries alg (label 1: EdDSA/-8, or ML-DSA-65/-49 or
//! ML-DSA-87/-50 for an ML-DSA signer, which also writes its `kid`, label 4),
//! content_type (label 3), and a CWT Claims map (label 15, RFC 9597) with issuer (claim 1)
//! and subject (claim 2); unprotected header is empty; payload is attached
//! (not detached). Built with the `coset` crate.
//!
//! **Algorithms.** A [`ProducerSigner`] signs: an Ed25519
//! [`ed25519_dalek::SigningKey`] (EdDSA, -8) or a
//! [`crate::mldsa::MlDsaSigningKey`] (ML-DSA-65, -49, or ML-DSA-87, -50), the
//! Producer Envelope algorithm set of AAC -07 ("Signature algorithms").
//! Verification of ML-DSA goes through `agent_action_capsule`'s verifier
//! ([`verify_envelope_with_keys`]); this module does not implement ML-DSA.

use agent_action_capsule::cosekey;
use coset::cbor::value::Value as CborValue;
use coset::iana::EnumI64;
use coset::{CoseSign1, CoseSign1Builder, HeaderBuilder, TaggedCborSerializable};
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};

/// A producer signing key of any Producer Envelope algorithm: EdDSA (-8),
/// ML-DSA-65 (-49) or ML-DSA-87 (-50). Implemented for
/// [`ed25519_dalek::SigningKey`] and [`crate::mldsa::MlDsaSigningKey`]; a new
/// producer key defaults to ML-DSA-65 ([`crate::mldsa::MlDsaSigningKey::generate`]).
pub trait ProducerSigner {
    /// The COSE algorithm: [`cosekey::ALG_EDDSA`], [`cosekey::ALG_MLDSA65`] or
    /// [`cosekey::ALG_MLDSA87`].
    fn alg(&self) -> i64;
    /// The envelope `kid`, which a capsule's `key_id` carries in hex: the raw
    /// 32-byte Ed25519 public key, or the RFC 9679 COSE Key Thumbprint of an
    /// ML-DSA key (SHA-256, or SHA-384 for ML-DSA-87 under CNSA 2.0).
    fn kid(&self) -> Vec<u8>;
    /// The public key as a COSE_Key, the candidate a verifier needs for an
    /// ML-DSA envelope (whose `kid` is only a thumbprint).
    fn cose_key(&self) -> cosekey::Key;
    /// The signature over `message` (a COSE `Sig_structure`): 64 bytes for
    /// EdDSA, 3309 for ML-DSA-65, 4627 for ML-DSA-87.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError>;
}

/// A producer signature that could not be made.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("producer signature failed: {0}")]
pub struct SignError(pub String);

impl ProducerSigner for SigningKey {
    fn alg(&self) -> i64 {
        cosekey::ALG_EDDSA
    }

    fn kid(&self) -> Vec<u8> {
        self.verifying_key().to_bytes().to_vec()
    }

    fn cose_key(&self) -> cosekey::Key {
        cosekey::Key {
            kty: cosekey::KTY_OKP,
            alg: 0,
            crv: cosekey::CRV_ED25519,
            public: self.kid(),
        }
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        Ok(Signer::sign(self, message).to_bytes().to_vec())
    }
}

/// A signer behind a reference or a smart pointer signs as itself, so a caller
/// holding `&Arc<SigningKey>` or `&Box<dyn ProducerSigner>` passes it as is.
macro_rules! forward_producer_signer {
    ($($pointer:ty),*) => {$(
        impl<T: ProducerSigner + ?Sized> ProducerSigner for $pointer {
            fn alg(&self) -> i64 {
                (**self).alg()
            }
            fn kid(&self) -> Vec<u8> {
                (**self).kid()
            }
            fn cose_key(&self) -> cosekey::Key {
                (**self).cose_key()
            }
            fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
                (**self).sign(message)
            }
        }
    )*};
}
forward_producer_signer!(&T, Box<T>, std::sync::Arc<T>, std::rc::Rc<T>);

/// The `key_id` a capsule signed by `signer` carries: its `kid`, hex.
pub fn key_id<S: ProducerSigner + ?Sized>(signer: &S) -> String {
    hex::encode(signer.kid())
}

/// The protected `alg` header of `signer`.
fn header_algorithm<S: ProducerSigner + ?Sized>(
    signer: &S,
) -> Result<coset::iana::Algorithm, SignError> {
    match signer.alg() {
        cosekey::ALG_EDDSA | cosekey::ALG_MLDSA65 | cosekey::ALG_MLDSA87 => {
            coset::iana::Algorithm::from_i64(signer.alg())
                .ok_or_else(|| SignError(format!("unknown COSE algorithm {}", signer.alg())))
        }
        other => Err(SignError(format!(
            "COSE algorithm {other} is not a Producer Envelope algorithm"
        ))),
    }
}

/// RFC 9597 §2 "CWT Claims" protected-header label. NOT label 13 (kcwt,
/// RFC 9528) — the scitt-cose Python reference calls this out explicitly
/// because it is the exact bug class this crate must not repeat.
const HDR_CWT_CLAIMS: i64 = 15;
const CWT_ISS: i64 = 1;
const CWT_SUB: i64 = 2;

/// The frozen AAC producer-envelope content type (COSE protected header label
/// 3), matching `agent_action_capsule.media_types.CAPSULE_ID_MEDIA_TYPE` and
/// `capsule_evidence.signing.LocalKeypairSigner.sign_envelope`. The envelope's
/// payload is the raw 32-byte `capsule_id` digest under this media type.
pub const CAPSULE_ID_MEDIA_TYPE: &str = "application/agent-action-capsule-id";

/// Build the frozen AAC **producer envelope** — the inline self-attested
/// signature `capsule_evidence.seal()`/`emit()` attaches as `capsule["signature"]`
/// — over the raw 32-byte `capsule_id` digest.
///
/// This mirrors `capsule_evidence.signing.LocalKeypairSigner.sign_envelope`
/// (the Python reference) field-for-field: a COSE_Sign1 (CBOR tag 18) whose
/// protected header carries exactly `{alg (label 1) = EdDSA (-8), content_type
/// (label 3) = "application/agent-action-capsule-id", kid (label 4) = the raw
/// 32-byte Ed25519 public key}`, an empty unprotected header, and the raw
/// 32-byte digest as an ATTACHED payload. Built with `coset` (boundary rule:
/// no hand-rolled COSE), the same crate `build_signed_statement` uses.
///
/// **Wire-byte note (verifier-parity, not byte-parity).** `coset` serializes
/// the protected-header map in canonical CBOR label order (1, 3, 4) — which
/// RFC 9052 §9 REQUIRES — whereas the Python `scitt_cose.cose_sign1.sign_sign1`
/// reference emits it in insertion order (3, 4, 1, because it appends the forced
/// `alg` last), a §9 violation. The two envelopes therefore differ byte-for-byte
/// and carry different (but each internally-valid) signatures. This is harmless
/// and by design, because label order CANNOT affect the signature check: both
/// verifiers feed the protected-header bstr into the `Sig_structure`
/// EXACTLY AS RECEIVED — the signature is byte-exact over the original protected
/// bytes, so whatever order the producer emitted is precisely what is verified.
/// The protected map is re-parsed ONLY to READ alg / content_type / key_id (and,
/// for a signed statement, the CWT claims) out of the header — never to
/// reconstruct the signed bytes. This is verified from source in both verifiers:
///
/// - **Rust** (`verify_signed_statement`, below): verification runs through
///   `coset`'s `sign1.verify_signature`, which builds the `Sig_structure` from
///   the protected header's PRESERVED ORIGINAL bytes (as received on parse). The
///   protected map is re-parsed only to read alg / content_type / key_id / CWT
///   claims — never to rebuild the signed bytes.
/// - **Python** (`scitt_cose/cose_sign1.py::verify_sign1`): `protected_bstr`
///   comes out of `_decode_envelope(msg)` (line ~309) as RAW bytes (kept raw at
///   line ~313), and `tbs = _sig_structure(protected_bstr, payload)` (line ~354)
///   signs over that AS-RECEIVED bstr. `cbor2.loads(protected_bstr)` (line ~319)
///   decodes the map ONLY to read alg / kid / content-type / claims, never for
///   the signature; `strict_decode` is deliberately order-tolerant (a key
///   re-ordering preserves length and is accepted — cose_sign1.py ~line 195-197).
///
/// A `coset`-built envelope therefore verifies GREEN against the same Python
/// reference. Making the bytes identical would require
/// hand-emitting the CBOR map in the non-canonical Python order, which `coset`
/// cannot do and which the no-hand-rolled-COSE boundary rule forbids.
pub fn sign_producer_envelope(capsule_id_digest: &[u8], signing_key: &SigningKey) -> Vec<u8> {
    sign_producer_envelope_with(capsule_id_digest, signing_key)
        .expect("an Ed25519 signature never fails")
}

/// [`sign_producer_envelope`] for any [`ProducerSigner`]. An ML-DSA envelope
/// carries alg -49 or -50 and, as `kid`, the key's COSE Key Thumbprint (AAC
/// -07, "Signature algorithms"); an Ed25519 one is byte for byte what
/// [`sign_producer_envelope`] builds.
pub fn sign_producer_envelope_with<S: ProducerSigner + ?Sized>(
    capsule_id_digest: &[u8],
    signer: &S,
) -> Result<Vec<u8>, SignError> {
    let protected = HeaderBuilder::new()
        .algorithm(header_algorithm(signer)?)
        .content_type(CAPSULE_ID_MEDIA_TYPE.to_string())
        .key_id(signer.kid())
        .build();

    let sign1 = CoseSign1Builder::new()
        .protected(protected)
        .payload(capsule_id_digest.to_vec())
        .try_create_signature(b"", |tbs| signer.sign(tbs))?
        .build();

    Ok(sign1
        .to_tagged_vec()
        .expect("COSE_Sign1 must always be CBOR-serializable"))
}

/// Verify a capsule's inline producer envelope (`signature` + `key_id`, as
/// `attach_producer_envelope` or the Python `sign_producer_envelope` attach
/// them): the `capsule_id` recomputes, the envelope's payload is that id's raw
/// digest, its kid is the carried `key_id`, and the signature verifies under
/// that key. Returns the signing `key_id` (hex) on success.
///
/// An ML-DSA envelope names its key only by thumbprint, so this reports it
/// unresolved; verify it with [`verify_producer_envelope_with_keys`]. An
/// EdDSA envelope gets exactly the result it always got.
pub fn verify_producer_envelope(capsule: &serde_json::Value) -> Result<String, String> {
    verify_producer_envelope_with_keys(capsule, &[])
        .map(|verified| verified.key_id)
        .map_err(|e| e.to_string())
}

/// A producer envelope that verified ([`verify_producer_envelope_with_keys`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEnvelope {
    /// The capsule's `key_id` (hex), which names the signer.
    pub key_id: String,
    /// The envelope's COSE algorithm: -8, -49 or -50.
    pub alg: i64,
    /// The key that signed: the raw Ed25519 key, or the AKP `pub`.
    pub public_key: Vec<u8>,
}

impl VerifiedEnvelope {
    /// The signing key as a COSE_Key, to verify a statement from the same
    /// signer with ([`verify_signed_statement_with_key`]).
    pub fn cose_key(&self) -> cosekey::Key {
        if self.alg == cosekey::ALG_EDDSA {
            cosekey::Key {
                kty: cosekey::KTY_OKP,
                alg: 0,
                crv: cosekey::CRV_ED25519,
                public: self.public_key.clone(),
            }
        } else {
            cosekey::Key {
                kty: cosekey::KTY_AKP,
                alg: self.alg,
                crv: 0,
                public: self.public_key.clone(),
            }
        }
    }
}

/// Why a producer envelope did not verify. AAC -07 (Key discovery) keeps a
/// check that could not run apart from a failed one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EnvelopeCheckError {
    /// An ML-DSA envelope whose `kid` no candidate key matches, while the
    /// capsule's `key_id` could name that key: the signature was not checked
    /// (AAC `unchecked`).
    #[error("producer envelope key not resolved: {0}")]
    Unresolved(String),
    /// The envelope, its key or the capsule does not verify (AAC `invalid`).
    #[error("{0}")]
    Invalid(String),
}

/// The protected `alg` (label 1) of a COSE_Sign1, an envelope or a statement,
/// read without verifying anything; `None` when it does not parse or has no
/// integer `alg`.
pub fn protected_alg(msg: &[u8]) -> Option<i64> {
    let sign1 = CoseSign1::from_tagged_slice(msg).ok()?;
    match sign1.protected.header.alg? {
        coset::RegisteredLabelWithPrivate::Assigned(alg) => Some(alg.to_i64()),
        coset::RegisteredLabelWithPrivate::PrivateUse(alg) => Some(alg),
        coset::RegisteredLabelWithPrivate::Text(_) => None,
    }
}

/// The protected `kid` (label 4) of a COSE_Sign1, read without verifying
/// anything; `None` when it does not parse. Empty when it has no `kid`.
pub fn protected_kid(msg: &[u8]) -> Option<Vec<u8>> {
    CoseSign1::from_tagged_slice(msg)
        .ok()
        .map(|sign1| sign1.protected.header.key_id)
}

/// An ML-DSA-65 or ML-DSA-87 raw public key (1952 or 2592 bytes) as the AKP
/// COSE_Key a verifier takes as a candidate; `None` for any other length.
pub fn ml_dsa_key(public_key: &[u8]) -> Option<cosekey::Key> {
    let alg = match public_key.len() {
        1952 => cosekey::ALG_MLDSA65,
        2592 => cosekey::ALG_MLDSA87,
        _ => return None,
    };
    Some(cosekey::Key {
        kty: cosekey::KTY_AKP,
        alg,
        crv: 0,
        public: public_key.to_vec(),
    })
}

/// Whether `alg` is ML-DSA-65 or ML-DSA-87.
pub fn is_ml_dsa(alg: i64) -> bool {
    alg == cosekey::ALG_MLDSA65 || alg == cosekey::ALG_MLDSA87
}

/// Verifies one producer envelope over a carried lowercase-hex `capsule_id`,
/// for every Producer Envelope algorithm: `agent_action_capsule`'s
/// `envelope::verify_with_keys`, which resolves an ML-DSA `kid` among
/// `candidates` by COSE Key Thumbprint. It never panics; the result carries
/// AAC's finding codes.
pub fn verify_envelope_with_keys(
    capsule_id: &str,
    envelope: &[u8],
    candidates: &[cosekey::Key],
) -> agent_action_capsule::envelope::VerificationResult {
    agent_action_capsule::envelope::verify_with_keys(capsule_id, envelope, candidates)
}

/// [`verify_producer_envelope`] for every algorithm: an ML-DSA envelope is
/// checked under the candidate whose COSE Key Thumbprint is its `kid`, and the
/// capsule's `key_id` must name that key (the thumbprint, under SHA-256, or
/// SHA-384 for ML-DSA-87). With no matching candidate it is
/// [`EnvelopeCheckError::Unresolved`] when `key_id` could name the envelope's
/// key and [`EnvelopeCheckError::Invalid`] when it cannot, as AAC
/// `vectors/pq-mldsa/` grades a record. An EdDSA envelope ignores
/// `candidates` and gets exactly [`verify_producer_envelope`]'s result.
/// Padding records verify like any other capsule.
pub fn verify_producer_envelope_with_keys(
    capsule: &serde_json::Value,
    candidates: &[cosekey::Key],
) -> Result<VerifiedEnvelope, EnvelopeCheckError> {
    // The signature covers a SHA-256 capsule_id, which a record that declares a
    // digest_alg does not have; the capsule library refuses it in check 1 too.
    if capsule.get("digest_alg").is_some() {
        return Err(EnvelopeCheckError::Invalid(
            "the record declares a digest_alg, which this library does not implement".to_string(),
        ));
    }
    let envelope = capsule
        .get("signature")
        .and_then(serde_json::Value::as_str)
        .and_then(|s| hex::decode(s).ok());
    let alg = envelope.as_deref().and_then(protected_alg);
    let parses = envelope
        .as_deref()
        .is_some_and(|e| CoseSign1::from_tagged_slice(e).is_ok());
    let Some(alg) = alg.filter(|alg| is_ml_dsa(*alg)) else {
        // A COSE_Sign1 whose protected alg is not EdDSA is no Producer
        // Envelope of a profile algorithm (AAC `envelope_algorithm_mismatch`),
        // whatever key its signature verifies under. Anything that does not
        // parse fails in the EdDSA check as it always did.
        if parses && alg != Some(cosekey::ALG_EDDSA) {
            return Err(EnvelopeCheckError::Invalid(
                "envelope alg is not EdDSA (-8), ML-DSA-65 (-49) or ML-DSA-87 (-50)".to_string(),
            ));
        }
        let key_id =
            verify_ed25519_producer_envelope(capsule).map_err(EnvelopeCheckError::Invalid)?;
        let public_key = hex::decode(&key_id).expect("a verified key_id is hex");
        return Ok(VerifiedEnvelope {
            key_id,
            alg: cosekey::ALG_EDDSA,
            public_key,
        });
    };
    let envelope = envelope.expect("alg was read from it");
    let invalid = |detail: &str| EnvelopeCheckError::Invalid(detail.to_string());
    let carried = capsule
        .get("capsule_id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| invalid("no capsule_id"))?;
    let recomputed = crate::jcs::compute_capsule_id(capsule)
        .map_err(|e| EnvelopeCheckError::Invalid(format!("capsule_id: {e}")))?;
    if recomputed != carried {
        return Err(invalid("capsule_id does not recompute"));
    }
    let key_id = capsule
        .get("key_id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| invalid("no key_id"))?;
    let key_id_bytes = hex::decode(key_id).map_err(|_| invalid("key_id is not hex"))?;
    let result = verify_envelope_with_keys(carried, &envelope, candidates);
    if result.ok {
        if !key_id_names(&key_id_bytes, result.alg, &result.public_key) {
            return Err(invalid("key_id does not name the envelope's signer"));
        }
        return Ok(VerifiedEnvelope {
            key_id: key_id.to_string(),
            alg: result.alg,
            public_key: result.public_key,
        });
    }
    let finding = result
        .findings
        .first()
        .map(|f| format!("{}: {}", f.code, f.detail))
        .unwrap_or_default();
    let unresolved = result
        .findings
        .first()
        .is_some_and(|f| f.code == "envelope_key_unresolved");
    if unresolved && key_id_could_name(&key_id_bytes, alg, &envelope) {
        return Err(EnvelopeCheckError::Unresolved(finding));
    }
    Err(EnvelopeCheckError::Invalid(format!(
        "producer envelope does not verify ({finding})"
    )))
}

/// The hash a thumbprint `key_id` of this length is under for `alg`: SHA-256
/// for 32 bytes, SHA-384 for 48 bytes and ML-DSA-87 only (CNSA 2.0).
fn key_id_hash(key_id: &[u8], alg: i64) -> Option<cosekey::ThumbprintHash> {
    let hash = cosekey::ThumbprintHash::for_kid_length(key_id.len())?;
    if hash == cosekey::ThumbprintHash::Sha384 && alg != cosekey::ALG_MLDSA87 {
        return None;
    }
    Some(hash)
}

/// Whether an ML-DSA `key_id` is the thumbprint of the verified AKP key
/// `public` (AAC's `key_id_binds`).
fn key_id_names(key_id: &[u8], alg: i64, public: &[u8]) -> bool {
    let Some(hash) = key_id_hash(key_id, alg) else {
        return false;
    };
    let akp = cosekey::Key {
        kty: cosekey::KTY_AKP,
        alg,
        crv: 0,
        public: public.to_vec(),
    };
    cosekey::thumbprint(&akp, hash).is_some_and(|t| t == key_id)
}

/// Whether an ML-DSA `key_id` could name the key an unresolved envelope's
/// `kid` names, with no key to check (AAC's `key_id_could_bind`): a length
/// its alg allows, equal to `kid` when both are under the same hash.
fn key_id_could_name(key_id: &[u8], alg: i64, envelope: &[u8]) -> bool {
    let Some(kid) = protected_kid(envelope) else {
        return false;
    };
    key_id_hash(key_id, alg).is_some() && (key_id.len() != kid.len() || key_id == kid.as_slice())
}

fn verify_ed25519_producer_envelope(capsule: &serde_json::Value) -> Result<String, String> {
    let carried = capsule
        .get("capsule_id")
        .and_then(serde_json::Value::as_str)
        .ok_or("no capsule_id")?;
    let recomputed =
        crate::jcs::compute_capsule_id(capsule).map_err(|e| format!("capsule_id: {e}"))?;
    if recomputed != carried {
        return Err("capsule_id does not recompute".into());
    }
    let key_id = capsule
        .get("key_id")
        .and_then(serde_json::Value::as_str)
        .ok_or("no key_id")?;
    let signature = capsule
        .get("signature")
        .and_then(serde_json::Value::as_str)
        .ok_or("no signature")?;
    let key_bytes: [u8; 32] = hex::decode(key_id)
        .map_err(|_| "key_id is not hex")?
        .try_into()
        .map_err(|_| "key_id is not 32 bytes")?;
    let key = VerifyingKey::from_bytes(&key_bytes).map_err(|_| "key_id is not an Ed25519 key")?;
    let envelope = hex::decode(signature).map_err(|_| "signature is not hex")?;
    let sign1 =
        CoseSign1::from_tagged_slice(&envelope).map_err(|_| "signature is not a COSE_Sign1")?;
    if sign1.protected.header.key_id != key_bytes.to_vec() {
        return Err("envelope kid is not the carried key_id".into());
    }
    let digest = hex::decode(carried).map_err(|_| "capsule_id is not hex")?;
    if sign1.payload.as_deref() != Some(&digest[..]) {
        return Err("envelope payload is not this capsule_id".into());
    }
    sign1
        .verify_signature(b"", |sig, tbs| {
            let sig: [u8; 64] = sig
                .try_into()
                .map_err(|_| ed25519_dalek::SignatureError::new())?;
            key.verify(tbs, &ed25519_dalek::Signature::from_bytes(&sig))
        })
        .map_err(|_| "signature does not verify")?;
    Ok(key_id.to_string())
}

pub struct SignedStatementInput<'a> {
    pub payload: &'a [u8],
    pub issuer: &'a str,
    pub subject: &'a str,
    pub content_type: &'a str,
}

/// Build a generic SCITT Signed Statement (COSE_Sign1) over `payload`, signed
/// with `signing_key`. Returns CBOR tag-18 bytes — the same shape
/// `scitt_cose.build_signed_statement` produces.
pub fn build_signed_statement(input: &SignedStatementInput, signing_key: &SigningKey) -> Vec<u8> {
    build_signed_statement_with(input, signing_key).expect("an Ed25519 signature never fails")
}

/// [`build_signed_statement`] for any [`ProducerSigner`]. An Ed25519 statement
/// is byte for byte what [`build_signed_statement`] builds (no `kid`); an
/// ML-DSA one also carries the key's thumbprint as `kid` (label 4), as the
/// Python `_sign_ml_dsa_statement` writes it, so a verifier can tell which
/// key to check it with.
pub fn build_signed_statement_with<S: ProducerSigner + ?Sized>(
    input: &SignedStatementInput,
    signer: &S,
) -> Result<Vec<u8>, SignError> {
    let claims = CborValue::Map(vec![
        (
            CborValue::Integer(CWT_ISS.into()),
            CborValue::Text(input.issuer.to_string()),
        ),
        (
            CborValue::Integer(CWT_SUB.into()),
            CborValue::Text(input.subject.to_string()),
        ),
    ]);

    let mut protected = HeaderBuilder::new()
        .algorithm(header_algorithm(signer)?)
        .content_type(input.content_type.to_string());
    if signer.alg() != cosekey::ALG_EDDSA {
        protected = protected.key_id(signer.kid());
    }
    let protected = protected.value(HDR_CWT_CLAIMS, claims).build();

    let sign1 = CoseSign1Builder::new()
        .protected(protected)
        .payload(input.payload.to_vec())
        .try_create_signature(b"", |tbs| signer.sign(tbs))?
        .build();

    Ok(sign1
        .to_tagged_vec()
        .expect("COSE_Sign1 must always be CBOR-serializable"))
}

pub struct VerifiedStatement {
    pub payload: Vec<u8>,
    pub issuer: Option<String>,
    pub subject: Option<String>,
    pub content_type: Option<String>,
}

/// Decode a COSE_Sign1 signed statement and return its attached payload
/// WITHOUT verifying the signature -- for a caller that has no verifying key
/// (e.g. `Ledger::open`'s reload check over a capsule that carries no inline
/// `key_id`) but still needs to know the statement is a parseable COSE_Sign1
/// whose payload names the right capsule. Never a substitute for
/// [`verify_signed_statement`] where a key IS available.
pub fn statement_payload(msg: &[u8]) -> Result<Vec<u8>, VerifyError> {
    let sign1 =
        CoseSign1::from_tagged_slice(msg).map_err(|e| VerifyError::Decode(e.to_string()))?;
    sign1.payload.ok_or(VerifyError::NoPayload)
}

#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    #[error("CBOR decode error: {0}")]
    Decode(String),
    #[error("message has no attached payload (detached payloads not supported here)")]
    NoPayload,
    #[error("signature verification failed")]
    BadSignature,
    /// The statement's protected `alg` is not one the key verifies: an EdDSA
    /// statement needs an Ed25519 (OKP) key, an ML-DSA one an AKP key of the
    /// same alg.
    #[error("statement alg {alg:?} does not fit the key (kty {kty}, alg {key_alg})")]
    KeyMismatch {
        alg: Option<i64>,
        kty: i64,
        key_alg: i64,
    },
}

/// Verify a COSE_Sign1 signed statement and return its payload + CWT claims.
/// A second, independent verifier (alongside the Python/Go ones) so a producer
/// bug isn't masked by re-parsing with the same code that built it.
pub fn verify_signed_statement(
    msg: &[u8],
    verifying_key: &VerifyingKey,
) -> Result<VerifiedStatement, VerifyError> {
    let sign1 =
        CoseSign1::from_tagged_slice(msg).map_err(|e| VerifyError::Decode(e.to_string()))?;

    let result = sign1.verify_signature(b"", |sig, tbs| {
        let sig_bytes: [u8; 64] = sig.try_into().map_err(|_| VerifyError::BadSignature)?;
        let signature = ed25519_dalek::Signature::from_bytes(&sig_bytes);
        verifying_key
            .verify(tbs, &signature)
            .map_err(|_| VerifyError::BadSignature)
    });
    result?;
    statement_fields(sign1)
}

/// [`verify_signed_statement`] under a key of any Producer Envelope
/// algorithm, chosen by the statement's protected `alg`: EdDSA under an
/// Ed25519 (OKP) key, ML-DSA-65 or -87 under an AKP key of that alg
/// (`agent_action_capsule::cosekey::verify`). Any other pairing is
/// [`VerifyError::KeyMismatch`].
pub fn verify_signed_statement_with_key(
    msg: &[u8],
    key: &cosekey::Key,
) -> Result<VerifiedStatement, VerifyError> {
    let alg = protected_alg(msg);
    let fits = match alg {
        Some(cosekey::ALG_EDDSA) => key.kty == cosekey::KTY_OKP && key.crv == cosekey::CRV_ED25519,
        Some(alg) if is_ml_dsa(alg) => key.kty == cosekey::KTY_AKP && key.alg == alg,
        _ => false,
    };
    if !fits {
        return Err(VerifyError::KeyMismatch {
            alg,
            kty: key.kty,
            key_alg: key.alg,
        });
    }
    let alg = alg.expect("checked above");
    let sign1 =
        CoseSign1::from_tagged_slice(msg).map_err(|e| VerifyError::Decode(e.to_string()))?;
    sign1.verify_signature(b"", |sig, tbs| {
        if cosekey::verify(key, alg, tbs, sig) {
            Ok(())
        } else {
            Err(VerifyError::BadSignature)
        }
    })?;
    statement_fields(sign1)
}

/// The payload, content type and CWT issuer and subject of a statement whose
/// signature has been checked.
fn statement_fields(sign1: CoseSign1) -> Result<VerifiedStatement, VerifyError> {
    let payload = sign1.payload.clone().ok_or(VerifyError::NoPayload)?;

    let protected = &sign1.protected.header;
    let content_type = match &protected.content_type {
        Some(coset::RegisteredLabel::Text(s)) => Some(s.clone()),
        _ => None,
    };
    let claims = protected
        .rest
        .iter()
        .find(|(label, _)| *label == coset::Label::Int(HDR_CWT_CLAIMS))
        .map(|(_, v)| v.clone());
    let (issuer, subject) = match claims {
        Some(CborValue::Map(entries)) => {
            let get = |want: i64| {
                entries.iter().find_map(|(k, v)| match (k, v) {
                    (CborValue::Integer(i), CborValue::Text(s))
                        if i128::from(*i) == want as i128 =>
                    {
                        Some(s.clone())
                    }
                    _ => None,
                })
            };
            (get(CWT_ISS), get(CWT_SUB))
        }
        _ => (None, None),
    };

    Ok(VerifiedStatement {
        payload,
        issuer,
        subject,
        content_type,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use coset::CoseSign1;

    /// The inline producer envelope [`sign_producer_envelope`] builds MUST have
    /// exactly the frozen AAC producer-envelope protected header
    /// (`agent_action_capsule.producer_envelope`): alg EdDSA (-8, label 1),
    /// content_type "application/agent-action-capsule-id" (label 3), kid = the
    /// raw 32-byte public key (label 4); an empty unprotected header; and the
    /// raw 32-byte digest as the ATTACHED payload -- and it MUST self-verify.
    #[test]
    fn producer_envelope_has_the_frozen_protected_header_and_self_verifies() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let vk = sk.verifying_key();
        let digest = [9u8; 32];
        let envelope = sign_producer_envelope(&digest, &sk);

        let sign1 = CoseSign1::from_tagged_slice(&envelope).expect("valid COSE_Sign1 tag 18");

        // alg = EdDSA (-8, label 1)
        assert_eq!(
            sign1.protected.header.alg,
            Some(coset::RegisteredLabelWithPrivate::Assigned(
                coset::iana::Algorithm::EdDSA
            ))
        );
        // content_type = the AAC capsule-id media type (label 3)
        assert_eq!(
            sign1.protected.header.content_type,
            Some(coset::RegisteredLabel::Text(
                CAPSULE_ID_MEDIA_TYPE.to_string()
            ))
        );
        // kid = the raw 32-byte public key (label 4)
        assert_eq!(sign1.protected.header.key_id, vk.to_bytes().to_vec());
        // no other protected params (label set is exactly {1,3,4})
        assert!(
            sign1.protected.header.rest.is_empty(),
            "protected header MUST carry only alg, content_type, and kid"
        );
        // empty unprotected header
        assert!(sign1.unprotected == coset::Header::default());
        // attached payload == the raw 32-byte digest
        assert_eq!(sign1.payload.as_deref(), Some(&digest[..]));

        // self-verifies against the signing key
        sign1
            .verify_signature(b"", |sig, tbs| {
                let sig_bytes: [u8; 64] = sig.try_into().unwrap();
                vk.verify(tbs, &ed25519_dalek::Signature::from_bytes(&sig_bytes))
            })
            .expect("producer envelope must self-verify");
    }

    /// A DIFFERENT key produces a DIFFERENT signature/kid -- the envelope is
    /// bound to the actual signer, never a fixed value.
    #[test]
    fn producer_envelope_is_bound_to_the_signing_key() {
        let digest = [3u8; 32];
        let a = sign_producer_envelope(&digest, &SigningKey::from_bytes(&[1u8; 32]));
        let b = sign_producer_envelope(&digest, &SigningKey::from_bytes(&[2u8; 32]));
        assert_ne!(a, b);
    }

    fn enveloped(sk: &SigningKey) -> serde_json::Value {
        let mut capsule = serde_json::json!({ "schema": "t", "body": { "n": 1 } });
        let id = crate::jcs::compute_capsule_id(&capsule).unwrap();
        capsule["capsule_id"] = serde_json::json!(id);
        let envelope = sign_producer_envelope(&hex::decode(&id).unwrap(), sk);
        capsule["signature"] = serde_json::json!(hex::encode(envelope));
        capsule["key_id"] = serde_json::json!(hex::encode(sk.verifying_key().to_bytes()));
        capsule
    }

    #[test]
    fn a_producer_envelope_verifies_and_names_its_key() {
        let sk = SigningKey::from_bytes(&[5u8; 32]);
        let capsule = enveloped(&sk);
        assert_eq!(
            verify_producer_envelope(&capsule).unwrap(),
            hex::encode(sk.verifying_key().to_bytes())
        );
    }

    #[test]
    fn an_altered_or_resigned_capsule_does_not_verify() {
        let sk = SigningKey::from_bytes(&[5u8; 32]);
        let mut altered = enveloped(&sk);
        altered["body"]["n"] = serde_json::json!(2);
        assert!(
            verify_producer_envelope(&altered).is_err(),
            "content changed"
        );

        let mut other_key = enveloped(&sk);
        other_key["key_id"] = serde_json::json!(hex::encode(
            SigningKey::from_bytes(&[6u8; 32])
                .verifying_key()
                .to_bytes()
        ));
        assert!(
            verify_producer_envelope(&other_key).is_err(),
            "key_id swapped"
        );

        let mut unsigned = enveloped(&sk);
        unsigned.as_object_mut().unwrap().remove("signature");
        assert!(verify_producer_envelope(&unsigned).is_err(), "unsigned");
    }
}
