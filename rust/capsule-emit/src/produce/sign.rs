//! Signing identities, [`sign`] and [`seal`], as Go's `sign.go` and
//! `sign_mldsa.go`.

use agent_action_capsule::cosekey;
use coset::iana::EnumI64;
use coset::{CoseSign1, Header, HeaderBuilder, ProtectedHeader, TaggedCborSerializable};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde_json::Value;
use std::sync::Arc;

use super::build::build;
use super::constants::CONTENT_TYPE;
use super::construction::build_composition;
use super::model::{BuiltPayload, ComputeAttestation, SealInput, Sealed};
use super::{digest_json, verify_capsule, ProduceError};
use crate::cose::{ProducerSigner, SignError};
use crate::mldsa::MlDsaSigningKey;

/// An EdDSA (Ed25519) signer, such as a KMS or HSM client, that signs the
/// Producer Envelope's COSE `Sig_structure` bytes. A signer of any Producer
/// Envelope algorithm, ML-DSA included, implements [`ProducerSigner`] and is
/// bound with [`SigningIdentity::from_signer`].
pub trait EnvelopeSigner: Send + Sync {
    /// The 64-byte Ed25519 signature over `message`.
    fn sign_ed25519(&self, message: &[u8]) -> Result<[u8; 64], String>;
}

impl EnvelopeSigner for SigningKey {
    fn sign_ed25519(&self, message: &[u8]) -> Result<[u8; 64], String> {
        Ok(Signer::sign(self, message).to_bytes())
    }
}

/// An [`EnvelopeSigner`] and the raw Ed25519 key it claims, as a
/// [`ProducerSigner`]. Whether its signatures verify under that key is
/// checked when it signs.
struct Ed25519External {
    signer: Arc<dyn EnvelopeSigner>,
    public_key: [u8; 32],
}

impl ProducerSigner for Ed25519External {
    fn alg(&self) -> i64 {
        cosekey::ALG_EDDSA
    }

    fn kid(&self) -> Vec<u8> {
        self.public_key.to_vec()
    }

    fn cose_key(&self) -> cosekey::Key {
        ed25519_cose_key(&self.public_key)
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        self.signer
            .sign_ed25519(message)
            .map(|signature| signature.to_vec())
            .map_err(SignError)
    }
}

fn ed25519_cose_key(public_key: &[u8]) -> cosekey::Key {
    cosekey::Key {
        kty: cosekey::KTY_OKP,
        alg: 0,
        crv: cosekey::CRV_ED25519,
        public: public_key.to_vec(),
    }
}

/// An immutable signer, its COSE algorithm, its raw public key and the
/// envelope `kid` that names the key. Keeping them together means the key
/// the envelope names is the key that signed.
#[derive(Clone)]
pub struct SigningIdentity {
    signer: Arc<dyn ProducerSigner + Send + Sync>,
    alg: i64,
    public_key: Vec<u8>,
    kid: Vec<u8>,
}

impl SigningIdentity {
    /// A new identity with the default algorithm, ML-DSA-65, and its private
    /// key for the caller to keep (its [`MlDsaSigningKey::seed`] reads back
    /// with [`MlDsaSigningKey::from_seed`]), as Go's
    /// `GenerateSigningIdentity`. Verifiers need the identity's
    /// [`public_key`](Self::public_key). For an existing key use the matching
    /// constructor, such as [`from_ed25519`](Self::from_ed25519).
    pub fn generate() -> Result<(Self, MlDsaSigningKey), ProduceError> {
        let key = MlDsaSigningKey::generate()
            .map_err(|e| ProduceError::invalid(format!("generate ML-DSA-65 key: {e}")))?;
        Ok((Self::from_ml_dsa(key.clone()), key))
    }

    /// A local Ed25519 identity.
    pub fn from_ed25519(signing_key: SigningKey) -> Self {
        Self::from_signer(Arc::new(signing_key)).expect("an Ed25519 key is a valid identity")
    }

    /// A local ML-DSA-65 or ML-DSA-87 identity; an ML-DSA-87 key under the
    /// CNSA 2.0 profile ([`MlDsaSigningKey::with_cnsa2`]) names itself by its
    /// SHA-384 thumbprint. Its envelopes name the key only by thumbprint:
    /// verify them with [`verify_envelope_with_keys`](super::verify_envelope_with_keys)
    /// and the identity's [`public_key`](Self::public_key).
    pub fn from_ml_dsa(signing_key: MlDsaSigningKey) -> Self {
        Self::from_signer(Arc::new(signing_key)).expect("an ML-DSA key is a valid identity")
    }

    /// Binds an external Ed25519 signer to its raw public key. A signer whose
    /// signatures do not verify under `public_key` is refused when it signs.
    pub fn new(signer: Arc<dyn EnvelopeSigner>, public_key: [u8; 32]) -> Self {
        Self {
            signer: Arc::new(Ed25519External { signer, public_key }),
            alg: cosekey::ALG_EDDSA,
            public_key: public_key.to_vec(),
            kid: public_key.to_vec(),
        }
    }

    /// Binds a signer of any Producer Envelope algorithm, for example a KMS
    /// or HSM client, as Go's `NewSigningIdentity`. Its `alg` must be EdDSA
    /// (-8), ML-DSA-65 (-49) or ML-DSA-87 (-50), its `cose_key` a key of that
    /// algorithm, and its `kid` the raw Ed25519 key, or the key's SHA-256
    /// COSE Key Thumbprint (SHA-384 for ML-DSA-87 under CNSA 2.0); anything
    /// else is [`ProduceError::Invalid`]. An ML-DSA signer signs the bytes it
    /// is given with pure ML-DSA and an empty context. A signer whose
    /// signatures do not verify under its key is refused when it signs.
    pub fn from_signer(
        signer: Arc<dyn ProducerSigner + Send + Sync>,
    ) -> Result<Self, ProduceError> {
        let alg = signer.alg();
        let key = signer.cose_key();
        let kid = signer.kid();
        let fits = match alg {
            cosekey::ALG_EDDSA => {
                key.kty == cosekey::KTY_OKP
                    && key.crv == cosekey::CRV_ED25519
                    && <[u8; 32]>::try_from(key.public.as_slice())
                        .is_ok_and(|raw| VerifyingKey::from_bytes(&raw).is_ok())
            }
            cosekey::ALG_MLDSA65 | cosekey::ALG_MLDSA87 => {
                key.kty == cosekey::KTY_AKP
                    && key.alg == alg
                    && crate::cose::ml_dsa_key(&key.public).is_some_and(|k| k.alg == alg)
            }
            _ => return Err(ProduceError::invalid(
                "Producer Envelope signer must use EdDSA (-8), ML-DSA-65 (-49) or ML-DSA-87 (-50)",
            )),
        };
        if !fits {
            return Err(ProduceError::invalid(format!(
                "the signer's public key does not fit COSE algorithm {alg}"
            )));
        }
        let names_key = if alg == cosekey::ALG_EDDSA {
            kid == key.public
        } else {
            let thumbprint = |hash| cosekey::thumbprint(&key, hash);
            thumbprint(cosekey::ThumbprintHash::Sha256).as_ref() == Some(&kid)
                || (alg == cosekey::ALG_MLDSA87
                    && thumbprint(cosekey::ThumbprintHash::Sha384).as_ref() == Some(&kid))
        };
        if !names_key {
            return Err(ProduceError::invalid(
                "the signer's kid does not name its public key",
            ));
        }
        Ok(Self {
            alg,
            public_key: key.public,
            kid,
            signer,
        })
    }

    /// The COSE algorithm the identity signs with: EdDSA (-8), ML-DSA-65
    /// (-49) or ML-DSA-87 (-50).
    pub fn alg(&self) -> i64 {
        self.alg
    }

    /// The raw public key: the 32-byte Ed25519 key, or the ML-DSA key's
    /// encoding (the AKP `pub` parameter).
    pub fn public_key(&self) -> Vec<u8> {
        self.public_key.clone()
    }

    /// The envelope `kid`: the raw public key for EdDSA, the key's COSE Key
    /// Thumbprint for ML-DSA.
    pub fn key_id(&self) -> Vec<u8> {
        self.kid.clone()
    }

    /// The public key as the AAC verifier reads it.
    fn cose_key(&self) -> cosekey::Key {
        if self.alg == cosekey::ALG_EDDSA {
            ed25519_cose_key(&self.public_key)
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

impl std::fmt::Debug for SigningIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningIdentity")
            .field("alg", &self.alg)
            .field("key_id", &hex::encode(&self.kid))
            .finish_non_exhaustive()
    }
}

/// Create one Producer Envelope over an already-built Capsule's ID, after
/// checking that the Capsule bytes verify and carry that ID.
pub fn sign(built: &BuiltPayload, identity: &SigningIdentity) -> Result<Vec<u8>, ProduceError> {
    if !agent_action_capsule::verify::is_hex64(&built.capsule_id) {
        return Err(ProduceError::invalid(
            "Capsule ID must be 64 lowercase hexadecimal characters",
        ));
    }
    let matches = verify_capsule(&built.json)
        .is_ok_and(|verified| verified.capsule_id.as_deref() == Some(built.capsule_id.as_str()));
    if !matches {
        return Err(ProduceError::invalid(
            "built Capsule does not match Capsule ID",
        ));
    }
    let payload = hex::decode(&built.capsule_id).expect("checked as 64 hex");
    sign_capsule_id(payload, identity)
}

fn sign_capsule_id(payload: Vec<u8>, identity: &SigningIdentity) -> Result<Vec<u8>, ProduceError> {
    let algorithm = coset::iana::Algorithm::from_i64(identity.alg)
        .ok_or_else(|| ProduceError::invalid(format!("unknown COSE algorithm {}", identity.alg)))?;
    let header = HeaderBuilder::new()
        .algorithm(algorithm)
        .content_type(CONTENT_TYPE.to_string())
        .key_id(identity.kid.clone())
        .build();
    let mut envelope = CoseSign1 {
        protected: ProtectedHeader {
            original_data: Some(producer_protected_headers(identity.alg, &identity.kid)),
            header,
        },
        unprotected: Header::default(),
        payload: Some(payload.clone()),
        signature: Vec::new(),
    };
    let to_be_signed = envelope.tbs_data(b"");
    envelope.signature = identity
        .signer
        .sign(&to_be_signed)
        .map_err(|e| ProduceError::invalid(format!("sign Producer Envelope: {}", e.0)))?;
    let envelope = envelope
        .to_tagged_vec()
        .map_err(|e| ProduceError::invalid(format!("encode Producer Envelope: {e}")))?;
    // The self-check is the agent-action-capsule verifier, with the
    // identity's own key as the one candidate (Go's signCapsuleID).
    let result = agent_action_capsule::envelope::verify_with_keys(
        &hex::encode(&payload),
        &envelope,
        &[identity.cose_key()],
    );
    if !result.ok {
        return Err(ProduceError::invalid(
            "Producer Envelope signer does not match public key",
        ));
    }
    Ok(envelope)
}

/// The protected header in the byte order the cross-runtime corpus froze
/// (content type, `kid`, then `alg`), which the Go and TypeScript producers
/// emit, every item in its shortest form. `coset` would write canonical
/// label order, so the bytes are laid out here and carried as the header's
/// original data; `coset` signs and serializes exactly these bytes.
fn producer_protected_headers(alg: i64, kid: &[u8]) -> Vec<u8> {
    let mut protected = vec![0xa3, 0x03];
    cbor_head(&mut protected, 3, CONTENT_TYPE.len() as u64);
    protected.extend_from_slice(CONTENT_TYPE.as_bytes());
    protected.push(0x04);
    cbor_head(&mut protected, 2, kid.len() as u64);
    protected.extend_from_slice(kid);
    protected.push(0x01);
    if alg < 0 {
        cbor_head(&mut protected, 1, (-1 - alg) as u64);
    } else {
        cbor_head(&mut protected, 0, alg as u64);
    }
    protected
}

/// Appends a CBOR item head (RFC 8949 section 3) of `major` type with
/// argument `value`, in its shortest form.
fn cbor_head(out: &mut Vec<u8>, major: u8, value: u64) {
    let major = major << 5;
    match value {
        0..=23 => out.push(major | value as u8),
        24..=0xff => out.extend_from_slice(&[major | 24, value as u8]),
        0x100..=0xffff => {
            out.push(major | 25);
            out.extend_from_slice(&(value as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(major | 26);
            out.extend_from_slice(&(value as u32).to_be_bytes());
        }
        _ => {
            out.push(major | 27);
            out.extend_from_slice(&value.to_be_bytes());
        }
    }
}

/// Digest-commit caller-owned JSON, build one signature-free Capsule, and
/// sign one Producer Envelope over it, through [`digest_json`], [`build`] or
/// [`build_composition`], and [`sign`]. Writes nothing.
pub fn seal(input: SealInput) -> Result<Sealed, ProduceError> {
    if input.capsule.model.is_some() || input.capsule.compute.is_some() {
        return Err(ProduceError::invalid(
            "SealInput model and compute metadata must use Model and Runtime fields",
        ));
    }
    let mut capsule = input.capsule;
    capsule.model = input.model;
    let built = if let Some(members) = &input.members {
        if input.payload.is_some() || input.agent_output.is_some() {
            return Err(ProduceError::invalid(
                "composition Seal must not include payload or agent output",
            ));
        }
        if !input.runtime.is_empty() {
            capsule.compute = Some(ComputeAttestation {
                runtime: input.runtime,
                ..ComputeAttestation::default()
            });
        }
        build_composition(capsule, members)?
    } else {
        let digest = |value: &Option<Value>, label: &str| -> Result<String, ProduceError> {
            match value {
                None => Ok(String::new()),
                Some(value) => digest_json(value)
                    .map_err(|e| ProduceError::invalid(format!("digest {label}: {e}"))),
            }
        };
        let compute = ComputeAttestation {
            agent_input_digest: digest(&input.payload, "agent input")?,
            agent_output_digest: digest(&input.agent_output, "agent output")?,
            runtime: input.runtime,
        };
        if compute != ComputeAttestation::default() {
            capsule.compute = Some(compute);
        }
        build(capsule)?
    };
    let envelope = sign(&built, &input.identity)?;
    Ok(Sealed {
        capsule_id: built.capsule_id,
        payload: built.json,
        envelope,
    })
}
