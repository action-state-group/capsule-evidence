//! ML-DSA producer signing keys (FIPS 204; COSE algorithms ML-DSA-65, -49,
//! and ML-DSA-87, -50, RFC 9964), signed with aws-lc-rs.
//!
//! A new producer key is ML-DSA-65 ([`MlDsaSigningKey::generate`]), the
//! default asg-agent-team-ethan#826 rule (a) sets and Go's
//! `GenerateSigningIdentity` follows. A key is its 32-byte FIPS 204 seed
//! ([`MlDsaSigningKey::seed`], [`MlDsaSigningKey::from_seed`]), the form Go's
//! `mldsa.NewPrivateKey` and Python's `cryptography` read, so one key moves
//! between the runtimes. Its envelopes name it by COSE Key Thumbprint, so a
//! verifier needs [`ProducerSigner::cose_key`] as a candidate.

use crate::cose::{ProducerSigner, SignError};
use agent_action_capsule::cosekey;
use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING, ML_DSA_87_SIGNING};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

/// The length of an ML-DSA seed.
pub const SEED_LEN: usize = 32;

/// An ML-DSA key that cannot be made.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("ML-DSA key: {0}")]
pub struct KeyError(pub String);

/// A local ML-DSA-65 or ML-DSA-87 producer signing key. Signatures are pure
/// ML-DSA with the empty context, hedged (randomized), so two signatures of
/// one message differ and both verify.
pub struct MlDsaSigningKey {
    alg: i64,
    seed: Zeroizing<[u8; SEED_LEN]>,
    key_pair: PqdsaKeyPair,
    cnsa2: bool,
}

impl MlDsaSigningKey {
    /// A new ML-DSA-65 key, the default producer key.
    pub fn generate() -> Result<Self, KeyError> {
        Self::generate_for(cosekey::ALG_MLDSA65)
    }

    /// A new ML-DSA-87 key. See [`Self::with_cnsa2`] for the SHA-384 `kid`.
    pub fn generate_87() -> Result<Self, KeyError> {
        Self::generate_for(cosekey::ALG_MLDSA87)
    }

    /// A new key for `alg` ([`cosekey::ALG_MLDSA65`] or [`cosekey::ALG_MLDSA87`]).
    pub fn generate_for(alg: i64) -> Result<Self, KeyError> {
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        OsRng
            .try_fill_bytes(seed.as_mut())
            .map_err(|e| KeyError(format!("no randomness for a new key: {e}")))?;
        Self::from_seed(alg, &seed)
    }

    /// The key whose FIPS 204 seed is `seed`, for `alg`
    /// ([`cosekey::ALG_MLDSA65`] or [`cosekey::ALG_MLDSA87`]).
    pub fn from_seed(alg: i64, seed: &[u8; SEED_LEN]) -> Result<Self, KeyError> {
        let algorithm = match alg {
            cosekey::ALG_MLDSA65 => &ML_DSA_65_SIGNING,
            cosekey::ALG_MLDSA87 => &ML_DSA_87_SIGNING,
            other => {
                return Err(KeyError(format!(
                    "COSE algorithm {other} is not ML-DSA-65 (-49) or ML-DSA-87 (-50)"
                )))
            }
        };
        let key_pair = PqdsaKeyPair::from_seed(algorithm, seed)
            .map_err(|e| KeyError(format!("seed rejected: {e}")))?;
        Ok(Self {
            alg,
            seed: Zeroizing::new(*seed),
            key_pair,
            cnsa2: false,
        })
    }

    /// This ML-DSA-87 key with the CNSA 2.0 profile's `kid`: its envelope `kid`,
    /// and so its `key_id`, is the SHA-384 COSE Key Thumbprint. Capsule ids stay
    /// SHA-256, so the record is not a CNSA 2.0 profile record. It is a
    /// choice per use, not part of the key, so one key can appear under two
    /// `key_id` values (as in Go's `WithCNSA2`).
    pub fn with_cnsa2(mut self) -> Result<Self, KeyError> {
        if self.alg != cosekey::ALG_MLDSA87 {
            return Err(KeyError(
                "the CNSA 2.0 profile needs an ML-DSA-87 key".to_string(),
            ));
        }
        self.cnsa2 = true;
        Ok(self)
    }

    /// The 32-byte FIPS 204 seed: the private key. Keep it secret.
    pub fn seed(&self) -> &[u8; SEED_LEN] {
        &self.seed
    }

    /// The raw public key: 1952 bytes for ML-DSA-65, 2592 for ML-DSA-87.
    pub fn public_key(&self) -> &[u8] {
        self.key_pair.public_key().as_ref()
    }

    /// Whether the CNSA 2.0 profile is on ([`Self::with_cnsa2`]).
    pub fn is_cnsa2(&self) -> bool {
        self.cnsa2
    }
}

impl Clone for MlDsaSigningKey {
    fn clone(&self) -> Self {
        let key = Self::from_seed(self.alg, &self.seed).expect("this seed already made a key");
        Self {
            cnsa2: self.cnsa2,
            ..key
        }
    }
}

impl std::fmt::Debug for MlDsaSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlDsaSigningKey")
            .field("alg", &self.alg)
            .field("key_id", &crate::cose::key_id(self))
            .field("cnsa2", &self.cnsa2)
            .finish_non_exhaustive()
    }
}

impl ProducerSigner for MlDsaSigningKey {
    fn alg(&self) -> i64 {
        self.alg
    }

    fn kid(&self) -> Vec<u8> {
        let hash = if self.cnsa2 {
            cosekey::ThumbprintHash::Sha384
        } else {
            cosekey::ThumbprintHash::Sha256
        };
        cosekey::thumbprint(&self.cose_key(), hash)
            .expect("an AKP key of its own alg has a thumbprint")
    }

    fn cose_key(&self) -> cosekey::Key {
        cosekey::Key {
            kty: cosekey::KTY_AKP,
            alg: self.alg,
            crv: 0,
            public: self.public_key().to_vec(),
        }
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        let mut signature = vec![0u8; self.key_pair.algorithm().signature_len()];
        let length = self
            .key_pair
            .sign(message, &mut signature)
            .map_err(|_| SignError("ML-DSA signing failed".to_string()))?;
        signature.truncate(length);
        Ok(signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_defaults_to_ml_dsa_65() {
        let key = MlDsaSigningKey::generate().unwrap();
        assert_eq!(key.alg(), cosekey::ALG_MLDSA65);
        assert_eq!(key.public_key().len(), 1952);
        assert_eq!(key.kid().len(), 32);
        assert_eq!(
            MlDsaSigningKey::generate_87().unwrap().public_key().len(),
            2592
        );
    }

    #[test]
    fn a_seed_gives_the_same_key_back() {
        let key = MlDsaSigningKey::generate_87().unwrap();
        let again = MlDsaSigningKey::from_seed(cosekey::ALG_MLDSA87, key.seed()).unwrap();
        assert_eq!(key.public_key(), again.public_key());
        assert_eq!(key.clone().public_key(), key.public_key());
    }

    #[test]
    fn cnsa2_is_ml_dsa_87_only_and_uses_sha384() {
        let seed = [4u8; SEED_LEN];
        let key = MlDsaSigningKey::from_seed(cosekey::ALG_MLDSA87, &seed).unwrap();
        let sha256 = key.kid();
        let cnsa = key.with_cnsa2().unwrap();
        assert!(cnsa.is_cnsa2() && cnsa.clone().is_cnsa2());
        assert_eq!(cnsa.kid().len(), 48);
        assert_ne!(cnsa.kid()[..32], sha256[..]);
        let refused = MlDsaSigningKey::from_seed(cosekey::ALG_MLDSA65, &seed)
            .unwrap()
            .with_cnsa2();
        assert!(refused.is_err());
    }

    #[test]
    fn other_algorithms_are_refused() {
        for alg in [cosekey::ALG_EDDSA, -48, 0] {
            assert!(MlDsaSigningKey::from_seed(alg, &[1u8; SEED_LEN]).is_err());
            assert!(MlDsaSigningKey::generate_for(alg).is_err());
        }
    }

    #[test]
    fn a_signature_verifies_under_its_cose_key() {
        let key = MlDsaSigningKey::from_seed(cosekey::ALG_MLDSA65, &[2u8; SEED_LEN]).unwrap();
        let signature = key.sign(b"message").unwrap();
        assert_eq!(signature.len(), 3309);
        assert!(cosekey::verify(
            &key.cose_key(),
            key.alg(),
            b"message",
            &signature
        ));
        assert!(!cosekey::verify(
            &key.cose_key(),
            key.alg(),
            b"other",
            &signature
        ));
    }

    #[test]
    fn debug_does_not_print_the_seed() {
        let key = MlDsaSigningKey::from_seed(cosekey::ALG_MLDSA65, &[9u8; SEED_LEN]).unwrap();
        let printed = format!("{key:?}");
        assert!(!printed.contains(&hex::encode(key.seed())));
        assert!(printed.contains(&crate::cose::key_id(&key)));
    }
}
