//! ML-DSA signers in the artifact store (capsule-evidence#1061): trusted
//! ML-DSA keys, the stored `producer_public_key` and its precedence, as Go's
//! `verifySigner`. The signed records are AAC `vectors/pq-mldsa` records,
//! from the pinned copy in the `capsule-evidence` crate's tests.

use std::path::Path;

use agent_action_capsule::cosekey;
use capsule_evidence_artifact::conformance;
use capsule_evidence_artifact::memory::MemoryStore;
use capsule_evidence_artifact::{
    verify, verify_with_keys, Artifact, Record, RecordClass, RetentionState, Store, StoreOptions,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

const NAMESPACE: &str = "ledger";
const SIGNED: &str = "mldsa65-kid-sha256-keyid-sha256-signer";

fn record_case(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../capsule-emit/tests/vectors/aac-pq-mldsa/record/vectors.json");
    let set: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    set["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap()
        .clone()
}

fn keys(case: &Value) -> Vec<cosekey::Key> {
    case["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| cosekey::parse(&hex::decode(k.as_str().unwrap()).unwrap()).unwrap())
        .collect()
}

/// The vector record as an artifact-store record (the line without its
/// local-only `signature` and `key_id`, and the envelope they carry), and
/// the signer's raw public key.
fn signed() -> (Record, Vec<u8>) {
    let case = record_case(SIGNED);
    let mut capsule = case["record"].as_object().unwrap().clone();
    let envelope = hex::decode(capsule.remove("signature").unwrap().as_str().unwrap()).unwrap();
    capsule.remove("key_id");
    let capsule_id = capsule["capsule_id"].as_str().unwrap().to_string();
    let verified =
        agent_action_capsule::envelope::verify_with_keys(&capsule_id, &envelope, &keys(&case));
    assert!(verified.ok);
    let record = Record {
        capsule_id,
        class: RecordClass::CAPSULE,
        capsule: serde_json::to_vec(&capsule).unwrap(),
        producer_envelope: envelope,
        artifacts: Vec::new(),
    };
    (record, verified.public_key)
}

/// Another ML-DSA-65 public key: the `-other` case's candidate that is not
/// the signer.
fn other_key(signer: &[u8]) -> Vec<u8> {
    keys(&record_case("mldsa65-kid-sha256-keyid-sha256-other"))
        .into_iter()
        .map(|k| k.public)
        .find(|k| k != signer && k.len() == 1952)
        .unwrap()
}

fn ed25519_key() -> Vec<u8> {
    hex::decode(&conformance::vectors().keys["trusted"]).unwrap()
}

fn producer_key(content: Vec<u8>) -> Artifact {
    Artifact {
        name: "producer_public_key".into(),
        binding: String::new(),
        content_sha256: hex::encode(Sha256::digest(&content)),
        content: Some(content),
        state: RetentionState::Present,
    }
}

fn store(trusted: Vec<Vec<u8>>) -> MemoryStore {
    let store = MemoryStore::new(NAMESPACE, trusted).unwrap();
    store.init().unwrap();
    store
}

fn code<T: std::fmt::Debug>(result: capsule_evidence_artifact::Result<T>) -> &'static str {
    result.unwrap_err().code().unwrap_or("storage")
}

#[test]
fn a_trusted_ml_dsa_key_admits_its_record() {
    let (record, key) = signed();
    // ML-DSA only, with no stored key: the trusted key resolves the kid.
    let only = store(vec![key.clone()]);
    only.put(&record).unwrap();
    assert_eq!(only.get(&record.capsule_id).unwrap(), record);
    // Mixed with an Ed25519 key, with the stored key a ledger writes.
    let mixed = store(vec![ed25519_key(), key.clone()]);
    let mut kept = record.clone();
    kept.artifacts.push(producer_key(key));
    mixed.put(&kept).unwrap();
    mixed.get(&kept.capsule_id).unwrap();
}

#[test]
fn an_untrusted_ml_dsa_signer_is_refused() {
    let (mut record, key) = signed();
    record.artifacts.push(producer_key(key.clone()));
    let other = store(vec![other_key(&key)]);
    assert_eq!(code(other.put(&record)), "untrusted_signer");
    let ed_only = store(vec![ed25519_key()]);
    assert_eq!(code(ed_only.put(&record)), "untrusted_signer");
}

#[test]
fn without_a_stored_or_trusted_ml_dsa_key_the_record_is_invalid() {
    let (record, _) = signed();
    let ed_only = store(vec![ed25519_key()]);
    assert_eq!(code(ed_only.put(&record)), "invalid");
}

#[test]
fn a_wrong_stored_key_is_invalid_even_beside_the_right_trusted_key() {
    let (mut record, key) = signed();
    record.artifacts.push(producer_key(other_key(&key)));
    let trusting = store(vec![key.clone(), other_key(&key)]);
    assert_eq!(code(trusting.put(&record)), "invalid");
    // A stored key that is no ML-DSA key at all.
    let (mut short, key) = signed();
    short.artifacts.push(producer_key(vec![1; 32]));
    assert_eq!(code(store(vec![key]).put(&short)), "invalid");
}

#[test]
fn the_stored_key_is_one_unbound_artifact() {
    let (record, key) = signed();
    let trusting = store(vec![key.clone()]);

    let mut twice = record.clone();
    twice.artifacts.push(producer_key(key.clone()));
    let mut second = producer_key(key.clone());
    second.name = "producer_public_key".into();
    twice.artifacts.push(second);
    assert_eq!(code(trusting.put(&twice)), "invalid");

    let mut bound = record.clone();
    let mut artifact = producer_key(key);
    artifact.binding = "/model_attestation/compute_attestation/agent_input_digest".into();
    bound.artifacts.push(artifact);
    assert_eq!(code(trusting.put(&bound)), "invalid");
}

#[test]
fn a_stored_key_beside_an_ed25519_envelope_is_invalid() {
    let mut record = conformance::vectors().record("empty").unwrap();
    let ed = ed25519_key();
    let trusting = store(vec![ed.clone()]);
    trusting.put(&record).unwrap();
    let (_, ml_key) = signed();
    record.artifacts.push(producer_key(ml_key));
    let fresh = store(vec![ed]);
    assert_eq!(code(fresh.put(&record)), "invalid");
}

#[test]
fn a_purged_stored_key_falls_back_to_the_trusted_keys() {
    let (mut record, key) = signed();
    let content = key.clone();
    record.artifacts.push(Artifact {
        name: "producer_public_key".into(),
        binding: String::new(),
        content_sha256: hex::encode(Sha256::digest(&content)),
        content: None,
        state: RetentionState::Purged,
    });
    let options = StoreOptions::default();
    verify_with_keys(&record, std::slice::from_ref(&key), &options).unwrap();
    assert_eq!(
        code(verify_with_keys(&record, &[ed25519_key()], &options)),
        "invalid"
    );
}

#[test]
fn trusted_keys_of_other_lengths_and_any_signer_with_keys_are_refused() {
    let (record, key) = signed();
    assert_eq!(
        code(MemoryStore::new(NAMESPACE, vec![vec![1u8; 100]])),
        "invalid"
    );
    let any = StoreOptions {
        any_signer: true,
        ..StoreOptions::default()
    };
    assert_eq!(
        code(MemoryStore::with_options(
            NAMESPACE,
            vec![key.clone()],
            any.clone()
        )),
        "invalid"
    );
    assert_eq!(
        code(verify_with_keys(&record, std::slice::from_ref(&key), &any)),
        "invalid"
    );
    assert_eq!(
        code(verify_with_keys(
            &record,
            &[vec![1u8; 100]],
            &StoreOptions::default()
        )),
        "invalid"
    );
    // any_signer with no keys admits an ML-DSA record that keeps its key.
    let mut kept = record.clone();
    kept.artifacts.push(producer_key(key));
    verify_with_keys::<Vec<u8>>(&kept, &[], &any).unwrap();
}

#[test]
fn the_ed25519_free_function_is_unchanged() {
    let record = conformance::vectors().record("empty").unwrap();
    let key: [u8; 32] = ed25519_key().try_into().unwrap();
    verify(&record, &[key]).unwrap();
    verify_with_keys(&record, &[key], &StoreOptions::default()).unwrap();
}
