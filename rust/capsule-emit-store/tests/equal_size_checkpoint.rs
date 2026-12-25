//! A listed checkpoint of the same size as the one before it (#1111): a
//! producer with no new entries meets its cadence with a checkpoint whose
//! `log_size` equals its `prev_size` (CLL -02, Required Constraints 1; ER -03
//! §8.1.2 check 4 refuses only a smaller body of evidence). The substrate
//! never cuts one, so the shared vector's signed statements are served over
//! its records' real log. The Python tests read the same vector.

use capsule_evidence_store::answer::{answer, Record, RecordSource, MAX_RECORDS};
use capsule_evidence_store::staple::{check_history_card_2, check_staple};
use capsule_evidence_store::store::{CheckpointedLog, ConsistencyParts};
use capsule_evidence_store::substrate::{
    Checkpoint, CllSubstrate, StatedCheckpoint, SubstrateError,
};
use ed25519_dalek::SigningKey;
use evidence_request::envelope::{
    sign, Binding, Envelope, EnvelopeParts, Signer as EnvelopeSigner,
};
use evidence_request::registry::SubjectForm;
use evidence_request::request::{parse_json, Derivation};
use evidence_request::resolve::{self, resolve, Resolution, Responder};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

struct Log {
    substrate: CllSubstrate,
    stated: Vec<StatedCheckpoint>,
    _dir: tempfile::TempDir,
}

fn vector() -> Value {
    serde_json::from_str(include_str!("fixtures/equal-size-checkpoint.json")).unwrap()
}

fn statement(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

fn log() -> Log {
    let v = vector();
    let dir = tempfile::tempdir().unwrap();
    let (mut substrate, _) = CllSubstrate::open(
        &dir.path().join("nodes"),
        &dir.path().join("checkpoints.jsonl"),
    )
    .unwrap();
    for id in v["record_ids"].as_array().unwrap() {
        let id: [u8; 32] = statement(id).try_into().unwrap();
        substrate.append_leaf(&id).unwrap();
    }
    let stated = v["checkpoints"]
        .as_array()
        .unwrap()
        .iter()
        .zip(v["stated"].as_array().unwrap())
        .map(|(cose, s)| StatedCheckpoint {
            checkpoint: Checkpoint {
                v: 1,
                kind: "mmr_checkpoint".into(),
                log_id: v["log_id"].as_str().unwrap().into(),
                mmr_size: s["mmr_size"].as_u64().unwrap(),
                root: s["root"].as_str().unwrap().into(),
                prev_size: s["prev_size"].as_u64().unwrap(),
                prev_root: s["prev_root"].as_str().unwrap().into(),
                key_id: v["log_public_key"].as_str().unwrap().into(),
                timestamp: s["timestamp"].as_str().unwrap().into(),
                signature: String::new(),
                witnesses: Vec::new(),
            },
            statement: statement(cose),
        })
        .collect();
    Log {
        substrate,
        stated,
        _dir: dir,
    }
}

impl CheckpointedLog for Log {
    fn log_format(
        &self,
    ) -> Result<capsule_evidence_store::LogFormat, capsule_evidence_store::substrate::SubstrateError>
    {
        CheckpointedLog::log_format(&self.substrate)
    }
    fn leaf_count(&self) -> Result<u64, SubstrateError> {
        CheckpointedLog::leaf_count(&self.substrate)
    }
    fn stated_checkpoints(&self) -> Result<Vec<StatedCheckpoint>, SubstrateError> {
        Ok(self.stated.clone())
    }
    fn inclusion_path(&self, leaf: u64, size: u64) -> Result<Vec<[u8; 32]>, SubstrateError> {
        self.substrate.inclusion_path(leaf, size)
    }
    fn consistency_parts(&self, from: u64, to: u64) -> Result<ConsistencyParts, SubstrateError> {
        CheckpointedLog::consistency_parts(&self.substrate, from, to)
    }
}

impl RecordSource for Log {
    fn record_by_digest(&self, _: &str) -> Option<Record> {
        None
    }
    fn record_at(&self, _: u64) -> Option<Record> {
        None
    }
    fn correlation(&self, _: &str) -> Vec<u64> {
        Vec::new()
    }
    fn citing(&self, _: &str) -> Vec<u64> {
        Vec::new()
    }
}

impl Responder for Log {
    fn holds_record(&self, _: &str) -> bool {
        false
    }
    fn holds_correlation(&self, _: &str) -> bool {
        false
    }
    #[rustfmt::skip]
    fn cites_exchange(&self, _: &str) -> bool { false } // vocabulary-gate: request-draft wire token
    fn positional_ordering(&self) -> bool {
        true
    }
    fn anchors(&self) -> Vec<resolve::Anchor> {
        capsule_evidence_store::answer::anchors(self).unwrap()
    }
    fn derivation_forms(&self, _: &Derivation) -> Option<Vec<SubjectForm>> {
        Some(vec![SubjectForm::Checkpoints])
    }
}

fn key() -> SigningKey {
    SigningKey::from_bytes(&Sha256::digest(b"responder").into())
}

fn anchor_digest(log: &Log, i: usize) -> String {
    hex::encode(Sha256::digest(&log.stated[i].statement))
}

/// The request octets and the envelope `log` answers them with, pinned at
/// its last checkpoint.
fn ask(log: &Log, subject: Value, derivation: Option<&str>) -> (Vec<u8>, Result<Envelope, String>) {
    let pin = anchor_digest(log, log.stated.len() - 1);
    let mut request = json!({"subject": subject, "coverage": {"expected_pin": pin},
        "nonce": "n-1111", "profile": evidence_request::envelope::PROFILE});
    if let Some(derivation) = derivation {
        request["derivation"] = json!(derivation);
    }
    let bytes = serde_json::to_vec(&request).unwrap();
    let parsed = parse_json(&bytes).unwrap();
    let Resolution::Artifact(anchor) = resolve(&parsed, log) else {
        panic!("expected an artifact");
    };
    let envelope = answer(
        log,
        log,
        &parsed,
        &bytes,
        &anchor,
        MAX_RECORDS,
        &key() as &dyn EnvelopeSigner,
        "2026-09-02T00:00:00Z",
    )
    .map_err(|e| e.to_string());
    (bytes, envelope)
}

fn artifact(envelope: &Envelope) -> Value {
    serde_json::from_slice(&envelope.artifact).unwrap()
}

#[test]
fn both_history_cards_list_it_and_a_reader_accepts_them() {
    let log = log();
    for derivation in ["history_card/1", "history_card/2"] {
        let (request, envelope) = ask(&log, json!({"checkpoints": null}), Some(derivation));
        let envelope = envelope.unwrap();
        let history = artifact(&envelope)["history"].as_array().unwrap().clone();
        assert_eq!(history.len(), 3, "{derivation}");
        assert!(history[2]["consistency_from_previous"].is_string());
        check_staple(
            &request,
            &envelope.encode(Binding::Json),
            &envelope.responder,
        )
        .unwrap_or_else(|e| panic!("{derivation}: {e}"));
    }
}

#[test]
fn the_equal_step_needs_its_proof() {
    let log = log();
    let (_, envelope) = ask(&log, json!({"checkpoints": null}), Some("history_card/2"));
    let mut card = artifact(&envelope.unwrap());
    card["history"][2]["consistency_from_previous"] = Value::Null;
    let edited = serde_json::to_vec(&card).unwrap();
    assert!(check_history_card_2(&edited, &anchor_digest(&log, 2)).is_err());
}

#[test]
fn a_range_ending_before_it_proves_the_anchor_extends_the_end() {
    let log = log();
    let (_, envelope) = ask(&log, json!({"checkpoint_range": [0, 1]}), None);
    assert!(artifact(&envelope.unwrap())["consistency_to_anchor"].is_string());
    let (_, envelope) = ask(&log, json!({"checkpoint_range": [0, 2]}), None);
    assert!(artifact(&envelope.unwrap())["consistency_to_anchor"].is_null());
}

#[test]
fn another_commitment_or_a_smaller_one_is_not_listed() {
    for member in ["forked", "shrunk"] {
        let mut log = log();
        let bad = statement(&vector()[member]);
        // Served in place of the equal checkpoint, with what it claims.
        log.stated[2].statement = bad;
        if member == "forked" {
            log.stated[2].checkpoint.root = "00".repeat(32);
        } else {
            log.stated[2].checkpoint.mmr_size = log.stated[0].checkpoint.mmr_size;
        }
        for derivation in ["history_card/1", "history_card/2"] {
            let (_, envelope) = ask(&log, json!({"checkpoints": null}), Some(derivation));
            let refusal = envelope.unwrap_err();
            assert!(
                refusal.contains("does not extend"),
                "{member} {derivation}: {refusal}"
            );
        }
    }
}

#[test]
fn a_builder_never_lists_one_signed_checkpoint_twice() {
    let mut log = log();
    let v = vector();
    // B1, B2, B1, B3: each step is a good one, so only the whole list shows
    // the repeat. The stored record's later time changes nothing.
    let one = log.stated[2].clone();
    let other = |i: usize| {
        let mut cp = one.clone();
        cp.statement = statement(&v["later_equal"][i]);
        cp
    };
    let mut again = one.clone();
    again.checkpoint.timestamp = "2030-01-01T00:00:00Z".into();
    log.stated.extend([other(0), again, other(1)]);
    for derivation in [None, Some("history_card/1"), Some("history_card/2")] {
        let (_, envelope) = ask(&log, json!({"checkpoints": null}), derivation);
        let refusal = envelope.unwrap_err();
        assert!(
            refusal.contains("a second time"),
            "{derivation:?}: {refusal}"
        );
    }
}

#[test]
fn a_range_is_not_anchored_at_a_copy_of_one_of_its_checkpoints() {
    use ciborium::Value as Cbor;
    let mut log = log();
    let v = vector();
    let one = log.stated[2].clone();
    let mut two = one.clone();
    two.statement = statement(&v["later_equal"][0]);
    // ``one`` again, with another unprotected header.
    let mut copy = one.clone();
    let Cbor::Tag(18, mut message) = ciborium::from_reader(one.statement.as_slice()).unwrap()
    else {
        panic!("not a COSE_Sign1");
    };
    message.as_array_mut().unwrap()[1] = Cbor::Map(vec![(Cbor::from(99), Cbor::from(1))]);
    copy.statement.clear();
    ciborium::into_writer(&Cbor::Tag(18, message), &mut copy.statement).unwrap();
    assert_ne!(copy.statement, one.statement);
    log.stated.extend([two, copy]);
    let (_, envelope) = ask(&log, json!({"checkpoint_range": [0, 3]}), None);
    let refusal = envelope.unwrap_err();
    assert!(refusal.contains("a second time"), "{refusal}");
}

#[test]
fn a_reader_refuses_a_card_that_repeats_a_checkpoint() {
    let mut log = log();
    let v = vector();
    let mut two = log.stated[2].clone();
    two.statement = statement(&v["later_equal"][0]);
    let mut anchor = log.stated[2].clone();
    anchor.statement = statement(&v["later_equal"][1]);
    log.stated.extend([two, anchor]);
    let (request, envelope) = ask(&log, json!({"checkpoints": null}), Some("history_card/1"));
    let envelope = envelope.unwrap();
    check_staple(
        &request,
        &envelope.encode(Binding::Json),
        &envelope.responder,
    )
    .unwrap();

    // The responder signs the same card with the third checkpoint listed
    // again, under the proof the equal step carries.
    let mut card = artifact(&envelope);
    let history = card["history"].as_array_mut().unwrap();
    let again = history[2].clone();
    history.insert(4, again);
    let padded = sign(
        &request,
        EnvelopeParts {
            subject: envelope.subject.clone(),
            derivation: envelope.derivation.clone(),
            anchor: envelope.anchor.clone(),
            artifact: serde_json::to_vec(&card).unwrap(),
            verification: Vec::new(),
            issued_at: envelope.issued_at.clone(),
        },
        &key(),
    )
    .unwrap();
    let refusal = check_staple(&request, &padded.encode(Binding::Json), &padded.responder)
        .unwrap_err()
        .to_string();
    assert!(refusal.contains("listed twice"), "{refusal}");
}

/// The shared case: B1, B2, B1 again. The proof between two checkpoints of
/// one size links them in either order, so only the whole list shows it.
#[test]
fn a_history_card_2_reader_refuses_a_repeat_anywhere() {
    let case: Value = serde_json::from_str(include_str!(
        "../../../go/store/testdata/history-card-2/repeat.json"
    ))
    .unwrap();
    let text = |member: &str| case[member].as_str().unwrap();
    let mut card: Value = serde_json::from_str(text("card")).unwrap();
    card["history"][2]["consistency_from_previous"] = Value::Null; // a later check's fault too
    for card in [text("card").to_string(), card.to_string()] {
        let refusal = check_history_card_2(card.as_bytes(), text("anchor")).expect_err("a repeat");
        assert!(refusal.to_string().contains(text("finding")), "{refusal}");
    }
}
