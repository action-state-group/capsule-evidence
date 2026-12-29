//! A book entry's `members`: further top-level members of its record's
//! Capsule (Go `Entry.Members`).
#![cfg(feature = "shelf")]

use capsule_evidence_artifact::sqlite::SqliteStore as ArtifactSqlite;
use capsule_evidence_artifact::Store as _;
use capsule_evidence_store::record::{EpistemicType, Header};
use capsule_evidence_store::seal::{seal_record_with_members, Producer, SealedRecord};
use capsule_evidence_store::shelf::{
    BookEntry, HeldLock, SeededStream, Shelf, ShelfConfig, ShelfError, Time,
};
use ed25519_dalek::SigningKey;
use rusqlite::Connection;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

fn key(label: &str) -> SigningKey {
    SigningKey::from_bytes(&Sha256::digest(label.as_bytes()).into())
}

fn start() -> Time {
    Time::parse("2026-10-31T12:00:00Z").unwrap()
}

fn open(path: &Path) -> Shelf {
    let signer = key("signer");
    let conn = Connection::open(path).unwrap();
    conn.busy_timeout(Duration::from_secs(5)).unwrap();
    let originals = ArtifactSqlite::new(conn, "test", [signer.verifying_key().to_bytes()]).unwrap();
    originals.init().unwrap();
    Shelf::open_sqlite(ShelfConfig {
        path: path.to_path_buf(),
        lock_path: None,
        // Off unix the shelf opens only on a host-held lock.
        held_lock: if cfg!(unix) {
            None
        } else {
            Some(Box::new(Held))
        },
        lock_timeout: Some(Duration::from_millis(200)),
        random: Some(Box::new(SeededStream::new("member tests"))),
        operator: "test-operator".into(),
        developer: String::new(),
        signer: Arc::new(signer),
        checkpoint_key: key("checkpoint"),
        trusted_checkpoint_keys: Vec::new(),
        originals: Arc::new(originals),
        now: Some(Arc::new(start)),
        authenticated_indexes: None,
        correlation_members: Vec::new(),
        receive: Default::default(),
    })
    .unwrap()
}

struct Held;
impl HeldLock for Held {
    fn held(&self) -> Result<(), String> {
        Ok(())
    }
}

fn entry(members: &[(&str, Value)]) -> BookEntry {
    let mut e = BookEntry::new("observation", EpistemicType::ObservedEvent);
    e.payloads = vec![br#"{"n":1}"#.to_vec()];
    e.members = map(members);
    e
}

fn map(members: &[(&str, Value)]) -> BTreeMap<String, Value> {
    members
        .iter()
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect()
}

// What Go's book stores (go/store `Book.Append`, operator
// "deal/members-operator", signer seed bytes 7, 8, ...) for an entry with the
// two members below.
const GO_HEADER: &str = r#"{"book_id":"deal/members","committed_at":"2026-09-26T12:00:01Z","epistemic_type":"observed_event","links":[],"payload_commitments":["2bfd14f43d17fc7cea24e0917a8879b4b2f880b8baeec1b9d90fbaad655e71bd"],"record_type":"observation","retention_state":"AVAILABLE","seq":1,"subject_ref":"subject-1","v":1}"#;
const GO_CAPSULE: &str = r#"{"action_id":"deal/members#1","action_type":"fyi","another_member":1,"assurance":{"attestation_mode":"self_attested","effect_mode":"not_applicable","ledger_mode":"standalone"},"canonicalization_id":"jcs","capsule_id":"53980a2df01829430e592ed0523f024d68ae0ae01a6ae12195ba0fbf535861e3","developer":"evidencebook","evidence_time_marker":{"rule":1},"format_version":"4","model_attestation":{"compute_attestation":{"agent_input_digest":"4566a42dcb3fbc200bffe88d45d212ebe2dc9902cffb3e91cb28f8385b29fe29"}},"operator":"deal/members-operator","settlement":{"amount":{"assetCode":"USD","assetScale":2,"value":"6000"},"status":"settled"},"spec_version":"draft-mih-scitt-agent-action-capsule-05","timestamp":"2026-09-26T12:00:01Z"}"#;
const GO_ENVELOPE: &str = "d284584ca30378236170706c69636174696f6e2f6167656e742d616374696f6e2d63617073756c652d696404582000d05a1d1ea251396d557afbd4588b3c6d99dbeb972fed10a32562ea26dcdcfa0127a0582053980a2df01829430e592ed0523f024d68ae0ae01a6ae12195ba0fbf535861e35840c478c0bd3f1bfdbf834a20254c90c769b46215d9c0d4c68cd219cb6b069460fb1b8eed312ccd9e477e47727416e988ce05bd56d15d95f9f3f4765b2fe952cb09";

fn go_signer() -> SigningKey {
    SigningKey::from_bytes(&std::array::from_fn(|i| 7 + i as u8))
}

fn leg() -> Value {
    json!({"amount": {"assetCode": "USD", "assetScale": 2, "value": "6000"}, "status": "settled"})
}

fn seal(members: &[(&str, Value)]) -> Result<SealedRecord, String> {
    let header: Header = serde_json::from_str(GO_HEADER).unwrap();
    let signer = go_signer();
    seal_record_with_members(
        &header,
        &map(members),
        &Producer {
            operator: "deal/members-operator",
            developer: "evidencebook",
            signer: &signer,
        },
    )
    .map_err(|e| e.to_string())
}

#[test]
fn a_record_with_members_is_the_one_go_seals() {
    let sealed = seal(&[("settlement", leg()), ("another_member", json!(1))]).unwrap();
    assert_eq!(String::from_utf8_lossy(&sealed.capsule), GO_CAPSULE);
    assert_eq!(hex::encode(&sealed.envelope), GO_ENVELOPE);
    sealed
        .verify(&go_signer().verifying_key().to_bytes())
        .unwrap();
}

#[test]
fn a_changed_or_dropped_member_does_not_verify() {
    let sealed = seal(&[("settlement", leg())]).unwrap();
    for edit in [Some(json!({"status": "other"})), None] {
        let mut capsule: Value = serde_json::from_slice(&sealed.capsule).unwrap();
        match edit {
            Some(v) => capsule["settlement"] = v,
            None => {
                capsule.as_object_mut().unwrap().remove("settlement");
            }
        }
        let mut changed = sealed.clone();
        changed.capsule = serde_json::to_vec(&capsule).unwrap();
        assert!(changed
            .verify(&go_signer().verifying_key().to_bytes())
            .is_err());
    }
}

const REFUSED: &[&str] = &[
    "action_id",
    "capsule_id",
    "evidence_record_header",
    "evidence_time_marker",
    "Upper",
];

#[test]
fn an_appended_entry_carries_its_members_across_a_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shelf.db");
    let shelf = open(&path);
    let book = shelf.open("deal/members").unwrap();
    let record = book.append(&entry(&[("settlement", leg())])).unwrap();
    let capsule: Value = serde_json::from_slice(&record.capsule).unwrap();
    assert_eq!(capsule["settlement"], leg());
    assert!(record.header.get("settlement").is_none());
    shelf.release().unwrap();
    let again = open(&path);
    let reread = again
        .open("deal/members")
        .unwrap()
        .record_by_seq(1)
        .unwrap();
    assert_eq!(reread.capsule, record.capsule);
}

#[test]
fn a_member_a_capsule_cannot_carry_appends_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let shelf = open(&dir.path().join("shelf.db"));
    let book = shelf.open("deal/members").unwrap();
    let refused = REFUSED.iter().map(|name| (*name, json!(1))).chain([
        ("null_member", Value::Null),
        ("a_float", json!(1.5)),
        ("decision_id", json!(7)),
        ("decision_id", json!("")),
        ("digest_alg", json!("SHA-256")),
    ]);
    for (name, value) in refused {
        let e = book.append(&entry(&[(name, value)])).unwrap_err();
        assert!(matches!(e, ShelfError::Invalid(_)), "{name}: {e}");
    }
    // Canonical by itself, one level too deep inside the capsule.
    let too_deep = (0..128).fold(json!(1), |inner, _| json!([inner]));
    let e = book.append(&entry(&[("x", too_deep)])).unwrap_err();
    assert!(matches!(e, ShelfError::Invalid(_)), "{e}");
    assert_eq!(book.size(), 0);
}

// The journal record's Capsule carries no members, so `seal_sent` refuses an
// entry that sets them before it touches the journal (Go `SealSent` moves
// them to the standalone Capsule, which is the `members` argument here).
#[test]
fn seal_sent_refuses_an_entry_that_sets_members() {
    let dir = tempfile::tempdir().unwrap();
    let shelf = open(&dir.path().join("shelf.db"));
    let e = shelf
        .seal_sent(
            &entry(&[("settlement", leg())]),
            &BTreeMap::new(),
            "deal-1/sent",
        )
        .unwrap_err();
    assert!(
        e.to_string()
            .contains("a sent record's entry carries no members"),
        "{e}"
    );
}

// serde_json reads the first as a number unless it is decoded strictly, and
// refuses the second, nested past its default depth.
#[test]
fn a_member_is_read_back_as_written() {
    let number = json!({"$serde_json::private::Number": "1"});
    let deep = (0..127).fold(json!(1), |inner, _| json!([inner]));
    for value in [number, deep] {
        let sealed = seal(&[("x", value.clone())]).unwrap();
        sealed
            .verify(&go_signer().verifying_key().to_bytes())
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shelf.db");
        let shelf = open(&path);
        let book = shelf.open("deal/members").unwrap();
        let record = book.append(&entry(&[("x", value)])).unwrap();
        shelf.release().unwrap();
        let again = open(&path);
        let reread = again
            .open("deal/members")
            .unwrap()
            .record_by_seq(1)
            .unwrap();
        assert_eq!(reread.capsule, record.capsule);
    }
}
