//! The SQL ledger on SQLite (`docs/ledger.md`, Append and Reading): both
//! components in one transaction, so a conflict or a failure leaves neither
//! an entry nor a record.
#![cfg(feature = "sqlite")]

mod common;

use capsule_evidence::sql_ledger::sqlite::SqliteEngine;
use capsule_evidence::sql_ledger::{SqlLedger, SqlLedgerError};
use capsule_evidence_artifact::{ArtifactError, Record, RecordClass, StoreOptions};
use sha2::{Digest, Sha256};

const NAME: &str = "seal";

fn entry(text: &str) -> Record {
    Record {
        capsule_id: hex::encode(Sha256::digest(text.as_bytes())),
        class: RecordClass::ENTRY,
        capsule: text.as_bytes().to_vec(),
        producer_envelope: Vec::new(),
        artifacts: Vec::new(),
    }
}

fn conflicting(of: &Record) -> Record {
    Record {
        capsule: b"different bytes".to_vec(),
        ..of.clone()
    }
}

fn open(dir: &std::path::Path) -> SqlLedger<SqliteEngine> {
    let options = StoreOptions {
        admit: vec![RecordClass::ENTRY],
        any_signer: true,
        ..StoreOptions::default()
    };
    SqlLedger::new(SqliteEngine::open(dir, NAME, true, options).unwrap())
}

#[test]
fn append_then_read_back_in_order() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = open(dir.path());
    let a = entry("a");
    let b = entry("b");
    assert_eq!(ledger.append(&a).unwrap().seq, 1);
    assert_eq!(ledger.append(&b).unwrap().seq, 2);
    assert_eq!(ledger.count().unwrap(), 2);
    let all = ledger.entries(0, 10).unwrap();
    assert_eq!(all.iter().map(|p| p.seq).collect::<Vec<_>>(), [1, 2]);
    assert_eq!(all[0].record, a);
    assert_eq!(all[1].record, b);
    assert_eq!(ledger.entries(1, 10).unwrap().len(), 1);
    assert_eq!(ledger.get(&a.capsule_id).unwrap(), a);
}

#[test]
fn identical_repeat_is_one_entry() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = open(dir.path());
    let a = entry("a");
    let first = ledger.append(&a).unwrap();
    let again = ledger.append(&a).unwrap();
    assert!(first.inserted && !again.inserted);
    assert_eq!(first.seq, again.seq);
    assert_eq!(ledger.count().unwrap(), 1);
}

#[test]
fn conflict_rolls_back_the_entry() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = open(dir.path());
    let a = entry("a");
    ledger.append(&a).unwrap();
    let err = ledger.append(&conflicting(&a)).unwrap_err();
    assert!(matches!(
        err,
        SqlLedgerError::Record(ArtifactError::Conflict)
    ));
    assert_eq!(ledger.count().unwrap(), 1);
    assert_eq!(ledger.get(&a.capsule_id).unwrap(), a);
    // The ledger still takes a new record at the next position.
    assert_eq!(ledger.append(&entry("b")).unwrap().seq, 2);
}

#[test]
fn a_record_no_entry_names_is_not_in_the_ledger() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = open(dir.path());
    let missing = entry("never appended");
    match ledger.get(&missing.capsule_id).unwrap_err() {
        SqlLedgerError::Record(ArtifactError::NotFound) => {}
        other => panic!("expected not found, got {other:?}"),
    }
    assert!(matches!(
        ledger.get("not-an-id").unwrap_err(),
        SqlLedgerError::InvalidId
    ));
}

#[test]
fn reopening_continues_the_same_positions() {
    let dir = tempfile::tempdir().unwrap();
    {
        let ledger = open(dir.path());
        ledger.append(&entry("a")).unwrap();
    }
    let ledger = open(dir.path());
    assert_eq!(ledger.count().unwrap(), 1);
    assert_eq!(ledger.append(&entry("b")).unwrap().seq, 2);
}

mod checkpoints {
    use super::*;
    use capsule_evidence::sql_ledger::CheckpointOptions;
    use cll::checkpoint::verify_checkpoint_cose_offline;
    use ed25519_dalek::SigningKey;

    const LOG_ID: &str = "public-log";

    fn signer() -> SigningKey {
        SigningKey::from_bytes(&[9u8; 32])
    }

    fn force() -> CheckpointOptions {
        CheckpointOptions {
            force: true,
            ..CheckpointOptions::default()
        }
    }

    #[test]
    fn publishes_a_checkpoint_and_its_stamp_together() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = open(dir.path());
        ledger.append(&entry("a")).unwrap();
        ledger.append(&entry("b")).unwrap();
        let cp = ledger
            .publish_checkpoint(&signer(), LOG_ID, &force())
            .unwrap()
            .expect("two uncovered entries");
        assert_eq!(cp.log_id, LOG_ID);
        assert!(cp.verify_signature_offline());
        // The stamp is the third entry, and the CLL state holds the statement.
        assert_eq!(ledger.count().unwrap(), 3);
        let state = ledger.checkpoint_state().unwrap();
        let stored = state.checkpoint.expect("a checkpoint");
        assert_eq!(stored.indexed_seq, 2);
        let checked = verify_checkpoint_cose_offline(&stored.bytes);
        assert!(checked.ok);
        assert_eq!(checked.decoded.unwrap().root, cp.root);
        let stamp = &ledger.entries(2, 1).unwrap()[0];
        assert_eq!(stamp.record.capsule_id, cp.entry_digest());
        assert_eq!(stamp.record.class, RecordClass::ENTRY);
    }

    #[test]
    fn an_idle_ledger_publishes_none() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = open(dir.path());
        ledger.append(&entry("a")).unwrap();
        assert!(ledger
            .publish_checkpoint(&signer(), LOG_ID, &force())
            .unwrap()
            .is_some());
        // Only the stamp is past the checkpoint: bookkeeping never makes one due.
        assert!(ledger
            .publish_checkpoint(&signer(), LOG_ID, &force())
            .unwrap()
            .is_none());
        assert_eq!(ledger.count().unwrap(), 2);
    }

    #[test]
    fn below_the_cadence_nothing_is_published() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = open(dir.path());
        ledger.append(&entry("a")).unwrap();
        let not_due = CheckpointOptions {
            cadence_entries: 2,
            cadence_seconds: 3600.0,
            force: false,
        };
        assert!(ledger
            .publish_checkpoint(&signer(), LOG_ID, &not_due)
            .unwrap()
            .is_none());
        ledger.append(&entry("b")).unwrap();
        assert!(ledger
            .publish_checkpoint(&signer(), LOG_ID, &not_due)
            .unwrap()
            .is_some());
    }

    #[test]
    fn the_next_checkpoint_extends_the_first() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = open(dir.path());
        ledger.append(&entry("a")).unwrap();
        let first = ledger
            .publish_checkpoint(&signer(), LOG_ID, &force())
            .unwrap()
            .unwrap();
        ledger.append(&entry("b")).unwrap();
        let second = ledger
            .publish_checkpoint(&signer(), LOG_ID, &force())
            .unwrap()
            .unwrap();
        assert_eq!(second.prev_size, first.mmr_size);
        assert_eq!(second.prev_root, first.root);
        // Leaves a, b only: the stamp is a leaf too, after the first checkpoint.
        let state = ledger.checkpoint_state().unwrap();
        assert_eq!(state.checkpoint.unwrap().indexed_seq, 3);
    }

    #[test]
    fn a_different_key_does_not_continue_the_chain() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = open(dir.path());
        ledger.append(&entry("a")).unwrap();
        ledger
            .publish_checkpoint(&signer(), LOG_ID, &force())
            .unwrap()
            .unwrap();
        ledger.append(&entry("b")).unwrap();
        let other = SigningKey::from_bytes(&[10u8; 32]);
        let err = ledger
            .publish_checkpoint(&other, LOG_ID, &force())
            .unwrap_err();
        assert!(matches!(err, SqlLedgerError::Checkpoint(_)));
        assert_eq!(ledger.count().unwrap(), 3, "nothing was appended");
    }

    #[test]
    fn another_public_log_id_starts_a_new_chain() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = open(dir.path());
        ledger.append(&entry("a")).unwrap();
        ledger
            .publish_checkpoint(&signer(), LOG_ID, &force())
            .unwrap()
            .unwrap();
        ledger.append(&entry("b")).unwrap();
        let moved = ledger
            .publish_checkpoint(&signer(), "moved-log", &force())
            .unwrap()
            .unwrap();
        assert_eq!(moved.prev_size, 0);
    }
}

#[test]
fn unsigned_and_bookkeeping_entries_do_not_make_open_fail() {
    use capsule_evidence::capsule::seal;
    use capsule_evidence::sql_ledger::DIRECTORY_NAME;

    let dir = tempfile::tempdir().unwrap();
    let options = || StoreOptions {
        admit: vec![RecordClass::UNSIGNED_CAPSULE, RecordClass::ENTRY],
        any_signer: true,
        ..StoreOptions::default()
    };
    let capsule = seal(&common::capsule_input("open", 1, None)).unwrap();
    {
        let ledger = SqlLedger::new(
            SqliteEngine::open(dir.path(), DIRECTORY_NAME, true, options()).unwrap(),
        );
        ledger
            .append(&Record {
                capsule_id: capsule["capsule_id"].as_str().unwrap().to_string(),
                class: RecordClass::UNSIGNED_CAPSULE,
                capsule: capsule_evidence::capsule::payload_bytes(&capsule),
                producer_envelope: Vec::new(),
                artifacts: Vec::new(),
            })
            .unwrap();
        ledger.append(&entry("not json at all \u{0}")).unwrap();
        ledger
            .append(&Record {
                capsule_id: "cd".repeat(32),
                class: RecordClass::ENTRY,
                capsule: br#"{"kind":"checkpoint_stamp","v":1}"#.to_vec(),
                producer_envelope: Vec::new(),
                artifacts: Vec::new(),
            })
            .unwrap();
    }
    // Opening replays nothing, so none of the three can make it fail, and
    // every one reads back as stored.
    let reopened =
        SqlLedger::new(SqliteEngine::open(dir.path(), DIRECTORY_NAME, false, options()).unwrap());
    assert_eq!(reopened.count().unwrap(), 3);
    let all = reopened.entries(0, 10).unwrap();
    assert_eq!(all[0].record.class, RecordClass::UNSIGNED_CAPSULE);
    assert_eq!(all[1].record.capsule, "not json at all \u{0}".as_bytes());
    assert_eq!(reopened.known_capsule_ids().unwrap().len(), 1);
}

#[test]
fn an_entry_that_only_names_the_stamp_kind_is_not_bookkeeping() {
    use capsule_evidence::sql_ledger::CheckpointOptions;
    use ed25519_dalek::SigningKey;

    let dir = tempfile::tempdir().unwrap();
    let ledger = open(dir.path());
    // Well-formed or not, this is opaque bytes naming a kind: it makes a checkpoint due.
    ledger
        .append(&Record {
            capsule_id: "ab".repeat(32),
            class: RecordClass::ENTRY,
            capsule: br#"{"kind":"checkpoint_stamp","capsule_id":"abababababababababababababababababababababababababababababababab"}"#.to_vec(),
            producer_envelope: Vec::new(),
            artifacts: Vec::new(),
        })
        .unwrap();
    let force = CheckpointOptions {
        force: true,
        ..CheckpointOptions::default()
    };
    let signer = SigningKey::from_bytes(&[9u8; 32]);
    assert!(ledger
        .publish_checkpoint(&signer, "public-log", &force)
        .unwrap()
        .is_some());
}

#[test]
fn a_malformed_backfill_is_not_bookkeeping() {
    use capsule_evidence::sql_ledger::CheckpointOptions;
    use ed25519_dalek::SigningKey;

    let digest = "cd".repeat(32);
    // Each body has a valid id for its two members but a witness the Python
    // ledger refuses (no members; a member of the wrong type).
    for witness in [
        serde_json::json!({}),
        serde_json::json!({"ts_url": "u", "entry_hash": "h", "receipt_b64": "r", "leaf_index": "1", "tree_size": 1}),
    ] {
        let body = serde_json::json!({ "checkpoint_entry_digest": digest, "witness": witness });
        let id = hex::encode(Sha256::digest(serde_json::to_vec(&body).unwrap()));
        let line = serde_json::json!({
            "capsule_id": id,
            "kind": "checkpoint_witness_backfill",
            "checkpoint_entry_digest": digest,
            "witness": witness,
        });
        let dir = tempfile::tempdir().unwrap();
        let ledger = open(dir.path());
        ledger
            .append(&Record {
                capsule_id: id,
                class: RecordClass::ENTRY,
                capsule: serde_json::to_vec(&line).unwrap(),
                producer_envelope: Vec::new(),
                artifacts: Vec::new(),
            })
            .unwrap();
        let force = CheckpointOptions {
            force: true,
            ..CheckpointOptions::default()
        };
        assert!(
            ledger
                .publish_checkpoint(&SigningKey::from_bytes(&[9u8; 32]), "public-log", &force)
                .unwrap()
                .is_some(),
            "{witness}"
        );
    }
}

/// A COSE_Sign1 statement under algorithm `alg` with a 32-byte key id and a
/// signature of `size` zero bytes, as hex.
fn statement_with(alg: i64, size: usize) -> String {
    use coset::{CoseSign1Builder, Header, RegisteredLabelWithPrivate, TaggedCborSerializable};

    let sign1 = CoseSign1Builder::new()
        .protected(Header {
            alg: Some(RegisteredLabelWithPrivate::PrivateUse(alg)),
            key_id: vec![7u8; 32],
            ..Default::default()
        })
        .signature(vec![0u8; size])
        .build();
    hex::encode(sign1.to_tagged_vec().unwrap())
}

/// Whether `line`, a stamp carrying `forged` as its checkpoint, makes a
/// checkpoint due (it is then not bookkeeping).
fn counts_towards_the_cadence(
    mut line: serde_json::Value,
    forged: &cll::checkpoint::CheckpointRecord,
    signer: &ed25519_dalek::SigningKey,
) -> bool {
    use capsule_evidence::sql_ledger::CheckpointOptions;

    line["checkpoint"] = serde_json::to_value(forged).unwrap();
    line["capsule_id"] = forged.entry_digest().into();
    let dir = tempfile::tempdir().unwrap();
    let ledger = open(dir.path());
    ledger
        .append(&Record {
            capsule_id: forged.entry_digest(),
            class: RecordClass::ENTRY,
            capsule: serde_json::to_vec(&line).unwrap(),
            producer_envelope: Vec::new(),
            artifacts: Vec::new(),
        })
        .unwrap();
    let force = CheckpointOptions {
        force: true,
        ..CheckpointOptions::default()
    };
    ledger
        .publish_checkpoint(signer, "public-log", &force)
        .unwrap()
        .is_some()
}

#[test]
fn a_stamp_whose_signature_does_not_verify_is_not_bookkeeping() {
    use capsule_evidence::sql_ledger::CheckpointOptions;
    use cll::checkpoint::CheckpointRecord;
    use ed25519_dalek::SigningKey;

    let force = CheckpointOptions {
        force: true,
        ..CheckpointOptions::default()
    };
    let signer = SigningKey::from_bytes(&[9u8; 32]);
    let source_dir = tempfile::tempdir().unwrap();
    let source = open(source_dir.path());
    source.append(&entry("a")).unwrap();
    source
        .publish_checkpoint(&signer, "public-log", &force)
        .unwrap()
        .unwrap();
    let stamp = source.entries(0, 10).unwrap().pop().unwrap().record;
    let mut line: serde_json::Value = serde_json::from_slice(&stamp.capsule).unwrap();
    assert_eq!(line["kind"], "checkpoint_stamp");
    let stamp_line = line.clone();

    // The stamp as written is bookkeeping: alone, it makes nothing due.
    let control_dir = tempfile::tempdir().unwrap();
    let control = open(control_dir.path());
    control.append(&stamp).unwrap();
    assert!(control
        .publish_checkpoint(&signer, "public-log", &force)
        .unwrap()
        .is_none());

    // The same stamp with a changed signature and its id recomputed is not.
    let mut forged: CheckpointRecord = serde_json::from_value(line["checkpoint"].clone()).unwrap();
    forged.signature = "00".repeat(64);
    line["checkpoint"] = serde_json::to_value(&forged).unwrap();
    line["capsule_id"] = forged.entry_digest().into();
    line.as_object_mut().unwrap().remove("checkpoint_cose");
    // Keeping the original COSE statement does not rescue a forged record signature.
    let forged_with_cose = {
        let mut kept = line.clone();
        kept["checkpoint_cose"] = stamp_line["checkpoint_cose"].clone();
        kept
    };
    assert!(counts_towards_the_cadence(
        forged_with_cose,
        &forged,
        &signer
    ));

    // An ML-DSA statement with the right sizes but no checkpoint payload is not a
    // stamp: the library requires the payload before it will name only a missing
    // key. Neither is a wrong signature size or an unknown algorithm.
    let mut ml = line.clone();
    for (alg, size) in [(-49, 3309), (-49, 8), (-7, 3309)] {
        ml["checkpoint_cose"] = statement_with(alg, size).into();
        assert!(
            counts_towards_the_cadence(ml.clone(), &forged, &signer),
            "alg {alg}, signature of {size} bytes"
        );
    }

    // A real statement re-labelled ML-DSA (its claims and kid intact, its
    // signature not one) is not a stamp: an ML-DSA statement is bookkeeping only
    // when a trusted key verifies it, and the ledger here trusts none.
    let relabelled = {
        use coset::{
            iana::Algorithm, CoseSign1, RegisteredLabelWithPrivate, TaggedCborSerializable,
        };
        let original = hex::decode(stamp_line["checkpoint_cose"].as_str().unwrap()).unwrap();
        let mut sign1 = CoseSign1::from_tagged_slice(&original).unwrap();
        sign1.protected.header.alg =
            Some(RegisteredLabelWithPrivate::Assigned(Algorithm::ML_DSA_65));
        sign1.protected.original_data = None;
        sign1.signature = vec![0u8; 3309];
        hex::encode(sign1.to_tagged_vec().unwrap())
    };
    let own: CheckpointRecord = serde_json::from_value(stamp_line["checkpoint"].clone()).unwrap();
    let mut ml_line = stamp_line.clone();
    ml_line["checkpoint_cose"] = relabelled.into();
    assert!(counts_towards_the_cadence(ml_line.clone(), &own, &signer));
    let mut other = own.clone();
    other.mmr_size += 1;
    assert!(counts_towards_the_cadence(ml_line.clone(), &other, &signer));
    let mut elsewhere = own.clone();
    elsewhere.key_id = "ab".repeat(32);
    assert!(counts_towards_the_cadence(
        ml_line.clone(),
        &elsewhere,
        &signer
    ));

    // Two ledgers, one key, the same size: the other ledger's checkpoint (another
    // log id, or the same log id over other content, so another root and time)
    // is not covered by this statement. Every field of the statement is compared.
    for (log_id, content) in [("another-log", "a"), ("public-log", "b")] {
        let other_dir = tempfile::tempdir().unwrap();
        let other_ledger = open(other_dir.path());
        other_ledger.append(&entry(content)).unwrap();
        other_ledger
            .publish_checkpoint(&signer, log_id, &force)
            .unwrap()
            .unwrap();
        let other_stamp = other_ledger.entries(0, 10).unwrap().pop().unwrap().record;
        let other_line: serde_json::Value = serde_json::from_slice(&other_stamp.capsule).unwrap();
        let theirs: CheckpointRecord =
            serde_json::from_value(other_line["checkpoint"].clone()).unwrap();
        assert_eq!(
            (theirs.mmr_size, theirs.prev_size, &theirs.key_id),
            (own.mmr_size, own.prev_size, &own.key_id)
        );
        assert!(
            counts_towards_the_cadence(ml_line.clone(), &theirs, &signer),
            "{log_id}/{content}"
        );
    }
    // The same statement and the same record, with only the timestamp changed.
    let mut later = own.clone();
    later.timestamp = "2999-01-01T00:00:00Z".into();
    assert!(counts_towards_the_cadence(ml_line, &later, &signer));

    let tampered_dir = tempfile::tempdir().unwrap();
    let tampered = open(tampered_dir.path());
    tampered
        .append(&Record {
            capsule_id: forged.entry_digest(),
            class: RecordClass::ENTRY,
            capsule: serde_json::to_vec(&line).unwrap(),
            producer_envelope: Vec::new(),
            artifacts: Vec::new(),
        })
        .unwrap();
    assert!(tampered
        .publish_checkpoint(&signer, "public-log", &force)
        .unwrap()
        .is_some());
}

#[test]
fn a_path_whose_in_place_import_was_interrupted_takes_no_new_ledger() {
    let parent = tempfile::tempdir().unwrap();
    let backup = parent.path().join("capsule-ledger.pre-sql");
    std::fs::create_dir(&backup).unwrap();
    std::fs::write(backup.join("manifest.json"), b"{}").unwrap();
    let options = StoreOptions {
        admit: vec![RecordClass::ENTRY],
        any_signer: true,
        ..StoreOptions::default()
    };
    let refused = SqliteEngine::open(&parent.path().join("capsule-ledger"), NAME, true, options);
    assert!(matches!(refused, Err(SqlLedgerError::Refused(m)) if m.contains("interrupted")));
    assert!(!parent.path().join("capsule-ledger").exists());
}

#[test]
fn a_dotdot_spelling_of_a_path_in_the_gap_is_refused_too() {
    let parent = tempfile::tempdir().unwrap();
    let backup = parent.path().join("capsule-ledger.pre-sql");
    std::fs::create_dir(&backup).unwrap();
    std::fs::write(backup.join("manifest.json"), b"{}").unwrap();
    let real = parent.path().join("capsule-ledger");
    std::fs::create_dir_all(real.join("child")).unwrap();
    let options = StoreOptions {
        admit: vec![RecordClass::ENTRY],
        any_signer: true,
        ..StoreOptions::default()
    };
    let refused = SqliteEngine::open(&real.join("child").join(".."), NAME, true, options);
    assert!(matches!(refused, Err(SqlLedgerError::Refused(m)) if m.contains("interrupted")));
    assert!(!real.join("ledger.db").exists());
}

#[test]
fn a_path_through_a_missing_directory_is_refused_once_it_resolves() {
    let parent = tempfile::tempdir().unwrap();
    let backup = parent.path().join("capsule-ledger.pre-sql");
    std::fs::create_dir(&backup).unwrap();
    std::fs::write(backup.join("manifest.json"), b"{}").unwrap();
    let path = parent
        .path()
        .join("missing")
        .join("..")
        .join("capsule-ledger");
    let options = StoreOptions {
        admit: vec![RecordClass::ENTRY],
        any_signer: true,
        ..StoreOptions::default()
    };
    let refused = SqliteEngine::open(&path, NAME, true, options);
    assert!(matches!(refused, Err(SqlLedgerError::Refused(m)) if m.contains("interrupted")));
    assert!(!parent
        .path()
        .join("capsule-ledger")
        .join("ledger.db")
        .exists());
}

#[test]
fn an_ml_dsa_stamp_is_bookkeeping_only_under_a_trusted_key() {
    use capsule_evidence::checkpoint::CheckpointTrustedKey;
    use capsule_evidence::mldsa::MlDsaSigningKey;
    use capsule_evidence::sql_ledger::CheckpointOptions;
    use cll::checkpoint::CheckpointSigner;
    use ed25519_dalek::SigningKey;

    let force = CheckpointOptions {
        force: true,
        ..CheckpointOptions::default()
    };
    let ml = MlDsaSigningKey::from_seed(-49, &[5u8; 32]).unwrap();
    let ed = SigningKey::from_bytes(&[9u8; 32]);
    let source_dir = tempfile::tempdir().unwrap();
    let source = open(source_dir.path());
    source.append(&entry("a")).unwrap();
    let cut = source
        .publish_checkpoint(&ml, "public-log", &force)
        .unwrap()
        .unwrap();
    assert_eq!(cut.key_id, CheckpointSigner::key_id(&ml));
    let stamp = source.entries(0, 10).unwrap().pop().unwrap().record;
    let line: serde_json::Value = serde_json::from_slice(&stamp.capsule).unwrap();
    assert_eq!(line["kind"], "checkpoint_stamp");

    // Whether a ledger holding only the stamp has anything due to publish.
    let due = |ledger: SqlLedger<SqliteEngine>, record: &Record, signer: &dyn CheckpointSigner| {
        ledger.append(record).unwrap();
        ledger
            .publish_checkpoint(signer, "public-log", &force)
            .unwrap()
            .is_some()
    };
    let trusted = [CheckpointTrustedKey {
        log_id: "public-log".into(),
        public_key: ml.public_key().to_vec(),
    }];

    // Its own signer reads it back: bookkeeping.
    let dir = tempfile::tempdir().unwrap();
    assert!(!due(open(dir.path()), &stamp, &ml));
    // Another signer, the key trusted: bookkeeping.
    let dir = tempfile::tempdir().unwrap();
    assert!(!due(
        open(dir.path()).with_trusted_checkpoint_keys(&trusted),
        &stamp,
        &ed
    ));
    // Another signer, no key trusted: an entry like any other.
    let dir = tempfile::tempdir().unwrap();
    assert!(due(open(dir.path()), &stamp, &ed));
    // The key trusted for another log: not covered.
    let elsewhere = [CheckpointTrustedKey {
        log_id: "another-log".into(),
        public_key: ml.public_key().to_vec(),
    }];
    let dir = tempfile::tempdir().unwrap();
    assert!(due(
        open(dir.path()).with_trusted_checkpoint_keys(&elsewhere),
        &stamp,
        &ed
    ));

    // The JSON record's signature changed (its id recomputed), the COSE
    // statement intact: the record must verify too, as in the Python ledger.
    let mut forged: cll::checkpoint::CheckpointRecord =
        serde_json::from_value(line["checkpoint"].clone()).unwrap();
    let mut signature = hex::decode(&forged.signature).unwrap();
    signature[0] ^= 1;
    forged.signature = hex::encode(signature);
    let mut forged_line = line.clone();
    forged_line["checkpoint"] = serde_json::to_value(&forged).unwrap();
    forged_line["capsule_id"] = forged.entry_digest().into();
    let forged_record = Record {
        capsule_id: forged.entry_digest(),
        class: RecordClass::ENTRY,
        capsule: serde_json::to_vec(&forged_line).unwrap(),
        producer_envelope: Vec::new(),
        artifacts: Vec::new(),
    };
    let dir = tempfile::tempdir().unwrap();
    assert!(due(
        open(dir.path()).with_trusted_checkpoint_keys(&trusted),
        &forged_record,
        &ed
    ));
}
