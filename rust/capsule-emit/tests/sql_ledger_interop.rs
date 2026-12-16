//! Python writes a SQL ledger, Rust continues it, Python reads the result:
//! the roots agree and the checkpoint chain is one chain (#639).
//!
//! Runs when `CAPSULE_INTEROP_PYTHON` names a Python with capsule-evidence
//! installed (`pip install -e python`); without it the test says so and
//! passes nothing else, so CI sets it.
#![cfg(feature = "sqlite")]

use std::path::Path;
use std::process::Command;

use capsule_evidence::sql_ledger::sqlite::SqliteEngine;
use capsule_evidence::sql_ledger::{CheckpointOptions, SqlLedger, DIRECTORY_NAME};
use capsule_evidence_artifact::{Record, RecordClass, StoreOptions};
use ed25519_dalek::pkcs8::DecodePrivateKey;
use ed25519_dalek::SigningKey;
use serde_json::Value;
use sha2::{Digest, Sha256};

const SCRIPT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/scripts/sql_ledger_interop.py"
);

fn python(args: &[&str]) -> Option<Value> {
    let interpreter = std::env::var("CAPSULE_INTEROP_PYTHON").ok()?;
    let out = Command::new(interpreter)
        .arg("-I")
        .arg(SCRIPT)
        .args(args)
        .output()
        .expect("run python");
    assert!(
        out.status.success(),
        "python failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Some(serde_json::from_slice(&out.stdout).expect("one JSON object"))
}

fn open_rust(directory: &Path) -> SqlLedger<SqliteEngine> {
    let options = StoreOptions {
        admit: vec![RecordClass::UNSIGNED_CAPSULE, RecordClass::ENTRY],
        any_signer: true,
        max_record_bytes: capsule_evidence_artifact::MAX_RECORD_BYTES_CEILING,
    };
    SqlLedger::new(SqliteEngine::open(directory, DIRECTORY_NAME, false, options).unwrap())
}

#[test]
fn python_writes_rust_continues_python_reads() {
    if std::env::var("CAPSULE_INTEROP_PYTHON").is_err() {
        eprintln!("CAPSULE_INTEROP_PYTHON is not set: interop not run");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let ledger_dir = dir.path().join("ledger");
    let key_path = dir.path().join("key.pem");
    let (ledger_arg, key_arg) = (ledger_dir.to_str().unwrap(), key_path.to_str().unwrap());

    let written = python(&["write", ledger_arg, key_arg, "3"]).unwrap();
    let log_id = written["log_id"].as_str().unwrap().to_string();

    let key = SigningKey::from_pkcs8_pem(&std::fs::read_to_string(&key_path).unwrap()).unwrap();
    let ledger = open_rust(&ledger_dir);
    // Rust sees what Python wrote: three entries and the stamp.
    assert_eq!(ledger.count().unwrap(), written["count"].as_u64().unwrap());
    let state = ledger.checkpoint_state().unwrap();
    let seen = cll::checkpoint::verify_checkpoint_cose_offline(&state.checkpoint.unwrap().bytes);
    assert!(seen.ok);
    assert_eq!(
        seen.decoded.unwrap().root,
        written["root"].as_str().unwrap()
    );

    // Rust continues: a record, then a checkpoint extending Python's.
    let text = "rust-0";
    ledger
        .append(&Record {
            capsule_id: hex::encode(Sha256::digest(text.as_bytes())),
            class: RecordClass::ENTRY,
            capsule: text.as_bytes().to_vec(),
            producer_envelope: Vec::new(),
            artifacts: Vec::new(),
        })
        .unwrap();
    let options = CheckpointOptions {
        force: true,
        ..CheckpointOptions::default()
    };
    let next = ledger
        .publish_checkpoint(&key, &log_id, &options)
        .unwrap()
        .expect("an uncovered entry");
    assert_eq!(next.prev_size, written["mmr_size"].as_u64().unwrap());
    assert_eq!(next.prev_root, written["root"].as_str().unwrap());
    drop(ledger);

    // Python reads Rust's checkpoint and agrees on the root and the chain.
    let read = python(&["read", ledger_arg, key_arg]).unwrap();
    assert_eq!(read["ok"], true);
    assert_eq!(read["root"].as_str().unwrap(), next.root);
    assert_eq!(read["mmr_size"].as_u64().unwrap(), next.mmr_size);
    assert_eq!(read["prev_size"].as_u64().unwrap(), next.prev_size);
    assert_eq!(read["log_id"].as_str().unwrap(), log_id);
    assert_eq!(read["count"].as_u64().unwrap(), 6); // 3 + stamp + rust-0 + stamp
}

#[test]
fn python_default_signed_capsules_read_in_rust() {
    // A default `seal()` signs with ML-DSA-65 and the record keeps the producer
    // key; Rust reads it back without being handed a key.
    if std::env::var("CAPSULE_INTEROP_PYTHON").is_err() {
        eprintln!("CAPSULE_INTEROP_PYTHON is not set: interop not run");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let ledger_dir = dir.path().join("ledger");
    let key_path = dir.path().join("key.pem");
    let sealed = python(&[
        "seal",
        ledger_dir.to_str().unwrap(),
        key_path.to_str().unwrap(),
        "2",
    ])
    .unwrap();
    let mut expected: Vec<String> = sealed["ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    expected.sort();
    let ledger = open_rust(&ledger_dir);
    let mut known: Vec<String> = ledger.known_capsule_ids().unwrap().into_iter().collect();
    known.sort();
    assert_eq!(known, expected);
}

#[test]
fn a_python_ml_dsa_checkpoint_is_never_taken_for_no_chain() {
    // Rust is not given the ML-DSA key, so it cannot verify the stored
    // checkpoint; publishing a "first" checkpoint over it would fork the chain.
    if std::env::var("CAPSULE_INTEROP_PYTHON").is_err() {
        eprintln!("CAPSULE_INTEROP_PYTHON is not set: interop not run");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let ledger_dir = dir.path().join("ledger");
    let key_path = dir.path().join("key.pem");
    let (ledger_arg, key_arg) = (ledger_dir.to_str().unwrap(), key_path.to_str().unwrap());
    let written = python(&["write-mldsa", ledger_arg, key_arg, "2"]).unwrap();
    let log_id = written["log_id"].as_str().unwrap().to_string();
    let ledger = open_rust(&ledger_dir);
    ledger
        .append(&Record {
            capsule_id: hex::encode(Sha256::digest(b"rust-after")),
            class: RecordClass::ENTRY,
            capsule: b"rust-after".to_vec(),
            producer_envelope: Vec::new(),
            artifacts: Vec::new(),
        })
        .unwrap();
    let key = SigningKey::from_bytes(&[5u8; 32]);
    let options = CheckpointOptions {
        force: true,
        ..CheckpointOptions::default()
    };
    let count = ledger.count().unwrap();
    assert!(ledger.publish_checkpoint(&key, &log_id, &options).is_err());
    assert_eq!(ledger.count().unwrap(), count, "nothing was appended");
}
