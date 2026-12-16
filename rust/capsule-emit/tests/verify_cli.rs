//! Self-contained (no external env vars, no Python) regression test for the
//! `verify_capsule` offline verification CLI: builds a small
//! chained, ledgered stream with this crate's own APIs, then shells out to
//! the COMPILED BINARY (not the library functions directly) so this
//! actually exercises the CLI wiring -- argument parsing, file I/O, JSON
//! output shape, exit codes -- not just the library call underneath it.

mod common;

use capsule_evidence::capsule::{seal, CapsuleInput, ChainLink};
use capsule_evidence::cose::{build_signed_statement, SignedStatementInput};
use capsule_evidence::keys::KeyPair;
use capsule_evidence::ledger::Ledger;
use serde_json::Value;
use std::process::Command;

fn sample_input(seed: &str, chain: Option<ChainLink>) -> CapsuleInput {
    common::capsule_input(&format!("verify-cli-{seed}"), 0, chain)
}

fn cli() -> &'static str {
    env!("CARGO_BIN_EXE_verify_capsule")
}

#[test]
fn cli_verifies_a_genuine_chained_ledgered_capsule() {
    let dir = tempfile::tempdir().unwrap();
    let ledger_dir = dir.path().join("ledger");
    let keys = KeyPair::generate();
    let pubkey_path = dir.path().join("pub.pem");
    std::fs::write(&pubkey_path, keys.public_key_pem()).unwrap();

    let (mut ledger, _) = Ledger::open(&ledger_dir).unwrap();

    let c1 = seal(&sample_input("1", None)).unwrap();
    let c1_id = c1["capsule_id"].as_str().unwrap().to_string();
    let p1 = capsule_evidence::capsule::payload_bytes(&c1);
    let s1 = build_signed_statement(
        &SignedStatementInput {
            payload: &p1,
            issuer: "node",
            subject: &c1_id,
            content_type: "application/vnd.agent-action-capsule+json",
        },
        &keys.signing_key,
    );
    ledger.append(&c1, &s1).unwrap();

    let c2 = seal(&sample_input(
        "2",
        Some(ChainLink {
            parent_capsule_id: c1_id.clone(),
            relation: "follows".to_string(),
        }),
    ))
    .unwrap();
    let c2_id = c2["capsule_id"].as_str().unwrap().to_string();
    let p2 = capsule_evidence::capsule::payload_bytes(&c2);
    let s2 = build_signed_statement(
        &SignedStatementInput {
            payload: &p2,
            issuer: "node",
            subject: &c2_id,
            content_type: "application/vnd.agent-action-capsule+json",
        },
        &keys.signing_key,
    );
    ledger.append(&c2, &s2).unwrap();
    drop(ledger);

    let capsule_path = dir.path().join("c2.json");
    let statement_path = dir.path().join("c2.cose");
    std::fs::write(&capsule_path, &p2).unwrap();
    std::fs::write(&statement_path, &s2).unwrap();

    // Without a ledger_dir: chain-parent membership is unchecked (info,
    // non-gating) -- still overall ok, matching agent_action_capsule.verify
    // Check 6's no-store behavior.
    let out = Command::new(cli())
        .args([&capsule_path, &statement_path, &pubkey_path])
        .output()
        .unwrap();
    assert!(out.status.success(), "{:?}", out);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["capsule_id"], c2_id);

    // With the ledger_dir: chain-parent membership IS checked, and c1 is in
    // it -- still ok.
    let out2 = Command::new(cli())
        .args([&capsule_path, &statement_path, &pubkey_path, &ledger_dir])
        .output()
        .unwrap();
    assert!(out2.status.success(), "{:?}", out2);
    let v2: Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(v2["ok"], true, "{v2}");
    assert_eq!(v2["chain_ok"], true, "{v2}");
}

#[test]
fn cli_rejects_tampered_statement_and_reports_nonzero_exit() {
    let dir = tempfile::tempdir().unwrap();
    let keys = KeyPair::generate();
    let pubkey_path = dir.path().join("pub.pem");
    std::fs::write(&pubkey_path, keys.public_key_pem()).unwrap();

    let c1 = seal(&sample_input("1", None)).unwrap();
    let c1_id = c1["capsule_id"].as_str().unwrap().to_string();
    let p1 = capsule_evidence::capsule::payload_bytes(&c1);
    let mut s1 = build_signed_statement(
        &SignedStatementInput {
            payload: &p1,
            issuer: "node",
            subject: &c1_id,
            content_type: "application/vnd.agent-action-capsule+json",
        },
        &keys.signing_key,
    );
    let flip_at = s1.len() - 5;
    s1[flip_at] ^= 0x01;

    let capsule_path = dir.path().join("c1.json");
    let statement_path = dir.path().join("c1.cose");
    std::fs::write(&capsule_path, &p1).unwrap();
    std::fs::write(&statement_path, &s1).unwrap();

    let out = Command::new(cli())
        .args([&capsule_path, &statement_path, &pubkey_path])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], false, "{v}");
    assert_eq!(v["cose_ok"], false, "{v}");
}

/// The same chain-parent check, against a SQL ledger read through the ledger
/// contract (`ledger.db`), with a stamp-like `entry` beside the capsule that
/// must not count as a capsule.
#[cfg(feature = "sqlite")]
#[test]
fn cli_checks_chain_parents_against_a_sql_ledger() {
    use capsule_evidence::sql_ledger::sqlite::SqliteEngine;
    use capsule_evidence::sql_ledger::{SqlLedger, DIRECTORY_NAME};
    use capsule_evidence_artifact::{Record, RecordClass, StoreOptions};

    let dir = tempfile::tempdir().unwrap();
    let keys = KeyPair::generate();
    let pubkey_path = dir.path().join("pub.pem");
    std::fs::write(&pubkey_path, keys.public_key_pem()).unwrap();

    let c1 = seal(&sample_input("sql-1", None)).unwrap();
    let c1_id = c1["capsule_id"].as_str().unwrap().to_string();
    let c2 = seal(&sample_input(
        "sql-2",
        Some(ChainLink {
            parent_capsule_id: c1_id.clone(),
            relation: "follows".to_string(),
        }),
    ))
    .unwrap();
    let c2_id = c2["capsule_id"].as_str().unwrap().to_string();
    let p2 = capsule_evidence::capsule::payload_bytes(&c2);
    let s2 = build_signed_statement(
        &SignedStatementInput {
            payload: &p2,
            issuer: "node",
            subject: &c2_id,
            content_type: "application/vnd.agent-action-capsule+json",
        },
        &keys.signing_key,
    );
    let capsule_path = dir.path().join("c2.json");
    let statement_path = dir.path().join("c2.cose");
    std::fs::write(&capsule_path, &p2).unwrap();
    std::fs::write(&statement_path, &s2).unwrap();

    let options = StoreOptions {
        admit: vec![RecordClass::UNSIGNED_CAPSULE, RecordClass::ENTRY],
        any_signer: true,
        ..StoreOptions::default()
    };
    let make = |name: &str, with_parent: bool| {
        let ledger_dir = dir.path().join(name);
        let ledger = SqlLedger::new(
            SqliteEngine::open(&ledger_dir, DIRECTORY_NAME, true, options.clone()).unwrap(),
        );
        if with_parent {
            ledger
                .append(&Record {
                    capsule_id: c1_id.clone(),
                    class: RecordClass::UNSIGNED_CAPSULE,
                    capsule: capsule_evidence::capsule::payload_bytes(&c1),
                    producer_envelope: Vec::new(),
                    artifacts: Vec::new(),
                })
                .unwrap();
        }
        // An opaque entry whose id is the parent's would not make it a capsule.
        let stamp = serde_json::json!({"kind": "checkpoint_stamp"});
        ledger
            .append(&Record {
                capsule_id: "ab".repeat(32),
                class: RecordClass::ENTRY,
                capsule: serde_json::to_vec(&stamp).unwrap(),
                producer_envelope: Vec::new(),
                artifacts: Vec::new(),
            })
            .unwrap();
        ledger_dir
    };
    let run = |ledger_dir: &std::path::Path| -> Value {
        let out = Command::new(cli())
            .args([&capsule_path, &statement_path, &pubkey_path])
            .arg(ledger_dir)
            .output()
            .unwrap();
        serde_json::from_slice(&out.stdout).unwrap()
    };

    let with = run(&make("with-parent", true));
    assert_eq!(with["ok"], true, "{with}");
    assert_eq!(with["chain_ok"], true, "{with}");
    let without = run(&make("without-parent", false));
    assert_eq!(without["chain_ok"], false, "{without}");
}
