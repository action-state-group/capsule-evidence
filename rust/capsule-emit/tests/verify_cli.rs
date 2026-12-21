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

// ---------------------------------------------------------------------------
// ML-DSA public keys
// ---------------------------------------------------------------------------

use agent_action_capsule::cosekey;
use capsule_evidence::capsule::{seal_local_record, LocalRecordHeader};
use capsule_evidence::cose::{build_signed_statement_with, ProducerSigner};
use capsule_evidence::keys::ml_dsa_public_key_pem;
use capsule_evidence::ledger::counterparty_citation_keys;
use capsule_evidence::mldsa::MlDsaSigningKey;
use std::path::{Path, PathBuf};

const CONTENT_TYPE: &str = "application/vnd.agent-action-capsule+json";

fn ml_key(alg: i64, fill: u8) -> MlDsaSigningKey {
    MlDsaSigningKey::from_seed(alg, &[fill; 32]).unwrap()
}

struct Files {
    capsule: PathBuf,
    statement: PathBuf,
    capsule_id: String,
}

/// A capsule and its statement signed by `signer`, written under `dir`.
fn signed_files(
    dir: &Path,
    seed: &str,
    chain: Option<ChainLink>,
    signer: &MlDsaSigningKey,
) -> (Files, Value, Vec<u8>) {
    let capsule = seal(&sample_input(seed, chain)).unwrap();
    let id = capsule["capsule_id"].as_str().unwrap().to_string();
    let payload = capsule_evidence::capsule::payload_bytes(&capsule);
    let statement = build_signed_statement_with(
        &SignedStatementInput {
            payload: &payload,
            issuer: "node",
            subject: &id,
            content_type: CONTENT_TYPE,
        },
        signer,
    )
    .unwrap();
    let capsule_path = dir.join(format!("{seed}.json"));
    let statement_path = dir.join(format!("{seed}.cose"));
    std::fs::write(&capsule_path, &payload).unwrap();
    std::fs::write(&statement_path, &statement).unwrap();
    (
        Files {
            capsule: capsule_path,
            statement: statement_path,
            capsule_id: id,
        },
        capsule,
        statement,
    )
}

fn write_pub(dir: &Path, name: &str, pem: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, pem).unwrap();
    path
}

fn run_cli(args: &[&Path]) -> (bool, Value) {
    let out = Command::new(cli()).args(args).output().unwrap();
    let v: Value =
        serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("not JSON ({e}): {:?}", out));
    (out.status.success(), v)
}

#[test]
fn cli_verifies_ml_dsa_65_and_87_statements() {
    for (alg, fill) in [(cosekey::ALG_MLDSA65, 65u8), (cosekey::ALG_MLDSA87, 87u8)] {
        let dir = tempfile::tempdir().unwrap();
        let signer = ml_key(alg, fill);
        let (files, _, _) = signed_files(dir.path(), "ml", None, &signer);
        let pem = ml_dsa_public_key_pem(signer.public_key()).unwrap();
        let pubkey = write_pub(dir.path(), "pub.pem", &pem);
        let (ok, v) = run_cli(&[&files.capsule, &files.statement, &pubkey]);
        assert!(ok, "alg {alg}: {v}");
        assert_eq!(v["ok"], true, "alg {alg}: {v}");
        assert_eq!(v["cose_ok"], true, "alg {alg}: {v}");
        assert_eq!(v["capsule_id"], files.capsule_id);
    }
}

#[test]
fn cli_refuses_an_ml_dsa_statement_under_another_key() {
    let dir = tempfile::tempdir().unwrap();
    let signer = ml_key(cosekey::ALG_MLDSA65, 65);
    let other = ml_key(cosekey::ALG_MLDSA65, 66);
    let (files, _, _) = signed_files(dir.path(), "ml", None, &signer);
    let wrong_alg = ml_key(cosekey::ALG_MLDSA87, 87);
    for (name, key) in [("other.pem", &other), ("wrong-alg.pem", &wrong_alg)] {
        let pubkey = write_pub(
            dir.path(),
            name,
            &ml_dsa_public_key_pem(key.public_key()).unwrap(),
        );
        let (ok, v) = run_cli(&[&files.capsule, &files.statement, &pubkey]);
        assert!(!ok, "{name}: {v}");
        assert_eq!(v["cose_ok"], false, "{name}: {v}");
    }
    // An Ed25519 key does not verify an ML-DSA statement either.
    let ed = write_pub(dir.path(), "ed.pem", &KeyPair::generate().public_key_pem());
    let (ok, v) = run_cli(&[&files.capsule, &files.statement, &ed]);
    assert!(!ok && v["cose_ok"] == false, "{v}");
}

#[test]
fn cli_opens_a_ledger_holding_ml_dsa_lines_with_the_producer_key() {
    for (alg, fill) in [(cosekey::ALG_MLDSA65, 65u8), (cosekey::ALG_MLDSA87, 87u8)] {
        ledger_case(alg, fill);
    }
}

fn ledger_case(alg: i64, fill: u8) {
    let dir = tempfile::tempdir().unwrap();
    let ledger_dir = dir.path().join("ledger");
    let signer = ml_key(alg, fill);
    let pubkey = write_pub(
        dir.path(),
        "pub.pem",
        &ml_dsa_public_key_pem(signer.public_key()).unwrap(),
    );
    // A ledger line signed with ML-DSA carries its producer envelope.
    let record = |n: usize, chain: Option<ChainLink>| {
        let mut blocks = serde_json::Map::new();
        blocks.insert("observed".into(), serde_json::json!({ "n": n }));
        let capsule = seal_local_record(
            &LocalRecordHeader {
                operator: "example-operator",
                developer: "capsule-emit/verify-cli",
                provider: "example-provider",
                model_id: "example-model",
            },
            format!("example/verify-cli/{n:08}"),
            blocks,
            None,
            chain,
            &signer,
        )
        .unwrap();
        let payload = capsule_evidence::capsule::payload_bytes(&capsule);
        let id = capsule["capsule_id"].as_str().unwrap().to_string();
        let statement = build_signed_statement_with(
            &SignedStatementInput {
                payload: &payload,
                issuer: "node",
                subject: &id,
                content_type: CONTENT_TYPE,
            },
            &signer,
        )
        .unwrap();
        (capsule, id, payload, statement)
    };
    let (c1, id1, _, s1) = record(1, None);
    let (c2, _, p2, s2) = record(
        2,
        Some(ChainLink {
            parent_capsule_id: id1,
            relation: "follows".to_string(),
        }),
    );
    let capsule_path = dir.path().join("m2.json");
    let statement_path = dir.path().join("m2.cose");
    std::fs::write(&capsule_path, &p2).unwrap();
    std::fs::write(&statement_path, &s2).unwrap();
    {
        let (mut ledger, _) = Ledger::open_with_keys(
            &ledger_dir,
            counterparty_citation_keys,
            &[signer.cose_key()],
        )
        .unwrap();
        ledger.append(&c1, &s1).unwrap();
        ledger.append(&c2, &s2).unwrap();
    }
    let (ok, v) = run_cli(&[&capsule_path, &statement_path, &pubkey, &ledger_dir]);
    assert!(ok, "{v}");
    assert_eq!(v["chain_ok"], true, "{v}");
}

#[test]
fn cli_refuses_a_malformed_or_mismatched_public_key() {
    use ed25519_dalek::pkcs8::spki::der::asn1::{BitString, Null};
    use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
    use ed25519_dalek::pkcs8::spki::der::{Any, EncodePem};
    use ed25519_dalek::pkcs8::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};

    let dir = tempfile::tempdir().unwrap();
    let signer = ml_key(cosekey::ALG_MLDSA65, 65);
    let (files, _, _) = signed_files(dir.path(), "ml", None, &signer);
    let raw = signer.public_key().to_vec();
    let spki = |oid: &str, parameters: Option<Any>, bits: BitString| {
        SubjectPublicKeyInfoOwned {
            algorithm: AlgorithmIdentifierOwned {
                oid: oid.parse().unwrap(),
                parameters,
            },
            subject_public_key: bits,
        }
        .to_pem(LineEnding::LF)
        .unwrap()
    };
    let oid65 = "2.16.840.1.101.3.4.3.18";
    let oid87 = "2.16.840.1.101.3.4.3.19";
    let cases = [
        // The -87 OID over a -65 length key.
        (
            "oid-mismatch",
            spki(oid87, None, BitString::from_bytes(&raw).unwrap()),
        ),
        // Explicit NULL parameters (RFC 9881 section 2: absent).
        (
            "null-parameters",
            spki(
                oid65,
                Some(Any::from(Null)),
                BitString::from_bytes(&raw).unwrap(),
            ),
        ),
        // Three unused bits in the bit string.
        (
            "unused-bits",
            spki(oid65, None, BitString::new(3, raw.clone()).unwrap()),
        ),
        // A truncated key.
        (
            "short-key",
            spki(oid65, None, BitString::from_bytes(&raw[..100]).unwrap()),
        ),
        (
            "not-a-key",
            "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n".to_string(),
        ),
    ];
    for (name, pem) in cases {
        let pubkey = write_pub(dir.path(), &format!("{name}.pem"), &pem);
        let (ok, v) = run_cli(&[&files.capsule, &files.statement, &pubkey]);
        assert!(!ok, "{name}: {v}");
        let err = v["error"].as_str().unwrap_or_default();
        assert!(err.starts_with("load pubkey"), "{name}: {v}");
    }
}

/// The CLI's JSON for an Ed25519 key is what `verify_offline` reports, field
/// for field, for a valid, a tampered and a malformed statement.
#[test]
fn cli_output_for_an_ed25519_key_matches_verify_offline() {
    let dir = tempfile::tempdir().unwrap();
    let keys = KeyPair::generate();
    let pubkey = write_pub(dir.path(), "pub.pem", &keys.public_key_pem());
    let capsule = seal(&sample_input("e", None)).unwrap();
    let id = capsule["capsule_id"].as_str().unwrap().to_string();
    let payload = capsule_evidence::capsule::payload_bytes(&capsule);
    let good = build_signed_statement(
        &SignedStatementInput {
            payload: &payload,
            issuer: "node",
            subject: &id,
            content_type: CONTENT_TYPE,
        },
        &keys.signing_key,
    );
    let mut tampered = good.clone();
    let at = tampered.len() - 5;
    tampered[at] ^= 1;
    let capsule_path = dir.path().join("e.json");
    std::fs::write(&capsule_path, &payload).unwrap();
    let decoded = capsule_evidence::jcs::decode_record(&payload).unwrap();
    for (name, statement) in [
        ("valid", good),
        ("tampered", tampered),
        ("malformed", b"not cose".to_vec()),
    ] {
        let statement_path = dir.path().join(format!("{name}.cose"));
        std::fs::write(&statement_path, &statement).unwrap();
        let out = Command::new(cli())
            .args([&capsule_path, &statement_path, &pubkey])
            .output()
            .unwrap();
        let report = capsule_evidence::verify::verify_offline(
            &decoded,
            &statement,
            &keys.verifying_key(),
            None,
        );
        // The line the CLI printed before ML-DSA keys: the same fields of the
        // Ed25519-only verifier's report, serialized the same way.
        let expected = serde_json::json!({
            "ok": report.ok(),
            "capsule_id_ok": report.capsule_id_ok,
            "cose_ok": report.cose_ok,
            "payload_matches_capsule": report.payload_matches_capsule,
            "subject_matches_capsule_id": report.subject_matches_capsule_id,
            "chain_ok": report.chain_ok,
            "capsule_id": report.capsule_id,
            "findings": report.findings,
            "error": Value::Null,
        });
        let want = format!("{}\n", serde_json::to_string(&expected).unwrap());
        assert_eq!(String::from_utf8_lossy(&out.stdout), want, "{name}");
        assert_eq!(out.status.success(), report.ok(), "{name}");
        assert_eq!(
            out.status.code(),
            Some(if report.ok() { 0 } else { 1 }),
            "{name}"
        );
    }
}
