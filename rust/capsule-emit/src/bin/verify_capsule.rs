//! Offline verification CLI. No network access: verifies a single capsule +
//! COSE_Sign1 statement against a public key (an Ed25519, ML-DSA-65 or
//! ML-DSA-87 SPKI PEM), optionally checking
//! chain-parent membership against a local ledger directory.
//!
//! Usage:
//!   verify_capsule <capsule.json> <statement.cose> <pubkey.pem> [ledger_dir]
//!
//! `pubkey.pem` is an Ed25519, ML-DSA-65 or ML-DSA-87 SPKI public key.
//!
//! Prints one JSON line (the same field names as
//! `tests/scripts/verify_rust_capsule.py`'s output, so the two are
//! diffable) and exits 0 iff the capsule verifies.

use capsule_evidence::keys::{load_public_key_pem, PublicKey};
use capsule_evidence::ledger::{counterparty_citation_keys, Ledger};
use capsule_evidence::verify::{verify_offline, verify_offline_with_key};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 || args.len() > 5 {
        eprintln!(
            "usage: {} <capsule.json> <statement.cose> <pubkey.pem> [ledger_dir]\n  pubkey.pem: an Ed25519, ML-DSA-65 or ML-DSA-87 SPKI public key",
            args[0]
        );
        return ExitCode::from(2);
    }

    let capsule_path = &args[1];
    let statement_path = &args[2];
    let pubkey_path = &args[3];
    let ledger_dir = args.get(4).map(PathBuf::from);

    let result = run(capsule_path, statement_path, pubkey_path, ledger_dir);
    let ok = result["ok"].as_bool().unwrap_or(false);
    println!("{}", serde_json::to_string(&result).unwrap());
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn run(
    capsule_path: &str,
    statement_path: &str,
    pubkey_path: &str,
    ledger_dir: Option<PathBuf>,
) -> Value {
    let capsule_bytes = match std::fs::read(capsule_path) {
        Ok(b) => b,
        Err(e) => return json!({"ok": false, "error": format!("read capsule: {e}")}),
    };
    let statement_bytes = match std::fs::read(statement_path) {
        Ok(b) => b,
        Err(e) => return json!({"ok": false, "error": format!("read statement: {e}")}),
    };
    let pubkey_pem = match std::fs::read_to_string(pubkey_path) {
        Ok(s) => s,
        Err(e) => return json!({"ok": false, "error": format!("read pubkey: {e}")}),
    };

    let capsule = match capsule_evidence::jcs::decode_record(&capsule_bytes) {
        Ok(v) => v,
        Err(e) => return json!({"ok": false, "error": format!("parse capsule JSON: {e}")}),
    };
    let key = match load_public_key_pem(&pubkey_pem) {
        Ok(k) => k,
        Err(e) => return json!({"ok": false, "error": format!("load pubkey: {e}")}),
    };

    let known_ids: Option<HashSet<String>> = match &ledger_dir {
        Some(dir) => match known_ids(dir, &key) {
            Ok(ids) => Some(ids),
            Err(e) => {
                return json!({"ok": false, "error": format!("open ledger: {e}")});
            }
        },
        None => None,
    };

    // An Ed25519 key keeps the Ed25519-only verifier, so its findings stay
    // as they were; an ML-DSA key goes through the any-algorithm one.
    let report = match &key {
        PublicKey::Ed25519(vk) => {
            verify_offline(&capsule, &statement_bytes, vk, known_ids.as_ref())
        }
        PublicKey::MlDsa(k) => {
            verify_offline_with_key(&capsule, &statement_bytes, k, known_ids.as_ref())
        }
    };

    json!({
        "ok": report.ok(),
        "capsule_id_ok": report.capsule_id_ok,
        "cose_ok": report.cose_ok,
        "payload_matches_capsule": report.payload_matches_capsule,
        "subject_matches_capsule_id": report.subject_matches_capsule_id,
        "chain_ok": report.chain_ok,
        "capsule_id": report.capsule_id,
        "findings": report.findings,
        "error": Value::Null,
    })
}

/// The capsule ids of the ledger in `dir`: a SQL ledger (`ledger.db`) read
/// through the ledger contract, else the flat layout.
fn known_ids(dir: &std::path::Path, key: &PublicKey) -> Result<HashSet<String>, String> {
    if dir.join("ledger.db").exists() {
        return sql_known_ids(dir);
    }
    // The supplied key also resolves the ledger's own ML-DSA lines.
    let keys: Vec<_> = match key {
        PublicKey::MlDsa(k) => vec![k.clone()],
        PublicKey::Ed25519(_) => Vec::new(),
    };
    let (ledger, _report) = Ledger::open_with_keys(dir, counterparty_citation_keys, &keys)
        .map_err(|e| e.to_string())?;
    Ok(ledger.known_capsule_ids())
}

#[cfg(feature = "sqlite")]
fn sql_known_ids(dir: &std::path::Path) -> Result<HashSet<String>, String> {
    use capsule_evidence::sql_ledger::sqlite::SqliteEngine;
    use capsule_evidence::sql_ledger::{SqlLedger, DIRECTORY_NAME};
    use capsule_evidence_artifact::{RecordClass, StoreOptions};

    let options = StoreOptions {
        admit: vec![RecordClass::UNSIGNED_CAPSULE, RecordClass::ENTRY],
        any_signer: true,
        max_record_bytes: capsule_evidence_artifact::MAX_RECORD_BYTES_CEILING,
    };
    let engine =
        SqliteEngine::open(dir, DIRECTORY_NAME, false, options).map_err(|e| e.to_string())?;
    SqlLedger::new(engine)
        .known_capsule_ids()
        .map_err(|e| e.to_string())
}

#[cfg(not(feature = "sqlite"))]
fn sql_known_ids(_dir: &std::path::Path) -> Result<HashSet<String>, String> {
    Err("this build reads flat ledgers only; build with --features sqlite for a SQL ledger".into())
}
