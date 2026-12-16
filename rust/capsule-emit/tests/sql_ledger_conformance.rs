//! The SQLite cases of `test-vectors/ledger/cases.json`, against the Rust SQL
//! ledger. The bodies are in `common/ledger_cases.rs`; the PostgreSQL cases run
//! the same bodies in `sql_ledger_postgres.rs`.
#![cfg(feature = "sqlite")]

#[path = "common/ledger_cases.rs"]
mod ledger_cases;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use capsule_evidence::sql_ledger::sqlite::SqliteEngine;
use capsule_evidence::sql_ledger::SqlLedgerError;
use ledger_cases::{options, Place};

const NAME: &str = "seal";

/// A ledger in a temporary directory, kept alive by every clone.
#[derive(Clone)]
struct Dir(Arc<tempfile::TempDir>);

impl Dir {
    fn new() -> Self {
        Dir(Arc::new(tempfile::tempdir().unwrap()))
    }

    fn path(&self) -> &Path {
        self.0.path()
    }
}

impl Place for Dir {
    type E = SqliteEngine;

    fn engine(&self) -> SqliteEngine {
        SqliteEngine::open(self.path(), NAME, true, options()).unwrap()
    }

    fn child_env(&self) -> Vec<(String, String)> {
        vec![(
            "CAPSULE_CASE_CHILD".into(),
            self.path().to_str().unwrap().into(),
        )]
    }
}

macro_rules! cases {
    ($($case:ident),* $(,)?) => {
        $(#[test] fn $case() { ledger_cases::$case(&Dir::new()); })*
        const COVERED: &[&str] = &[$(stringify!($case)),*];
    };
}

cases!(
    injected_failure_leaves_neither,
    lost_commit_repeat_is_one_entry,
    concurrent_processes_stay_dense,
    same_id_different_records,
    same_id_identical_records,
    reader_bound_is_complete,
    two_checkpointers_one_checkpoint,
    failed_stamp_leaves_state,
    loser_publishes_next,
    short_lived_writers_cross_cadence,
    idle_ledger_publishes_none,
);

#[test]
fn killed_client_child() {
    let Ok(dir) = std::env::var("CAPSULE_CASE_CHILD") else {
        return;
    };
    let engine = SqliteEngine::open(&PathBuf::from(dir), NAME, true, options()).unwrap();
    ledger_cases::killed_client_child(engine);
}

#[test]
fn killed_client_leaves_neither() {
    ledger_cases::killed_client_leaves_neither(&Dir::new(), "killed_client_child");
}

#[test]
fn unshareable_pair_is_refused() {
    // The log and the store are only ever opened together, on one file under
    // one name, so a pair that cannot share a transaction cannot be built.
    // What can still be refused: an older ledger, a missing one, a bad name.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("manifest.json"), b"{}").unwrap();
    assert!(matches!(
        SqliteEngine::open(dir.path(), NAME, true, options()),
        Err(SqlLedgerError::Refused(_))
    ));
    let empty = tempfile::tempdir().unwrap();
    assert!(matches!(
        SqliteEngine::open(empty.path(), NAME, false, options()),
        Err(SqlLedgerError::Refused(_))
    ));
    assert!(matches!(
        SqliteEngine::open(empty.path(), "Upper", true, options()),
        Err(SqlLedgerError::Refused(_))
    ));
}

/// Every case of the vector file that names sqlite has a test here.
#[test]
fn every_sqlite_case_has_a_test() {
    let mut have: std::collections::BTreeSet<String> =
        COVERED.iter().map(|s| s.to_string()).collect();
    have.insert("killed_client_leaves_neither".into());
    have.insert("unshareable_pair_is_refused".into());
    assert_eq!(ledger_cases::case_ids("sqlite"), have);
}
