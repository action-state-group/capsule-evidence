//! The MySQL cases of `test-vectors/ledger/cases.json`, against the Rust
//! SQL ledger on a disposable server: set `CAPSULE_STORAGE_TEST_MYSQL` to
//! `127.0.0.1:<port>` (a database `capsule_storage_test` with a passwordless
//! `root`). CI sets it; elsewhere these tests say they were not run.
#![cfg(feature = "mysql")]

#[path = "common/ledger_cases.rs"]
mod ledger_cases;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use capsule_evidence::sql_ledger::mysql::MysqlEngine;
use capsule_evidence::sql_ledger::{Engine, LogReads, SqlLedger, SqlLedgerError, MAX_RETRIES};
use capsule_evidence_artifact::{ArtifactError, Record, Store};
use cll::log::mysql::mysql::prelude::Queryable;
use cll::log::mysql::mysql::Pool;
use ledger_cases::{entry, options, Place};

/// A fresh ledger name on the shared server: every test has its own namespace.
#[derive(Clone)]
struct Named {
    url: Arc<String>,
    name: Arc<String>,
}

impl Named {
    fn new() -> Option<Self> {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let addr = match std::env::var("CAPSULE_STORAGE_TEST_MYSQL") {
            Ok(addr) => addr,
            Err(_) if std::env::var_os("CI").is_some() => {
                panic!("CI runs the MySQL tests: set CAPSULE_STORAGE_TEST_MYSQL")
            }
            Err(_) => {
                eprintln!("CAPSULE_STORAGE_TEST_MYSQL is not set: MySQL case not run");
                return None;
            }
        };
        assert!(
            addr.starts_with("127.0.0.1:"),
            "local disposable server only"
        );
        let url = format!("mysql://root@{addr}/capsule_storage_test");
        let name = format!(
            "t{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        );
        // Provisioning is a one-time administrator step, and concurrent DDL
        // on a server can deadlock: take turns.
        static PROVISION: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _turn = PROVISION
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // A procedure that fails as a deadlock victim does, for `deadlock_is_retried`.
        let pool = Pool::new(url.as_str()).unwrap();
        let mut conn = pool.get_conn().unwrap();
        conn.query_drop(
            "CREATE PROCEDURE IF NOT EXISTS ce633_deadlock() SIGNAL SQLSTATE '40001' SET MYSQL_ERRNO = 1213, MESSAGE_TEXT = 'deadlock'",
        )
        .unwrap();
        MysqlEngine::open(&url, &name, true, options()).unwrap();
        Some(Named {
            url: Arc::new(url),
            name: Arc::new(name),
        })
    }
}

impl Place for Named {
    type E = MysqlEngine;

    fn engine(&self) -> MysqlEngine {
        MysqlEngine::open(&self.url, &self.name, false, options()).unwrap()
    }

    fn child_env(&self) -> Vec<(String, String)> {
        vec![
            ("CAPSULE_CASE_CHILD_URL".into(), self.url.to_string()),
            ("CAPSULE_CASE_CHILD".into(), self.name.to_string()),
        ]
    }
}

macro_rules! cases {
    ($($case:ident),* $(,)?) => {
        $(#[test] fn $case() {
            if let Some(place) = Named::new() { ledger_cases::$case(&place); }
        })*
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
    let (Ok(name), Ok(url)) = (
        std::env::var("CAPSULE_CASE_CHILD"),
        std::env::var("CAPSULE_CASE_CHILD_URL"),
    ) else {
        return;
    };
    let engine = MysqlEngine::open(&url, &name, false, options()).unwrap();
    ledger_cases::killed_client_child(engine);
}

#[test]
fn killed_client_leaves_neither() {
    if let Some(place) = Named::new() {
        ledger_cases::killed_client_leaves_neither(&place, "killed_client_child");
    }
}

#[test]
fn unshareable_pair_is_refused() {
    // The log and the store are opened together on one connection string
    // under one name. What is refused: a missing ledger and a bad name.
    let Some(place) = Named::new() else { return };
    assert!(matches!(
        MysqlEngine::open(&place.url, "Upper", true, options()),
        Err(SqlLedgerError::Refused(_))
    ));
    // A URL that cannot connect is refused without echoing it.
    let bad = MysqlEngine::open(
        "mysql://nobody:secret@127.0.0.1:1/none",
        "x",
        false,
        options(),
    );
    let message = bad.err().expect("refused").to_string();
    assert!(!message.contains("secret"), "{message}");
}

/// An engine whose put aborts the transaction on the server, as a
/// deadlock does, the first `times` attempts.
struct Aborting {
    inner: MysqlEngine,
    attempts: AtomicUsize,
    times: AtomicUsize,
}

impl Engine for Aborting {
    type Txn<'a> = <MysqlEngine as Engine>::Txn<'a>;

    fn begin(&self) -> Result<Self::Txn<'_>, SqlLedgerError> {
        self.inner.begin()
    }

    fn put(&self, txn: &mut Self::Txn<'_>, record: &Record) -> Result<(), SqlLedgerError> {
        self.inner.put(txn, record)?;
        let attempt = self.attempts.fetch_add(1, Ordering::SeqCst);
        if attempt < self.times.load(Ordering::SeqCst) {
            let tx = txn.connection().map_err(SqlLedgerError::from)?;
            // Error 1213, as InnoDB reports a deadlock victim.
            let error = tx.query_drop("CALL ce633_deadlock()").unwrap_err();
            return Err(SqlLedgerError::Record(ArtifactError::Storage(Box::new(
                error,
            ))));
        }
        Ok(())
    }

    fn log(&self) -> &dyn LogReads {
        self.inner.log()
    }

    fn records(&self) -> &dyn Store {
        self.inner.records()
    }
}

#[test]
fn deadlock_is_retried() {
    let Some(place) = Named::new() else { return };
    let ledger = SqlLedger::new(Aborting {
        inner: place.engine(),
        attempts: AtomicUsize::new(0),
        times: AtomicUsize::new(1),
    });
    // One abort: rerun, and the second attempt commits.
    let appended = ledger.append(&entry("a")).unwrap();
    assert!(appended.inserted && appended.seq == 1);
    assert_eq!(ledger.engine().attempts.load(Ordering::SeqCst), 2);
    // Aborts past the bound: the ledger gives up and writes nothing.
    ledger.engine().attempts.store(0, Ordering::SeqCst);
    ledger.engine().times.store(1000, Ordering::SeqCst);
    assert!(matches!(
        ledger.append(&entry("b")),
        Err(SqlLedgerError::Contended)
    ));
    assert_eq!(
        ledger.engine().attempts.load(Ordering::SeqCst),
        MAX_RETRIES + 1
    );
    assert_eq!(ledger.count().unwrap(), 1);
    assert!(matches!(
        ledger.get(&entry("b").capsule_id),
        Err(SqlLedgerError::Record(ArtifactError::NotFound))
    ));
}

/// Every case of the vector file that names mysql has a test here.
#[test]
fn every_mysql_case_has_a_test() {
    let mut have: std::collections::BTreeSet<String> =
        COVERED.iter().map(|s| s.to_string()).collect();
    for extra in [
        "killed_client_leaves_neither",
        "unshareable_pair_is_refused",
        "deadlock_is_retried",
    ] {
        have.insert(extra.into());
    }
    assert_eq!(ledger_cases::case_ids("mysql"), have);
}
