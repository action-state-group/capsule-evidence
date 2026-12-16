//! The ledger conformance cases of `test-vectors/ledger/cases.json`, written
//! once over a [`Place`] and run by each backend's test file.
//!
//! "Processes" in the cases are separate handles (connections) on one
//! database, run on threads, except `killed_client_leaves_neither`, which
//! kills a real child process.
#![allow(dead_code)]

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};

use capsule_evidence::sql_ledger::{
    CheckpointOptions, Engine, LogReads, SqlLedger, SqlLedgerError, CHECKPOINT_STAMP_KIND,
};
use capsule_evidence_artifact::{ArtifactError, Record, RecordClass, Store, StoreOptions};
use cll::log::{AppendInput, LogTransaction, Timestamp};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};

pub const LOG_ID: &str = "public-log";

/// The store options every case opens with.
pub fn options() -> StoreOptions {
    StoreOptions {
        admit: vec![RecordClass::ENTRY],
        any_signer: true,
        ..StoreOptions::default()
    }
}

/// One ledger on one database, which every case opens as often as it needs.
pub trait Place: Clone + Send + Sync + 'static {
    type E: Engine + 'static;

    /// A new handle (own connection) on the ledger.
    fn engine(&self) -> Self::E;

    /// Environment that lets a child process open the same ledger with
    /// [`Place::child_engine`].
    fn child_env(&self) -> Vec<(String, String)>;

    fn open(&self) -> SqlLedger<Self::E> {
        SqlLedger::new(self.engine())
    }

    fn open_faulty(&self) -> SqlLedger<Faulty<Self::E>> {
        SqlLedger::new(Faulty::new(self.engine()))
    }
}

pub fn entry(label: &str) -> Record {
    Record {
        capsule_id: hex::encode(Sha256::digest(label.as_bytes())),
        class: RecordClass::ENTRY,
        capsule: label.as_bytes().to_vec(),
        producer_envelope: Vec::new(),
        artifacts: Vec::new(),
    }
}

fn signer() -> SigningKey {
    SigningKey::from_bytes(&[9u8; 32])
}

fn force() -> CheckpointOptions {
    CheckpointOptions {
        force: true,
        ..CheckpointOptions::default()
    }
}

fn stamps<E: Engine>(ledger: &SqlLedger<E>) -> usize {
    ledger
        .entries(0, 1000)
        .unwrap()
        .iter()
        .filter(|p| {
            serde_json::from_slice::<serde_json::Value>(&p.record.capsule)
                .ok()
                .and_then(|v| v.get("kind").and_then(|k| k.as_str().map(str::to_string)))
                .as_deref()
                == Some(CHECKPOINT_STAMP_KIND)
        })
        .count()
}

/// An engine that can fail a put (after the log append, before commit), lose
/// the answer of a commit, or fail the put of a checkpoint stamp.
pub struct Faulty<E> {
    inner: E,
    pub fail_put: AtomicBool,
    pub lose_commit_answer: AtomicBool,
    pub fail_stamp_put: AtomicBool,
}

impl<E> Faulty<E> {
    pub fn new(inner: E) -> Self {
        Self {
            inner,
            fail_put: AtomicBool::new(false),
            lose_commit_answer: AtomicBool::new(false),
            fail_stamp_put: AtomicBool::new(false),
        }
    }
}

pub struct Lossy<'a, T> {
    inner: T,
    lose: &'a AtomicBool,
}

impl<T: LogTransaction> LogTransaction for Lossy<'_, T> {
    fn append(&mut self, input: &AppendInput) -> cll::log::Result<cll::log::AppendResult> {
        self.inner.append(input)
    }
    fn commit_cll(
        &mut self,
        size: u64,
        expected: Option<&[u8]>,
        next: &cll::log::State,
    ) -> cll::log::Result<()> {
        self.inner.commit_cll(size, expected, next)
    }
    fn commit(&mut self) -> cll::log::Result<()> {
        self.inner.commit()?;
        if self.lose.load(Ordering::SeqCst) {
            return Err(cll::log::Error::new(
                cll::log::ErrorCode::Storage,
                "the answer to the commit was lost",
            ));
        }
        Ok(())
    }
    fn rollback(&mut self) -> cll::log::Result<()> {
        self.inner.rollback()
    }
}

impl<E: Engine> Engine for Faulty<E> {
    type Txn<'a>
        = Lossy<'a, E::Txn<'a>>
    where
        Self: 'a;

    fn begin(&self) -> Result<Self::Txn<'_>, SqlLedgerError> {
        Ok(Lossy {
            inner: self.inner.begin()?,
            lose: &self.lose_commit_answer,
        })
    }

    fn put(&self, txn: &mut Self::Txn<'_>, record: &Record) -> Result<(), SqlLedgerError> {
        if self.fail_put.load(Ordering::SeqCst) {
            return Err(SqlLedgerError::Corrupt("injected failure".into()));
        }
        if self.fail_stamp_put.load(Ordering::SeqCst)
            && String::from_utf8_lossy(&record.capsule).contains(CHECKPOINT_STAMP_KIND)
        {
            return Err(SqlLedgerError::Corrupt("injected stamp failure".into()));
        }
        self.inner.put(&mut txn.inner, record)
    }

    fn log(&self) -> &dyn LogReads {
        self.inner.log()
    }

    fn records(&self) -> &dyn Store {
        self.inner.records()
    }
}

fn assert_absent<E: Engine>(ledger: &SqlLedger<E>, record: &Record) {
    assert_eq!(ledger.count().unwrap(), 0);
    assert!(matches!(
        ledger.get(&record.capsule_id),
        Err(SqlLedgerError::Record(ArtifactError::NotFound))
    ));
}

pub fn injected_failure_leaves_neither<P: Place>(p: &P) {
    let ledger = p.open_faulty();
    let a = entry("a");
    ledger.engine().fail_put.store(true, Ordering::SeqCst);
    assert!(ledger.append(&a).is_err());
    assert_absent(&ledger, &a);
}

/// The child of `killed_client_leaves_neither`: appends inside a transaction,
/// says so and waits to be killed before it can commit. Called by the
/// backend's own child test, which `P::child_engine` serves.
pub fn killed_client_child<E: Engine>(engine: E) {
    let record = entry("killed");
    let mut txn = engine.begin().unwrap();
    txn.append(&AppendInput {
        value: hex::decode(&record.capsule_id).unwrap(),
        appended_at: Timestamp::now(),
    })
    .unwrap();
    engine.put(&mut txn, &record).unwrap();
    println!("READY");
    std::thread::sleep(std::time::Duration::from_secs(120));
}

pub fn killed_client_leaves_neither<P: Place>(p: &P, child_test: &str) {
    p.open(); // provisioned before the child starts
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", child_test, "--nocapture"])
        .stdout(Stdio::piped());
    for (key, value) in p.child_env() {
        command.env(key, value);
    }
    let mut child = command.spawn().unwrap();
    let lines = BufReader::new(child.stdout.take().unwrap()).lines();
    for line in lines {
        if line.unwrap().contains("READY") {
            break;
        }
    }
    child.kill().unwrap();
    child.wait().unwrap();
    assert_absent(&p.open(), &entry("killed"));
}

pub fn lost_commit_repeat_is_one_entry<P: Place>(p: &P) {
    let ledger = p.open_faulty();
    let a = entry("a");
    ledger
        .engine()
        .lose_commit_answer
        .store(true, Ordering::SeqCst);
    assert!(ledger.append(&a).is_err(), "the caller sees no answer");
    ledger
        .engine()
        .lose_commit_answer
        .store(false, Ordering::SeqCst);
    let again = ledger.append(&a).unwrap();
    assert!(!again.inserted, "the commit had happened");
    assert_eq!(ledger.count().unwrap(), 1);
}

pub fn concurrent_processes_stay_dense<P: Place>(p: &P) {
    p.open();
    let threads: Vec<_> = (0..6)
        .map(|t| {
            let p = p.clone();
            std::thread::spawn(move || {
                let ledger = p.open();
                for i in 0..5 {
                    ledger.append(&entry(&format!("t{t}-{i}"))).unwrap();
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    let ledger = p.open();
    assert_eq!(ledger.count().unwrap(), 30);
    let all = ledger.entries(0, 100).unwrap();
    assert_eq!(
        all.iter().map(|x| x.seq).collect::<Vec<_>>(),
        (1..=30).collect::<Vec<_>>()
    );
    let ids: BTreeSet<_> = all.iter().map(|x| x.record.capsule_id.clone()).collect();
    assert_eq!(ids.len(), 30);
}

type Raced = (
    Result<(), SqlLedgerError>,
    Result<(), SqlLedgerError>,
    usize,
);

fn race_one_id<P: Place>(p: &P, a: Record, b: Record) -> Raced {
    p.open();
    let barrier = Arc::new(Barrier::new(2));
    let run = |record: Record| {
        let (p, barrier) = (p.clone(), barrier.clone());
        std::thread::spawn(move || {
            let ledger = p.open();
            barrier.wait();
            ledger.append(&record).map(|_| ())
        })
    };
    let (first, second) = (run(a), run(b));
    let (first, second) = (first.join().unwrap(), second.join().unwrap());
    (first, second, p.open().count().unwrap() as usize)
}

pub fn same_id_different_records<P: Place>(p: &P) {
    let a = entry("a");
    let b = Record {
        capsule: b"different".to_vec(),
        ..a.clone()
    };
    let (first, second, count) = race_one_id(p, a, b);
    assert_eq!(first.is_ok() as u8 + second.is_ok() as u8, 1);
    let failed = first.err().or(second.err()).unwrap();
    assert!(matches!(
        failed,
        SqlLedgerError::Record(ArtifactError::Conflict)
    ));
    assert_eq!(count, 1, "nothing is orphaned");
}

pub fn same_id_identical_records<P: Place>(p: &P) {
    let a = entry("a");
    let (first, second, count) = race_one_id(p, a.clone(), a);
    assert!(first.is_ok() && second.is_ok());
    assert_eq!(count, 1);
}

pub fn reader_bound_is_complete<P: Place>(p: &P) {
    p.open();
    let stop = Arc::new(AtomicBool::new(false));
    let writer = {
        let (p, stop) = (p.clone(), stop.clone());
        std::thread::spawn(move || {
            let ledger = p.open();
            let mut i = 0;
            while !stop.load(Ordering::SeqCst) {
                ledger.append(&entry(&format!("w{i}"))).unwrap();
                i += 1;
            }
        })
    };
    let reader = p.open();
    for _ in 0..20 {
        let bound = reader.count().unwrap();
        let mut after = 0;
        while after < bound {
            // entries() fails Corrupt on any position without its record.
            let page = reader
                .entries(after, (bound - after).min(7) as usize)
                .unwrap();
            assert!(!page.is_empty());
            after = page.last().unwrap().seq;
        }
    }
    stop.store(true, Ordering::SeqCst);
    writer.join().unwrap();
}

pub fn two_checkpointers_one_checkpoint<P: Place>(p: &P) {
    let ledger = p.open();
    for i in 0..3 {
        ledger.append(&entry(&format!("e{i}"))).unwrap();
    }
    let barrier = Arc::new(Barrier::new(2));
    let run = || {
        let (p, barrier) = (p.clone(), barrier.clone());
        std::thread::spawn(move || {
            let ledger = p.open();
            barrier.wait();
            ledger
                .publish_checkpoint(
                    &signer(),
                    LOG_ID,
                    &CheckpointOptions {
                        cadence_entries: 3,
                        ..CheckpointOptions::default()
                    },
                )
                .unwrap()
        })
    };
    let (a, b) = (run(), run());
    let published = [a.join().unwrap(), b.join().unwrap()];
    assert_eq!(published.iter().flatten().count(), 1);
    assert_eq!(stamps(&ledger), 1);
    assert_eq!(ledger.count().unwrap(), 4);
}

pub fn failed_stamp_leaves_state<P: Place>(p: &P) {
    let ledger = p.open_faulty();
    ledger.append(&entry("a")).unwrap();
    let before = ledger.checkpoint_state().unwrap();
    ledger.engine().fail_stamp_put.store(true, Ordering::SeqCst);
    assert!(ledger
        .publish_checkpoint(&signer(), LOG_ID, &force())
        .is_err());
    assert_eq!(ledger.checkpoint_state().unwrap(), before);
    assert_eq!(ledger.count().unwrap(), 1);
}

pub fn loser_publishes_next<P: Place>(p: &P) {
    let (winner, loser) = (p.open(), p.open());
    winner.append(&entry("a")).unwrap();
    let first = winner
        .publish_checkpoint(&signer(), LOG_ID, &force())
        .unwrap()
        .unwrap();
    // The loser's entry arrives after the winner's checkpoint: it is
    // uncovered, so the loser publishes the next checkpoint, extending the first.
    loser.append(&entry("b")).unwrap();
    let next = loser
        .publish_checkpoint(&signer(), LOG_ID, &force())
        .unwrap()
        .unwrap();
    assert_eq!(next.prev_root, first.root);
}

pub fn short_lived_writers_cross_cadence<P: Place>(p: &P) {
    let cadence = CheckpointOptions {
        cadence_entries: 3,
        cadence_seconds: 3600.0,
        force: false,
    };
    let mut published = 0;
    for i in 0..3 {
        // Each writer opens, appends once and goes away.
        let ledger = p.open();
        ledger.append(&entry(&format!("w{i}"))).unwrap();
        if ledger
            .publish_checkpoint(&signer(), LOG_ID, &cadence)
            .unwrap()
            .is_some()
        {
            published += 1;
        }
    }
    assert_eq!(published, 1);
    assert_eq!(stamps(&p.open()), 1);
}

pub fn idle_ledger_publishes_none<P: Place>(p: &P) {
    let ledger = p.open();
    ledger.append(&entry("a")).unwrap();
    ledger
        .publish_checkpoint(&signer(), LOG_ID, &force())
        .unwrap()
        .unwrap();
    assert!(ledger
        .publish_checkpoint(&signer(), LOG_ID, &force())
        .unwrap()
        .is_none());
}

/// The case ids of the vector file that name `backend`.
pub fn case_ids(backend: &str) -> BTreeSet<String> {
    let cases: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test-vectors/ledger/cases.json"
        ))
        .unwrap(),
    )
    .unwrap();
    cases["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| {
            c["backends"]
                .as_array()
                .unwrap()
                .iter()
                .any(|b| b == backend)
        })
        .map(|c| c["id"].as_str().unwrap().to_string())
        .collect()
}
