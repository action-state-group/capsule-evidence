//! A shelf log keeps the format it started in (Python
//! `test_a_shelf_log_is_continued_in_its_own_format`).

use super::log::Log;
use super::time::Time;
use crate::log_format::{tree_with_root, LogFormat};
use cll::log::sqlite::SqliteStore;
use cll::log::{AppendInput, EntryStore, Timestamp};
use cll::runner::{CheckpointRunner, RunnerConfig};
use ed25519_dalek::SigningKey;
use std::path::Path;
use std::sync::Arc;

const LOG_ID: &str = "log";
const START: &str = "2026-12-23T00:00:00Z";

fn key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn entry(n: u8) -> [u8; 32] {
    [n; 32]
}

/// A log as a version before this one started it: one entry and, when `cut`,
/// its checkpoint.
fn started(path: &Path, format: LogFormat, cut: bool) {
    SqliteStore::init(path, LOG_ID).unwrap();
    let store = Arc::new(SqliteStore::open(path, LOG_ID).unwrap());
    let at = Timestamp::parse("2026-12-23T00:00:00.000Z").unwrap();
    store
        .append(&AppendInput {
            value: entry(1).to_vec(),
            appended_at: at,
        })
        .unwrap();
    if !cut {
        return;
    }
    let mut config = RunnerConfig::new(LOG_ID);
    config.cadence_entries = 1;
    config.leaf_format = Some(format.leaves());
    let mut runner = CheckpointRunner::new(config, store, key()).unwrap();
    if format == LogFormat::Older {
        runner = runner.with_legacy_claims();
    }
    while runner.run_once(at).unwrap() {}
}

#[test]
fn a_shelf_log_is_continued_in_its_own_format() {
    for format in [LogFormat::Older, LogFormat::New] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shelf.db");
        started(&path, format, true);
        for (n, at) in [(2, "2026-12-23T00:01:00Z"), (3, "2026-12-23T00:02:00Z")] {
            let log = Log::open(&path, LOG_ID, &key(), &[], false).unwrap();
            assert_eq!(log.format().unwrap(), format);
            let at = Time::parse(at).unwrap();
            log.append(&entry(n), at).unwrap();
            let cp = log.checkpoint(at).unwrap();
            assert_eq!(cp.entries, u64::from(n));
            assert_eq!(LogFormat::of_statement(&cp.statement), Some(LogFormat::New));
            let entries: Vec<_> = (1..=n).map(entry).collect();
            let under_own_leaf = {
                let mut nodes = cll::mmr::MemoryNodeStore::new();
                for e in &entries {
                    format.append(&mut nodes, e).unwrap();
                }
                nodes
            };
            assert_eq!(
                cll::mmr::NodeReader::size(&under_own_leaf),
                cp.tree_size,
                "{format:?}"
            );
            let peaks: Vec<_> = cll::mmr::peaks(cp.tree_size)
                .unwrap()
                .into_iter()
                .map(|p| cll::mmr::NodeReader::node(&under_own_leaf, p))
                .collect();
            assert_eq!(
                hex::encode(cll::mmr::root_from_peaks(&peaks)),
                cp.root,
                "{format:?}"
            );
            assert!(tree_with_root(&entries, cp.tree_size, &cp.root)
                .unwrap()
                .is_some());
        }
    }
}

/// A crash after the first entry is stored and before it is indexed: nothing
/// was signed, so the log starts in the new format.
#[test]
fn a_shelf_log_with_an_entry_and_no_leaf_starts_in_the_new_format() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shelf.db");
    started(&path, LogFormat::New, false);
    let log = Log::open(&path, LOG_ID, &key(), &[], false).unwrap();
    let cp = log.checkpoint(Time::parse(START).unwrap()).unwrap();
    assert_eq!(cp.entries, 1);
    assert_eq!(LogFormat::of_statement(&cp.statement), Some(LogFormat::New));
}
