//! The SQL ledger of `docs/ledger.md`: a CLL log and an artifact store on one
//! database, written in one transaction. The conformance cases are
//! `test-vectors/ledger/cases.json`.
//!
//! This is not [`crate::ledger::Ledger`], whose store-backed form keeps its
//! record-first order for its own callers. An [`Engine`] hands out the log's
//! transaction and puts a record into the same transaction; [`SqlLedger`] adds
//! the contract on top: the log lock first, idempotent repeats, a bounded rerun
//! of an aborted transaction, and reads that never need the SQL layout.

use std::fmt;
use std::time::Duration;

use crate::substrate::{
    has_current_claim_form, log_trusted_keys, verify_stored_checkpoint, CheckpointTrustedKey,
};
use capsule_evidence_artifact::{ArtifactError, Record, RecordClass, Store};
use cll::checkpoint::{
    cut_checkpoint, cut_checkpoint_legacy, try_sign_checkpoint_digest, CheckpointRecord,
    CheckpointSigner, TrustedKey as LogTrustedKey,
};
use cll::log::{
    AppendInput, AppendOutcome, CheckpointState, Entry, EntryCounter, EntrySource, EntryStore,
    ErrorCode, LogTransaction, State, Timestamp, MAX_SCAN_LIMIT,
};
use cll::mmr::{add_leaf, leaf_hash, Hash, MemoryNodeStore, NodeAppender, NodeReader};
use serde_json::json;

/// How many times a whole transaction is rerun after contention or a database
/// abort (`docs/ledger.md`, Append).
pub const MAX_RETRIES: usize = 4;

/// A ledger failure.
#[derive(Debug)]
pub enum SqlLedgerError {
    /// The log failed; [`SqlLedgerError::code`] is its contract code.
    Log(cll::log::Error),
    /// The artifact store refused or failed.
    Record(ArtifactError),
    /// An entry has no record, or positions are not dense: the ledger is damaged.
    Corrupt(String),
    /// The capsule id is not 64 lowercase hex characters.
    InvalidId,
    /// The transaction was still contended after [`MAX_RETRIES`] reruns.
    Contended,
    /// The checkpoint could not be built or signed, or its key differs from
    /// the latest checkpoint's, so it is not published.
    Checkpoint(String),
    /// The ledger cannot be opened here: an older ledger, no ledger, or a
    /// name outside the grammar.
    Refused(String),
}

impl fmt::Display for SqlLedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Log(e) => write!(f, "ledger log: {e}"),
            Self::Record(e) => write!(f, "ledger record: {e}"),
            Self::Corrupt(m) => write!(f, "corrupt ledger: {m}"),
            Self::InvalidId => f.write_str("invalid capsule id"),
            Self::Contended => f.write_str("the ledger stayed contended"),
            Self::Checkpoint(m) => write!(f, "checkpoint: {m}"),
            Self::Refused(m) => write!(f, "refused: {m}"),
        }
    }
}

impl std::error::Error for SqlLedgerError {}

impl From<cll::log::Error> for SqlLedgerError {
    fn from(e: cll::log::Error) -> Self {
        Self::Log(e)
    }
}

impl From<ArtifactError> for SqlLedgerError {
    fn from(e: ArtifactError) -> Self {
        Self::Record(e)
    }
}

impl SqlLedgerError {
    /// Whether the whole transaction may be rerun.
    fn retryable(&self) -> bool {
        match self {
            Self::Log(e) => e.code() == ErrorCode::Contention,
            Self::Record(ArtifactError::Storage(inner)) => aborted_by_database(inner.as_ref()),
            _ => false,
        }
    }

    /// The log's contract code, when the log failed.
    pub fn code(&self) -> Option<ErrorCode> {
        match self {
            Self::Log(e) => Some(e.code()),
            _ => None,
        }
    }
}

/// What a database engine provides: the log's transaction that holds the
/// write lock, the same transaction used to put a record, and the two
/// components for reads.
pub trait Engine: Send + Sync {
    /// The log's transaction, which also carries the database connection.
    type Txn<'a>: LogTransaction
    where
        Self: 'a;

    /// Begins a transaction holding the log's write lock before any read.
    fn begin(&self) -> Result<Self::Txn<'_>, SqlLedgerError>;

    /// Puts `record` inside `txn`; the identical record again succeeds and a
    /// different one under its id is `ArtifactError::Conflict`.
    fn put(&self, txn: &mut Self::Txn<'_>, record: &Record) -> Result<(), SqlLedgerError>;

    /// The log, for reads outside a transaction.
    fn log(&self) -> &dyn LogReads;

    /// The artifact store, for reads outside a transaction.
    fn records(&self) -> &dyn Store;
}

/// The log reads a ledger needs outside a transaction.
pub trait LogReads: EntrySource + EntryCounter {
    /// The entry holding `value`; `not_found` when there is none.
    fn entry(&self, value: &[u8]) -> Result<Entry, cll::log::Error>;
    /// The log's CLL state.
    fn state(&self) -> Result<State, cll::log::Error>;
}

impl<T: EntryStore + EntryCounter + cll::log::CheckpointStateStore> LogReads for T {
    fn entry(&self, value: &[u8]) -> Result<Entry, cll::log::Error> {
        self.get_entry(value)
    }
    fn state(&self) -> Result<State, cll::log::Error> {
        self.load_cll()
    }
}

/// An entry and its record.
#[derive(Debug)]
pub struct Position {
    /// 1-based, dense position in the log.
    pub seq: u64,
    /// The record the entry names.
    pub record: Record,
}

/// Whether the database itself aborted the transaction, so it may be rerun:
/// a PostgreSQL serialization failure, deadlock or lock timeout, or MySQL's
/// lock wait timeout or deadlock.
#[allow(unused_variables)]
fn aborted_by_database(error: &(dyn std::error::Error + Send + Sync + 'static)) -> bool {
    #[cfg(feature = "postgres")]
    if let Some(e) = error.downcast_ref::<capsule_evidence_artifact::postgres::postgres::Error>() {
        return e
            .code()
            .is_some_and(|state| matches!(state.code(), "40001" | "40P01" | "55P03"));
    }
    #[cfg(feature = "mysql")]
    if let Some(cll::log::mysql::mysql::Error::MySqlError(e)) =
        error.downcast_ref::<cll::log::mysql::mysql::Error>()
    {
        return matches!(e.code, 1205 | 1213);
    }
    false
}

/// What an append did.
#[derive(Debug, PartialEq, Eq)]
pub struct Appended {
    /// The entry's position.
    pub seq: u64,
    /// False when the identical record was already in the ledger.
    pub inserted: bool,
}

/// The stored name of a directory ledger, so a moved directory still opens.
pub const DIRECTORY_NAME: &str = "seal";

/// The `kind` of a checkpoint stamp entry (`docs/ledger.md`, Checkpoints).
pub const CHECKPOINT_STAMP_KIND: &str = "checkpoint_stamp";
/// The `kind` of a witness backfill entry.
pub const WITNESS_BACKFILL_KIND: &str = "checkpoint_witness_backfill";

/// When a checkpoint is due.
#[derive(Debug, Clone)]
pub struct CheckpointOptions {
    /// Entries past the last checkpoint, bookkeeping excluded, that make one due.
    pub cadence_entries: u64,
    /// Age in seconds of the oldest such entry that makes one due.
    pub cadence_seconds: f64,
    /// Publish whenever an entry is uncovered.
    pub force: bool,
}

impl Default for CheckpointOptions {
    fn default() -> Self {
        Self {
            cadence_entries: 100,
            cadence_seconds: 300.0,
            force: false,
        }
    }
}

#[derive(Default)]
struct Scan {
    values: Vec<Vec<u8>>,
    pending: Vec<(u64, i64)>,
}

/// A checkpoint stamp or witness backfill, well formed and bound to the
/// record's own id (`docs/ledger.md`, Checkpoints): a backfill's id is the
/// SHA-256 of its two members in canonical JSON; a stamp's `checkpoint` is
/// exactly what a checkpoint record writes, its entry digest is the id, and a
/// carried statement says the same size and root. Anything else, including an
/// `entry` that only names the kind, is not bookkeeping and counts toward the
/// cadence like any entry. The statement's signature must hold: an ML-DSA one
/// only under one of `trusted` (see [`stamp_signature_holds`]).
fn is_bookkeeping(record: &Record, trusted: &[LogTrustedKey]) -> bool {
    use sha2::{Digest, Sha256};

    if record.class != RecordClass::ENTRY {
        return false;
    }
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&record.capsule) else {
        return false;
    };
    match value.get("kind").and_then(|k| k.as_str()) {
        Some(WITNESS_BACKFILL_KIND) => {
            let (Some(digest), Some(witness)) = (
                value
                    .get("checkpoint_entry_digest")
                    .and_then(|d| d.as_str()),
                value.get("witness"),
            ) else {
                return false;
            };
            if !is_witness_record(witness)
                || digest.len() != 64
                || !digest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return false;
            }
            let body = json!({ "checkpoint_entry_digest": digest, "witness": witness });
            let Ok(encoded) = serde_json::to_vec(&body) else {
                return false;
            };
            hex::encode(Sha256::digest(&encoded)) == record.capsule_id
        }
        Some(CHECKPOINT_STAMP_KIND) => {
            let Some(stored) = value.get("checkpoint") else {
                return false;
            };
            if !stored
                .get("witnesses")
                .and_then(|w| w.as_array())
                .is_none_or(|all| all.iter().all(is_witness_record))
            {
                return false;
            }
            let Ok(checkpoint) = serde_json::from_value::<CheckpointRecord>(stored.clone()) else {
                return false;
            };
            if serde_json::to_value(&checkpoint).ok().as_ref() != Some(stored)
                || checkpoint.entry_digest() != record.capsule_id
            {
                return false;
            }
            stamp_signature_holds(&checkpoint, value.get("checkpoint_cose"), trusted)
        }
        _ => false,
    }
}

/// Whether a stamp's signatures hold. By the algorithm its COSE statement
/// names (never by a size alone): an Ed25519 statement (`-8`, or the fully
/// specified `-19`) is verified under its own `kid`, together with the
/// record's own signature; an ML-DSA one (`-49`, `-50`) only under one of
/// `trusted`, the log's trusted checkpoint keys. Either way it must say the
/// same checkpoint. A statement no trusted key covers, or of any other
/// algorithm, is not a stamp, so its entry counts towards the cadence. A stamp
/// with no statement is a JSON checkpoint signed by an Ed25519 key.
fn stamp_signature_holds(
    checkpoint: &CheckpointRecord,
    cose: Option<&serde_json::Value>,
    trusted: &[LogTrustedKey],
) -> bool {
    use coset::{iana::EnumI64, CoseSign1, RegisteredLabelWithPrivate, TaggedCborSerializable};

    let agrees = |d: &cll::checkpoint::DecodedCheckpointCose| {
        d.root == checkpoint.root
            && d.mmr_size == checkpoint.mmr_size
            && d.log_id == checkpoint.log_id
            && d.key_id == checkpoint.key_id
            && d.timestamp == checkpoint.timestamp
            && d.prev_size == checkpoint.prev_size
            && d.prev_root == checkpoint.prev_root
    };
    let Some(cose) = cose else {
        return checkpoint.verify_signature_offline();
    };
    let Some(Ok(bytes)) = cose.as_str().map(hex::decode) else {
        return false;
    };
    let Ok(sign1) = CoseSign1::from_tagged_slice(&bytes) else {
        return false;
    };
    let alg = match sign1.protected.header.alg {
        Some(RegisteredLabelWithPrivate::Assigned(a)) => a.to_i64(),
        Some(RegisteredLabelWithPrivate::PrivateUse(n)) => n,
        _ => return false,
    };
    let checked = verify_stored_checkpoint(&bytes, trusted);
    let statement_holds = checked.ok && checked.decoded.as_ref().is_some_and(agrees);
    match alg {
        -8 | -19 => statement_holds && checkpoint.verify_signature_offline(),
        -49 | -50 => statement_holds && checkpoint.verify_signature_with_keys(trusted),
        _ => false,
    }
}

/// A witness record's members with their JSON types, which the checkpoint
/// record would coerce: the same rule as the Python ledger's.
fn is_witness_record(value: &serde_json::Value) -> bool {
    fn plain(value: &serde_json::Value) -> bool {
        match value {
            serde_json::Value::Object(map) => map.values().all(plain),
            serde_json::Value::String(_) | serde_json::Value::Bool(_) => true,
            serde_json::Value::Number(n) => n.is_i64() || n.is_u64(),
            _ => false,
        }
    }
    let Some(map) = value.as_object() else {
        return false;
    };
    plain(value)
        && ["ts_url", "entry_hash", "receipt_b64"]
            .iter()
            .all(|k| map.get(*k).is_some_and(|v| v.is_string()))
        && ["leaf_index", "tree_size"]
            .iter()
            .all(|k| map.get(*k).is_some_and(|v| v.is_i64() || v.is_u64()))
        && map.get("is_stub").is_none_or(|v| v.is_boolean())
}

/// The entries the stored checkpoint covers, after checking that its signed
/// statement says the same size and root (the Python ledger's `_covered`).
fn covered_by(state: &State, trusted: &[LogTrustedKey]) -> Result<u64, SqlLedgerError> {
    let Some(stored) = &state.checkpoint else {
        return Ok(0);
    };
    let checked = verify_stored_checkpoint(&stored.bytes, trusted);
    let corrupt = || {
        SqlLedgerError::Corrupt("the stored checkpoint does not match its signed statement".into())
    };
    let Some(signed) = checked.decoded.filter(|_| checked.ok) else {
        return Err(SqlLedgerError::Checkpoint(
            "the latest checkpoint does not verify here; not publishing".into(),
        ));
    };
    let peaks = stored
        .peaks
        .iter()
        .map(|p| hash_of(p))
        .collect::<Result<Vec<Hash>, _>>()?;
    if signed.mmr_size != stored.size
        || cll::mmr::leaf_count(stored.size).map_err(|_| corrupt())? != stored.indexed_seq
        || signed.root != hex::encode(cll::mmr::root_from_peaks(&peaks))
    {
        return Err(corrupt());
    }
    Ok(stored.indexed_seq)
}

fn hash_of(bytes: &[u8]) -> Result<Hash, SqlLedgerError> {
    <Hash>::try_from(bytes)
        .map_err(|_| SqlLedgerError::Corrupt("a log value is not 32 bytes".into()))
}

/// The JSON checkpoint, its COSE statement and the CLL state that records
/// it. Takes no database lock.
fn build_checkpoint(
    signer: &dyn CheckpointSigner,
    log_id: &str,
    state: &State,
    values: &[Vec<u8>],
    trusted: &[LogTrustedKey],
) -> Result<(CheckpointRecord, Vec<u8>, State), SqlLedgerError> {
    let mut nodes = MemoryNodeStore::new();
    let held = state
        .nodes
        .iter()
        .map(|n| hash_of(n))
        .collect::<Result<Vec<Hash>, _>>()?;
    nodes.append_nodes(&held);
    for value in values {
        add_leaf(&mut nodes, leaf_hash(&hash_of(value)?))
            .map_err(|e| SqlLedgerError::Checkpoint(e.to_string()))?;
    }
    // Another public log id (a moved directory) starts a new chain.
    let prev_size = match &state.checkpoint {
        Some(stored) => {
            let checked = verify_stored_checkpoint(&stored.bytes, trusted);
            match checked.decoded {
                // Another public log id (a moved directory) starts a new chain.
                Some(d) if d.log_id != log_id => 0,
                // A stored checkpoint this reader cannot verify (an ML-DSA one
                // no trusted key covers) is never taken for "no chain".
                Some(_) | None if !checked.ok => {
                    return Err(SqlLedgerError::Checkpoint(
                        "the latest checkpoint does not verify here; not publishing".into(),
                    ))
                }
                Some(d) => {
                    if d.key_id != signer.key_id() {
                        return Err(SqlLedgerError::Checkpoint(format!(
                            "the latest checkpoint is signed by {}, not {}; not publishing",
                            d.key_id,
                            signer.key_id()
                        )));
                    }
                    d.mmr_size
                }
                None => unreachable!("a verified checkpoint decodes"),
            }
        }
        None => 0,
    };
    let size = nodes.size();
    let timestamp = crate::timestamp::utc_now_iso8601();
    // -01 claims until this chain has a -04 checkpoint, -04 from then on.
    let current = prev_size > 0
        && state
            .checkpoint
            .as_ref()
            .is_some_and(|stored| has_current_claim_form(&stored.bytes));
    let write = if current {
        cut_checkpoint
    } else {
        cut_checkpoint_legacy
    };
    let cut = write(&nodes, size, prev_size, log_id, &timestamp, signer)
        .map_err(|e| SqlLedgerError::Checkpoint(e.to_string()))?;
    let statement = cut
        .statement
        .map_err(|e| SqlLedgerError::Checkpoint(e.to_string()))?;
    let mut checkpoint = cut.record;
    checkpoint.signature = try_sign_checkpoint_digest(&checkpoint, signer)
        .map_err(|e| SqlLedgerError::Checkpoint(e.to_string()))?;
    let peaks = cll::mmr::peaks(size)
        .map_err(|e| SqlLedgerError::Checkpoint(e.to_string()))?
        .into_iter()
        .map(|p| nodes.node(p).to_vec())
        .collect::<Vec<_>>();
    let indexed = state.indexed_seq + values.len() as u64;
    let next = State {
        size,
        nodes: (0..size).map(|p| nodes.node(p).to_vec()).collect(),
        indexed_seq: indexed,
        first_pending_at: None,
        checkpoint: Some(CheckpointState {
            bytes: statement.clone(),
            size,
            indexed_seq: indexed,
            peaks,
        }),
        witnesses: state.witnesses.clone(),
        hash: state.hash,
    };
    Ok((checkpoint, statement, next))
}

/// A ledger over one [`Engine`].
pub struct SqlLedger<E: Engine> {
    engine: E,
    /// The log's trusted checkpoint keys (see
    /// [`SqlLedger::with_trusted_checkpoint_keys`]).
    trusted: Vec<LogTrustedKey>,
}

/// A ledger name: 1 to 64 of `a-z 0-9 . _ -`, starting with a letter or digit.
pub fn valid_name(name: &str) -> Result<(), SqlLedgerError> {
    let mut bytes = name.bytes();
    let ok = name.len() <= 64
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes.all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        });
    if ok {
        Ok(())
    } else {
        Err(SqlLedgerError::Refused(
            "a ledger name is 1 to 64 of a-z 0-9 . _ -, starting with a letter or digit".into(),
        ))
    }
}

fn valid_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl<E: Engine> SqlLedger<E> {
    /// A ledger over `engine`. Takes no lock and replays nothing: full
    /// verification stays an explicit call.
    pub fn new(engine: E) -> Self {
        Self {
            engine,
            trusted: Vec::new(),
        }
    }

    /// Trust `keys` to sign this log's checkpoints. A stored ML-DSA checkpoint
    /// (one another writer cut, say) verifies only under one of them, so
    /// without them it is not taken for a stamp and is not built on: CLL -04,
    /// "Signature Algorithms and Key Identifiers". Ed25519 checkpoints need
    /// none.
    pub fn with_trusted_checkpoint_keys(mut self, keys: &[CheckpointTrustedKey]) -> Self {
        self.trusted = log_trusted_keys(keys);
        self
    }

    /// The engine, for a caller that composes more than the contract.
    pub fn engine(&self) -> &E {
        &self.engine
    }

    /// Appends `record`: the log first (its lock orders writers), then the
    /// record, in one transaction. The identical record again succeeds with
    /// `inserted` false; another record under the id is
    /// `ArtifactError::Conflict` and writes nothing. After a lost connection,
    /// append the same record again.
    pub fn append(&self, record: &Record) -> Result<Appended, SqlLedgerError> {
        let id = record.capsule_id.as_str();
        if !valid_id(id) {
            return Err(SqlLedgerError::InvalidId);
        }
        let value = hex::decode(id).map_err(|_| SqlLedgerError::InvalidId)?;
        let mut attempt = 0;
        loop {
            match self.append_once(&value, record) {
                Err(e) if e.retryable() && attempt < MAX_RETRIES => {
                    std::thread::sleep(Duration::from_millis(10 << attempt));
                    attempt += 1;
                }
                Err(e) if e.retryable() => return Err(SqlLedgerError::Contended),
                other => return other,
            }
        }
    }

    fn append_once(&self, value: &[u8], record: &Record) -> Result<Appended, SqlLedgerError> {
        let mut txn = self.engine.begin()?;
        let result = txn.append(&AppendInput {
            value: value.to_vec(),
            appended_at: Timestamp::now(),
        })?;
        self.engine.put(&mut txn, record)?; // dropping txn on error rolls back
        txn.commit()?;
        Ok(Appended {
            seq: result.entry.seq,
            inserted: result.outcome == AppendOutcome::Inserted,
        })
    }

    /// The number of entries; a read bounded by it sees every position complete.
    pub fn count(&self) -> Result<u64, SqlLedgerError> {
        Ok(self.engine.log().entry_count()?)
    }

    /// Up to `limit` entries after `after`, without records.
    pub fn scan_entries(&self, after: u64, limit: usize) -> Result<Vec<Entry>, SqlLedgerError> {
        Ok(self
            .engine
            .log()
            .scan_entries(after, limit.clamp(1, MAX_SCAN_LIMIT))?)
    }

    /// Up to `limit` positions after `after`, each with its record. An entry
    /// whose record is missing is a damaged ledger.
    pub fn entries(&self, after: u64, limit: usize) -> Result<Vec<Position>, SqlLedgerError> {
        let mut positions = Vec::new();
        for entry in self.scan_entries(after, limit)? {
            let record = self
                .engine
                .records()
                .get(&hex::encode(&entry.value))
                .map_err(|e| match e {
                    ArtifactError::NotFound => {
                        SqlLedgerError::Corrupt(format!("position {} has no record", entry.seq))
                    }
                    other => other.into(),
                })?;
            positions.push(Position {
                seq: entry.seq,
                record,
            });
        }
        Ok(positions)
    }

    /// The record of an entry. A record no entry names is not part of the
    /// ledger: `ArtifactError::NotFound`.
    pub fn get(&self, capsule_id: &str) -> Result<Record, SqlLedgerError> {
        if !valid_id(capsule_id) {
            return Err(SqlLedgerError::InvalidId);
        }
        let value = hex::decode(capsule_id).map_err(|_| SqlLedgerError::InvalidId)?;
        let entry = self.engine.log().entry(&value).map_err(|e| {
            if e.code() == ErrorCode::NotFound {
                SqlLedgerError::Record(ArtifactError::NotFound)
            } else {
                e.into()
            }
        })?;
        self.engine.records().get(capsule_id).map_err(|e| match e {
            ArtifactError::NotFound => {
                SqlLedgerError::Corrupt(format!("position {} has no record", entry.seq))
            }
            other => other.into(),
        })
    }

    /// Publishes a checkpoint when one is due, or with `force` whenever an
    /// entry is uncovered, together with its stamp entry, in one transaction
    /// under the log lock: the compare-and-set of the CLL state and the stamp
    /// both happen or neither does. Returns `None` when none is due or
    /// another writer's checkpoint already covers what made it due.
    ///
    /// `log_id` is the public checkpoint log id; a stored checkpoint of
    /// another log id starts a new chain. Does not contact a witness.
    pub fn publish_checkpoint(
        &self,
        signer: &dyn CheckpointSigner,
        log_id: &str,
        options: &CheckpointOptions,
    ) -> Result<Option<CheckpointRecord>, SqlLedgerError> {
        let mut covering: Option<u64> = None;
        for attempt in 0..=MAX_RETRIES {
            let state = self.engine.log().state()?;
            let trusted = self.trusting(signer, log_id);
            let covered = covered_by(&state, &trusted)?;
            if covering.is_some_and(|seq| covered >= seq) {
                return Ok(None);
            }
            let scan = self.scan_uncovered(&state, covered, &trusted)?;
            if covering.is_none() {
                let Some(last) = scan.pending.last() else {
                    return Ok(None);
                };
                let oldest = scan.pending.iter().map(|p| p.1).min().unwrap_or(0);
                let age_ms = Timestamp::now().unix_millis().saturating_sub(oldest);
                if !options.force
                    && (scan.pending.len() as u64) < options.cadence_entries
                    && (age_ms as f64) < options.cadence_seconds * 1000.0
                {
                    return Ok(None);
                }
                covering = Some(last.0);
            }
            self.check_leaf_format(&state)?;
            let (checkpoint, statement, next) =
                build_checkpoint(signer, log_id, &state, &scan.values, &trusted)?;
            match self.commit_checkpoint(&state, &next, &checkpoint, &statement) {
                Ok(()) => return Ok(Some(checkpoint)),
                Err(e) if e.retryable() => {
                    std::thread::sleep(Duration::from_millis(10 << attempt));
                }
                Err(e) => return Err(e),
            }
        }
        Err(SqlLedgerError::Contended)
    }

    /// This emitter writes the leaf of CLL -02 and extends no log that has
    /// another: one log never holds both.
    fn check_leaf_format(&self, state: &State) -> Result<(), SqlLedgerError> {
        let Some(node0) = state.nodes.first() else {
            return Ok(());
        };
        let entries = self.scan_entries(0, 1)?;
        let first = entries
            .first()
            .ok_or_else(|| SqlLedgerError::Corrupt("the log holds nodes and no entry".into()))?;
        if leaf_hash(&hash_of(&first.value)?)[..] != node0[..] {
            return Err(SqlLedgerError::Checkpoint(
                "the log's first leaf is not the one this emitter writes for its first entry \
                 (another log format, or a damaged log); not publishing"
                    .into(),
            ));
        }
        Ok(())
    }

    /// The values not yet in the MMR, and `(seq, appended_at millis)` of the
    /// uncovered entries that are not bookkeeping.
    /// The trusted checkpoint keys, with `signer`'s own key for `log_id`
    /// when it signs with ML-DSA: its own stamps are read back.
    fn trusting(&self, signer: &dyn CheckpointSigner, log_id: &str) -> Vec<LogTrustedKey> {
        let mut keys = self.trusted.clone();
        if matches!(signer.algorithm(), -49 | -50) {
            keys.push(LogTrustedKey {
                log_id: log_id.to_string(),
                public_key: signer.public_key(),
            });
        }
        keys
    }

    fn scan_uncovered(
        &self,
        state: &State,
        covered: u64,
        trusted: &[LogTrustedKey],
    ) -> Result<Scan, SqlLedgerError> {
        let total = self.engine.log().entry_count()?;
        let mut after = covered.min(state.indexed_seq);
        let mut scan = Scan::default();
        while after < total {
            let page = self.scan_entries(after, (total - after) as usize)?;
            if page.is_empty() {
                return Err(SqlLedgerError::Corrupt(format!(
                    "no entry after position {after}"
                )));
            }
            for entry in page {
                if entry.seq != after + 1 {
                    return Err(SqlLedgerError::Corrupt(format!(
                        "positions are not dense after {after}"
                    )));
                }
                after = entry.seq;
                if entry.seq > state.indexed_seq {
                    scan.values.push(entry.value.clone());
                }
                if entry.seq > covered {
                    let record = self
                        .engine
                        .records()
                        .get(&hex::encode(&entry.value))
                        .map_err(|e| match e {
                            ArtifactError::NotFound => SqlLedgerError::Corrupt(format!(
                                "position {} has no record",
                                entry.seq
                            )),
                            other => other.into(),
                        })?;
                    if !is_bookkeeping(&record, trusted) {
                        scan.pending
                            .push((entry.seq, entry.appended_at.unix_millis()));
                    }
                }
            }
        }
        Ok(scan)
    }

    fn commit_checkpoint(
        &self,
        state: &State,
        next: &State,
        checkpoint: &CheckpointRecord,
        statement: &[u8],
    ) -> Result<(), SqlLedgerError> {
        let line = json!({
            "kind": CHECKPOINT_STAMP_KIND,
            "v": 1,
            "capsule_id": checkpoint.entry_digest(),
            "checkpoint": checkpoint,
            "checkpoint_cose": hex::encode(statement),
        });
        let stamp = Record {
            capsule_id: checkpoint.entry_digest(),
            class: RecordClass::ENTRY,
            capsule: serde_json::to_vec(&line).expect("a JSON value serializes"),
            producer_envelope: Vec::new(),
            artifacts: Vec::new(),
        };
        let value = hex::decode(&stamp.capsule_id).map_err(|_| SqlLedgerError::InvalidId)?;
        let mut txn = self.engine.begin()?;
        let expected = state.checkpoint.as_ref().map(|c| c.bytes.as_slice());
        txn.commit_cll(state.size, expected, next)?;
        txn.append(&AppendInput {
            value,
            appended_at: Timestamp::now(),
        })?;
        self.engine.put(&mut txn, &stamp)?;
        txn.commit()?;
        Ok(())
    }

    /// The ids of the capsules in the ledger: records of class `capsule` or
    /// `unsigned_capsule` that are not padding, in log order. The set a caller
    /// passes to `verify::verify_offline` for chain-parent membership.
    /// `entry` records (stamps, backfills, anything opaque) are not capsules.
    pub fn known_capsule_ids(&self) -> Result<std::collections::HashSet<String>, SqlLedgerError> {
        let mut ids = std::collections::HashSet::new();
        let mut after = 0;
        loop {
            let page = self.entries(after, MAX_SCAN_LIMIT)?;
            let Some(last) = page.last() else {
                return Ok(ids);
            };
            after = last.seq;
            for position in page {
                let record = position.record;
                if record.class == RecordClass::ENTRY {
                    continue;
                }
                let padding = serde_json::from_slice::<serde_json::Value>(&record.capsule)
                    .map(|v| capsule_evidence_artifact::is_padding(&v))
                    .unwrap_or(false);
                if !padding {
                    ids.insert(record.capsule_id);
                }
            }
        }
    }

    /// The log's CLL state (size, checkpoint).
    pub fn checkpoint_state(&self) -> Result<State, SqlLedgerError> {
        Ok(self.engine.log().state()?)
    }
}

/// The SQLite engine: one database file holds both components.
#[cfg(feature = "sqlite")]
pub mod sqlite {
    use super::*;
    use std::path::Path;

    use capsule_evidence_artifact::sqlite::SqliteStore;
    use capsule_evidence_artifact::StoreOptions;
    use cll::log::sqlite::{SqliteStore as LogStore, SqliteTransaction};
    use cll::log::Transactional;

    /// The file a directory ledger keeps its database in.
    pub const DATABASE_FILE: &str = "ledger.db";

    /// A CLL SQLite log and an artifact SQLite store on one file. The store
    /// holds its own connection for reads; writes go through the log's
    /// transaction connection.
    pub struct SqliteEngine {
        pub(super) log: LogStore,
        records: SqliteStore,
    }

    /// Files of an older ledger; a directory holding one is not written to.
    const OLD_LEDGER_FILES: [&str; 2] = ["ledger.jsonl", "manifest.json"];

    impl SqliteEngine {
        /// Opens the ledger `name` in `directory` (`ledger.db`), creating it
        /// with `create`. The log and the store are both opened on that one
        /// file under that one name, so they can always share a transaction;
        /// there is no constructor that takes a log and a store apart. A
        /// directory that holds an older ledger is refused.
        pub fn open(
            directory: &Path,
            name: &str,
            create: bool,
            options: StoreOptions,
        ) -> Result<Self, SqlLedgerError> {
            valid_name(name)?;
            if OLD_LEDGER_FILES
                .iter()
                .any(|old| directory.join(old).exists())
            {
                return Err(SqlLedgerError::Refused(format!(
                    "{} holds an older ledger",
                    directory.display()
                )));
            }
            let path = directory.join(DATABASE_FILE);
            if !path.exists() {
                if !create {
                    return Err(SqlLedgerError::Refused(format!(
                        "no ledger in {}",
                        directory.display()
                    )));
                }
                // An in-place import killed between its two renames leaves the old ledger
                // complete in `<real dir>.pre-sql`: a new ledger here would fork the history.
                if interrupted_in_place(directory) {
                    return Err(SqlLedgerError::Refused(format!(
                        "an in-place import of {} was interrupted; finish it with capsule-evidence ledger import --sql",
                        directory.display()
                    )));
                }
                std::fs::create_dir_all(directory).map_err(|e| {
                    SqlLedgerError::Refused(format!("cannot create {}: {e}", directory.display()))
                })?;
                // Re-checked once the directory exists: a path spelled through a missing
                // directory (`missing/../DIR`) only resolves now.
                if interrupted_in_place(directory) {
                    return Err(SqlLedgerError::Refused(format!(
                        "an in-place import of {} was interrupted; finish it with capsule-evidence ledger import --sql",
                        directory.display()
                    )));
                }
                LogStore::init(&path, name)?;
            }
            let log = LogStore::open(&path, name)?;
            let conn = rusqlite::Connection::open(&path)
                .map_err(|e| SqlLedgerError::Refused(format!("cannot open the database: {e}")))?;
            conn.execute_batch("PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000")
                .map_err(|e| SqlLedgerError::Refused(format!("cannot open the database: {e}")))?;
            let records = SqliteStore::with_options(conn, name, Vec::<Vec<u8>>::new(), options)?;
            if create {
                records.init()?;
                records.migrate()?;
            }
            Ok(Self { log, records })
        }
    }

    impl Engine for SqliteEngine {
        type Txn<'a> = SqliteTransaction<'a>;

        fn begin(&self) -> Result<Self::Txn<'_>, SqlLedgerError> {
            Ok(self.log.transaction()?)
        }

        fn put(&self, txn: &mut Self::Txn<'_>, record: &Record) -> Result<(), SqlLedgerError> {
            let conn = txn.connection()?;
            Ok(self.records.put_on_connection(conn, record)?)
        }

        fn log(&self) -> &dyn LogReads {
            &self.log
        }

        fn records(&self) -> &dyn Store {
            &self.records
        }
    }
}

/// The PostgreSQL engine: the log and the store on one logical primary, the
/// store written through the log's transaction connection.
#[cfg(feature = "postgres")]
pub mod postgres {
    use super::*;
    use capsule_evidence_artifact::postgres::postgres::{Client, NoTls};
    use capsule_evidence_artifact::postgres::PostgresStore;
    use capsule_evidence_artifact::{StoreOptions, TxStore};
    use cll::log::postgres::{PostgresStore as LogStore, PostgresTransaction};
    use cll::log::Transactional;

    /// A CLL PostgreSQL log and an artifact PostgreSQL store under one name.
    pub struct PostgresEngine {
        log: LogStore,
        records: PostgresStore,
    }

    fn refused(what: impl std::fmt::Display) -> SqlLedgerError {
        // Driver errors can quote the URL and its password, so none is passed on.
        SqlLedgerError::Refused(what.to_string())
    }

    impl PostgresEngine {
        /// Opens the ledger `name` on the database at `url`, provisioning it
        /// with `create`. The log and the store are opened under one name on
        /// one server. A standby server is refused: writes need the primary.
        ///
        /// The URL must reach one logical primary; keeping it so is the
        /// operator's responsibility (`docs/ledger.md`).
        pub fn open(
            url: &str,
            name: &str,
            create: bool,
            options: StoreOptions,
        ) -> Result<Self, SqlLedgerError> {
            valid_name(name)?;
            if create {
                LogStore::init(url, name).map_err(|e| refused(e.code()))?;
            }
            let log = LogStore::open(url, name)?;
            let mut client = Client::connect(url, NoTls)
                .map_err(|_| refused("cannot connect to the database"))?;
            let standby: bool = client
                .query_one("SELECT pg_is_in_recovery()", &[])
                .map_err(|_| refused("cannot query the database"))?
                .get(0);
            if standby {
                return Err(refused(
                    "the server is a standby; a ledger writes to a primary",
                ));
            }
            if create {
                client
                    .batch_execute(capsule_evidence_artifact::postgres::SCHEMA)
                    .map_err(|_| refused("cannot provision the artifact store"))?;
            }
            let unlogged: bool = client
                .query_one(
                    "SELECT EXISTS (SELECT 1 FROM pg_class WHERE relpersistence = 'u' \
                     AND relname IN ('capsule_store_capsules','capsule_store_artifacts','cll_entries','cll_meta'))",
                    &[],
                )
                .map_err(|_| refused("cannot query the database"))?
                .get(0);
            if unlogged {
                return Err(refused(
                    "a ledger table is UNLOGGED, so it would not survive a crash",
                ));
            }
            let records =
                PostgresStore::with_options(client, name, Vec::<Vec<u8>>::new(), options)?;
            if create {
                records.migrate()?;
            }
            Ok(Self { log, records })
        }
    }

    impl Engine for PostgresEngine {
        type Txn<'a> = PostgresTransaction<'a>;

        fn begin(&self) -> Result<Self::Txn<'_>, SqlLedgerError> {
            Ok(self.log.transaction()?)
        }

        fn put(&self, txn: &mut Self::Txn<'_>, record: &Record) -> Result<(), SqlLedgerError> {
            let client = txn.connection()?;
            Ok(self.records.put_tx(client, record)?)
        }

        fn log(&self) -> &dyn LogReads {
            &self.log
        }

        fn records(&self) -> &dyn Store {
            &self.records
        }
    }
}

/// The MySQL engine: the log and the store in one InnoDB database, the store
/// written through the log's transaction.
#[cfg(feature = "mysql")]
pub mod mysql {
    use super::*;
    use capsule_evidence_artifact::mysql::MysqlStore;
    use capsule_evidence_artifact::{StoreOptions, TxStore};
    use cll::log::mysql::mysql::prelude::Queryable;
    use cll::log::mysql::mysql::Pool;
    use cll::log::mysql::{MysqlStore as LogStore, MysqlTransaction};
    use cll::log::Transactional;

    /// A CLL MySQL log and an artifact MySQL store under one name.
    pub struct MysqlEngine {
        log: LogStore,
        records: MysqlStore,
    }

    fn refused(what: impl std::fmt::Display) -> SqlLedgerError {
        // Driver errors can quote the URL and its password, so none is passed on.
        SqlLedgerError::Refused(what.to_string())
    }

    impl MysqlEngine {
        /// Opens the ledger `name` on the database at `url`, provisioning it
        /// with `create`. A store table that is not InnoDB is refused: the
        /// two components could not share a transaction.
        pub fn open(
            url: &str,
            name: &str,
            create: bool,
            options: StoreOptions,
        ) -> Result<Self, SqlLedgerError> {
            valid_name(name)?;
            if create {
                LogStore::init(url, name).map_err(|e| refused(e.code()))?;
            }
            let log = LogStore::open(url, name)?;
            let pool = Pool::new(url).map_err(|_| refused("cannot connect to the database"))?;
            let records =
                MysqlStore::with_options(pool.clone(), name, Vec::<Vec<u8>>::new(), options)?;
            if create {
                records.init()?;
                records.migrate()?;
            }
            let mut conn = pool
                .get_conn()
                .map_err(|_| refused("cannot connect to the database"))?;
            let not_innodb: Option<String> = conn
                .query_first(
                    "SELECT table_name FROM information_schema.tables \
                     WHERE table_schema = DATABASE() AND table_name LIKE 'capsule\\_store\\_%' \
                     AND engine <> 'InnoDB' LIMIT 1",
                )
                .map_err(|_| refused("cannot query the database"))?;
            if let Some(table) = not_innodb {
                return Err(refused(format!("{table} is not an InnoDB table")));
            }
            Ok(Self { log, records })
        }
    }

    impl Engine for MysqlEngine {
        type Txn<'a> = MysqlTransaction<'a>;

        fn begin(&self) -> Result<Self::Txn<'_>, SqlLedgerError> {
            Ok(self.log.transaction()?)
        }

        fn put(&self, txn: &mut Self::Txn<'_>, record: &Record) -> Result<(), SqlLedgerError> {
            let tx = txn.connection()?;
            Ok(self.records.put_tx(tx, record)?)
        }

        fn log(&self) -> &dyn LogReads {
            &self.log
        }

        fn records(&self) -> &dyn Store {
            &self.records
        }
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod coverage_tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use sha2::Digest;

    #[test]
    fn a_stored_checkpoint_whose_coverage_disagrees_with_its_statement_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let options = capsule_evidence_artifact::StoreOptions {
            admit: vec![RecordClass::ENTRY],
            any_signer: true,
            ..Default::default()
        };
        let ledger =
            SqlLedger::new(sqlite::SqliteEngine::open(dir.path(), "t", true, options).unwrap());
        let text = b"a".to_vec();
        ledger
            .append(&Record {
                capsule_id: hex::encode(sha2::Sha256::digest(&text)),
                class: RecordClass::ENTRY,
                capsule: text,
                producer_envelope: Vec::new(),
                artifacts: Vec::new(),
            })
            .unwrap();
        let force = CheckpointOptions {
            force: true,
            ..CheckpointOptions::default()
        };
        ledger
            .publish_checkpoint(&SigningKey::from_bytes(&[9u8; 32]), "log", &force)
            .unwrap()
            .unwrap();
        let state = ledger.checkpoint_state().unwrap();
        assert!(covered_by(&state, &[]).is_ok());
        let mut wrong = state.clone();
        wrong.checkpoint.as_mut().unwrap().indexed_seq += 1;
        assert!(matches!(
            covered_by(&wrong, &[]),
            Err(SqlLedgerError::Corrupt(_))
        ));
        let mut bad_peak = state;
        bad_peak.checkpoint.as_mut().unwrap().peaks[0][0] ^= 1;
        assert!(matches!(
            covered_by(&bad_peak, &[]),
            Err(SqlLedgerError::Corrupt(_))
        ));
    }

    /// A log whose leaves are those of CLL -04 is never given an older one.
    #[test]
    fn a_log_in_another_leaf_format_is_not_extended() {
        use cll::log::CheckpointStateStore as _;
        use cll::mmr::LeafFormat;
        for (format, extended) in [(LeafFormat::Mmr01, false), (LeafFormat::Cll02, true)] {
            let dir = tempfile::tempdir().unwrap();
            let options = capsule_evidence_artifact::StoreOptions {
                admit: vec![RecordClass::ENTRY],
                any_signer: true,
                ..Default::default()
            };
            let engine = sqlite::SqliteEngine::open(dir.path(), "t", true, options).unwrap();
            let entry: Hash = sha2::Sha256::digest(b"a").into();
            let first = State {
                size: 1,
                nodes: vec![format.leaf(0, &entry).unwrap().to_vec()],
                indexed_seq: 1,
                ..State::default()
            };
            let ledger = SqlLedger::new(engine);
            for text in [b"a", b"b"] {
                ledger
                    .append(&Record {
                        capsule_id: hex::encode(sha2::Sha256::digest(text)),
                        class: RecordClass::ENTRY,
                        capsule: text.to_vec(),
                        producer_envelope: Vec::new(),
                        artifacts: Vec::new(),
                    })
                    .unwrap();
            }
            ledger.engine.log.commit_cll(0, None, &first).unwrap();
            let force = CheckpointOptions {
                force: true,
                ..CheckpointOptions::default()
            };
            let published =
                ledger.publish_checkpoint(&SigningKey::from_bytes(&[9u8; 32]), "log", &force);
            assert_eq!(published.is_ok(), extended, "{format:?}: {published:?}");
            if !extended {
                assert!(published.unwrap_err().to_string().contains("first leaf"));
                assert_eq!(ledger.checkpoint_state().unwrap(), first);
            }
        }
    }
}

/// Whether an in-place conversion of `directory` was killed between its two renames: the real
/// path (symbolic links followed, even a dangling one) is missing or an empty directory and
/// `<real path>.pre-sql` holds the old store's manifest.
#[cfg(feature = "sqlite")]
fn interrupted_in_place(directory: &std::path::Path) -> bool {
    // An existing path is resolved whole (`..` and links included); only a missing one is resolved
    // by its parent and its own links below.
    if let Ok(existing) = std::fs::canonicalize(directory) {
        return pending_backup(&existing);
    }
    let mut real = std::path::absolute(directory).unwrap_or_else(|_| directory.to_path_buf());
    let mut hops = 0;
    loop {
        match std::fs::symlink_metadata(&real) {
            Ok(meta) if meta.file_type().is_symlink() => match std::fs::read_link(&real) {
                Ok(target) => real = real.parent().map(|p| p.join(&target)).unwrap_or(target),
                Err(_) => return true,
            },
            _ => break,
        }
        hops += 1;
        if hops > 64 {
            return true; // a link chain too long to resolve is refused, never guessed
        }
    }
    let real = real
        .parent()
        .and_then(|p| std::fs::canonicalize(p).ok())
        .zip(real.file_name().map(|n| n.to_os_string()))
        .map(|(parent, name)| parent.join(name))
        .unwrap_or(real);
    pending_backup(&real)
}

#[cfg(feature = "sqlite")]
fn pending_backup(real: &std::path::Path) -> bool {
    let Some(name) = real.file_name() else {
        return false;
    };
    let mut backup = name.to_os_string();
    backup.push(".pre-sql");
    if !real.with_file_name(backup).join("manifest.json").is_file() {
        return false;
    }
    // Pending while the path holds no ledger of its own, whatever else is there.
    !real.join("manifest.json").exists() && !real.join("ledger.db").exists()
}

#[cfg(all(test, feature = "sqlite"))]
mod in_place_guard_tests {
    #[test]
    fn a_new_sibling_spelled_with_dotdot_is_not_taken_for_an_interrupted_one() {
        let parent = tempfile::tempdir().unwrap();
        std::fs::create_dir(parent.path().join("sub")).unwrap();
        let path = parent.path().join("sub").join("..").join("new-ledger");
        assert!(!super::interrupted_in_place(&path));
    }
}
