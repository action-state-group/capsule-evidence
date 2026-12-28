//! SQLite store (feature `sqlite`), on rusqlite with a bundled SQLite. Same
//! tables and rows as the Go, TypeScript and Python SQLite stores; the file
//! may also hold a CLL SQLite log in its own tables.

use std::sync::Mutex;

use rusqlite::types::{Value, ValueRef};
use rusqlite::{params, params_from_iter, Connection, OptionalExtension, Transaction};

use crate::error::{ArtifactError, Result};
use crate::index::{normalize_paths, IndexStore, Page, Query};
use crate::index_sql::{Dialect, Param, SqlIndex, SqlTx};
use crate::record::{
    from_rows, has_purged, storage_checksum, valid_id, Record, RecordClass, StoreConfig,
    StoreOptions, StoredArtifact,
};
use crate::store::{Store, TxStore};

/// The v1 DDL, identical to `go/artifact/sqlite/schema.sql`.
pub const SCHEMA: &str = include_str!("sqlite_schema.sql");

/// The store's tables: the two record tables, then the three index tables.
const TABLES: [&str; 5] = [
    "capsule_store_capsules",
    "capsule_store_artifacts",
    "capsule_store_index_paths",
    "capsule_store_index_records",
    "capsule_store_index",
];

/// Accepts the layouts `init` may add to: no table, all of them, or the two
/// record tables alone (the layout from before the index tables). Any other is
/// a store that lost a table: making it again, empty, would hide what was in it.
fn check_layout(present: &[String]) -> Result<()> {
    let has = |name: &str| present.iter().any(|p| p.eq_ignore_ascii_case(name));
    let missing: Vec<&str> = TABLES.iter().copied().filter(|t| !has(t)).collect();
    let records_only = present.len() == 2 && has(TABLES[0]) && has(TABLES[1]);
    if present.is_empty() || missing.is_empty() || records_only {
        return Ok(());
    }
    Err(ArtifactError::Invalid(format!(
        "the store has some artifact tables and is missing {}; restore it, or provision the tables explicitly",
        missing.join(", ")
    )))
}

static DIALECT: Dialect = Dialect {
    tables_exist: "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('capsule_store_index_paths','capsule_store_index_records','capsule_store_index')",
    lock_shared: "",
    lock_update: "",
    index_record_conflict: " ON CONFLICT(namespace,capsule_id) DO NOTHING",
    keep_declaration: "ON CONFLICT(namespace) DO NOTHING",
    insert_returning_seq: false,
    class_column_exists: "SELECT COUNT(*) FROM pragma_table_info('capsule_store_capsules') WHERE name='record_class'",
    cache_class_column: false, // SQLite DDL can be rolled back
};

const ADD_CLASS_COLUMN: &str =
    "ALTER TABLE capsule_store_capsules ADD COLUMN record_class TEXT NOT NULL DEFAULT 'capsule'";

fn storage(e: rusqlite::Error) -> ArtifactError {
    ArtifactError::storage(e)
}

/// A connection (or open transaction) as the index logic's [`SqlTx`].
struct Conn<'a>(&'a Connection);

fn values(params: Vec<Param>) -> impl rusqlite::Params {
    params_from_iter(params.into_iter().map(|p| match p {
        Param::Text(s) => Value::Text(s),
        Param::Int(n) => Value::Integer(n),
        Param::Null => Value::Null,
    }))
}

impl SqlTx for Conn<'_> {
    fn query_int(&mut self, sql: &str, params: Vec<Param>) -> Result<Option<i64>> {
        self.0
            .query_row(sql, values(params), |row| row.get(0))
            .optional()
            .map_err(storage)
    }

    fn query_text(&mut self, sql: &str, params: Vec<Param>) -> Result<Option<String>> {
        self.0
            .query_row(sql, values(params), |row| row.get(0))
            .optional()
            .map_err(storage)
    }

    fn exec(&mut self, sql: &str, params: Vec<Param>) -> Result<u64> {
        let n = self.0.execute(sql, values(params)).map_err(storage)?;
        Ok(n as u64)
    }

    fn last_insert_id(&mut self) -> Result<i64> {
        Ok(self.0.last_insert_rowid())
    }

    fn query_capsules(
        &mut self,
        sql: &str,
        params: Vec<Param>,
    ) -> Result<Vec<(String, Vec<u8>, RecordClass)>> {
        let mut statement = self.0.prepare(sql).map_err(storage)?;
        let rows = statement
            .query_map(values(params), |row| {
                // A class that is not text names no class: the row is left out,
                // and get reports it.
                let Ok(class) = row.get_ref(2)?.as_str() else {
                    return Ok(None);
                };
                Ok(Some((row.get(0)?, row.get(1)?, class.into())))
            })
            .map_err(storage)?;
        rows.filter_map(rusqlite::Result::transpose)
            .collect::<rusqlite::Result<_>>()
            .map_err(storage)
    }

    fn query_seq_ids(&mut self, sql: &str, params: Vec<Param>) -> Result<Vec<(i64, String)>> {
        let mut statement = self.0.prepare(sql).map_err(storage)?;
        let rows = statement
            .query_map(values(params), |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(storage)?;
        rows.collect::<rusqlite::Result<_>>().map_err(storage)
    }
}

/// A SQLite store that owns its connection. Open the connection with
/// `PRAGMA foreign_keys=ON` and a busy timeout. To join a transaction of your
/// own, open another connection to the same file and use [`TxStore`].
#[derive(Debug)]
pub struct SqliteStore {
    conn: Mutex<Connection>,
    namespace: String,
    config: StoreConfig,
    lookup: SqlIndex,
}

impl SqliteStore {
    /// Validates the configuration; does no I/O.
    pub fn new<K: AsRef<[u8]>>(
        conn: Connection,
        namespace: &str,
        trusted: impl IntoIterator<Item = K>,
    ) -> Result<Self> {
        Self::with_options(conn, namespace, trusted, StoreOptions::default())
    }

    /// [`SqliteStore::new`] with [`StoreOptions`].
    pub fn with_options<K: AsRef<[u8]>>(
        conn: Connection,
        namespace: &str,
        trusted: impl IntoIterator<Item = K>,
        options: StoreOptions,
    ) -> Result<Self> {
        Ok(SqliteStore {
            config: StoreConfig::new(namespace, trusted, options)?,
            namespace: namespace.to_string(),
            conn: Mutex::new(conn),
            lookup: SqlIndex::new(&DIALECT, namespace),
        })
    }

    /// Adds the `record_class` column to a database provisioned before it
    /// existed; does nothing once it is there. Run during provisioning.
    pub fn migrate(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|p| p.into_inner());
        if self.lookup.has_class_column(&mut Conn(&conn))? {
            return Ok(());
        }
        match conn.execute(ADD_CLASS_COLUMN, []) {
            Ok(_) => Ok(()),
            // Another process migrated first.
            Err(e) if e.to_string().contains("duplicate column name") => Ok(()),
            Err(e) => Err(storage(e)),
        }
    }

    fn with_tx<T>(&self, run: impl FnOnce(&Self, &Transaction<'_>) -> Result<T>) -> Result<T> {
        let mut conn = self.conn.lock().unwrap_or_else(|p| p.into_inner());
        let tx = conn.transaction().map_err(storage)?;
        let value = run(self, &tx)?; // dropping tx on error rolls back
        tx.commit().map_err(storage)?;
        Ok(value)
    }

    fn put_on(&self, tx: &Connection, record: &Record) -> Result<()> {
        let prepared = self.config.prepare(record)?;
        let checksum = storage_checksum(&prepared);
        // A capsule record takes the column's default, so it is written the
        // same way before and after migrate.
        let inserted = if prepared.class.is_capsule() {
            tx.execute(
                "INSERT INTO capsule_store_capsules (namespace,capsule_id,capsule_bytes,producer_envelope,record_sha256) VALUES(?,?,?,?,?) ON CONFLICT(namespace,capsule_id) DO NOTHING",
                params![self.namespace, prepared.capsule_id, prepared.capsule, prepared.producer_envelope, checksum],
            )
        } else {
            if !self.lookup.has_class_column(&mut Conn(tx))? {
                return Err(ArtifactError::storage(std::io::Error::other(
                    "capsule_store_capsules has no record_class column: run migrate()",
                )));
            }
            tx.execute(
                "INSERT INTO capsule_store_capsules (namespace,capsule_id,capsule_bytes,producer_envelope,record_sha256,record_class) VALUES(?,?,?,?,?,?) ON CONFLICT(namespace,capsule_id) DO NOTHING",
                params![self.namespace, prepared.capsule_id, prepared.capsule, prepared.producer_envelope, checksum, prepared.class.as_str()],
            )
        };
        // The insert names its conflict; every other constraint error propagates.
        if inserted.map_err(storage)? == 0 {
            let existing = self.read_on(tx, &prepared.capsule_id)?;
            if storage_checksum(&existing) != checksum {
                return Err(ArtifactError::Conflict);
            }
            if has_purged(&existing) {
                return Err(ArtifactError::Purged);
            }
            return Ok(());
        }
        let mut insert = tx
            .prepare("INSERT INTO capsule_store_artifacts (namespace,capsule_id,name,digest_field,content_bytes,content_sha256,retention_state) VALUES(?,?,?,?,?,?,?)")
            .map_err(storage)?;
        for a in &prepared.artifacts {
            insert
                .execute(params![
                    self.namespace,
                    prepared.capsule_id,
                    a.name,
                    a.binding,
                    a.content,
                    a.content_sha256,
                    a.state.as_str()
                ])
                .map_err(storage)?;
        }
        self.lookup.admit(
            &mut Conn(tx),
            &prepared.capsule_id,
            &prepared.capsule,
            &prepared.class,
        )
    }

    fn read_on(&self, tx: &Connection, id: &str) -> Result<Record> {
        if !valid_id(id) {
            return Err(ArtifactError::Invalid("capsule id".into()));
        }
        let class = self.lookup.class_column(&mut Conn(tx))?;
        let (capsule, producer_envelope, expected, class): (Vec<u8>, Vec<u8>, String, Option<String>) = tx
            .query_row(
                &format!("SELECT capsule_bytes,producer_envelope,record_sha256,{class} FROM capsule_store_capsules WHERE namespace=? AND capsule_id=?"),
                params![self.namespace, id],
                |row| {
                    let class = row.get_ref(3)?.as_str().ok().map(str::to_string);
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?, class))
                },
            )
            .optional()
            .map_err(storage)?
            .ok_or(ArtifactError::NotFound)?;
        let class =
            class.ok_or_else(|| ArtifactError::Corrupt("record_class is not text".into()))?;
        let mut statement = tx
            .prepare("SELECT name,digest_field,content_bytes,content_sha256,retention_state FROM capsule_store_artifacts WHERE namespace=? AND capsule_id=? ORDER BY name")
            .map_err(storage)?;
        let mut rows = statement
            .query(params![self.namespace, id])
            .map_err(storage)?;
        let mut artifacts = Vec::new();
        while let Some(row) = rows.next().map_err(storage)? {
            // Only SQL NULL is absent content; a zero-length BLOB is present.
            let content = match row.get_ref(2).map_err(storage)? {
                ValueRef::Null => None,
                ValueRef::Blob(b) => Some(b.to_vec()),
                _ => return Err(ArtifactError::Corrupt("content_bytes is not a BLOB".into())),
            };
            let state: String = row.get(4).map_err(storage)?;
            artifacts.push(StoredArtifact {
                name: row.get(0).map_err(storage)?,
                binding: row.get(1).map_err(storage)?,
                content,
                content_sha256: row.get(3).map_err(storage)?,
                state,
            });
        }
        let record = from_rows(
            id,
            class.into(),
            capsule,
            producer_envelope,
            artifacts,
            &expected,
        )?;
        self.config.verify(&record)?;
        Ok(record)
    }
}

impl Store for SqliteStore {
    fn namespace(&self) -> &str {
        &self.namespace
    }

    /// Creates the v1 tables, and the index extension's, if absent; existing
    /// tables are untouched. A store that has some of the tables and is missing
    /// others is refused as invalid.
    fn init(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|p| p.into_inner());
        // The write lock, taken before the look, so two inits run one after
        // the other. Inside a caller's transaction there is none to take.
        let own = conn.is_autocommit();
        if own {
            conn.execute_batch("BEGIN IMMEDIATE").map_err(storage)?;
        }
        let done = (|| {
            let mut statement = conn
                .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name COLLATE NOCASE IN ('capsule_store_capsules','capsule_store_artifacts','capsule_store_index_paths','capsule_store_index_records','capsule_store_index')")
                .map_err(storage)?;
            let present = statement
                .query_map([], |row| row.get::<_, String>(0))
                .map_err(storage)?
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(storage)?;
            check_layout(&present)?;
            conn.execute_batch(SCHEMA).map_err(storage)
        })();
        if !own {
            return done;
        }
        let done = done.and_then(|()| conn.execute_batch("COMMIT").map_err(storage));
        // A failed COMMIT (SQLITE_BUSY) leaves the transaction open too.
        if done.is_err() && !conn.is_autocommit() {
            conn.execute_batch("ROLLBACK").map_err(storage)?;
        }
        done
    }

    fn put(&self, record: &Record) -> Result<()> {
        self.with_tx(|s, tx| s.put_on(tx, record))
    }

    fn get(&self, id: &str) -> Result<Record> {
        if !valid_id(id) {
            return Err(ArtifactError::Invalid("capsule id".into()));
        }
        self.with_tx(|s, tx| s.read_on(tx, id))
    }

    /// Erases present originals. Requires only the record's existence in the
    /// namespace, not its integrity or signer.
    fn purge(&self, id: &str) -> Result<()> {
        if !valid_id(id) {
            return Err(ArtifactError::Invalid("capsule id".into()));
        }
        self.with_tx(|s, tx| {
            let exists = tx
                .query_row(
                    "SELECT capsule_id FROM capsule_store_capsules WHERE namespace=? AND capsule_id=?",
                    params![s.namespace, id],
                    |_| Ok(()),
                )
                .optional()
                .map_err(storage)?;
            exists.ok_or(ArtifactError::NotFound)?;
            tx.execute(
                "UPDATE capsule_store_artifacts SET content_bytes=NULL, retention_state='purged', purged_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE namespace=? AND capsule_id=? AND retention_state='present'",
                params![s.namespace, id],
            )
            .map_err(storage)?;
            Ok(())
        })
    }

    fn as_index_store(&self) -> Option<&dyn IndexStore> {
        Some(self)
    }
}

/// The declaration persists in `capsule_store_index_paths`, so every store
/// opened on the namespace indexes its writes.
impl IndexStore for SqliteStore {
    /// Provisions the tables as `init` does, then declares paths for the
    /// namespace and indexes its stored records.
    fn init_index(&self, paths: &[&str]) -> Result<()> {
        normalize_paths(paths)?;
        self.init()?;
        self.with_tx(|s, tx| s.lookup.declare(&mut Conn(tx), paths))
    }

    fn reindex(&self, paths: &[&str]) -> Result<()> {
        normalize_paths(paths)?;
        self.init()?;
        self.with_tx(|s, tx| s.lookup.reindex(&mut Conn(tx), paths))
    }

    fn find(&self, query: &Query) -> Result<Page> {
        self.with_tx(|s, tx| s.lookup.find(&mut Conn(tx), query))
    }
}

impl SqliteStore {
    /// [`TxStore::put_tx`] on a connection that is already inside a
    /// transaction the caller began (for example a CLL log's `BEGIN
    /// IMMEDIATE` transaction, which hands out only its connection). Never
    /// commits, retries or begins; on any error the caller rolls back.
    pub fn put_on_connection(&self, conn: &Connection, record: &Record) -> Result<()> {
        self.put_on(conn, record)
    }

    /// [`TxStore::get_tx`] on a connection inside the caller's transaction.
    pub fn get_on_connection(&self, conn: &Connection, id: &str) -> Result<Record> {
        self.read_on(conn, id)
    }
}

impl TxStore for SqliteStore {
    type Tx<'t> = Transaction<'t>;

    fn put_tx(&self, tx: &mut Transaction<'_>, record: &Record) -> Result<()> {
        self.put_on(tx, record)
    }

    /// `lock` changes nothing: SQLite already serializes writers.
    fn get_tx(&self, tx: &mut Transaction<'_>, id: &str, _lock: bool) -> Result<Record> {
        self.read_on(tx, id)
    }
}
