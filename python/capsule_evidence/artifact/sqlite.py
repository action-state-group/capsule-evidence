# SPDX-License-Identifier: Apache-2.0
"""SQLite artifact store on the standard library's ``sqlite3``.

Same tables and rows as the Go and TypeScript SQLite stores. The caller owns
the connection: open it with ``isolation_level=None``, ``PRAGMA
foreign_keys=ON`` and a busy timeout. This store issues its own
``BEGIN``/``COMMIT`` for :meth:`put`, :meth:`get` and :meth:`purge`, so the
connection must not be inside a transaction then; with the legacy default
isolation level, sqlite3 opens one implicitly before the caller's own
INSERT/UPDATE, which the caller must commit first. Python 3.12's
``autocommit=False`` mode is not supported. The file may also hold a CLL SQLite
log in its own tables.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable, Mapping
from typing import Any, Callable, TypeVar

from ._sql import SqlArtifactStore
from .index import DEFAULT_FIND_LIMIT, Page, normalize_paths
from .record import MAX_TOTAL, InvalidError, Record, valid_id

__all__ = ["SCHEMA", "SqliteArtifactStore"]

# Identical to go/artifact/sqlite/schema.sql and ts/src/artifact/sqlite.ts.
SCHEMA = """CREATE TABLE IF NOT EXISTS capsule_store_capsules (
 namespace TEXT NOT NULL,
 capsule_id TEXT NOT NULL,
 capsule_bytes BLOB NOT NULL,
 producer_envelope BLOB NOT NULL,
 record_sha256 TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
 record_class TEXT NOT NULL DEFAULT 'capsule',
 PRIMARY KEY (namespace, capsule_id)
);

CREATE TABLE IF NOT EXISTS capsule_store_artifacts (
 namespace TEXT NOT NULL,
 capsule_id TEXT NOT NULL,
 name TEXT NOT NULL,
 digest_field TEXT NOT NULL,
 content_bytes BLOB NULL,
 content_sha256 TEXT NOT NULL,
 retention_state TEXT NOT NULL CHECK (retention_state IN ('present','purged','never_retained')),
 created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
 purged_at TEXT NULL,
 PRIMARY KEY (namespace, capsule_id, name),
 FOREIGN KEY (namespace, capsule_id) REFERENCES capsule_store_capsules (namespace, capsule_id),
 CHECK (
   (retention_state = 'present' AND content_bytes IS NOT NULL AND length(content_sha256) = 64 AND purged_at IS NULL)
   OR (retention_state = 'purged' AND content_bytes IS NULL AND length(content_sha256) = 64 AND purged_at IS NOT NULL)
   OR (retention_state = 'never_retained' AND content_bytes IS NULL AND content_sha256 = '' AND purged_at IS NULL)
 )
);

CREATE TABLE IF NOT EXISTS capsule_store_index_paths (
 namespace TEXT NOT NULL PRIMARY KEY,
 paths TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS capsule_store_index_records (
 seq INTEGER PRIMARY KEY AUTOINCREMENT,
 namespace TEXT NOT NULL,
 capsule_id TEXT NOT NULL,
 ts INTEGER NULL,
 UNIQUE (namespace, capsule_id)
);

CREATE INDEX IF NOT EXISTS capsule_store_index_records_ts ON capsule_store_index_records (namespace, ts);

CREATE TABLE IF NOT EXISTS capsule_store_index (
 namespace TEXT NOT NULL,
 path TEXT NOT NULL,
 value_sha256 TEXT NOT NULL,
 seq INTEGER NOT NULL,
 PRIMARY KEY (namespace, path, value_sha256, seq)
);
"""

T = TypeVar("T")

#: The store's tables: the two record tables, then the three index tables.
TABLES = (
    "capsule_store_capsules",
    "capsule_store_artifacts",
    "capsule_store_index_paths",
    "capsule_store_index_records",
    "capsule_store_index",
)


def check_layout(present: Iterable[str]) -> None:
    """Accepts the layouts ``init`` may add to: no table, all of them, or the
    two record tables alone (the layout from before the index tables). Any other
    is a store that lost a table, and making it again, empty, would hide what
    was in it: :class:`InvalidError` names the missing tables."""
    have = {name.lower() for name in present}
    missing = [name for name in TABLES if name not in have]
    if not have or not missing or have == set(TABLES[:2]):
        return
    raise InvalidError(
        f"the store has some artifact tables and is missing {', '.join(missing)}; restore it, or provision the tables explicitly"
    )


class SqliteArtifactStore(SqlArtifactStore):
    """Implements the store contract and its transactional extension
    (:meth:`put_tx`, :meth:`get_tx`, where ``tx`` is a ``sqlite3.Connection``
    with an open transaction). ``lock`` changes nothing here: SQLite already
    serializes writers. Also implements the index extension
    (:class:`capsule_evidence.artifact.index.IndexStore`)."""

    _now = "strftime('%Y-%m-%dT%H:%M:%fZ','now')"
    _index_tables_exist = (
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN "
        "('capsule_store_index_paths','capsule_store_index_records','capsule_store_index')"
    )
    _on_conflict = " ON CONFLICT(namespace,capsule_id) DO NOTHING"
    _cache_class_column = False  # SQLite DDL can be rolled back
    _class_column_exists = (
        "SELECT COUNT(*) FROM pragma_table_info('capsule_store_capsules') WHERE name='record_class'"
    )
    _add_class_column = (
        "ALTER TABLE capsule_store_capsules ADD COLUMN record_class TEXT NOT NULL DEFAULT 'capsule'"
    )

    def __init__(
        self,
        connection: sqlite3.Connection,
        namespace: str,
        trusted: Iterable[bytes] | None = None,
        *,
        admit: Iterable[str] = (),
        any_signer: bool = False,
        max_record_bytes: int = MAX_TOTAL,
        keys: Iterable[bytes] = (),
    ) -> None:
        super().__init__(
            connection, namespace, trusted, admit=admit, any_signer=any_signer, max_record_bytes=max_record_bytes, keys=keys
        )

    def _is_duplicate_column(self, error: BaseException) -> bool:
        return isinstance(error, sqlite3.OperationalError) and "duplicate column name" in str(error)

    def migrate(self) -> None:
        """Adds the ``record_class`` column to a database provisioned before it
        existed; does nothing once it is there. Run during provisioning."""
        cursor = self._conn.cursor()
        try:
            self._migrate(cursor)
        finally:
            cursor.close()

    def _is_duplicate(self, error: BaseException) -> bool:
        return False  # the insert names its conflict; every other error propagates

    def _insert_index_record(self, cursor: Any, capsule_id: str, ts: Any) -> Any:
        # OR IGNORE would also drop a record that any other constraint refuses.
        cursor.execute(
            "INSERT INTO capsule_store_index_records (namespace,capsule_id,ts) VALUES(?,?,?)"
            " ON CONFLICT(namespace,capsule_id) DO NOTHING",
            (self._namespace, capsule_id, ts),
        )
        return None if cursor.rowcount == 0 else cursor.lastrowid

    def init(self) -> None:
        """Creates the tables if absent; existing tables are untouched. A store
        that has some of them and is missing others is refused
        (:func:`check_layout`). Run during provisioning: unlike
        ``executescript``, it does not commit a transaction the caller has
        open, but the DDL becomes part of it."""
        # The write lock, taken before the look, so two inits run one after the other.
        own = not self._conn.in_transaction
        if own:
            self._conn.execute("BEGIN IMMEDIATE")
        try:
            names = ",".join(f"'{name}'" for name in TABLES)
            rows = self._conn.execute(f"SELECT name FROM sqlite_master WHERE type='table' AND name COLLATE NOCASE IN ({names})").fetchall()
            check_layout(row[0] for row in rows)
            for statement in SCHEMA.split(";"):
                if statement.strip():
                    self._conn.execute(statement)
            if own:
                # SQL, not commit(): that does nothing under autocommit=True.
                self._conn.execute("COMMIT")
        except BaseException:
            # A failed COMMIT (SQLITE_BUSY) leaves the transaction open too.
            if own and self._conn.in_transaction:
                self._conn.execute("ROLLBACK")
            raise

    def _transaction(self, run: Callable[[], T]) -> T:
        self._conn.execute("BEGIN")
        try:
            result = run()
            self._conn.commit()
        except BaseException:
            # Also after a failed COMMIT (SQLITE_BUSY), which leaves the
            # transaction open with this call's writes in it.
            self._conn.rollback()
            raise
        return result

    def put(self, record: Record) -> None:
        self._transaction(lambda: self.put_tx(self._conn, record))

    def get(self, capsule_id: str) -> Record:
        if not valid_id(capsule_id):
            raise InvalidError("capsule id")
        return self._transaction(lambda: self._read(self._conn, capsule_id, False))

    def purge(self, capsule_id: str) -> None:
        """Erases present originals. Requires only the record's existence in the
        namespace, not its integrity or signer."""
        if not valid_id(capsule_id):
            raise InvalidError("capsule id")
        self._transaction(lambda: self._purge_tx(self._conn, capsule_id))

    def init_index(self, paths: Iterable[str]) -> None:
        """Provisions the tables as :meth:`init` does, then declares paths for
        the namespace and indexes its stored records. The same set again does
        nothing; a different set raises ``ConflictError``."""
        paths = normalize_paths(paths)
        self.init()
        self._transaction(lambda: self._declare_tx(self._conn, paths))

    def reindex(self, paths: Iterable[str]) -> None:
        """Replaces the namespace's declared paths and rebuilds its index."""
        paths = normalize_paths(paths)
        self.init()
        self._transaction(lambda: self._reindex_tx(self._conn, paths))

    def ids_of_class(self, record_class: str) -> list:
        """The ids of the records stored under ``record_class``: the one read
        that does not scan every record, for a reader that wants only the
        bookkeeping ``entry`` records."""
        return self._transaction(lambda: self._ids_of_class_tx(self._conn, record_class))

    def find(
        self,
        where: Mapping[str, str] | None = None,
        since: str | None = None,
        after: str | None = None,
        limit: int = DEFAULT_FIND_LIMIT,
    ) -> Page:
        """Returns one page of IDs matching the query in admission order."""
        return self._transaction(lambda: self._find_tx(self._conn, where, since, after, limit))
