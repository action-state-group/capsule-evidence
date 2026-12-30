# SPDX-License-Identifier: Apache-2.0
"""A ledger: a CLL log and an artifact store on one SQL database, written in
one transaction. ``docs/ledger.md`` is the contract; ``test-vectors/ledger/``
lists its conformance cases.

This is not :mod:`capsule_evidence.store_backed_ledger`, which keeps its
record-first order over any two backends for its own callers.

Needs checkpointed-local-log's transaction capability.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from functools import partial
from pathlib import Path
from typing import Any, Protocol, TypeVar

from cll.checkpoint import (
    MemoryNodeStore,
    add_leaf,
    consistency_proof,
    leaf_count,
    leaf_hash,
    peaks,
    root_from_peaks,
)
from cll.checkpoint.cose_wire import checkpoint_to_cose
from cll.checkpoint.emit import (
    CheckpointRecord,
    emit_checkpoint,
)
from cll.log import (
    INSERTED,
    MAX_SCAN_LIMIT,
    AppendInput,
    CheckpointState,
    CllState,
    ClosedError,
    ContentionError,
)
from cll.log import CorruptError as LogCorruptError
from cll.log import NotFoundError as LogNotFoundError

from . import witness
from .artifact.index import MAX_FIND_LIMIT
from .artifact.record import (
    CAPSULE,
    ENTRY,
    MAX_RECORD_BYTES_CEILING,
    OPT_IN_CLASSES,
    PRESENT,
    PRODUCER_KEY,
    Artifact,
    InvalidError,
    NotFoundError,
    Record,
    decode_strict_json,
    valid_id,
)
from .checkpoint_keys import verify_record, verify_statement
from .keys import ledger_public_keys, signer_public_keys, verify_producer
from .ledger import CHECKPOINT_STAMP_KIND, WITNESS_BACKFILL_KIND

__all__ = [
    "DIRECTORY_NAME",
    "DATABASE_FILE",
    "MAX_RETRIES",
    "Appended",
    "CheckpointSigner",
    "Position",
    "SqlLedger",
    "SqlLedgerError",
    "RefusedError",
    "OpenError",
    "ContendedError",
    "CorruptLedgerError",
    "CheckpointKeyError",
]

#: The stored name of a directory ledger, so moving the directory keeps working.
DIRECTORY_NAME = "seal"
DATABASE_FILE = "ledger.db"
#: Reruns of a transaction the database aborted.
MAX_RETRIES = 4
_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
#: MySQL lock wait timeout and deadlock.
_MYSQL_ABORTED = frozenset({1205, 1213})
#: PostgreSQL serialization failure, deadlock and lock timeout.
_POSTGRES_ABORTED = frozenset({"40001", "40P01", "55P03"})
_POSTGRES_URLS = ("postgres://", "postgresql://")
#: Two processes creating the same table or column: the loser's DDL fails.
_POSTGRES_DDL_RACE = frozenset({"23505", "42701", "42710", "42P07"})
_SQLITE_BUSY_SECONDS = 5.0
#: Files of an older ledger; a directory holding one is not written to.
_OLD_LEDGER_FILES = ("ledger.jsonl", "manifest.json")

#: Paths a new SQL ledger declares for the record store's index extension, so a
#: reader can narrow its candidates (``docs/ledger.md``, Reading). The index
#: only narrows: the log still decides membership, order and the upper bound.
#: A ledger made without them (another writer's, or an earlier one) is read by a
#: full scan, with the same result.
INDEX_PATHS = (
    "chain.parent_capsule_id",
    "developer",
    "disposition.verdict_class",
    "effect.status",
    "record_type",
)

T = TypeVar("T")


def _declare_default_index(records: Any) -> None:
    from .artifact.record import ConflictError

    try:
        records.init_index(INDEX_PATHS)
    except ConflictError:
        pass  # a ledger that already declared a set keeps it


class SqlLedgerError(Exception):
    pass


class RefusedError(SqlLedgerError):
    """The pair, name or location cannot be one ledger."""


class OpenError(SqlLedgerError):
    """The ledger could not be opened. Never carries the database URL."""


class ContendedError(SqlLedgerError):
    """Other writers kept the database from committing within the bound.
    Nothing was written."""


class CorruptLedgerError(SqlLedgerError):
    """The log names an entry the store does not hold."""


class CheckpointKeyError(SqlLedgerError):
    """The latest checkpoint was signed by another key."""


class _CommitRejected(Exception):
    """``commit_cll`` refused; the caller reloads to see why."""


class CheckpointSigner(Protocol):
    """What publishing needs: :class:`capsule_evidence.signing.LocalKeypairSigner`
    has it. A plain ``seal()`` signer with only ``sign`` does not."""

    key_id: str

    def sign(self, payload: bytes) -> tuple[str, str]: ...

    def sign_cose_statement(self, payload: bytes, *, content_type: str, issuer: str, subject: str) -> bytes: ...


@dataclass(frozen=True)
class Appended:
    seq: int
    inserted: bool


@dataclass(frozen=True)
class Position:
    seq: int
    record: Record


class _Nodes:
    """The two methods ``emit_checkpoint`` calls on an MMR."""

    def __init__(self, nodes: MemoryNodeStore) -> None:
        self.nodes = nodes

    def size(self) -> int:
        return self.nodes.size()

    def peak_hashes_at(self, size: int) -> list:
        return [self.nodes.node(position) for position in peaks(size)]


def _now() -> datetime:
    value = datetime.now(timezone.utc)
    return value.replace(microsecond=value.microsecond // 1000 * 1000)


def _mysql_errno(exc: BaseException) -> Any:
    if type(exc).__module__.startswith("pymysql") and exc.args:
        return exc.args[0]
    return None


def _postgres_sqlstate(exc: BaseException) -> Any:
    if type(exc).__module__.startswith("psycopg"):
        return getattr(exc, "sqlstate", None)
    return None


def _postgres_diagnosis(url: str, name: str | None = None) -> tuple[str, bool]:
    """What to add to a failed PostgreSQL open, and whether the ledger ``name``
    was never created. The failing connection is closed by the log's own open,
    so one short-lived connection to the same URL asks both. It names the
    encoding only when the database reports one other than UTF8, and then says
    nothing of the ledger: creating it would fail for the encoding. It says
    nothing at all (the open's own error stands) when it cannot ask, or when it
    could reach another server than the open did. The ledger stores UTF-8 text, and a ``SQL_ASCII`` database hands
    text back as bytes."""
    try:
        import psycopg

        if _several_hosts(url):
            return "", False
        with psycopg.connect(url, connect_timeout=5) as probe:
            row = probe.execute("SHOW server_encoding").fetchone()
            value = row[0] if row else ""
            # A SQL_ASCII database returns text as bytes.
            encoding = (value.decode("ascii", "replace") if isinstance(value, bytes) else str(value)).strip()
            if encoding and encoding.upper() not in ("UTF8", "UTF-8"):
                return (
                    f"; the database reports the encoding {encoding}, and the ledger needs a UTF-8 database "
                    "(create one with CREATE DATABASE ... ENCODING 'UTF8' TEMPLATE template0)"
                ), False
            if name is None:
                return "", False

            def rows(query: str, arguments: tuple) -> Any:
                return probe.execute(query, arguments).fetchall()

            tables = [*_LOG_TABLES, *_postgres_store_tables()]
            found = rows("SELECT name FROM unnest(%s::text[]) AS name WHERE to_regclass(name) IS NOT NULL", (tables,))
            return "", _holds_nothing(rows, {row[0] for row in found}, name)
    except Exception:  # the probe is a courtesy; never hide the open's own error
        return "", False


def _several_hosts(url: str) -> bool:
    """Whether two connections to ``url`` can reach two servers, as libpq reads
    it: a list of hosts in the URL or the environment, or a service, whose file
    can hold one."""
    from psycopg.conninfo import conninfo_to_dict

    options = conninfo_to_dict(url)

    def value(option: str, variable: str) -> str:
        return str(options.get(option) or os.environ.get(variable) or "")

    return "," in value("host", "PGHOST") + value("hostaddr", "PGHOSTADDR") or bool(value("service", "PGSERVICE"))


_LOG_TABLES = ("cll_meta", "cll_entries", "cll_nodes", "cll_witnesses")
_NO_LEDGER = (
    "the {kind} database has no ledger of that name that this user can see; check the URL and the name, "
    "or create the ledger once with SqlLedger.open(url, name)"
)


_ID_TABLE = (
    "CREATE TABLE IF NOT EXISTS capsule_ledger_id"
    " (namespace VARCHAR(64) NOT NULL PRIMARY KEY, log_id VARCHAR(64) NOT NULL, made_at VARCHAR(64) NOT NULL)"
)
_ID_SELECT = "SELECT log_id, made_at FROM capsule_ledger_id WHERE namespace=%s"
_MYSQL_DENIED, _MYSQL_NO_TABLE = 1142, 1146
_ID_DENIED = (
    "this database user may not read capsule_ledger_id, which holds the ledger's log_id: "
    "grant it SELECT on that table (MySQL allows the grant before the table exists)"
)
_ID_TABLE_PRESENT = {
    "sqlite": "SELECT 1 FROM sqlite_master WHERE type='table' AND name='capsule_ledger_id'",
    "mysql": "SELECT 1 FROM information_schema.tables"
    " WHERE table_schema=DATABASE() AND table_name='capsule_ledger_id'",
    "postgres": "SELECT 1 WHERE to_regclass('capsule_ledger_id') IS NOT NULL",
}
_ID_INSERT = {
    "sqlite": "INSERT OR IGNORE INTO capsule_ledger_id (namespace, log_id, made_at) VALUES (%s, %s, %s)",
    "mysql": "INSERT IGNORE INTO capsule_ledger_id (namespace, log_id, made_at) VALUES (%s, %s, %s)",
    "postgres": "INSERT INTO capsule_ledger_id (namespace, log_id, made_at) VALUES (%s, %s, %s)"
    " ON CONFLICT DO NOTHING",
}


def _run(connection: Any, query: str, arguments: tuple = ()) -> list:
    """One statement on any of the three drivers' connections."""
    if isinstance(connection, sqlite3.Connection):
        return connection.execute(query.replace("%s", "?"), arguments).fetchall()
    with connection.cursor() as cursor:
        cursor.execute(query, arguments or None)
        return list(cursor.fetchall()) if cursor.description else []


def _wrapped_mysql_errno(exc: BaseException | None) -> Any:
    """:func:`_mysql_errno`, through the errors that wrap the driver's."""
    while exc is not None:
        errno = _mysql_errno(exc)
        if errno is not None:
            return errno
        exc = exc.__cause__
    return None


def _holds_nothing(rows: Callable[[str, tuple], Any], present: set, name: str) -> bool:
    """Whether a database holds no part of the ledger: none of the log's tables
    or all of them, and no row under its name. Anything else is a damaged
    ledger, which creating it would not repair."""
    log = present.intersection(_LOG_TABLES)
    if log and len(log) != len(_LOG_TABLES):
        return False
    keyed = [(table, "log_id") for table in log]
    keyed += [(table, "namespace") for table in present.difference(_LOG_TABLES)]
    return not any(rows(f"SELECT 1 FROM {table} WHERE {column}=%s LIMIT 1", (name,)) for table, column in keyed)


def _says_missing(exc: BaseException) -> bool:
    """The log says ``missing ...`` for a ledger never created, and for one
    that lost a table or its metadata."""
    return isinstance(exc, LogCorruptError) and str(exc).startswith("missing ")


def _mysql_never_created(connect: Callable[[], Any], name: str) -> bool:
    """Asks on one short-lived connection; False (the open's own error
    stands) when it cannot ask."""
    try:
        with contextlib.closing(connect()) as probe, probe.cursor() as cursor:

            def rows(query: str, arguments: tuple) -> Any:
                cursor.execute(query, arguments)
                return cursor.fetchall()

            found = rows(
                "SELECT table_name FROM information_schema.tables"
                " WHERE table_schema=DATABASE() AND table_name IN %s",
                ([*_LOG_TABLES, *_mysql_store_tables()],),
            )
            return _holds_nothing(rows, {row[0].lower() for row in found}, name)
    except Exception:
        return False


def _aborted(exc: BaseException) -> bool:
    """Whether the database ended the transaction without committing it. A
    lost connection is not here: its commit may have happened."""
    if isinstance(exc, ContentionError):
        return True
    if isinstance(exc, sqlite3.OperationalError):
        return "locked" in str(exc) or "busy" in str(exc)
    return _mysql_errno(exc) in _MYSQL_ABORTED or _postgres_sqlstate(exc) in _POSTGRES_ABORTED


def _retry(run: Callable[[], T]) -> T:
    for attempt in range(MAX_RETRIES + 1):
        try:
            return run()
        except Exception as exc:
            if not _aborted(exc):
                raise
            if attempt == MAX_RETRIES:
                raise ContendedError(f"the transaction was aborted {attempt + 1} times: {exc}") from exc
        time.sleep((1 << attempt) * 0.01)
    raise AssertionError("unreachable")


def _postgres_store_tables() -> list:
    from .artifact.postgres import SCHEMA

    return re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)", SCHEMA)


def _mysql_store_tables() -> list:
    from .artifact.mysql import SCHEMA

    return re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)", SCHEMA)


def _postgres_store_ready(connection: Any) -> bool:
    """Whether every artifact store table and the class column exist, so that
    opening runs no DDL, which needs more than read and write rights."""
    return connection.execute(
        "SELECT bool_and(to_regclass(name) IS NOT NULL) AND EXISTS (SELECT 1 FROM pg_attribute"
        " WHERE attrelid=to_regclass('capsule_store_capsules') AND attname='record_class' AND NOT attisdropped)"
        " FROM unnest(%s::text[]) AS name",
        (_postgres_store_tables(),),
    ).fetchone()[0]


def _require_logged_tables(connection: Any) -> None:
    """PostgreSQL empties an unlogged table after a crash, which would leave
    entries without their records."""
    row = connection.execute(
        "SELECT name FROM unnest(%s::text[]) AS name JOIN pg_class c ON c.oid=to_regclass(name)"
        " WHERE c.relkind<>'r' OR c.relpersistence<>'p' LIMIT 1",
        ([*_postgres_store_tables(), "capsule_ledger_id"],),
    ).fetchone()
    if row is not None:
        raise RefusedError(f"table {row[0]} is not an ordinary logged table")


def _provision_postgres_store(records: Any) -> None:
    """Each step is idempotent, so the loser of a race with another process
    runs it again."""
    for attempt in range(MAX_RETRIES + 1):
        try:
            records.init()
            records.migrate()
            _declare_default_index(records)
            return
        except Exception as exc:
            if _postgres_sqlstate(exc) not in _POSTGRES_DDL_RACE or attempt == MAX_RETRIES:
                raise
        time.sleep((1 << attempt) * 0.01)


def _provision_store(records: Any) -> None:
    """Creates the artifact store a new ledger lacks. A store that lost a table
    refuses the ledger, by the store's message: it names only tables."""
    from .artifact.record import InvalidError

    try:
        records.init()
    except InvalidError as exc:
        raise RefusedError(str(exc)) from None
    records.migrate()
    _declare_default_index(records)


def _require_innodb(connection: Any) -> None:
    """A table of another engine would not roll back with the log."""
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT table_name,engine FROM information_schema.tables "
            "WHERE table_schema=DATABASE() AND (table_name LIKE 'capsule\\_store\\_%' OR table_name='capsule_ledger_id')"
        )
        for table, engine in cursor.fetchall():
            if engine != "InnoDB":
                raise RefusedError(f"table {table} has engine {engine or 'none'}, not InnoDB")


def _stamp_agrees(checkpoint: CheckpointRecord, statement: bytes | None, keys: tuple = ()) -> bool:
    """The checkpoint's signature verifies and its COSE statement, when there
    is one, verifies and states the same checkpoint."""
    if not verify_record(checkpoint, keys):
        return False
    if statement is None:
        return True
    checked = verify_statement(statement, keys)
    fields = ("mmr_size", "root", "log_id", "key_id", "timestamp", "prev_size", "prev_root")
    return checked.ok and all(getattr(checked.decoded, f) == getattr(checkpoint, f) for f in fields)


def _is_witness_record(value: Any) -> bool:
    """The members of a witness record with their JSON types, which
    ``WitnessRecord.from_dict`` would coerce."""
    return (
        _plain(value)
        and isinstance(value, dict)
        and all(isinstance(value.get(name), str) for name in ("ts_url", "entry_hash", "receipt_b64"))
        and all(type(value.get(name)) is int for name in ("leaf_index", "tree_size"))
        and isinstance(value.get("is_stub", False), bool)
    )


def _plain(value: Any) -> bool:
    """Only objects, strings, booleans and integers."""
    if isinstance(value, dict):
        return all(_plain(item) for item in value.values())
    return isinstance(value, (str, int))


def _is_bookkeeping(record: Record, keys: tuple = ()) -> bool:
    """A well-formed checkpoint stamp or witness backfill, bound to its id
    (docs/artifact-store.md). Anything else counts towards the cadence."""
    if record.record_class != ENTRY:
        return False
    try:
        line = decode_strict_json(record.capsule)  # a repeated member would fold away
        if line["kind"] == WITNESS_BACKFILL_KIND:
            body = {name: line[name] for name in ("checkpoint_entry_digest", "witness")}
            if not (valid_id(body["checkpoint_entry_digest"]) and _is_witness_record(body["witness"])):
                return False
            encoded = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
            return hashlib.sha256(encoded).hexdigest() == record.capsule_id
        if line["kind"] != CHECKPOINT_STAMP_KIND:
            return False
        if not all(_is_witness_record(w) for w in line["checkpoint"].get("witnesses", [])):
            return False
        checkpoint = CheckpointRecord.from_dict(line["checkpoint"])
        statement = bytes.fromhex(line["checkpoint_cose"]) if "checkpoint_cose" in line else None
        # from_dict coerces types and drops unknown members: the stored
        # checkpoint must be exactly what it writes.
        if json.dumps(line["checkpoint"], sort_keys=True) != json.dumps(checkpoint.to_dict(), sort_keys=True):
            return False
        return checkpoint.entry_digest() == record.capsule_id and _stamp_agrees(checkpoint, statement, keys)
    except Exception:  # an entry is opaque bytes: whatever does not parse is not bookkeeping
        return False


def _covered(state: CllState, keys: tuple = ()) -> int:
    """The entries the stored checkpoint covers, after checking that its
    signed statement says so too."""
    stored = state.checkpoint
    if stored is None:
        return 0
    checked = verify_statement(stored.bytes, keys)
    signed = checked.decoded
    if (
        not checked.ok
        or signed is None
        or signed.mmr_size != stored.size
        or leaf_count(stored.size) != stored.indexed_seq
        or signed.root != root_from_peaks(list(stored.peaks)).hex()
    ):
        raise CorruptLedgerError("the stored checkpoint does not match its signed statement")
    return stored.indexed_seq


def _open_log(
    backend: Any, locator: Any, name: str, create: bool, *absent: type[Exception]
) -> Any:
    """Opens the log without replaying it. ``init`` validates every entry, so it
    runs only when the plain open finds no log: ``CorruptError``, or ``absent``."""
    try:
        return backend.open(locator, name, validate=False)
    except (LogCorruptError, *absent):
        if not create:
            raise
    backend.init(locator, name)
    return backend.open(locator, name, validate=False)


class Moved(Exception):
    """Another record took the position an append was to take. Not an
    ``OSError`` or a ``SqlLedgerError``: it is for the reader that decided, to
    read again."""


class SqlLedger:
    """A ledger opened with :meth:`open`. One instance may be shared by the
    threads of a process; every process opens its own."""

    def __init__(self) -> None:
        raise TypeError("use SqlLedger.open")

    @classmethod
    def _compose(
        cls,
        name: str,
        log: Any,
        records: Any,
        *,
        derived_log_id: str,
        dialect: str,
        identity: Callable[[Any], tuple],
        records_connection: Any,
        reconnect: Callable[[], Any] | None = None,
        one_session: bool = False,
    ) -> SqlLedger:
        """Composes a CLL backend with an artifact store, refusing a pair that
        cannot share a transaction. Internal: :meth:`open` gives the log and
        the store one name. Takes no write lock."""
        if not callable(getattr(log, "transaction", None)):
            raise RefusedError("the log has no transaction capability")
        if not callable(getattr(records, "put_tx", None)):
            raise RefusedError("the artifact store has no transaction capability")
        if records.namespace != name:
            raise RefusedError("the artifact store's namespace is not the ledger name")
        if log.log_id != name:
            raise RefusedError("the log's id is not the ledger name")
        self = object.__new__(cls)
        self.name = name
        # What a ledger with no stored id signs under: the folder path's hash,
        # or the name. A stored id names the one it was made beside.
        self._derived_log_id = derived_log_id
        self._dialect = dialect
        self._log_id_read: str | None = None
        self._log = log
        self._records = records
        self._identity_of = identity
        self._records_connection = records_connection
        self._reconnect = reconnect
        self._one_session = one_session
        self._closed = False
        self._lock = threading.RLock()
        self._signed_with: tuple = ()  # of the signer that last published here
        try:
            self._identity = identity(records_connection)
            self._check_log()
        except RefusedError:
            raise
        except Exception as exc:
            # A connection of another database kind fails the identity query.
            raise RefusedError(f"the log and the store cannot share a transaction: {type(exc).__name__}") from None
        records.resolve_record_keys()
        return self

    @property
    def keys(self) -> tuple:
        """The keys the ledger was opened with that resolve a signature:
        ``keys`` and ``trusted``."""
        config = self._records.config
        return (*config.keys, *config.trusted, *self._signed_with)

    @property
    def checkpoint_log_id(self) -> str:
        """The ``log_id`` this ledger's checkpoints carry. A new ledger has a
        random one, stored beside what it was made at; a directory opened at
        another path takes a new one, so a copy starts its own chain. A ledger
        with no stored id keeps the folder path's hash, or the name."""
        with self._lock:
            if not self._closed:
                self._log_id_read = self._read_log_id()
            if self._log_id_read is None:
                raise ClosedError("the ledger is closed")
            return self._log_id_read

    def _read_log_id(self) -> str:
        try:
            return self._transaction(lambda transaction: self._stored_log_id(transaction.connection))
        except Exception as exc:
            if self._dialect != "mysql" or _wrapped_mysql_errno(exc) != _MYSQL_DENIED:
                raise
        # MySQL does not say whether a table this user may not read exists. A
        # ledger that has published under its name has no id there.
        committed = self.checkpoint_state().checkpoint
        if committed is not None:
            if verify_statement(committed.bytes, self.keys).decoded.log_id == self._derived_log_id:
                return self._derived_log_id
        raise RefusedError(_ID_DENIED)

    def _stored_log_id(self, connection: Any) -> str:
        rows = self._id_rows(connection)
        if not rows:
            return self._derived_log_id
        log_id, made_at = rows[0]
        if made_at == self._derived_log_id:
            return log_id
        _run(
            connection,
            "UPDATE capsule_ledger_id SET log_id=%s, made_at=%s WHERE namespace=%s AND made_at=%s",
            (secrets.token_hex(32), self._derived_log_id, self.name, made_at),
        )
        return _run(connection, _ID_SELECT, (self.name,))[0][0]

    def _id_rows(self, connection: Any) -> list:
        """This ledger's stored id row, or none where there is no table. MySQL
        is asked for the row itself: its catalog hides a table from a user with
        no grant on it, and the error for that is left to the caller."""
        if self._dialect != "mysql" and not _run(connection, _ID_TABLE_PRESENT[self._dialect]):
            return []
        try:
            return _run(connection, _ID_SELECT, (self.name,))
        except Exception as exc:
            if self._dialect == "mysql" and _wrapped_mysql_errno(exc) == _MYSQL_NO_TABLE:
                return []
            raise

    def _assign_log_id(self) -> None:
        """Gives a ledger that holds nothing yet its own random ``log_id``."""
        if self.count():
            return
        connection = self._log_connection() if self._one_session else self._records_connection
        try:
            _run(connection, _ID_TABLE + (" ENGINE=InnoDB" if self._dialect == "mysql" else ""))
        except Exception:
            # Another opener, or an administrator, made it; with no table there is no ledger to open.
            if not _run(connection, _ID_TABLE_PRESENT[self._dialect]):
                raise

        def work(transaction: Any) -> None:
            # Asked again under the log lock: a writer that came first keeps the id it signs under.
            if _run(transaction.connection, "SELECT 1 FROM cll_entries WHERE log_id=%s LIMIT 1", (self.name,)):
                return
            if _run(transaction.connection, _ID_SELECT, (self.name,)):
                return
            insert = _ID_INSERT[self._dialect]
            _run(transaction.connection, insert, (self.name, secrets.token_hex(32), self._derived_log_id))

        self._transaction(work)

    def _log_connection(self) -> Any:
        # PostgreSQL only: the artifact store reads on the log's one session, as
        # CLL's public session() hands it out; a reconnect shows as a new object.
        return self._log.session()

    def __repr__(self) -> str:
        return f"SqlLedger(name={self.name!r})"

    # -- opening ---------------------------------------------------------------

    @classmethod
    def open(
        cls,
        locator: str | os.PathLike,
        name: str | None = None,
        *,
        trusted: Iterable[bytes] | None = None,
        keys: Iterable[bytes] = (),
        create: bool = True,
        new_log_id: bool = True,
    ) -> SqlLedger:
        """A directory is the SQLite ledger in ``<directory>/ledger.db``. A
        ``mysql://`` or ``postgres://`` (``postgresql://``) URL needs the
        ledger ``name``. ``trusted`` pins the
        producer keys; without it any verifying signer is admitted. ``create``
        provisions what is missing; ``False`` writes no schema. The log is not
        replayed. ``keys`` are public keys that resolve an ML-DSA signature
        and authorize nothing; a record normally carries its own.
        ``new_log_id`` gives a ledger that holds nothing its own random
        checkpoint ``log_id``; an import passes ``False``, to go on under the
        one its path or name gives."""
        text = os.fspath(locator)
        # Anything that looks like a URL must be one: a mistyped one holds a
        # password and must not become a directory name.
        is_url = "://" in text or text.lstrip().lower().startswith(("mysql:", "postgres:", "postgresql:"))
        if is_url:
            if not text.startswith(("mysql://", *_POSTGRES_URLS)):
                raise RefusedError("only a directory, a mysql:// URL or a postgres:// URL holds a ledger")
            if name is None:
                raise RefusedError("a database URL needs a ledger name")
        elif name is not None:
            raise RefusedError("a directory ledger takes no name")
        else:
            name = DIRECTORY_NAME
        if not _NAME.fullmatch(name):
            raise RefusedError("a ledger name is 1 to 64 of a-z 0-9 . _ -, starting with a letter or digit")
        options = {
            "trusted": None if trusted is None else list(trusted),
            "admit": OPT_IN_CLASSES,
            "any_signer": trusted is None,
            "keys": tuple(dict.fromkeys((*keys, *ledger_public_keys(text)))),
            "max_record_bytes": MAX_RECORD_BYTES_CEILING,
        }
        if text.startswith(_POSTGRES_URLS):
            ledger = cls._open_postgres(text, name, options, create)
        elif is_url:
            ledger = cls._open_mysql(text, name, options, create)
        else:
            ledger = _retry(lambda: cls._open_sqlite(Path(text), name, options, create))
        if create and new_log_id:
            try:
                _retry(ledger._assign_log_id)
            except BaseException:
                ledger.close()
                raise
        return ledger

    @classmethod
    def _open_sqlite(cls, directory: Path, name: str, options: dict, create: bool) -> SqlLedger:
        from cll.log import sqlite as log_sqlite

        from .artifact.sqlite import SqliteArtifactStore

        path = directory / DATABASE_FILE
        if any((directory / old).exists() for old in _OLD_LEDGER_FILES):
            raise RefusedError(f"{directory} holds an older ledger")
        if not path.exists():
            if not create:
                raise OpenError(f"no ledger in {directory}")
            from .ledger_store import interrupted_in_place

            if interrupted_in_place(directory) is not None:
                # An in-place import was killed between its two renames: a new ledger here
                # would fork the history, so finish the import first.
                raise RefusedError(
                    f"an in-place import of {directory} was interrupted; finish it with "
                    f"capsule-evidence ledger import --sql {directory} {directory}"
                )
            directory.mkdir(parents=True, exist_ok=True)
            if interrupted_in_place(directory) is not None:  # a conversion's first rename landed meanwhile
                raise RefusedError(
                    f"an in-place import of {directory} was interrupted; finish it with "
                    f"capsule-evidence ledger import --sql {directory} {directory}"
                )
        log = _open_log(log_sqlite, path, name, create, sqlite3.OperationalError)
        connection = None
        try:
            connection = sqlite3.connect(
                path, timeout=_SQLITE_BUSY_SECONDS, isolation_level=None, check_same_thread=False
            )
            connection.execute("PRAGMA foreign_keys=ON")
            records = SqliteArtifactStore(connection, name, **options)
            if create:
                _provision_store(records)
            return cls._compose(
                name,
                log,
                records,
                derived_log_id=witness._public_log_id(witness._resolve_key(str(directory))),
                dialect="sqlite",
                identity=log_sqlite.database_identity,
                records_connection=connection,
            )
        except BaseException:
            log.close()
            if connection is not None:
                connection.close()
            raise

    @classmethod
    def _open_mysql(cls, url: str, name: str, options: dict, create: bool) -> SqlLedger:
        log = connection = None
        try:
            import pymysql
            from cll.log import mysql as log_mysql

            from .artifact.mysql import MysqlArtifactStore

            arguments = log_mysql.connect_args(url)

            def connect() -> Any:
                return pymysql.connect(**arguments, charset="utf8mb4", autocommit=True, binary_prefix=True)

            log = _open_log(log_mysql, url, name, create)
            connection = connect()
            records = MysqlArtifactStore(connection, name, **options)
            if create:
                # Before anything is made beside a table that would not roll back.
                _require_innodb(connection)
                _provision_store(records)
            _require_innodb(connection)
            return cls._compose(
                name,
                log,
                records,
                derived_log_id=name,
                dialect="mysql",
                identity=log_mysql.database_identity,
                records_connection=connection,
                reconnect=connect,
            )
        except BaseException as exc:
            if log is not None:
                log.close()
            if connection is not None:
                connection.close()
            if isinstance(exc, SqlLedgerError) or not isinstance(exc, Exception):
                raise
            # Driver and URL-parsing errors can quote the URL and its password.
            if isinstance(exc, ModuleNotFoundError):
                raise OpenError("a MySQL ledger needs capsule-evidence[mysql]") from None
            if not create and _says_missing(exc) and _mysql_never_created(connect, name):
                raise OpenError(_NO_LEDGER.format(kind="MySQL")) from None
            code = _mysql_errno(exc)
            detail = type(exc).__name__ + (f" {code}" if isinstance(code, int) else "")
            # No ledger name: from a mistyped URL it can be part of the password.
            raise OpenError(f"cannot open the MySQL ledger: {detail}") from None

    @classmethod
    def _open_postgres(cls, url: str, name: str, options: dict, create: bool) -> SqlLedger:
        """The log and the store use the log's one connection, so they cannot
        be on two servers or resolve two sets of tables."""
        log = None
        try:
            from cll.log import postgres as log_postgres

            from .artifact.postgres import PostgresArtifactStore

            log = _open_log(log_postgres, url, name, create)
            # Check and provision the connection the ledger will use: a URL
            # naming several hosts can reach another server each time.
            connection = log.session()
            if connection.execute("SELECT pg_is_in_recovery()").fetchone()[0]:
                raise RefusedError("a standby server cannot hold a ledger")
            records = PostgresArtifactStore(connection, name, **options)
            if not _postgres_store_ready(connection):
                if not create:
                    raise OpenError("the PostgreSQL ledger has no artifact store")
                _provision_postgres_store(records)
            _require_logged_tables(connection)
            return cls._compose(
                name,
                log,
                records,
                derived_log_id=name,
                dialect="postgres",
                identity=log_postgres.database_identity,
                records_connection=connection,
                one_session=True,
            )
        except BaseException as exc:
            if log is not None:
                log.close()
            if isinstance(exc, SqlLedgerError) or not isinstance(exc, Exception):
                raise
            # Driver errors can quote the URL and its password.
            if isinstance(exc, ModuleNotFoundError):
                raise OpenError("a PostgreSQL ledger needs capsule-evidence[postgres]") from None
            note, never_created = _postgres_diagnosis(url, name if not create and _says_missing(exc) else None)
            if never_created:
                raise OpenError(_NO_LEDGER.format(kind="PostgreSQL")) from None
            code = _postgres_sqlstate(exc)
            detail = type(exc).__name__ + (f" {code}" if code else "")
            # No ledger name: from a mistyped URL it can be part of the password.
            raise OpenError(f"cannot open the PostgreSQL ledger: {detail}{note}") from None

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._log.close()
            try:
                self._records_connection.close()
            except Exception as exc:  # PyMySQL refuses to close a closed connection
                if _mysql_errno(exc) is None and "closed" not in str(exc).lower():
                    raise

    def __enter__(self) -> SqlLedger:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    # -- the pair ----------------------------------------------------------------

    def _check_pair(self, connection: Any) -> None:
        """A connection the log writes in a transaction (or the store's new
        one) must be on the database the store reads."""
        if self._identity_of(connection) != self._identity:
            raise RefusedError("the log and the artifact store are on different databases")

    def _check_log(self) -> None:
        """The log may have reconnected, so check, without its write lock,
        that it is still on the database the store reads."""
        if self._log.database_identity() != self._identity:
            raise RefusedError("the log and the artifact store are on different databases")

    def _store(self) -> Any:
        """The artifact store, on a live connection to the same database."""
        if self._closed:
            raise SqlLedgerError("the ledger is closed")
        if self._reconnect is not None:
            try:
                self._records_connection.ping(reconnect=False)
            except Exception:
                connection = self._reconnect()
                try:
                    self._check_pair(connection)
                except BaseException:
                    connection.close()
                    raise
                self._records_connection = self._records._conn = connection
        return self._records

    def _read_log(self, read: Callable[[], T]) -> T:
        """One read of the log. A server log reconnects by itself, so check
        where it read from before using the answer, an absence included. Any
        other failure propagates as it is: its connection may be gone."""
        try:
            result = read()
        except LogNotFoundError:
            self._check_read_source()
            raise
        self._check_read_source()
        return result

    def _check_read_source(self) -> None:
        if self._one_session:
            self._records._conn = self._log_connection()  # the log may have reconnected
        elif self._reconnect is not None:
            self._check_log()

    def _transaction(self, work: Callable[[Any], T]) -> T:
        with self._log.transaction() as transaction:
            if self._one_session:
                self._records._conn = transaction.connection
            else:
                self._check_pair(transaction.connection)
            return work(transaction)

    # -- append and read -----------------------------------------------------------

    def append(self, record: Record, *, at: int | None = None) -> Appended:
        """Appends the id to the log and puts the record, in one transaction.
        The identical record again succeeds with ``inserted`` false; another
        record under the id is ``ConflictError`` and writes nothing. After a
        lost connection, append the same record again. With ``at`` a new record
        must take that position, else :class:`Moved` and nothing is written."""
        if not valid_id(record.capsule_id):
            raise InvalidError("capsule id")
        record = self._with_producer_key(record)

        def work(transaction: Any) -> Appended:
            # The log first: its lock orders writers.
            result = transaction.append(AppendInput(bytes.fromhex(record.capsule_id), _now()))
            if at is not None and result.outcome == INSERTED and result.entry.seq != at:
                raise Moved()
            self._records.put_tx(transaction.connection, record)
            return Appended(result.entry.seq, result.outcome == INSERTED)

        with self._lock:
            return _retry(lambda: self._transaction(work))

    def append_many(
        self, records: list[Record], *, from_start: bool = False, checkpoint: CllState | None = None
    ) -> list[Appended]:
        """Appends every record in one transaction, in order: all of them or,
        on any failure (a conflicting record included), none. A record already
        present identically is not written again. With ``from_start`` each
        record must hold the position its index gives it (the ledger was empty,
        or holds exactly these records in this order), checked in the same
        transaction that appends, else ``RefusedError`` and nothing is written."""
        for record in records:
            if not valid_id(record.capsule_id):
                raise InvalidError("capsule id")
        records = [self._with_producer_key(record) for record in records]

        def work(transaction: Any) -> list[Appended]:
            done = []
            for index, record in enumerate(records, start=1):
                result = transaction.append(AppendInput(bytes.fromhex(record.capsule_id), _now()))
                if from_start and result.entry.seq != index:
                    raise RefusedError("the ledger holds other entries, or these in another order")
                self._records.put_tx(transaction.connection, record)
                done.append(Appended(result.entry.seq, result.outcome == INSERTED))
            if from_start and any(d.inserted for d in done) and not all(d.inserted for d in done):
                raise RefusedError("the ledger holds some of these records, not all")
            if checkpoint is not None and done and all(d.inserted for d in done):
                if not from_start:
                    raise RefusedError("a checkpoint state is seeded only by an append from the start")
                try:
                    # The continued chain goes on under the id the path or name gives, not under
                    # one a ledger made beforehand was given.
                    connection = transaction.connection
                    try:
                        stored = self._id_rows(connection)
                    except Exception as exc:
                        if self._dialect != "mysql" or _wrapped_mysql_errno(exc) != _MYSQL_DENIED:
                            raise
                        raise RefusedError(_ID_DENIED) from exc
                    if stored:
                        _run(connection, "DELETE FROM capsule_ledger_id WHERE namespace=%s", (self.name,))
                    transaction.commit_cll(0, None, checkpoint)
                except ContentionError as exc:
                    raise RefusedError("the ledger already has a checkpoint state") from exc
            return done

        with self._lock:
            return _retry(lambda: self._transaction(work))

    def _with_producer_key(self, record: Record) -> Record:
        """``record``, carrying the public key of its ML-DSA signature, so it
        reads back without the key. The one admission point of a ledger."""
        named = [a for a in record.artifacts if a.name == PRODUCER_KEY]
        if record.record_class != CAPSULE or not record.producer_envelope:
            if named:
                raise InvalidError(f"{PRODUCER_KEY} is reserved for an ML-DSA capsule record")
            return record
        if named:
            # Written present and unbound; only a later purge may empty it. The
            # store's check then holds its content to the envelope.
            if len(named) != 1 or named[0].state != PRESENT or named[0].binding or not named[0].content:
                raise InvalidError(f"{PRODUCER_KEY} must be present, unbound and not empty")
            return record
        config = self._records.config
        checked = verify_producer(record.capsule_id, bytes(record.producer_envelope), [*config.trusted, *config.keys])
        if not checked.ok or getattr(checked, "alg", -8) == -8:
            return record  # Ed25519 carries its key; a failed one is refused by the store
        key = Artifact(name=PRODUCER_KEY, state=PRESENT, content=checked.public_key)
        return replace(record, artifacts=[*record.artifacts, key])

    def count(self) -> int:
        """The number of entries; a read bounded by it sees every position
        complete."""
        with self._lock:
            return self._read_log(self._log.entry_count)

    def entries(self, after: int, limit: int) -> list[Position]:
        """Up to ``limit`` positions after ``after``, each with its record."""
        with self._lock:
            store = self._store()
            positions = []
            for entry in self._read_log(lambda: self._log.scan_entries(after, limit)):
                try:
                    record = store.get(entry.value.hex())
                except NotFoundError as exc:
                    raise CorruptLedgerError(f"position {entry.seq} has no record") from exc
                positions.append(Position(entry.seq, record))
            return positions

    def declare_index(self, paths) -> None:
        """Replaces the record store's declared index paths with ``INDEX_PATHS``
        and ``paths`` and indexes what it holds. ``ledger import`` uses it, on
        a ledger it has not yet written to, for an old store's
        ``lookup_config.json`` correlation fields."""
        self._store().reindex(sorted({*INDEX_PATHS, *paths}))

    def ids_where(self, where: dict) -> list[str]:
        """The ids of the records that hold every ``path: value`` of ``where``
        (declared index paths): candidates only. The log decides which are in
        the ledger, and where (:meth:`positions_of`). Raises ``InvalidError``
        when a path is not declared."""
        with self._lock:
            store = self._store()
            ids, after = [], None
            if any(not isinstance(v, str) for v in where.values()):
                return []
            while True:
                page = store.find(where, after=after, limit=MAX_FIND_LIMIT)
                ids.extend(page.ids)
                if not page.next:
                    return ids
                after = page.next

    def positions_of(self, ids, upto: int) -> list[Position]:
        """The positions up to ``upto`` of the named records, in log order;
        an id no entry names is left out."""
        with self._lock:
            return self._positions_of(self._store(), list(ids), upto)

    def _positions_of(self, store: Any, ids: list, upto: int) -> list[Position]:
        found = []
        for capsule_id in dict.fromkeys(ids):
            if not valid_id(capsule_id):
                continue  # a parent id that is not an id names no record
            try:
                entry = self._read_log(partial(self._log.get_entry, bytes.fromhex(capsule_id)))
            except LogNotFoundError:
                continue
            if entry.seq <= upto:
                found.append((entry.seq, capsule_id))
        found.sort()
        return [Position(seq, store.get(capsule_id)) for seq, capsule_id in found]

    def entries_of_class(self, record_class: str, upto: int) -> list[Position]:
        """The positions up to ``upto`` whose record is stored under
        ``record_class``, in log order, read without scanning the others: the
        store names the ids of that class, and the log, which alone decides
        membership, order and the bound, gives each its position."""
        with self._lock:
            store = self._store()
            found = []
            for capsule_id in store.ids_of_class(record_class):
                value = bytes.fromhex(capsule_id)
                try:
                    entry = self._read_log(partial(self._log.get_entry, value))
                except LogNotFoundError:
                    continue  # a record no entry names is not in the ledger
                if entry.seq <= upto:
                    found.append((entry.seq, capsule_id))
            found.sort()
            return [Position(seq, store.get(capsule_id)) for seq, capsule_id in found]

    def scan_entries(self, after_seq: int, limit: int) -> list:
        """Up to ``limit`` log entries after ``after_seq``, without records."""
        with self._lock:
            return list(self._read_log(lambda: self._log.scan_entries(after_seq, limit)))

    def get(self, capsule_id: str) -> Record:
        """The record of an entry. A record no entry names is ``NotFoundError``."""
        if not valid_id(capsule_id):
            raise InvalidError("capsule id")
        with self._lock:
            try:
                entry = self._read_log(lambda: self._log.get_entry(bytes.fromhex(capsule_id)))
            except LogNotFoundError as exc:
                raise NotFoundError("capsule not found") from exc
            try:
                return self._store().get(capsule_id)
            except NotFoundError as exc:
                raise CorruptLedgerError(f"position {entry.seq} has no record") from exc

    def checkpoint_state(self) -> CllState:
        with self._lock:
            return self._read_log(self._log.load_cll)

    def has_checkpoint_state(self, expected: CllState | None) -> bool:
        """Whether the committed checkpoint state is ``expected``: ``None`` is a
        ledger that has none (a new chain), else the same statement over the
        same MMR and indexed position. ``ledger import`` compares a rerun with
        what it would have produced."""
        state = self.checkpoint_state()
        if expected is None:
            return state.checkpoint is None and state.size == 0 and state.indexed_seq == 0
        return (
            state.checkpoint is not None
            and expected.checkpoint is not None
            and state.checkpoint.bytes == expected.checkpoint.bytes
            and (state.size, state.indexed_seq) == (expected.size, expected.indexed_seq)
            and tuple(state.nodes) == tuple(expected.nodes)
        )

    # -- checkpoints ---------------------------------------------------------------

    def publish_checkpoint(
        self,
        signer: CheckpointSigner,
        *,
        cadence_entries: int | None = None,
        cadence_seconds: float | None = None,
        force: bool = False,
        deadline: float | None = None,
    ) -> CheckpointRecord | None:
        """Publishes a checkpoint when one is due, or with ``force`` whenever
        an entry is uncovered, together with its stamp entry. Returns None
        when none is due or another writer's checkpoint already covers what
        made it due. Retries stop at ``deadline`` (a ``time.monotonic()``
        value). Does not contact a witness."""
        cadence_entries = witness._resolved_cadence(cadence_entries)
        cadence_seconds = witness._resolved_age_cadence(cadence_seconds)
        covering: int | None = None  # the entry that made it due, fixed on the first round
        with self._lock:
            self._signed_with = signer_public_keys(signer)
            for attempt in range(MAX_RETRIES + 1):
                if deadline is not None and time.monotonic() >= deadline:
                    break
                state = self._read_log(self._log.load_cll)
                covered = _covered(state, self.keys)
                if covering is not None and covered >= covering:
                    return None
                values, pending = self._scan(state, covered)
                if covering is None:
                    if not pending:
                        return None
                    # Writers' clocks differ: the oldest need not be the first.
                    age = (_now() - min(appended_at for _, appended_at in pending)).total_seconds()
                    if not force and len(pending) < cadence_entries and age < cadence_seconds:
                        return None
                    covering = pending[-1][0]
                checkpoint, statement, next_state = self._build(signer, state, values)
                if deadline is not None and time.monotonic() >= deadline:
                    break  # scanning and signing used it up
                try:
                    self._commit(state, next_state, checkpoint, statement)
                    return checkpoint
                except _CommitRejected:
                    # Another checkpointer, or a database abort: the reload tells.
                    pause = (1 << attempt) * 0.01
                    if deadline is not None:
                        pause = max(0.0, min(pause, deadline - time.monotonic()))
                    time.sleep(pause)
        raise ContendedError("the checkpoint was not committed within the bound")

    def _scan(self, state: CllState, covered: int) -> tuple[list, list]:
        """The values not yet in the MMR, and ``(seq, appended_at)`` of the
        uncovered entries that are not bookkeeping."""
        total = self._read_log(self._log.entry_count)
        store = self._store()
        values: list = []
        pending: list = []
        after = min(covered, state.indexed_seq)
        while after < total:
            page = self._read_log(partial(self._log.scan_entries, after, min(MAX_SCAN_LIMIT, total - after)))
            if not page:
                raise CorruptLedgerError(f"no entry after position {after}")
            for entry in page:
                if entry.seq != after + 1:
                    raise CorruptLedgerError(f"positions are not dense after {after}")
                after = entry.seq
                if entry.seq > state.indexed_seq:
                    values.append(entry.value)
                if entry.seq > covered:
                    try:
                        record = store.get(entry.value.hex())
                    except NotFoundError as exc:
                        raise CorruptLedgerError(f"position {entry.seq} has no record") from exc
                    if not _is_bookkeeping(record, self.keys):
                        pending.append((entry.seq, entry.appended_at))
        return values, pending

    def _build(self, signer: CheckpointSigner, state: CllState, values: list) -> tuple:
        """The JSON checkpoint, its COSE statement and the CLL state that
        records it. Takes no database lock."""
        nodes = MemoryNodeStore()
        nodes.append_nodes(list(state.nodes))
        for value in values:
            add_leaf(nodes, leaf_hash(value))
        mmr = _Nodes(nodes)
        previous = None
        if state.checkpoint is not None:
            checked = verify_statement(state.checkpoint.bytes, self.keys)  # verified by _covered
            # Another public log id (the directory moved) starts a new chain.
            if checked.decoded.log_id == self.checkpoint_log_id:
                previous = checked.decoded
        adapted = witness._PersistedCheckpointSigner(signer)
        checkpoint = emit_checkpoint(
            mmr,
            adapted,
            log_id=self.checkpoint_log_id,
            prev=previous,
            timestamp=witness._checkpoint_timestamp(),
        )
        # Checked on the signature just made: the key may rotate at any time.
        if previous is not None and previous.key_id != checkpoint.key_id:
            raise CheckpointKeyError(
                f"the latest checkpoint is signed by {previous.key_id}, not {checkpoint.key_id}; not publishing"
            )
        size = nodes.size()
        new_peaks = mmr.peak_hashes_at(size)
        statement = checkpoint_to_cose(
            checkpoint,
            signer,
            new_peaks,
            prev_peak_hashes=None if previous is None else mmr.peak_hashes_at(previous.mmr_size),
            consistency_proof=None if previous is None else consistency_proof(nodes, previous.mmr_size, size),
        )
        # The key may have rotated between the two signatures.
        if checkpoint.root != root_from_peaks(new_peaks).hex() or not _stamp_agrees(checkpoint, statement, self.keys):
            raise CheckpointKeyError("the checkpoint and its statement were not signed by one key; not publishing")
        indexed = state.indexed_seq + len(values)
        next_state = CllState(
            size=size,
            nodes=tuple(nodes.node(position) for position in range(size)),
            indexed_seq=indexed,
            first_pending_at=None,
            checkpoint=CheckpointState(statement, size, indexed, tuple(new_peaks)),
            witnesses=state.witnesses,
        )
        return checkpoint, statement, next_state

    def _commit(self, state: CllState, next_state: CllState, checkpoint: CheckpointRecord, statement: bytes) -> None:
        line = {
            "kind": CHECKPOINT_STAMP_KIND,
            "v": 1,
            "capsule_id": checkpoint.entry_digest(),
            "checkpoint": checkpoint.to_dict(),
            "checkpoint_cose": statement.hex(),
        }
        stamp = Record(
            capsule_id=line["capsule_id"],
            capsule=json.dumps(line, separators=(",", ":")).encode(),
            producer_envelope=b"",
            record_class=ENTRY,
        )
        expected = None if state.checkpoint is None else state.checkpoint.bytes

        def work(transaction: Any) -> None:
            try:
                transaction.commit_cll(state.size, expected, next_state)
            except ContentionError as exc:
                raise _CommitRejected from exc
            transaction.append(AppendInput(bytes.fromhex(stamp.capsule_id), _now()))
            self._records.put_tx(transaction.connection, stamp)

        try:
            self._transaction(work)
        except Exception as exc:
            if _aborted(exc):
                raise _CommitRejected from exc
            raise
