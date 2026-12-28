# SPDX-License-Identifier: Apache-2.0
"""The SQL artifact stores' behaviour under other constraints, deadlocks,
concurrent index declaration and non-text classes (#1414)."""

import json
import sqlite3
import threading
import time

import pytest
from test_artifact_store import MYSQL, POSTGRES, TRUSTED, mysql_connection, postgres_connection, record

from capsule_evidence.artifact import NotFoundError
from capsule_evidence.artifact.mysql import MysqlArtifactStore
from capsule_evidence.artifact.postgres import PostgresArtifactStore
from capsule_evidence.artifact.sqlite import SqliteArtifactStore

def sqlite_store(ns="zz"):
    connection = sqlite3.connect(":memory:")
    store = SqliteArtifactStore(connection, ns, [TRUSTED])
    store.init()
    return connection, store


def vector():
    return record("basic")


@pytest.mark.parametrize("body", ["ABORT", "UNIQUE", "CHECK"])
def test_sqlite_non_pk_constraint_is_not_a_duplicate(body):
    connection, store = sqlite_store()
    sql = {
        "ABORT": "SELECT RAISE(ABORT,'application rule')",
        "UNIQUE": "INSERT INTO audit VALUES('x')",
        "CHECK": "INSERT INTO other VALUES(0)",
    }[body]
    connection.executescript(
        "CREATE TABLE audit(k TEXT UNIQUE); INSERT INTO audit VALUES('x'); CREATE TABLE other(n CHECK(n>0));"
        f"CREATE TRIGGER t BEFORE INSERT ON capsule_store_capsules BEGIN {sql}; END;"
    )
    with pytest.raises(sqlite3.IntegrityError):
        store.put(vector())


def test_sqlite_backfill_skips_non_text_class():
    connection, store = sqlite_store()
    item = vector()
    store.put(item)
    connection.execute("UPDATE capsule_store_capsules SET record_class=CAST('entry' AS BLOB)")
    connection.commit()
    store.init_index(["operator"])
    assert not list(store.find().ids), "indexed a row that get() calls corrupt"


def test_sqlite_backfill_does_not_drop_a_refused_row():
    connection = sqlite3.connect(":memory:")
    connection.execute(
        "CREATE TABLE capsule_store_index_records (seq INTEGER PRIMARY KEY AUTOINCREMENT, namespace TEXT NOT NULL,"
        " capsule_id TEXT NOT NULL CHECK (length(capsule_id) < 8), ts TEXT, UNIQUE (namespace, capsule_id))"
    )
    store = SqliteArtifactStore(connection, "zz", [TRUSTED])
    store.init()
    item = vector()
    store.put(item)
    try:
        store.reindex(["operator"])
    except sqlite3.IntegrityError:
        return
    assert list(store.find().ids) == [item.capsule_id], "reindex succeeded but left the record out"


@pytest.mark.skipif(not MYSQL, reason="no MySQL")
def test_mysql_purge_retries_a_deadlock():
    connection = mysql_connection()
    ns = f"zz-{time.time_ns()}"
    store = MysqlArtifactStore(connection, ns, [TRUSTED])
    store.init()
    item = vector()
    store.put(item)
    with connection.cursor() as cursor:
        cursor.execute("DROP TRIGGER IF EXISTS zz_dl")
        cursor.execute("SET @zz=0")
        cursor.execute(
            "CREATE TRIGGER zz_dl BEFORE UPDATE ON capsule_store_artifacts FOR EACH ROW BEGIN "
            "IF @zz=0 THEN SET @zz=1; SIGNAL SQLSTATE '40001' SET MYSQL_ERRNO=1213; END IF; END"
        )
    try:
        store.purge(item.capsule_id)
    finally:
        with connection.cursor() as cursor:
            cursor.execute("DROP TRIGGER zz_dl")


@pytest.mark.skipif(not POSTGRES, reason="no PostgreSQL")
def test_postgres_purge_retries_a_deadlock():
    connection = postgres_connection()
    ns = f"zz-{time.time_ns()}"
    store = PostgresArtifactStore(connection, ns, [TRUSTED])
    store.init()
    item = vector()
    store.put(item)
    connection.execute("CREATE SEQUENCE zz_seq")
    connection.execute(
        "CREATE FUNCTION zz_dl() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN "
        "IF nextval('zz_seq')=1 THEN RAISE EXCEPTION 'x' USING ERRCODE='40P01'; END IF; RETURN NEW; END $$"
    )
    connection.execute(
        "CREATE TRIGGER zz_dl BEFORE UPDATE ON capsule_store_artifacts FOR EACH ROW EXECUTE FUNCTION zz_dl()"
    )
    connection.commit()
    try:
        store.purge(item.capsule_id)
    finally:
        connection.rollback()
        connection.execute("DROP TRIGGER zz_dl ON capsule_store_artifacts")
        connection.execute("DROP FUNCTION zz_dl")
        connection.execute("DROP SEQUENCE zz_seq")
        connection.commit()


def read_committed():
    connection = mysql_connection()
    with connection.cursor() as cursor:
        cursor.execute("SET SESSION transaction_isolation='READ-COMMITTED'")
    connection.commit()
    return connection


@pytest.mark.skipif(not MYSQL, reason="no MySQL")
@pytest.mark.parametrize("call", ["init_index", "reindex"])
def test_mysql_concurrent_declaration_under_read_committed(call):
    errors = []
    for round_ in range(10):
        ns = f"zz-{call}-{time.time_ns()}-{round_}"
        first = MysqlArtifactStore(read_committed(), ns, [TRUSTED])
        first.init()
        first.put(vector())
        stores = [MysqlArtifactStore(read_committed(), ns, [TRUSTED]) for _ in range(8)]
        barrier = threading.Barrier(len(stores))

        def run(store):
            barrier.wait()
            try:
                getattr(store, call)(["operator"])
            except Exception as exc:  # noqa: BLE001
                errors.append(repr(exc)[:120])

        threads = [threading.Thread(target=run, args=(s,)) for s in stores]
        [t.start() for t in threads]
        [t.join() for t in threads]
    assert not errors, f"{len(errors)} of 80 calls failed: {errors[0]}"


@pytest.mark.skipif(not MYSQL, reason="no MySQL")
def test_mysql_reindex_interleaving_keeps_the_record_findable():
    ns = f"zz-il-{time.time_ns()}"
    a = MysqlArtifactStore(read_committed(), ns, [TRUSTED])
    a.init()
    item = vector()
    a.put(item)
    b = MysqlArtifactStore(read_committed(), ns, [TRUSTED])
    errors = []

    def run_b():
        try:
            b.reindex(["operator"])
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    other = threading.Thread(target=run_b)
    real = a._cursor

    class Pause:
        """Starts b's reindex once a has deleted the index records."""

        def __init__(self, inner):
            self.inner = inner

        def execute(self, sql, *args):
            result = self.inner.execute(sql, *args)
            if sql.startswith("DELETE FROM capsule_store_index_records"):
                other.start()
                other.join(1)  # it finishes here, or waits for a's lock
            return result

        def __getattr__(self, name):
            return getattr(self.inner, name)

    a._cursor = lambda tx: Pause(real(tx))
    a.reindex(["developer"])
    a._cursor = real
    other.join(30)
    assert not other.is_alive() and not errors, errors
    capsule = json.loads(item.capsule)
    found = []
    for path in ("developer", "operator"):
        try:
            found += a.find(where={path: capsule[path]}).ids
        except Exception:  # noqa: BLE001, S110  (the path that lost is not declared)
            pass
    assert found == [item.capsule_id]
