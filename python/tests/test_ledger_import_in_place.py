# SPDX-License-Identifier: Apache-2.0
"""``ledger import --sql DIR DIR``: an older store converted where it is, with a kill at every step."""
from __future__ import annotations

import json

import pytest

from capsule_evidence import ledger_migrate as migrate
from capsule_evidence import ledger_store, read_ledger, seal
from capsule_evidence import sql_ledger_read as reader
from capsule_evidence.cli import main
from capsule_evidence.sql_ledger import RefusedError, SqlLedger

STEPS = [
    "committed",
    "complete",
    "moved:manifest.json",
    "moved:capsule-emit-store.json",
    "moved:segments",
    "moved:index.sqlite3",
    "moved:index.sqlite",
    "renamed",
]


class Killed(BaseException):
    """A process death at one step: nothing after it runs."""


def _store(tmp_path):
    store = tmp_path / "ledger"
    ledger_store.create_store(store, lines=[])
    for i in range(3):
        seal(None, action=f"act-{i}", operator="acme", anchor=False, witness_url="https://witness.invalid", ledger=store)
    return store


def _ids(locator) -> list[str]:
    with reader.open_for_read(locator) as ledger:
        return [json.loads(row.raw)["capsule_id"] for row in reader.read_rows(ledger)]


def test_in_place_converts_and_keeps_the_old_files(tmp_path):
    store = _store(tmp_path)
    before = [r["capsule_id"] for r in read_ledger(store)]
    manifest = (store / "manifest.json").read_bytes()
    report = migrate.import_to_sql(store, store)
    assert not report.already
    assert (store / "ledger.db").is_file() and not (store / "manifest.json").exists()
    assert not (store / migrate.STAGING_NAME).exists()
    assert _ids(store) == before
    assert (tmp_path / "ledger.pre-sql" / "manifest.json").read_bytes() == manifest  # the source's records are not rewritten
    assert migrate.import_to_sql(store, store).already
    assert main(["ledger", "import", "--sql", str(store), str(store)]) == 0


@pytest.mark.parametrize("step", STEPS)
def test_a_kill_at_each_step_is_refused_for_writes_and_a_rerun_finishes(tmp_path, monkeypatch, step):
    store = _store(tmp_path)
    before = [r["capsule_id"] for r in read_ledger(store)]

    def die(name):
        if name == step:
            raise Killed

    monkeypatch.setattr(migrate, "_step", die)
    with pytest.raises(Killed):
        migrate.import_to_sql(store, store)
    monkeypatch.setattr(migrate, "_step", lambda name: None)
    if step in ("committed", "complete"):
        # The old store is untouched: still an older ledger, still refused for writes.
        assert (store / "manifest.json").exists()
        with pytest.raises(RefusedError):
            SqlLedger.open(str(store)).close()
    else:
        # Moved, half moved or renamed with the staging directory still there:
        # neither an old ledger nor a SQL ledger takes a write.
        assert (store / "ledger.db").exists() == (step == "renamed")
        with pytest.raises(RefusedError):
            SqlLedger.open(str(store), create=True).close()
    migrate.import_to_sql(store, store)
    assert _ids(store) == before
    assert not (store / migrate.STAGING_NAME).exists() and not (store / "manifest.json").exists()
    with SqlLedger.open(str(store)) as ledger:
        assert ledger.count() == len(before)


def test_an_incomplete_staging_ledger_is_rebuilt_from_the_untouched_store(tmp_path):
    store = _store(tmp_path)
    before = [r["capsule_id"] for r in read_ledger(store)]
    staging = store / migrate.STAGING_NAME
    staging.mkdir()
    (staging / "ledger.db").write_bytes(b"half a database")
    migrate.import_to_sql(store, store)
    assert _ids(store) == before


def test_a_directory_with_neither_an_older_ledger_nor_a_staging_ledger_is_refused(tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(migrate.ImportRefused):
        migrate.import_to_sql(empty, empty)


def test_a_writer_holding_the_old_lock_stops_the_import_and_nothing_changes(tmp_path):
    from capsule_evidence.ledger import LedgerLockedError, _writer_lock

    store = _store(tmp_path)
    with _writer_lock(store):
        with pytest.raises(LedgerLockedError):
            migrate.import_to_sql(store, store)
    assert (store / "manifest.json").exists() and not (store / migrate.STAGING_NAME).exists()


def test_a_store_holding_a_checkpoint_stamp_is_not_converted_in_place(tmp_path):
    store = _store(tmp_path)
    ledger_store.append_line(
        store, json.dumps({"capsule_id": "ab" * 32, "kind": "checkpoint_stamp"}, separators=(",", ":"))
    )
    with pytest.raises(migrate.ImportRefused, match="new directory"):
        migrate.import_to_sql(store, store)
    assert (store / "manifest.json").exists() and not (store / migrate.STAGING_NAME).exists()
    # Into a new directory the chain has its own log_id, so that import goes ahead.
    assert not migrate.import_to_sql(store, tmp_path / "elsewhere").already
