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


def test_a_kill_between_the_rename_and_the_cleanup_leaves_only_cleanup(tmp_path):
    store = _store(tmp_path)
    before = [r["capsule_id"] for r in read_ledger(store)]
    migrate.import_to_sql(store, store)
    # What a kill after the rename and during rmtree leaves: a staging directory without a database.
    (store / migrate.STAGING_NAME).mkdir()
    with pytest.raises(RefusedError):
        SqlLedger.open(str(store)).close()
    migrate.import_to_sql(store, store)
    assert not (store / migrate.STAGING_NAME).exists() and _ids(store) == before


@pytest.mark.parametrize("step", ["committed", "complete", "moved:manifest.json", "moved:segments", "renamed"])
def test_a_process_death_at_each_step_is_recovered(tmp_path, step):
    """A real process death (``os._exit``), not an exception unwinding the stack."""
    import subprocess
    import sys

    store = _store(tmp_path)
    before = [r["capsule_id"] for r in read_ledger(store)]
    code = (
        "import os, sys\n"
        "from capsule_evidence import ledger_migrate as m\n"
        f"m._step = lambda name: os._exit(9) if name == {step!r} else None\n"
        "m.import_to_sql(sys.argv[1], sys.argv[1])\n"
    )
    died = subprocess.run([sys.executable, "-c", code, str(store)], capture_output=True, stdin=subprocess.DEVNULL, timeout=120)
    assert died.returncode == 9, died.stderr
    migrate.import_to_sql(store, store)
    assert _ids(store) == before
    assert not (store / migrate.STAGING_NAME).exists()


def test_a_complete_staging_ledger_is_rebuilt_when_the_old_ledger_changed_after_it(tmp_path, monkeypatch):
    store = _store(tmp_path)

    def die(name):
        if name == "complete":
            raise Killed

    monkeypatch.setattr(migrate, "_step", die)
    with pytest.raises(Killed):
        migrate.import_to_sql(store, store)
    monkeypatch.setattr(migrate, "_step", lambda name: None)
    ledger_store.append_line(store, json.dumps({"capsule_id": "cd" * 32, "n": 99}, separators=(",", ":")))
    after = [r["capsule_id"] for r in read_ledger(store)]
    migrate.import_to_sql(store, store)
    assert _ids(store) == after and "cd" * 32 in after


def test_a_backup_directory_holding_files_is_not_written_over(tmp_path):
    store = _store(tmp_path)
    backup = tmp_path / ("ledger" + migrate.BACKUP_SUFFIX)
    backup.mkdir()
    (backup / "manifest.json").write_text("someone else's")
    with pytest.raises(migrate.ImportRefused, match="already holds files"):
        migrate.import_to_sql(store, store)
    assert (store / "manifest.json").exists() and (backup / "manifest.json").read_text() == "someone else's"


def test_a_complete_staging_ledger_is_rebuilt_when_an_old_entry_changed_with_the_same_id(tmp_path, monkeypatch):
    store = _store(tmp_path)

    def die(name):
        if name == "complete":
            raise Killed

    monkeypatch.setattr(migrate, "_step", die)
    with pytest.raises(Killed):
        migrate.import_to_sql(store, store)
    monkeypatch.setattr(migrate, "_step", lambda name: None)
    # The staged copy is replaced by a different one for the same ids: stage content differs from the source.
    staged = ledger_migrate_read(store / migrate.STAGING_NAME)
    assert staged
    segments = store / "segments"
    name = json.loads((store / "manifest.json").read_text())["active_segment"]
    data = (segments / name).read_bytes()
    first = data.splitlines()[0]
    changed = json.loads(first)
    changed["note"] = "changed after the staged copy was built"
    (segments / name).write_bytes(data.replace(first, json.dumps(changed, separators=(",", ":")).encode(), 1))
    migrate.import_to_sql(store, store)
    published = [json.loads(row) for row in _rows(store)]
    assert published[0].get("note") == "changed after the staged copy was built"


def ledger_migrate_read(locator):
    from capsule_evidence import sql_ledger_read as reader

    return reader.read_entries(locator)


def _rows(locator):
    from capsule_evidence import sql_ledger_read as reader

    with reader.open_for_read(locator) as ledger:
        return [row.raw for row in reader.read_rows(ledger)]


def test_a_process_death_with_the_commit_in_the_write_ahead_log_is_recovered(tmp_path):
    import subprocess
    import sys

    store = _store(tmp_path)
    before = [r["capsule_id"] for r in read_ledger(store)]
    code = (
        "import os, sys\n"
        "from capsule_evidence import ledger_migrate as m\n"
        "m._step = lambda name: os._exit(9) if name == 'appended' else None\n"
        "m.import_to_sql(sys.argv[1], sys.argv[1])\n"
    )
    died = subprocess.run([sys.executable, "-c", code, str(store)], capture_output=True, stdin=subprocess.DEVNULL, timeout=120)
    assert died.returncode == 9, died.stderr
    migrate.import_to_sql(store, store)
    assert _ids(store) == before


@pytest.mark.parametrize("damage", ["truncate", "replace"])
def test_a_complete_staging_database_that_was_cut_or_replaced_is_rebuilt(tmp_path, monkeypatch, damage):
    store = _store(tmp_path)
    before = [r["capsule_id"] for r in read_ledger(store)]

    def die(name):
        if name == "complete":
            raise Killed

    monkeypatch.setattr(migrate, "_step", die)
    with pytest.raises(Killed):
        migrate.import_to_sql(store, store)
    monkeypatch.setattr(migrate, "_step", lambda name: None)
    database = store / migrate.STAGING_NAME / "ledger.db"
    database.write_bytes(b"" if damage == "truncate" else b"not a database")
    migrate.import_to_sql(store, store)
    assert _ids(store) == before


def _printed_command(message: str) -> list[str]:
    import re
    import shlex

    found = re.search(r"capsule-evidence (ledger import --sql \S+ \S+)", message)
    assert found, message
    return shlex.split(found.group(1))[0:]


def test_the_refusal_for_a_store_names_a_command_after_which_seal_works(tmp_path, monkeypatch):
    from capsule_evidence import cli, ledger_layout

    monkeypatch.chdir(tmp_path)
    default = tmp_path / "capsule-ledger"
    ledger_store.create_store(default, lines=[])
    seal(None, action="old", operator="acme", anchor=False, witness_url="https://witness.invalid", ledger=default)
    monkeypatch.setattr(ledger_layout, "_refuse_old_writes", True)
    monkeypatch.delenv("_CAPSULE_TEST_OLD_LEDGER_WRITES")
    with pytest.raises(ledger_layout.FlatLedgerWriteRefused) as refused:
        seal(None, action="new", operator="acme", anchor=False, witness_url="https://witness.invalid")
    argv = _printed_command(str(refused.value))
    assert argv[-2:] == ["capsule-ledger", "capsule-ledger"]  # in place: the default stays the default
    assert cli.main(argv) == 0
    seal(None, action="new", operator="acme", anchor=False, witness_url="https://witness.invalid")
    assert len(read_ledger(default)) == 2


def test_the_refusal_for_a_stamped_store_names_a_new_directory_and_how_to_seal_to_it(tmp_path, monkeypatch):
    from capsule_evidence import ledger_layout

    monkeypatch.chdir(tmp_path)
    default = tmp_path / "capsule-ledger"
    ledger_store.create_store(default, lines=[])
    ledger_store.append_line(default, json.dumps({"capsule_id": "ab" * 32, "kind": "checkpoint_stamp"}, separators=(",", ":")))
    monkeypatch.setattr(ledger_layout, "_refuse_old_writes", True)
    monkeypatch.delenv("_CAPSULE_TEST_OLD_LEDGER_WRITES")
    with pytest.raises(ledger_layout.FlatLedgerWriteRefused) as refused:
        seal(None, action="new", operator="acme", anchor=False, witness_url="https://witness.invalid")
    text = str(refused.value)
    assert "capsule-ledger-store" in text and "CAPSULE_LEDGER" in text and "ledger=" in text


def test_ledger_import_without_a_flag_writes_a_sql_ledger(tmp_path):
    from capsule_evidence import cli
    from capsule_evidence.sql_ledger_read import is_sql_ledger

    flat = tmp_path / "old.jsonl"
    flat.write_text(json.dumps({"capsule_id": "ab" * 32, "n": 1}) + "\n")
    assert cli.main(["ledger", "import", str(flat), str(tmp_path / "new")]) == 0
    assert is_sql_ledger(tmp_path / "new")
