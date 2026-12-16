"""``ledger import --sql DIR DIR`` converts a ledger store where it is: two renames
after a complete build, recoverable at every kill point, and the printed command
works from anywhere (including inside the directory) before ``seal()`` succeeds."""

from __future__ import annotations

import json
import re
import shlex
import subprocess
import sys

import pytest

from capsule_evidence import cli, ledger_layout, ledger_store, seal
from capsule_evidence import ledger_migrate as migrate
from capsule_evidence.ledger import read_ledger
from capsule_evidence.sql_ledger_read import is_sql_ledger

_WITNESS = "https://witness.invalid"


def _store(tmp_path, n=3, name="capsule-ledger"):
    store = tmp_path / name
    ledger_store.create_store(store, lines=[])
    for i in range(n):
        seal(None, action=f"a{i}", operator="acme", anchor=False, ledger=store, witness_url=_WITNESS)
    return store


def _ids(path):
    return [e["capsule_id"] for e in read_ledger(path)]


def test_a_store_converts_in_place_and_keeps_its_ids_order_and_key(tmp_path):
    store = _store(tmp_path)
    before = _ids(store)
    key = tmp_path / "capsule-ledger.signing_key.pem"
    key_bytes = key.read_bytes()
    report = migrate.import_to_sql(store, store)
    assert is_sql_ledger(store) and report.in_place and not report.already
    assert _ids(store) == before
    assert (tmp_path / "capsule-ledger.pre-sql" / "manifest.json").is_file()
    assert key.read_bytes() == key_bytes  # beside the same name: sealing continues with it
    seal(None, action="after", operator="acme", anchor=False, ledger=store, witness_url=_WITNESS)
    assert len(_ids(store)) == len(before) + 1


def test_a_rerun_after_the_conversion_is_a_no_op(tmp_path):
    store = _store(tmp_path)
    migrate.import_to_sql(store, store)
    assert migrate.import_to_sql(store, store).already


def test_a_store_holding_a_checkpoint_stamp_is_refused_in_place_and_left_alone(tmp_path):
    store = _store(tmp_path, 1)
    ledger_store.append_line(store, json.dumps({"capsule_id": "ab" * 32, "kind": "checkpoint_stamp"}, separators=(",", ":")))
    with pytest.raises(migrate.ImportRefused, match="new directory"):
        migrate.import_to_sql(store, store)
    assert (store / "manifest.json").is_file() and not (tmp_path / "capsule-ledger.pre-sql").exists()


@pytest.mark.parametrize("step", ["moved", "renamed"])
def test_a_kill_at_every_step_recovers_to_the_old_ids_in_order(tmp_path, monkeypatch, step):
    store = _store(tmp_path)
    before = _ids(store)

    def stop(name):
        if name == step:
            raise KeyboardInterrupt(name)

    monkeypatch.setattr(migrate, "_step", stop)
    with pytest.raises(KeyboardInterrupt):
        migrate.import_to_sql(store, store)
    monkeypatch.setattr(migrate, "_step", lambda name: None)
    published = (store / "ledger.db").exists()
    assert not ((store / "manifest.json").exists() and published)  # never both
    migrate.import_to_sql(store, store)  # the same command finishes it
    assert is_sql_ledger(store) and _ids(store) == before


def test_a_process_killed_between_the_renames_is_finished_by_the_same_command(tmp_path):
    store = _store(tmp_path)
    before = _ids(store)
    code = (
        "import os, sys\n"
        "from capsule_evidence import ledger_migrate as m\n"
        "m._step = lambda name: os._exit(9) if name == 'moved' else None\n"
        "m.import_to_sql(sys.argv[1], sys.argv[1])\n"
    )
    died = subprocess.run([sys.executable, "-c", code, str(store)], capture_output=True, stdin=subprocess.DEVNULL, timeout=120)
    assert died.returncode == 9, died.stderr
    assert not store.exists() and (tmp_path / "capsule-ledger.pre-sql").is_dir() and (tmp_path / "capsule-ledger-sql-new").is_dir()
    assert cli.main(["ledger", "import", "--sql", str(store), str(store)]) == 0
    assert is_sql_ledger(store) and _ids(store) == before


def test_a_kill_after_the_build_and_before_the_swap_starts_over(tmp_path):
    store = _store(tmp_path)
    before = _ids(store)
    migrate.import_to_sql(store, tmp_path / "capsule-ledger-sql-new")  # a complete leftover build
    seal(None, action="late", operator="acme", anchor=False, ledger=store, witness_url=_WITNESS)  # the old ledger moved on
    migrate.import_to_sql(store, store)
    assert len(_ids(store)) == len(before) + 1 and _ids(store)[: len(before)] == before


def test_an_existing_backup_refuses_before_anything_changes(tmp_path):
    store = _store(tmp_path)
    (tmp_path / "capsule-ledger.pre-sql").mkdir()
    with pytest.raises(migrate.ImportRefused, match="pre-sql"):
        migrate.import_to_sql(store, store)
    assert (store / "manifest.json").is_file() and not (tmp_path / "capsule-ledger-sql-new").exists()


def test_the_refusal_names_the_in_place_command_and_it_works_from_inside_the_directory(tmp_path, monkeypatch):
    store = _store(tmp_path)
    monkeypatch.chdir(store)
    monkeypatch.setattr(ledger_layout, "_refuse_old_writes", True)
    monkeypatch.delenv("_CAPSULE_TEST_OLD_LEDGER_WRITES", raising=False)
    with pytest.raises(ledger_layout.FlatLedgerWriteRefused) as refused:
        seal(None, action="x", operator="acme", anchor=False, ledger=".", witness_url=_WITNESS)
    text = str(refused.value)
    command = re.search(r"capsule-evidence (ledger import --sql \S+ \S+)", text).group(1)
    argv = shlex.split(command)
    assert argv[3] == argv[4] and argv[3] != "."
    monkeypatch.chdir(tmp_path)  # the shell of the user is where the command is typed
    assert cli.main(argv) == 0
    assert is_sql_ledger(store)
    seal(None, action="y", operator="acme", anchor=False, ledger=store, witness_url=_WITNESS)


def test_an_import_while_the_old_writer_lock_is_held_changes_nothing(tmp_path):
    from capsule_evidence.ledger import _writer_lock

    store = _store(tmp_path)
    with _writer_lock(store):
        with pytest.raises(Exception, match="lock|held|writer|another"):
            migrate.import_to_sql(store, store)
    assert (store / "manifest.json").is_file() and not (tmp_path / "capsule-ledger.pre-sql").exists()
    assert not (tmp_path / "capsule-ledger-sql-new").exists()
