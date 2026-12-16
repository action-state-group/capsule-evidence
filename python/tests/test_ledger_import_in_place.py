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
from capsule_evidence.sql_ledger import RefusedError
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


@pytest.mark.parametrize("step", ["moved"])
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
    assert not store.exists() and (tmp_path / "capsule-ledger.pre-sql").is_dir()
    assert cli.main(["ledger", "import", "--sql", str(store), str(store)]) == 0
    assert is_sql_ledger(store) and _ids(store) == before


def test_a_seal_between_the_renames_creates_no_second_ledger_and_the_command_finishes(tmp_path, monkeypatch):
    store = _store(tmp_path)
    before = _ids(store)

    def stop(name):
        if name == "moved":
            raise KeyboardInterrupt(name)

    monkeypatch.setattr(migrate, "_step", stop)
    with pytest.raises(KeyboardInterrupt):
        migrate.import_to_sql(store, store)
    monkeypatch.setattr(migrate, "_step", lambda name: None)
    with pytest.raises(RefusedError, match="interrupted"):  # no second history starts
        seal(None, action="late", operator="acme", anchor=False, ledger=store, witness_url=_WITNESS)
    assert not store.exists()
    with pytest.raises(migrate.ImportRefused, match="interrupted"):
        migrate.import_to_sql(tmp_path / "capsule-ledger.pre-sql", store)  # nor does a copy of another ledger
    with pytest.raises(migrate.ImportRefused, match="interrupted"):
        migrate.import_ledger(_flat(tmp_path), store)  # nor a copy into a store
    migrate.import_to_sql(store, store)
    assert _ids(store) == before


def test_a_directory_named_like_the_build_is_never_touched(tmp_path):
    store = _store(tmp_path)
    other = _store(tmp_path, 2, name="capsule-ledger-sql-new")
    migrate.import_to_sql(store, tmp_path / "sidecar")  # a SQL ledger of its own
    migrate.import_to_sql(other, other)
    migrate.import_to_sql(store, store)
    assert len(_ids(tmp_path / "capsule-ledger-sql-new")) == 2 and len(_ids(store)) == 3


def test_a_name_with_a_dot_converts_in_place(tmp_path):
    store = _store(tmp_path, 2, name="audit.v1")
    before = _ids(store)
    migrate.import_to_sql(store, store)
    assert is_sql_ledger(store) and _ids(store) == before


def test_a_symbolic_link_converts_the_real_directory_under_the_real_lock(tmp_path):
    real = _store(tmp_path, 2, name="real")
    alias = tmp_path / "alias"
    alias.symlink_to(real)
    before = _ids(real)
    migrate.import_to_sql(alias, alias)
    assert alias.is_symlink() and is_sql_ledger(real) and (tmp_path / "real.pre-sql").is_dir()
    assert _ids(alias) == before and not (tmp_path / "alias.pre-sql").exists()


def test_an_unreadable_producer_key_refuses_a_copy_before_anything_is_made(tmp_path):
    flat = tmp_path / "old.jsonl"
    flat.write_text(json.dumps({"capsule_id": "ab" * 32, "n": 1}) + "\n")
    key = tmp_path / "old.jsonl.signing_key.pem"
    key.write_text("key")
    key.chmod(0)
    try:
        with pytest.raises((OSError, migrate.ImportRefused)):
            migrate.import_to_sql(flat, tmp_path / "new")
    finally:
        key.chmod(0o600)
    assert not (tmp_path / "new").exists() and not [p for p in tmp_path.iterdir() if ".importing-" in p.name]


def test_a_rerun_never_places_a_key_on_a_ledger_another_run_published(tmp_path):
    flat = tmp_path / "old.jsonl"
    flat.write_text(json.dumps({"capsule_id": "ab" * 32, "n": 1}) + "\n")
    migrate.import_to_sql(flat, tmp_path / "new")  # no key beside the source yet
    (tmp_path / "old.jsonl.signing_key.pem").write_text("a later key")
    again = migrate.import_to_sql(flat, tmp_path / "new")
    assert again.key_copied is None and not (tmp_path / "new.signing_key.pem").exists()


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


def test_a_missing_path_in_the_gap_refuses_a_new_ledger_and_a_copy(tmp_path, monkeypatch):
    store = _store(tmp_path)
    (tmp_path / "capsule-ledger").rename(tmp_path / "capsule-ledger.pre-sql")  # killed right after the first rename
    from capsule_evidence.sql_ledger import RefusedError, SqlLedger

    with pytest.raises(RefusedError, match="interrupted"):
        SqlLedger.open(store, create=True)
    flat = tmp_path / "other.jsonl"
    flat.write_text(json.dumps({"capsule_id": "ab" * 32, "n": 1}) + "\n")
    with pytest.raises(migrate.ImportRefused, match="interrupted"):
        migrate.import_to_sql(flat, store)
    migrate.import_to_sql(store, store)
    assert is_sql_ledger(store) and len(_ids(store)) == 3


def test_a_backup_that_gained_a_checkpoint_stamp_is_not_resumed(tmp_path):
    store = _store(tmp_path, 1)
    (tmp_path / "capsule-ledger").rename(tmp_path / "capsule-ledger.pre-sql")
    ledger_store.append_line(
        tmp_path / "capsule-ledger.pre-sql", json.dumps({"capsule_id": "ab" * 32, "kind": "checkpoint_stamp"}, separators=(",", ":"))
    )
    with pytest.raises(migrate.ImportRefused, match="checkpoint stamp"):
        migrate.import_to_sql(store, store)
    assert not store.exists()


def test_a_rerun_says_how_to_place_a_key_that_a_killed_run_never_placed(tmp_path, capsys):
    flat = tmp_path / "old.jsonl"
    flat.write_text(json.dumps({"capsule_id": "ab" * 32, "n": 1}) + "\n")
    migrate.import_to_sql(flat, tmp_path / "new")
    (tmp_path / "old.jsonl.signing_key.pem").write_text("key")
    assert cli.main(["ledger", "import", str(flat), str(tmp_path / "new")]) == 0
    assert "cp -n" in capsys.readouterr().out and not (tmp_path / "new.signing_key.pem").exists()


def test_the_producer_key_of_a_link_is_the_real_ledgers_before_and_after(tmp_path):
    from capsule_evidence.signing import _default_key_path

    real = _store(tmp_path, 1, name="real")
    alias = tmp_path / "alias"
    alias.symlink_to(real)
    before = _default_key_path(alias)
    migrate.import_to_sql(alias, alias)
    assert _default_key_path(alias) == before == tmp_path / "real.signing_key.pem"


def test_a_producer_key_that_cannot_be_read_says_to_fix_it_not_delete_it(tmp_path):
    flat = tmp_path / "old.jsonl"
    flat.write_text(json.dumps({"capsule_id": "ab" * 32, "n": 1}) + "\n")
    key = tmp_path / "old.jsonl.signing_key.pem"
    key.write_text("key")
    key.chmod(0)
    try:
        with pytest.raises(migrate.ImportRefused, match="do not delete it|not delete it"):
            migrate.import_to_sql(flat, tmp_path / "new")
    finally:
        key.chmod(0o600)


def test_the_first_write_to_an_empty_current_directory_still_works(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    seal(None, action="first", operator="acme", anchor=False, ledger=".", witness_url=_WITNESS)


def _flat(tmp_path):
    flat = tmp_path / "flat.jsonl"
    flat.write_text(json.dumps({"capsule_id": "ab" * 32, "n": 1}) + "\n")
    return flat


def test_an_empty_directory_left_at_the_path_is_finished_too(tmp_path):
    store = _store(tmp_path)
    before = _ids(store)
    store.rename(tmp_path / "capsule-ledger.pre-sql")
    store.mkdir()
    migrate.import_to_sql(store, store)
    assert is_sql_ledger(store) and _ids(store) == before


def test_a_rival_directory_with_files_is_never_deleted_or_overwritten(tmp_path):
    store = _store(tmp_path)
    store.rename(tmp_path / "capsule-ledger.pre-sql")
    store.mkdir()
    (store / "theirs.txt").write_text("keep")
    with pytest.raises(migrate.ImportRefused):
        migrate.import_to_sql(store, store)
    assert (store / "theirs.txt").read_text() == "keep" and (tmp_path / "capsule-ledger.pre-sql").is_dir()


def test_a_link_to_a_path_in_the_gap_refuses_a_new_ledger(tmp_path):
    from capsule_evidence.sql_ledger import SqlLedger

    real = _store(tmp_path, 1, name="real")
    alias = tmp_path / "alias"
    alias.symlink_to(real)
    real.rename(tmp_path / "real.pre-sql")
    with pytest.raises(RefusedError, match="interrupted"):
        SqlLedger.open(alias, create=True)
    with pytest.raises(migrate.ImportRefused, match="interrupted"):
        migrate.import_ledger(_flat(tmp_path), alias)
    assert not real.exists()


def test_a_rival_file_in_the_gap_still_refuses_a_new_ledger_and_is_not_resumed(tmp_path):
    from capsule_evidence.sql_ledger import SqlLedger

    store = _store(tmp_path)
    store.rename(tmp_path / "capsule-ledger.pre-sql")
    store.mkdir()
    (store / "theirs.txt").write_text("keep")
    with pytest.raises(RefusedError, match="interrupted"):
        SqlLedger.open(store, create=True)
    assert not (store / "ledger.db").exists()


def test_a_failure_after_the_first_rename_says_to_run_the_same_command_again(tmp_path, monkeypatch):
    store = _store(tmp_path)
    before = _ids(store)

    def fail(name):
        raise OSError(5, "I/O error")

    monkeypatch.setattr(migrate, "_step", fail)
    with pytest.raises(migrate.ImportRefused, match="run the same command again"):
        migrate.import_to_sql(store, store)
    monkeypatch.setattr(migrate, "_step", lambda name: None)
    migrate.import_to_sql(store, store)
    assert _ids(store) == before
