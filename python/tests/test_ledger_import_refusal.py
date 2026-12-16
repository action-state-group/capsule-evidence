"""The refusal for an older ledger names a command after which ``seal()`` works, and a
copy-only import changes nothing it did not create."""

from __future__ import annotations

import json
import os
import re
import shlex

import pytest

from capsule_evidence import cli, ledger_layout, ledger_store, seal
from capsule_evidence import ledger_migrate as migrate
from capsule_evidence.ledger import read_ledger
from capsule_evidence.sql_ledger_read import is_sql_ledger

_WITNESS = "https://witness.invalid"


def _seal(**kwargs):
    return seal(None, action="x", operator="acme", anchor=False, witness_url=_WITNESS, **kwargs)


def _refusal_text() -> str:
    with pytest.raises(ledger_layout.FlatLedgerWriteRefused) as refused:
        _seal()
    return str(refused.value)


def _enforce_refusal(monkeypatch):
    monkeypatch.setattr(ledger_layout, "_refuse_old_writes", True)
    monkeypatch.delenv("_CAPSULE_TEST_OLD_LEDGER_WRITES")


@pytest.mark.parametrize("kind", ["store", "stamped store"])
def test_the_printed_command_then_the_printed_seal_instruction_work(tmp_path, monkeypatch, kind):
    monkeypatch.chdir(tmp_path)
    old = tmp_path / "capsule-ledger"
    ledger_store.create_store(old, lines=[])
    _seal(ledger=old)
    if kind == "stamped store":
        ledger_store.append_line(old, json.dumps({"capsule_id": "ab" * 32, "kind": "checkpoint_stamp"}, separators=(",", ":")))
    _enforce_refusal(monkeypatch)
    text = _refusal_text()
    assert "CAPSULE_LEDGER" in text and "ledger=" in text
    command = re.search(r"capsule-evidence (ledger import --sql \S+ \S+)", text).group(1)
    assert cli.main(shlex.split(command)) == 0
    target = shlex.split(command)[-1]
    monkeypatch.setenv("CAPSULE_LEDGER", target)
    _seal()
    assert is_sql_ledger(target) and len(read_ledger(target)) == 2


def test_the_printed_command_works_from_inside_the_ledger_directory(tmp_path, monkeypatch):
    old = tmp_path / "capsule-ledger"
    ledger_store.create_store(old, lines=[])
    _seal(ledger=old)
    monkeypatch.chdir(old)
    _enforce_refusal(monkeypatch)
    with pytest.raises(ledger_layout.FlatLedgerWriteRefused) as refused:
        _seal(ledger=".")
    command = re.search(r"capsule-evidence (ledger import --sql \S+ \S+)", str(refused.value)).group(1)
    argv = shlex.split(command)
    assert argv[3] != "."  # a directory named by its path, never by "."
    assert cli.main(argv) == 0
    assert is_sql_ledger(argv[-1])


def test_a_destination_that_exists_is_refused_and_its_keys_are_left_alone(tmp_path):
    flat = tmp_path / "old.jsonl"
    flat.write_text(json.dumps({"capsule_id": "ab" * 32, "n": 1}) + "\n")
    (tmp_path / "old.jsonl.signing_key.pem").write_text("the old key")
    dest = tmp_path / "new"
    dest.mkdir()
    (dest / "other").write_text("x")
    (tmp_path / "new.signing_key.pem").write_text("the destination's own key")
    with pytest.raises(migrate.ImportRefused):
        migrate.import_to_sql(flat, dest)
    assert (tmp_path / "new.signing_key.pem").read_text() == "the destination's own key"
    assert sorted(p.name for p in dest.iterdir()) == ["other"]


def test_a_failed_import_removes_what_it_created_and_the_old_default_stays_the_default(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    flat = tmp_path / "ledger.jsonl"
    flat.write_text(json.dumps({"capsule_id": "ab" * 32, "n": 1}) + "\n")
    (tmp_path / "ledger.jsonl.signing_key.pem").write_text("key")

    def fail(*args, **kwargs):
        raise OSError("the key could not be placed")

    monkeypatch.setattr(migrate, "_publish_key", fail)
    with pytest.raises(OSError):
        migrate.import_to_sql(flat, tmp_path / "capsule-ledger")
    assert not (tmp_path / "capsule-ledger").exists()
    assert not (tmp_path / "capsule-ledger.signing_key.pem").exists()
    assert ledger_layout.resolve_ledger().layout == "flat"


def test_a_second_import_to_the_same_new_directory_does_not_redeclare_the_index(tmp_path):
    first = tmp_path / "a.jsonl"
    first.write_text(json.dumps({"capsule_id": "ab" * 32, "n": 1}) + "\n")
    store = tmp_path / "old-store"
    ledger_store.create_store(store, lines=[])
    ledger_store.append_line(store, json.dumps({"capsule_id": "cd" * 32, "n": 2}, separators=(",", ":")))
    (store / "lookup_config.json").write_text(json.dumps({"correlation_fields": ["x.y"]}))
    migrate.import_to_sql(first, tmp_path / "new")
    with pytest.raises(migrate.ImportRefused):
        migrate.import_to_sql(store, tmp_path / "new")
    from capsule_evidence.artifact.record import InvalidError
    from capsule_evidence.sql_ledger import SqlLedger

    with SqlLedger.open(tmp_path / "new") as ledger:
        with pytest.raises(InvalidError):
            ledger.ids_where({"x.y": "v"})


def test_the_source_is_never_a_destination(tmp_path):
    store = tmp_path / "capsule-ledger"
    ledger_store.create_store(store, lines=[])
    with pytest.raises(migrate.ImportRefused, match="is the source"):
        migrate.import_to_sql(store, store)
    assert os.path.exists(store / "manifest.json")
