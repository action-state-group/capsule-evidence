"""The refusal for an older ledger names a command after which ``seal()`` works, and a
copy-only import changes nothing it did not create."""

from __future__ import annotations

import json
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
    command = re.search(r"capsule-evidence (ledger import --sql \S+ \S+)", text).group(1)
    assert cli.main(shlex.split(command)) == 0
    target = shlex.split(command)[-1]
    if kind == "stamped store":
        assert "CAPSULE_LEDGER" in text and "ledger=" in text
        monkeypatch.setenv("CAPSULE_LEDGER", target)
    else:  # converted where it is: the default is the SQL ledger now, nothing to set
        assert target == str(old) or target == "capsule-ledger"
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

    def fail(*args, **kwargs):
        raise OSError("the records could not be placed")

    monkeypatch.setattr("capsule_evidence.sql_ledger.SqlLedger.append_many", fail)
    with pytest.raises(OSError):
        migrate.import_to_sql(flat, tmp_path / "capsule-ledger")
    assert not (tmp_path / "capsule-ledger").exists()
    assert not [p for p in tmp_path.iterdir() if ".importing-" in p.name]
    assert ledger_layout.resolve_ledger().layout == "flat"


def test_an_empty_source_never_rewrites_the_index_of_an_existing_local_ledger(tmp_path):
    from capsule_evidence.sql_ledger import SqlLedger

    store = tmp_path / "old-store"
    ledger_store.create_store(store, lines=[])
    (store / "lookup_config.json").write_text(json.dumps({"correlation_fields": ["x.y"]}))
    with SqlLedger.open(tmp_path / "mine", create=True) as ledger:
        ledger.declare_index(["a.b"])
    migrate.import_to_sql(store, tmp_path / "mine")  # nothing to write: a no-op, not a rewrite
    with SqlLedger.open(tmp_path / "mine") as ledger:
        assert ledger.ids_where({"a.b": "v"}) == []  # still declared
        from capsule_evidence.artifact.record import InvalidError

        with pytest.raises(InvalidError):
            ledger.ids_where({"x.y": "v"})


def test_a_database_destination_hint_names_no_url_and_does_not_invent_a_directory(tmp_path, monkeypatch, capsys):
    flat = tmp_path / "old.jsonl"
    flat.write_text(json.dumps({"capsule_id": "ab" * 32, "n": 1}) + "\n")
    monkeypatch.setattr(
        migrate, "import_to_sql", lambda source, dest: migrate.ImportReport(source=flat, store=None, imported={"entry": 1})
    )
    assert cli.main(["ledger", "import", str(flat), "postgresql://u:pw@h/db#ledger"]) == 0
    out = capsys.readouterr().out
    assert "pw" not in out and "a database ledger" in out and 'ledger="a database ledger"' not in out
    assert "same database URL" in out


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


def test_a_flat_file_is_never_its_own_destination(tmp_path):
    flat = tmp_path / "old.jsonl"
    flat.write_text(json.dumps({"capsule_id": "ab" * 32, "n": 1}) + "\n")
    with pytest.raises(migrate.ImportRefused):
        migrate.import_to_sql(flat, flat)
    assert flat.is_file()


def test_the_import_says_how_to_seal_to_a_copy_that_is_not_the_default(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    flat = tmp_path / "old.jsonl"
    flat.write_text(json.dumps({"capsule_id": "ab" * 32, "n": 1}) + "\n")
    assert cli.main(["ledger", "import", str(flat), "copy"]) == 0
    assert "CAPSULE_LEDGER=copy" in capsys.readouterr().out
    assert cli.main(["ledger", "import", str(flat), "capsule-ledger"]) == 0
    assert "CAPSULE_LEDGER" not in capsys.readouterr().out


def test_a_store_refusal_says_not_to_import_twice(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    ledger_store.create_store(tmp_path / "capsule-ledger", lines=[])
    ledger_store.append_line(
        tmp_path / "capsule-ledger", json.dumps({"capsule_id": "ab" * 32, "kind": "checkpoint_stamp"}, separators=(",", ":"))
    )
    _enforce_refusal(monkeypatch)
    assert "do not import again" in _refusal_text()


def test_the_cll_store_import_says_the_store_takes_no_new_records_and_the_two_kinds_exclude_each_other(
    tmp_path, capsys
):
    flat = tmp_path / "old.jsonl"
    flat.write_text(json.dumps({"capsule_id": "ab" * 32, "n": 1}) + "\n")
    assert cli.main(["ledger", "import", "--cll-store", str(flat), str(tmp_path / "s")]) == 0
    out = capsys.readouterr().out
    assert "takes no new records" in out and "signs with" not in out
    with pytest.raises(SystemExit):
        cli.main(["ledger", "import", "--sql", "--cll-store", str(flat), str(tmp_path / "t")])


def test_a_destination_that_appears_during_the_import_is_refused_and_left_alone(tmp_path, monkeypatch):
    flat = tmp_path / "old.jsonl"
    flat.write_text(json.dumps({"capsule_id": "ab" * 32, "n": 1}) + "\n")
    real = migrate._Staged.publish

    def rival_first(self):
        # Another importer finished first: a ledger, and its key, now stand at the destination.
        self.dest.mkdir()
        (self.dest / "ledger.db").write_text("the rival's ledger")
        (tmp_path / "new.signing_key.pem").write_text("the rival's key")
        real(self)

    monkeypatch.setattr(migrate._Staged, "publish", rival_first)
    with pytest.raises(migrate.ImportRefused, match="appeared meanwhile"):
        migrate.import_to_sql(flat, tmp_path / "new")
    assert (tmp_path / "new" / "ledger.db").read_text() == "the rival's ledger"
    assert (tmp_path / "new.signing_key.pem").read_text() == "the rival's key"
    assert not [p for p in tmp_path.iterdir() if ".importing-" in p.name]


def test_an_existing_empty_local_ledger_is_never_written_to(tmp_path):
    from capsule_evidence.sql_ledger import SqlLedger

    flat = tmp_path / "old.jsonl"
    flat.write_text(json.dumps({"capsule_id": "ab" * 32, "n": 1}) + "\n")
    SqlLedger.open(tmp_path / "empty", create=True).close()
    with pytest.raises(migrate.ImportRefused, match="already holds other entries"):
        migrate.import_to_sql(flat, tmp_path / "empty")
    with SqlLedger.open(tmp_path / "empty") as ledger:
        assert ledger.count() == 0


def test_a_process_killed_mid_import_leaves_no_destination(tmp_path):
    import subprocess
    import sys

    flat = tmp_path / "ledger.jsonl"
    flat.write_text(json.dumps({"capsule_id": "ab" * 32, "n": 1}) + "\n")
    from capsule_evidence.keys import public_key_from_raw, record_public_key

    record_public_key(tmp_path / "ledger.jsonl.signing_key.pem", public_key_from_raw(bytes(range(32))))
    code = (
        "import os, sys\n"
        "from capsule_evidence import ledger_migrate as m\n"
        "m._Staged.publish = lambda self: os._exit(9)\n"
        "m.import_to_sql(sys.argv[1], sys.argv[2])\n"
    )
    died = subprocess.run(
        [sys.executable, "-c", code, str(flat), str(tmp_path / "capsule-ledger")],
        capture_output=True,
        stdin=subprocess.DEVNULL,
        timeout=120,
    )
    assert died.returncode == 9, died.stderr
    assert not (tmp_path / "capsule-ledger").exists()  # the default is still the old ledger
    staging = [p for p in tmp_path.iterdir() if ".importing-" in p.name]
    assert staging and (staging[0] / "imported.pub.pem").is_file()  # the keys wait inside the staging directory
    assert not list(tmp_path.glob("capsule-ledger*"))  # and nothing is at the destination
    migrate.import_to_sql(flat, tmp_path / "capsule-ledger")
    assert is_sql_ledger(tmp_path / "capsule-ledger")


def test_the_key_output_says_what_was_really_copied(tmp_path, capsys):
    from capsule_evidence.keys import public_key_from_raw, record_public_key

    flat = tmp_path / "old.jsonl"
    flat.write_text(json.dumps({"capsule_id": "ab" * 32, "n": 1}) + "\n")
    assert cli.main(["ledger", "import", str(flat), str(tmp_path / "none")]) == 0
    out = " ".join(capsys.readouterr().out.split())
    assert "no public key file to copy" in out and "were copied" not in out
    (tmp_path / "old.jsonl.signing_key.pem").write_text("key")
    record_public_key(tmp_path / "old.jsonl.signing_key.pem", public_key_from_raw(bytes(range(32))))
    assert cli.main(["ledger", "import", str(flat), str(tmp_path / "some")]) == 0
    out = " ".join(capsys.readouterr().out.split())
    assert "1 public (verification) key(s) of the old ledger were copied" in out and "copied the producer key to" in out


def test_an_unreadable_public_key_file_refuses_the_import_and_leaves_nothing(tmp_path):
    flat = tmp_path / "old.jsonl"
    flat.write_text(json.dumps({"capsule_id": "ab" * 32, "n": 1}) + "\n")
    (tmp_path / "old.jsonl.signing_key.pub.pem").write_text("not a public key")
    with pytest.raises(migrate.ImportRefused, match="cannot be read"):
        migrate.import_to_sql(flat, tmp_path / "new")
    assert not (tmp_path / "new").exists()
    assert not [p for p in tmp_path.iterdir() if ".importing-" in p.name]


def test_a_database_destination_says_to_keep_the_old_public_keys(tmp_path, monkeypatch, capsys):
    flat = tmp_path / "old.jsonl"
    flat.write_text(json.dumps({"capsule_id": "ab" * 32, "n": 1}) + "\n")
    monkeypatch.setattr(
        migrate, "import_to_sql", lambda source, dest: migrate.ImportReport(source=flat, store=None, imported={"entry": 1})
    )
    assert cli.main(["ledger", "import", str(flat), "postgresql://u:pw@h/db#ledger"]) == 0
    out = " ".join(capsys.readouterr().out.split())
    assert "No key was copied. Keep the old ledger's `.signing_key.pem`".replace("signing_key.pem","signing_key.pub.pem") in out
    assert "pass it to `verify` and `bundle` with `--public-key-file`; without it, old checkpoints are reported as INVALID." in out
    assert "were copied" not in out and "pw" not in out
