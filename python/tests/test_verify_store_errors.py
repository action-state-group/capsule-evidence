# SPDX-License-Identifier: Apache-2.0
"""capsule-evidence#1058: ``verify --store`` says in one line whether a SQL
ledger is damaged, cannot be read, or holds a record it cannot check, and
prints no traceback."""

from __future__ import annotations

import json
import os
import sqlite3

import pytest
from cll.log import CorruptError as LogCorruptError
from failure_object import text_before

from capsule_evidence import cli, seal, signing, sql_ledger_read
from capsule_evidence.keys import public_key_path
from capsule_evidence.sql_ledger import SqlLedger


@pytest.fixture
def ledger(tmp_path, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    path = tmp_path / "ledger"
    for n in range(2):
        seal({"n": n}, action="a", operator="acme", developer="agent@v1", anchor=False, ledger=path)
    return path


def _verify(path, capsys, *extra):
    code = cli.main(["verify", "--store", str(path), *extra])
    captured = capsys.readouterr()
    return code, text_before(code, captured.out), captured.err


def _one_line_failure(code, out, err, *words):
    assert code == 1
    assert out == ""
    assert "Traceback" not in err
    lines = err.strip().splitlines()
    assert len(lines) == 1, err
    assert lines[0].startswith("verify: ")
    for word in words:
        assert word in lines[0]
    return lines[0]


def test_a_changed_stored_record_is_damaged(ledger, capsys):
    db = sqlite3.connect(ledger / "ledger.db")
    db.execute("UPDATE capsule_store_capsules SET capsule_bytes = CAST(substr(CAST(capsule_bytes AS TEXT),1,20)||'X'||"
               "substr(CAST(capsule_bytes AS TEXT),22) AS BLOB)")
    db.commit()
    db.close()
    _one_line_failure(*_verify(ledger, capsys), "ledger is damaged")


def test_a_stored_record_of_the_wrong_type_is_damaged(ledger, capsys):
    db = sqlite3.connect(ledger / "ledger.db")
    db.execute("UPDATE capsule_store_capsules SET capsule_bytes = 'text'")
    db.commit()
    db.close()
    _one_line_failure(*_verify(ledger, capsys), "ledger is damaged")


def test_a_position_without_its_record_is_damaged(ledger, capsys):
    db = sqlite3.connect(ledger / "ledger.db")
    db.execute("DELETE FROM capsule_store_capsules")
    db.commit()
    db.close()
    _one_line_failure(*_verify(ledger, capsys), "ledger is damaged")


def test_a_dropped_table_is_damaged(ledger, capsys):
    db = sqlite3.connect(ledger / "ledger.db")
    db.execute("DROP TABLE capsule_store_artifacts")
    db.commit()
    db.close()
    _one_line_failure(*_verify(ledger, capsys), "ledger is damaged")


def test_a_stored_value_that_is_not_text_is_damaged_and_never_quoted(ledger, capsys):
    db = sqlite3.connect(ledger / "ledger.db")
    db.text_factory = bytes
    db.execute("UPDATE capsule_store_capsules SET record_class = CAST(X'73656372657400FF' AS TEXT)")
    db.commit()
    db.close()
    code, out, err = _verify(ledger, capsys)
    assert "secret" not in err
    _one_line_failure(code, out, err, "ledger is damaged")


def test_a_path_with_a_line_break_stays_one_line(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    path = tmp_path / "led\nger"
    seal({"n": 1}, action="a", operator="acme", developer="agent@v1", anchor=False, ledger=path)
    (path / "ledger.db").write_bytes(b"this is not a database" * 100)
    line = _one_line_failure(*_verify(path, capsys), "ledger is damaged")
    assert "led\\nger" in line


def test_a_database_that_is_not_one_is_damaged(ledger, capsys):
    (ledger / "ledger.db").write_bytes(b"this is not a database" * 100)
    _one_line_failure(*_verify(ledger, capsys), "ledger is damaged")


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads any file")
def test_an_unreadable_database_cannot_be_read(ledger, capsys):
    db = ledger / "ledger.db"
    db.chmod(0)
    try:
        line = _one_line_failure(*_verify(ledger, capsys), "ledger cannot be read")
    finally:
        db.chmod(0o600)
    assert "damaged" not in line


def test_an_operational_error_at_the_read_is_unreadable(ledger, capsys, monkeypatch):
    def refuse(*_a, **_k):
        raise sqlite3.OperationalError("unable to open database file")

    monkeypatch.setattr(sql_ledger_read, "read_classified", refuse)
    _one_line_failure(*_verify(ledger, capsys), "ledger cannot be read")


def test_a_damaged_log_at_the_read_is_damaged(ledger, capsys, monkeypatch):
    def damaged(*_a, **_k):
        raise LogCorruptError("log metadata does not match")

    monkeypatch.setattr(sql_ledger_read, "read_classified", damaged)
    _one_line_failure(*_verify(ledger, capsys), "ledger is damaged")


@pytest.mark.parametrize("reader", ["ProofLog", "check_line_content"])
def test_a_failure_of_the_checkpoint_or_bookkeeping_read_is_one_line(ledger, capsys, monkeypatch, reader):
    """Those two reads used to fold the error into a verdict line and carry on."""

    def refuse(*_a, **_k):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(sql_ledger_read, reader, refuse)
    _one_line_failure(*_verify(ledger, capsys), "ledger cannot be read")


def test_a_missing_ledger_keeps_its_line(tmp_path, capsys):
    code, out, err = _verify(tmp_path / "nowhere", capsys)
    assert code == 1
    assert "empty or not found" in out
    assert "signing key" not in out  # nothing here yet
    assert err == ""


@pytest.mark.parametrize("name", ["ledger.signing_key.pem", "ledger.signing_key.pub.pem"])
def test_a_missing_ledger_beside_its_key_says_records_may_be_lost(tmp_path, capsys, name):
    (tmp_path / name).write_text("not read\n")
    assert cli.main(["verify", "--store", str(tmp_path / "ledger")]) == 1
    said, failure = capsys.readouterr().out.strip().splitlines()
    assert f"{name} is beside it: records may have been sealed here before" in said
    assert said.endswith("Restore the ledger from a copy, or ask its owner before sealing a new one here")
    assert json.loads(failure)["error"] == said


def test_an_empty_ledger_that_is_there_gets_no_loss_note(tmp_path, capsys):
    (tmp_path / "ledger.jsonl").write_text("{\n")
    (tmp_path / "ledger.jsonl.signing_key.pem").write_text("not read\n")
    _, out, _ = _verify(tmp_path / "ledger.jsonl", capsys)
    assert "empty or not found" in out
    assert "lost" not in out


def test_a_purged_ml_dsa_record_without_its_key_is_not_damaged(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    path = tmp_path / "ledger"
    signer = signing.LocalKeypairSigner(str(tmp_path / "key"), algorithm="ML-DSA-65")
    sealed = seal({"n": 1}, action="a", operator="acme", developer="agent@v1", anchor=False, ledger=path, signer=signer)
    with SqlLedger.open(path, create=False) as store:
        store._records.purge(sealed.capsule_id)
    pub = public_key_path(signing._default_key_path(path))
    keep = tmp_path / "pub.pem"
    keep.write_bytes(pub.read_bytes())
    pub.unlink()
    line = _one_line_failure(*_verify(path, capsys), "a record cannot be checked")
    assert "damaged" not in line
    # With the key supplied the same ledger still verifies.
    code, out, _ = _verify(path, capsys, "--public-key-file", str(keep))
    assert code == 0 and "1/1" in out


def test_a_missing_ledger_path_with_a_line_break_stays_one_line(tmp_path, capsys):
    code, out, err = _verify(tmp_path / "miss\ning", capsys)
    assert code == 1 and err == ""
    assert len(out.strip().splitlines()) == 1 and "miss\\ning" in out


def test_a_blob_where_a_name_belongs_is_damaged(ledger, capsys, monkeypatch):
    def wrong_type(*_a, **_k):
        raise AttributeError("'bytes' object has no attribute 'encode'")

    monkeypatch.setattr(sql_ledger_read, "read_classified", wrong_type)
    line = _one_line_failure(*_verify(ledger, capsys), "ledger is damaged")
    assert "bytes" not in line


@pytest.mark.parametrize("driver", ["psycopg", "pymysql"])
def test_a_server_driver_error_is_unreadable_and_never_quoted(ledger, capsys, monkeypatch, driver):
    errors = pytest.importorskip(driver).OperationalError

    def refuse(*_a, **_k):
        raise errors("password authentication failed for user hunter2")

    monkeypatch.setattr(sql_ledger_read, "read_classified", refuse)
    code, out, err = _verify(ledger, capsys)
    assert "hunter2" not in err
    _one_line_failure(code, out, err, "ledger cannot be read")
