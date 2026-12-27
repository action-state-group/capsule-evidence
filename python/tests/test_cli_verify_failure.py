"""``verify`` prints one capsule-cli-result/v1 failure object when it exits
non-zero (capsule-evidence#1155)."""

import json
import os
import sqlite3
from pathlib import Path

import pytest

from capsule_evidence import cli, seal, sql_ledger, verify_failure

SCHEMA = Path(__file__).parents[2] / "capsulectl" / "schemas" / "capsule-cli-result-v1.json"


def failure(out: str) -> dict:
    """The object on the last stdout line, checked against the schema."""
    value = json.loads(out.strip().splitlines()[-1])
    check(value)
    return value


def check(value: dict) -> None:
    """What ``#/$defs/failure`` requires, read from the schema file: CI has no
    JSON Schema library for this package."""
    schema = json.loads(SCHEMA.read_text())
    properties = schema["properties"]
    rules = schema["$defs"]["failure"]
    assert set(rules["required"]) | set(schema["required"]) <= set(value)
    assert "status" in value or "error_class" in value
    for name in ("spec_version", "status", "error_class"):
        allowed = properties[name].get("enum", [properties[name].get("const")])
        if name in value and allowed != [None]:
            assert value[name] in allowed
    assert isinstance(value["retryable"], bool)
    assert all(set(a) == {"action"} for a in value["available_actions"])


@pytest.fixture
def ledger(tmp_path, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    monkeypatch.chdir(tmp_path)
    seal({"n": 1}, action="a", operator="acme", developer="agent@v1", anchor=False, ledger=tmp_path / "ledger")
    return tmp_path / "ledger"


def run(capsys, *args):
    code = cli.main(["verify", *args])
    return code, capsys.readouterr().out


def test_a_ledger_that_verifies_prints_no_object(ledger, capsys):
    code, out = run(capsys, "--store", "ledger")
    assert code == 0
    assert "capsule-cli-result" not in out


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads any file")
def test_an_unopenable_ledger_offers_the_same_command(ledger, capsys):
    db = ledger / "ledger.db"
    db.chmod(0)
    try:
        code, out = run(capsys, "--store", "ledger", "--require-signature")
    finally:
        db.chmod(0o600)
    assert code == 1
    value = failure(out)
    assert value["error_class"] == "operation_failed"
    assert value["error"].startswith("verify: ledger: ledger cannot be read")
    assert value["retryable"] is True
    assert value["available_actions"] == [{"action": "capsule-evidence verify --store ledger --require-signature"}]


def test_a_damaged_ledger_offers_nothing(ledger, capsys):
    (ledger / "ledger.db").write_bytes(b"not a database, but long enough to be read as one" * 100)
    code, out = run(capsys, "--store", "ledger")
    assert code == 1
    value = failure(out)
    assert (value["retryable"], value["available_actions"]) == (False, [])
    assert "damaged" in value["error"]


def test_a_failed_record_offers_nothing(ledger, capsys):
    db = sqlite3.connect(ledger / "ledger.db")
    db.execute("UPDATE capsule_store_capsules SET producer_envelope = X'00'")
    db.commit()
    db.close()
    code, out = run(capsys, "--store", "ledger")
    assert code == 1
    value = failure(out)
    assert (value["retryable"], value["available_actions"]) == (False, [])


def test_an_empty_or_missing_ledger(tmp_path, capsys):
    code, out = run(capsys, "--store", str(tmp_path / "none"))
    assert code == 1
    assert failure(out)["available_actions"] == []


def test_a_ledger_key_file_that_does_not_load(ledger, capsys):
    code, out = run(capsys, "--store", "ledger", "--public-key-file", "missing.pem")
    assert code == 1
    assert failure(out)["retryable"] is False


@pytest.mark.parametrize("extra", [[], ["--json"]])
def test_a_bundle_that_is_not_one(tmp_path, capsys, extra):
    path = tmp_path / "bundle.json"
    path.write_text("{}")
    code, out = run(capsys, "--bundle", str(path), *extra)
    assert code == 1
    if extra:
        value = json.loads(out)  # still one document
        check(value)
        assert value["verdict"] == "INVALID"
    else:
        value = failure(out)
    assert (value["status"], value["requirement"]) == ("INVALID", "input")  # a verdict, not a fault


@pytest.mark.parametrize("extra", [[], ["--json"]])
def test_an_unreadable_bundle(tmp_path, capsys, extra):
    code, out = run(capsys, "--bundle", str(tmp_path / "none.json"), *extra)
    assert code == 1
    assert out.startswith("verify: ")
    assert failure(out)["requirement"] == "input"


def test_incomplete_is_insufficient():
    value = verify_failure.Outcome().fields(2)
    check(value)
    assert (value["status"], value["requirement"]) == ("INSUFFICIENT", "partial")
    assert "error_class" not in value


def test_a_database_url_with_credentials_is_never_repeated():
    assert verify_failure.again("postgresql://user:secret@host/db", False, []) is None


def test_a_server_that_cannot_be_reached_is_retryable():
    exc = type("OperationalError", (Exception,), {"__module__": "psycopg.errors"})()
    assert verify_failure.cannot_open(exc)
    assert not verify_failure.cannot_open(sqlite3.DatabaseError("database disk image is malformed"))


@pytest.mark.parametrize("args", [["verify"], ["verify", "--store", "a", "--bundle", "b"]])
def test_a_command_line_that_is_not_accepted(capsys, args):
    with pytest.raises(SystemExit) as raised:
        cli.main(args)
    assert raised.value.code == 2
    value = failure(capsys.readouterr().out)
    assert (value["error_class"], value["requirement"], value["retryable"]) == ("invalid_input", "input", False)


@pytest.mark.parametrize(
    ("error", "retryable"),
    [(sql_ledger.ContendedError("busy"), True), (sql_ledger.OpenError("no ledger in x"), False)],
)
def test_a_sql_ledger_error_still_prints_the_object(ledger, capsys, monkeypatch, error, retryable):
    def refuse(*args, **kwargs):
        raise error

    monkeypatch.setattr(cli, "_checkpoint_line", refuse)
    code, out = run(capsys, "--store", "ledger")
    assert code == 1
    value = failure(out)
    assert value["retryable"] is retryable
    assert bool(value["available_actions"]) is retryable


def test_a_server_that_refused_the_login_is_not_retryable():
    error = type("OperationalError", (Exception,), {"__module__": "pymysql.err"})
    assert not verify_failure.cannot_open(error(1045, "Access denied"))
    assert verify_failure.cannot_open(error(2003, "Can't connect"))


def test_a_subclass_of_the_drivers_operational_error_is_retryable():
    base = type("OperationalError", (Exception,), {"__module__": "psycopg"})
    timeout = type("ConnectionTimeout", (base,), {"__module__": "psycopg.errors"})
    assert verify_failure.cannot_open(timeout("connection timeout expired"))
