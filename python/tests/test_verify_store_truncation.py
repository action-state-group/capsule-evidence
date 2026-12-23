# SPDX-License-Identifier: Apache-2.0
"""``verify --store`` and ``bundle`` compare a ledger with the signed
checkpoints it holds (capsule-evidence#796): a record deleted, two swapped or
the tail cut under a checkpoint fails, and a ledger with no checkpoint reads
INCOMPLETE.
"""
from __future__ import annotations

import base64
import json
import sqlite3

import cbor2
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from failure_object import text_before
from scitt_cose.cose_sign1 import sign_sign1
from test_sql_ledger_read import _copy

import capsule_evidence
from capsule_evidence.artifact.record import ENTRY, Record
from capsule_evidence.cli import main
from capsule_evidence.ledger import read_ledger_entries
from capsule_evidence.signing import (
    SIGNING_KEY_PATH_ENV_VAR,
    LocalKeypairSigner,
    _default_key_path,
    _pem_private_bytes,
)
from capsule_evidence.sql_ledger import SqlLedger

MISMATCH = "ledger does not match its signed checkpoint: a record was changed, removed or reordered"
MISSING = "records are missing"
ORDER = (
    "a checkpoint statement's claims are not in deterministic CBOR order, as the format requires; "
    "its signature holds, but the statement was not compared with the ledger's entries"
)
UNCHECKED = "INCOMPLETE: no signed checkpoint; deletion and reordering were not checked"


@pytest.fixture(autouse=True)
def stub_witness(monkeypatch, tmp_path):
    monkeypatch.setenv("CAPSULE_WITNESS", "stub")
    monkeypatch.chdir(tmp_path)
    # These tests read the CLL store's own files: the default is pinned to one.
    from pathlib import Path

    from capsule_evidence import ledger_store

    ledger_store.create_store(Path("capsule-ledger"), lines=[])


def _seal(ledger, *numbers):
    for n in numbers:
        capsule_evidence.seal({"n": n}, action="a", ledger=ledger)


def _build(tmp_path, kind):
    """Records 0 and 1, a checkpoint, records 2 and 3, a checkpoint. Returns
    the ledger's path."""
    if kind == "directory":
        ledger = tmp_path / "capsule-ledger"
    elif kind == "jsonl":
        ledger = tmp_path / "ledger.jsonl"
        # A new flat file is refused; an existing empty one is appended to.
        ledger.touch()
    for pair in ((0, 1), (2, 3)):
        _seal(ledger, *pair)
        capsule_evidence.push(ledger)
    return ledger


def _lines_file(ledger):
    return ledger if ledger.is_file() else ledger / "segments" / "seg-000001.jsonl"


def _rewrite(ledger, change):
    path = _lines_file(ledger)
    lines = path.read_text().splitlines()
    path.write_text("".join(line + "\n" for line in change(lines)))
    for index in ledger.parent.glob("**/index.sqlite*"):
        index.unlink()


def _kinds(ledger):
    return [entry.get("kind") for entry in read_ledger_entries(ledger)]


def _verify(ledger, capsys):
    code = main(["verify", "--store", str(ledger)])
    return code, text_before(code, capsys.readouterr().out)


def _bundle(ledger, tmp_path, capsys):
    out = tmp_path / "bundle.json"
    code = main(["bundle", str(ledger), "--all", "--out", str(out)])
    capsys.readouterr()
    return code, out.exists()


def delete_second(lines):
    return lines[:1] + lines[2:]


def swap_second_and_third(lines):
    return [lines[0], lines[2], lines[1], *lines[3:]]


def cut_tail(lines):
    """Drop records 2 and 3 and keep both checkpoint stamps."""
    return [*lines[:3], lines[5]]


def break_signature(lines):
    stamp = json.loads(lines[-1])
    cose = stamp["checkpoint_cose"]
    stamp["checkpoint_cose"] = cose[:-2] + ("00" if cose[-2:] != "00" else "01")
    return [*lines[:-1], json.dumps(stamp, separators=(",", ":"))]


def not_hex(lines):
    stamp = json.loads(lines[-1])
    stamp["checkpoint_cose"] = "zz"
    return [*lines[:-1], json.dumps(stamp, separators=(",", ":"))]


@pytest.mark.parametrize("kind", ["directory", "jsonl"])
def test_an_intact_ledger_with_two_checkpoints_passes(tmp_path, capsys, kind):
    ledger = _build(tmp_path, kind)
    assert _kinds(ledger).count("checkpoint_stamp") == 2
    code, out = _verify(ledger, capsys)
    assert code == 0
    last = out.strip().splitlines()[-1]
    assert last.startswith("ledger: the first 5 entries match the signed checkpoint")
    assert "0 record(s) after the newest checkpoint are not covered" in last
    assert _bundle(ledger, tmp_path, capsys) == (0, True)


@pytest.mark.parametrize("kind", ["directory", "jsonl"])
@pytest.mark.parametrize(
    "damage,message",
    [
        (delete_second, MISMATCH),
        (swap_second_and_third, MISMATCH),
        (cut_tail, MISSING),
    ],
)
def test_a_damaged_ledger_fails_verify_and_bundle(tmp_path, capsys, kind, damage, message):
    ledger = _build(tmp_path, kind)
    _rewrite(ledger, damage)
    code, out = _verify(ledger, capsys)
    assert code == 1
    assert out.strip().splitlines()[-1].startswith(f"ledger: INVALID: {message}")
    assert _bundle(ledger, tmp_path, capsys) == (1, False)


@pytest.mark.parametrize("kind", ["directory", "jsonl"])
@pytest.mark.parametrize("damage", [break_signature, not_hex])
def test_a_statement_that_does_not_verify_fails_verify(tmp_path, capsys, kind, damage):
    """``bundle`` passes over it and proves against the earlier checkpoint."""
    ledger = _build(tmp_path, kind)
    _rewrite(ledger, damage)
    code, out = _verify(ledger, capsys)
    assert code == 1
    assert out.strip().splitlines()[-1].startswith(f"ledger: INVALID: {MISMATCH}")
    assert _bundle(ledger, tmp_path, capsys) == (0, True)


@pytest.mark.parametrize("kind", ["directory", "jsonl"])
def test_every_record_deleted_still_names_the_missing_records(tmp_path, capsys, kind):
    ledger = _build(tmp_path, kind)
    _rewrite(ledger, lambda lines: [lines[-1]])
    code, out = _verify(ledger, capsys)
    assert code == 1
    assert MISSING in out


@pytest.mark.parametrize("kind", ["directory", "jsonl"])
def test_records_after_the_newest_checkpoint_are_counted(tmp_path, capsys, kind):
    ledger = _build(tmp_path, kind)
    _seal(ledger, 4, 5)
    code, out = _verify(ledger, capsys)
    assert code == 0
    assert "2 record(s) after the newest checkpoint are not covered" in out


def test_a_ledger_with_no_checkpoint_reads_incomplete_and_exits_0(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    ledger = tmp_path / "capsule-ledger"
    _seal(ledger, 0, 1)
    code, out = _verify(ledger, capsys)
    assert code == 0
    assert out.strip().splitlines()[-1] == f"ledger: {UNCHECKED}; 2 record(s) are not covered"


def test_a_stamp_with_no_statement_reads_incomplete(tmp_path, capsys):
    ledger = _build(tmp_path, "directory")

    def strip(lines):
        out = []
        for line in lines:
            value = json.loads(line)
            value.pop("checkpoint_cose", None)
            out.append(json.dumps(value, separators=(",", ":")))
        return out

    _rewrite(ledger, strip)
    code, out = _verify(ledger, capsys)
    assert code == 0
    assert "INCOMPLETE: 2 checkpoint(s) whose signature cannot be checked here" in out


def _reordered(cose_hex):
    """The statement's claims with their keys reversed, newly signed under a key
    made here: the signature holds, only the order is wrong."""
    protected_bytes, unprotected, payload, _ = cbor2.loads(bytes.fromhex(cose_hex)).value
    key = Ed25519PrivateKey.generate()
    kid = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    protected = cbor2.loads(protected_bytes)
    protected[4] = kid
    protected_bytes = cbor2.dumps(protected)
    payload = cbor2.dumps(dict(reversed(list(cbor2.loads(payload).items()))))
    signature = key.sign(cbor2.dumps(["Signature1", protected_bytes, b"", payload]))
    return cbor2.dumps(cbor2.CBORTag(18, [protected_bytes, unprotected, payload, signature])).hex()


def reorder_claims(lines):
    stamp = json.loads(lines[-1])
    stamp["checkpoint_cose"] = _reordered(stamp["checkpoint_cose"])
    return [*lines[:-1], json.dumps(stamp, separators=(",", ":"))]


def reorder_then_break_the_first(lines):
    first = json.loads(lines[2])
    cose = first["checkpoint_cose"]
    first["checkpoint_cose"] = cose[:-2] + ("00" if cose[-2:] != "00" else "01")
    return reorder_claims([*lines[:2], json.dumps(first, separators=(",", ":")), *lines[3:]])


def swap_then_reorder(lines):
    return reorder_claims(swap_second_and_third(lines))


@pytest.mark.parametrize("kind", ["directory", "jsonl"])
def test_a_statement_refused_only_for_its_claim_order_is_not_called_a_changed_record(tmp_path, capsys, kind):
    ledger = _build(tmp_path, kind)
    _rewrite(ledger, reorder_claims)
    code, out = _verify(ledger, capsys)
    last = out.strip().splitlines()[-1]
    assert code == 1
    assert last.startswith(f"ledger: INVALID: {ORDER}"), last
    assert "changed, removed or reordered" not in out


@pytest.mark.default_algorithm
@pytest.mark.parametrize("kind", ["directory", "jsonl"])
def test_a_default_ml_dsa_ledger_names_the_order_refusal_too(tmp_path, capsys, monkeypatch, kind):
    """The shipped default key is ML-DSA-65. The statement is re-signed with the
    ledger's own key, its payload claims reversed, so the signature holds and
    only the order is wrong."""
    monkeypatch.delenv(SIGNING_KEY_PATH_ENV_VAR, raising=False)
    ledger = _build(tmp_path, kind)
    key_path = _default_key_path(ledger)
    assert key_path.exists()
    signer = LocalKeypairSigner(key_path)
    assert signer.algorithm == "ML-DSA-65"
    key_pem = _pem_private_bytes(signer._private_key)

    def reorder_with_the_ledgers_key(lines):
        stamp = json.loads(lines[-1])
        protected_bytes, _, payload, _ = cbor2.loads(bytes.fromhex(stamp["checkpoint_cose"])).value
        claims = cbor2.loads(payload)
        payload = cbor2.dumps(dict(reversed(list(claims.items()))))
        assert payload != cbor2.dumps(claims, canonical=True)
        statement = sign_sign1(
            payload, alg="ML-DSA-65", private_key_pem=key_pem, protected=cbor2.loads(protected_bytes), unprotected={}
        )
        stamp["checkpoint_cose"] = statement.hex()
        return [*lines[:-1], json.dumps(stamp, separators=(",", ":"))]

    _rewrite(ledger, reorder_with_the_ledgers_key)
    code, out = _verify(ledger, capsys)
    assert code == 1
    assert out.strip().splitlines()[-1].startswith(f"ledger: INVALID: {ORDER}")
    assert "changed, removed or reordered" not in out


@pytest.mark.parametrize(
    "damage,message",
    [(reorder_then_break_the_first, MISMATCH), (swap_then_reorder, MISMATCH)],
)
def test_a_real_fault_wins_over_the_order_refusal(tmp_path, capsys, damage, message):
    ledger = _build(tmp_path, "directory")
    _rewrite(ledger, damage)
    code, out = _verify(ledger, capsys)
    assert code == 1
    assert out.strip().splitlines()[-1].startswith(f"ledger: INVALID: {message}")


def test_an_imported_sql_ledger_names_the_order_refusal_too(tmp_path, capsys):
    source = _build(tmp_path, "directory")
    _rewrite(source, reorder_claims)
    ledger = _copy(source, tmp_path / "sql")
    capsys.readouterr()
    code, out = _verify(ledger, capsys)
    assert code == 1, out
    assert out.strip().splitlines()[-1].startswith(f"ledger: INVALID: {ORDER}")
    assert "changed, removed or reordered" not in out


@pytest.mark.parametrize("damage", [reorder_then_break_the_first, swap_then_reorder])
def test_an_imported_sql_ledger_keeps_a_real_fault_over_the_order_refusal(tmp_path, capsys, damage):
    source = _build(tmp_path, "directory")
    _rewrite(source, damage)
    ledger = _copy(source, tmp_path / "sql")
    capsys.readouterr()
    code, out = _verify(ledger, capsys)
    assert code == 1, out
    assert out.strip().splitlines()[-1].startswith(f"ledger: INVALID: {MISMATCH}")


def test_a_native_sql_checkpoint_refused_for_its_claim_order_is_named(tmp_path, capsys):
    """The stored checkpoint sits in ``cll_meta.state`` as base64, not as a stamp entry."""
    source = _database(tmp_path, "native")

    def reorder_stored(connection):
        ((state,),) = connection.execute("SELECT state FROM cll_meta").fetchall()
        wire = json.loads(state)
        statement = base64.b64decode(wire["checkpoint"]).hex()
        wire["checkpoint"] = base64.b64encode(bytes.fromhex(_reordered(statement))).decode()
        connection.execute("UPDATE cll_meta SET state = ?", (json.dumps(wire, separators=(",", ":")),))

    ledger = _tamper(source, tmp_path, reorder_stored)
    capsys.readouterr()
    code, out = _verify(ledger, capsys)
    assert code == 1, out
    assert out.strip().splitlines()[-1].startswith(f"ledger: INVALID: {ORDER}")


# -- a SQL ledger -------------------------------------------------------------


def _database(tmp_path, kind):
    """A SQL ledger holding a checkpoint: its own (``native``), or the stamps
    copied from a ledger directory (``imported``)."""
    tmp_path.mkdir(exist_ok=True)
    if kind == "native":
        ledger = tmp_path / "sql"
        SqlLedger.open(ledger).close()
        _seal(ledger, 0, 1, 2, 3)
        assert capsule_evidence.push(ledger) is not None
        return ledger
    return _copy(_build(tmp_path, "directory"), tmp_path / "sql")


def _tamper(ledger, tmp_path, change):
    """``change`` applied to a copy of the database's log rows."""
    copy = tmp_path / "tampered"
    copy.mkdir()
    # The backup API, not a file copy: a writer thread may still be removing
    # the write-ahead files.
    source = sqlite3.connect(ledger / "ledger.db")
    connection = sqlite3.connect(copy / "ledger.db")
    source.backup(connection)
    source.close()
    with connection:
        change(connection)
    connection.close()
    return copy


@pytest.mark.parametrize("kind", ["native", "imported"])
def test_an_intact_sql_ledger_passes(tmp_path, capsys, kind):
    ledger = _database(tmp_path, kind)
    capsys.readouterr()
    code, out = _verify(ledger, capsys)
    assert code == 0, out
    assert "entries match the signed checkpoint" in out


def _swap(connection):
    """The first two positions exchange their entries."""
    (first,), (second,) = connection.execute("SELECT value FROM cll_entries WHERE seq IN (1, 2) ORDER BY seq")
    connection.execute("UPDATE cll_entries SET value = x'00' WHERE seq = 1")
    connection.execute("UPDATE cll_entries SET value = ? WHERE seq = 2", (first,))
    connection.execute("UPDATE cll_entries SET value = ? WHERE seq = 1", (second,))


def _delete_second(connection):
    connection.execute("DELETE FROM cll_entries WHERE seq = 2")


def _cut_tail(connection):
    connection.execute("DELETE FROM cll_entries WHERE seq IN (3, 4)")


@pytest.mark.parametrize("kind", ["native", "imported"])
@pytest.mark.parametrize("damage", [_swap, _delete_second, _cut_tail])
def test_a_damaged_sql_ledger_fails_verify_and_bundle(tmp_path, capsys, kind, damage):
    ledger = _tamper(_database(tmp_path, kind), tmp_path, damage)
    capsys.readouterr()
    code, out = _verify(ledger, capsys)
    assert code == 1, out
    assert "ledger: INVALID" in out
    assert _bundle(ledger, tmp_path, capsys) == (1, False)


def test_an_opaque_entry_that_only_looks_like_a_stamp_is_not_one(tmp_path, capsys):
    ledger = _database(tmp_path, "native")
    line = {"kind": "checkpoint_stamp", "capsule_id": "e" * 64, "checkpoint_cose": "zz"}
    with SqlLedger.open(ledger, create=False) as opened:
        opened.append(Record("e" * 64, json.dumps(line, separators=(",", ":")).encode(), b"", record_class=ENTRY))
    capsys.readouterr()
    code, out = _verify(ledger, capsys)
    assert "ledger: the first 4 entries match the signed checkpoint" in out, out


def test_sql_positions_with_a_gap_fail(tmp_path, capsys):
    def shift(connection):
        connection.execute("UPDATE cll_entries SET seq = seq + 10 WHERE seq = 4")

    ledger = _tamper(_database(tmp_path, "native"), tmp_path, shift)
    capsys.readouterr()
    code, out = _verify(ledger, capsys)
    assert code == 1, out


def test_a_statement_with_no_key_to_check_it_reads_incomplete(tmp_path, capsys):
    """A COSE_Sign1 with no ``kid``: not checked, so neither passed nor failed."""
    ledger = _build(tmp_path, "directory")

    def unsigned(lines):
        out = []
        for line in lines:
            value = json.loads(line)
            if "checkpoint_cose" in value:
                value["checkpoint_cose"] = "d28441a0a04040"
            out.append(json.dumps(value, separators=(",", ":")))
        return out

    _rewrite(ledger, unsigned)
    code, out = _verify(ledger, capsys)
    assert code == 0, out
    assert "INCOMPLETE: 2 checkpoint(s) whose signature cannot be checked here" in out


@pytest.mark.parametrize("change", [{"capsule_id": "f" * 64}, {"mmr_size": "7"}])
def test_an_entry_the_reader_would_not_take_as_a_stamp_is_not_one(tmp_path, capsys, change):
    source = _build(tmp_path, "directory")
    stamp = [e for e in read_ledger_entries(source) if e.get("kind") == "checkpoint_stamp"][-1]
    ledger = _database(tmp_path / "native", "native")
    line = {**stamp, "checkpoint_cose": "zz"}
    row_id = line["capsule_id"]
    if "mmr_size" in change:
        line["checkpoint"] = {**line["checkpoint"], **change}
    else:
        line.update(change)
    with SqlLedger.open(ledger, create=False) as opened:
        opened.append(Record(row_id, json.dumps(line, separators=(",", ":")).encode(), b"", record_class=ENTRY))
    capsys.readouterr()
    code, out = _verify(ledger, capsys)
    assert "ledger: the first 4 entries match the signed checkpoint" in out, out


def test_an_opaque_entry_under_a_checkpoint_does_not_hide_an_uncovered_record(tmp_path, capsys, monkeypatch):
    ledger = tmp_path / "sql"
    SqlLedger.open(ledger).close()
    _seal(ledger, 0)
    with SqlLedger.open(ledger, create=False) as opened:
        opened.append(Record("e" * 64, b"not json", b"", record_class=ENTRY))
    assert capsule_evidence.push(ledger) is not None
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    _seal(ledger, 1)
    capsys.readouterr()
    code, out = _verify(ledger, capsys)
    assert "1 record(s) after the newest checkpoint are not covered" in out, out


def test_with_an_unchecked_newer_stamp_the_count_names_the_newest_checked_one(tmp_path, capsys):
    ledger = _build(tmp_path, "directory")

    def strip_last(lines):
        stamp = json.loads(lines[-1])
        del stamp["checkpoint_cose"]
        return [*lines[:-1], json.dumps(stamp, separators=(",", ":"))]

    _rewrite(ledger, strip_last)
    code, out = _verify(ledger, capsys)
    assert code == 0, out
    assert "2 record(s) after the newest checked checkpoint are not covered" in out
