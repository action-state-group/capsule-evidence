"""``bundle`` without ``--interval-from`` takes a range only when it adds no record (#1396)."""

from __future__ import annotations

import json

import pytest

import capsule_evidence as ce
from capsule_evidence.cli import main


@pytest.fixture
def ledger(tmp_path, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "stub")
    path = tmp_path / "capsule-ledger"
    ids = [
        ce.seal({"o": n}, action="x", operator="o", developer="d", ledger=path, witness=False).capsule_id
        for n in range(3)
    ]
    ce.push(path)
    return path, ids


def _bundle(path, record, out, capsys, *more):
    assert main(["bundle", str(path), "--record", record, "-o", str(out), *more]) == 0
    return json.loads(out.read_text()), capsys.readouterr().out


def test_the_newest_record_is_checkable_without_the_flag(ledger, tmp_path, capsys):
    path, ids = ledger
    bundle, text = _bundle(path, ids[-1], tmp_path / "b.json", capsys)
    assert [r["capsule_id"] for r in bundle["records"]] == [ids[-1]]
    assert "INCOMPLETE" not in text and "did not select" not in text


def test_an_older_record_is_not_widened_and_the_flag_is_named(ledger, tmp_path, capsys):
    path, ids = ledger
    bundle, text = _bundle(path, ids[0], tmp_path / "b.json", capsys)
    assert [r["capsule_id"] for r in bundle["records"]] == [ids[0]]
    assert "INCOMPLETE" in text
    assert "--interval-from 1 adds one, and with it 2 record(s) you did not select" in text
    wide, _ = _bundle(path, ids[0], tmp_path / "w.json", capsys, "--interval-from", "1")
    assert len(wide["records"]) == 3


def test_a_record_past_the_checkpoint_is_still_refused(ledger, tmp_path, capsys):
    path, _ = ledger
    late = ce.seal({"o": 9}, action="x", operator="o", developer="d", ledger=path, witness=False).capsule_id
    assert main(["bundle", str(path), "--record", late, "-o", str(tmp_path / "b.json")]) == 1
    assert not (tmp_path / "b.json").exists()
