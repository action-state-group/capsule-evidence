# SPDX-License-Identifier: Apache-2.0
"""Item 11: ``list_pending`` reads a SQL ledger through the index, with the full scan's result."""

from __future__ import annotations

import pytest

from capsule_evidence import approval, seal
from capsule_evidence import sql_ledger_read as reader
from capsule_evidence.approval import list_pending, seal_approval
from capsule_evidence.artifact.sqlite import SqliteArtifactStore
from capsule_evidence.core import _emit_capsule
from capsule_evidence.ledger import DISCLOSURE_RECORD_KIND
from capsule_evidence.sql_ledger import SqlLedger


def _blocked(path, action):
    return _emit_capsule(
        action=action,
        operator="test-org",
        developer="agent@v1",
        verdict="blocked",
        effect={"type": action, "status": "planned", "irreversibility_class": "two_way"},
        anchor=False,
        ledger=path,
    ).capsule


def _approve(path, blocked_id, decision="approve"):
    return seal_approval(
        blocked_capsule_id=blocked_id,
        approver_id="alice@org.example",
        decision=decision,
        action_digest="abc123",
        ledger=path,
        anchor=False,
        operator="test-org",
        developer="approver@v1",
    )


@pytest.fixture()
def ledger(tmp_path, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    path = tmp_path / "led"
    for i in range(12):
        seal({"n": i}, action="plain", operator="acme", anchor=False, ledger=path)
    a = _blocked(path, "write_a")
    for i in range(12, 16):
        seal({"n": i}, action="plain", operator="acme", anchor=False, ledger=path)
    b = _blocked(path, "write_b")
    c = _blocked(path, "write_c")
    _approve(path, b["capsule_id"])
    _approve(path, c["capsule_id"], "deny")
    d = _blocked(path, "write_d")
    return path, [a["capsule_id"], d["capsule_id"]]


def test_the_narrowed_read_equals_the_full_scan(ledger, monkeypatch):
    path, expected = ledger
    narrow = list_pending(path)
    assert [c["capsule_id"] for c in narrow] == expected
    monkeypatch.setattr(approval, "_pending_inputs", lambda _: None)
    assert list_pending(path) == narrow


def test_the_narrowed_read_reads_few_records(ledger, monkeypatch):
    path, _ = ledger
    gets: list[str] = []
    real = SqliteArtifactStore.get

    def counting(self, capsule_id):
        gets.append(capsule_id)
        return real(self, capsule_id)

    monkeypatch.setattr(SqliteArtifactStore, "get", counting)
    list_pending(path)
    narrow = len(gets)
    gets.clear()
    monkeypatch.setattr(approval, "_pending_inputs", lambda _: None)
    list_pending(path)
    assert (narrow, len(gets)) == (6, 22)  # 4 open items and 2 closers, against every position


def test_a_ledger_without_declared_paths_is_read_in_full(ledger, monkeypatch):
    path, expected = ledger
    with SqlLedger.open(path) as sql:
        sql._store().reindex(["operator"])  # another writer's ledger declares other paths
    assert reader.read_narrowed(path, [{"effect.status": "planned"}]) is None
    assert [c["capsule_id"] for c in list_pending(path)] == expected


def _entry_line(path, **fields):
    """A line the SQL ledger holds as an ``entry`` (it is not a checked capsule)."""
    import hashlib
    import json

    from capsule_evidence.ledger import append_to_ledger

    line = {"capsule_id": hashlib.sha256(json.dumps(fields, sort_keys=True).encode()).hexdigest(), **fields}
    append_to_ledger(line, path)
    return line


def test_non_capsule_entries_are_filtered_as_the_full_scan_filters_them(ledger, monkeypatch):
    path, expected = ledger
    # A disclosure that carries a planned effect, and a padding-shaped line, are not capsules.
    _entry_line(path, kind=DISCLOSURE_RECORD_KIND, effect={"status": "planned", "irreversibility_class": "two_way"}, developer="x")
    _entry_line(path, record_type="padding", effect={"status": "planned", "irreversibility_class": "two_way"})
    narrow = list_pending(path)
    assert [c["capsule_id"] for c in narrow] == expected
    monkeypatch.setattr(approval, "_pending_inputs", lambda _: None)
    assert list_pending(path) == narrow


def test_a_parent_id_that_is_not_an_id_closes_nothing_and_raises_nothing(ledger, monkeypatch):
    path, expected = ledger
    _entry_line(path, developer="x", chain={"parent_capsule_id": "not-hex", "relation": "supersedes"})
    _entry_line(path, developer="x", chain={"parent_capsule_id": "", "relation": "supersedes"})
    narrow = list_pending(path)
    assert [c["capsule_id"] for c in narrow] == expected
    monkeypatch.setattr(approval, "_pending_inputs", lambda _: None)
    assert list_pending(path) == narrow


def test_the_rounds_of_a_narrowed_read_share_one_prefix(ledger):
    path, _ = ledger
    with reader.open_narrowed(path) as narrowed:
        before = narrowed.read([{"effect.status": "planned"}])
        _blocked(path, "written_while_open")  # appended after the reader opened
        after = narrowed.read([{"effect.status": "planned"}])
    assert after == before
    assert len(reader.read_narrowed(path, [{"effect.status": "planned"}])) == len(before) + 1
