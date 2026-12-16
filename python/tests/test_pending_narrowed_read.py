# SPDX-License-Identifier: Apache-2.0
"""Item 11: ``list_pending`` reads a SQL ledger through the index, with the full scan's result."""

from __future__ import annotations

import pytest

from capsule_evidence import approval, seal
from capsule_evidence import sql_ledger_read as reader
from capsule_evidence.approval import list_pending, seal_approval
from capsule_evidence.artifact.sqlite import SqliteArtifactStore
from capsule_evidence.core import _emit_capsule
from capsule_evidence.sql_ledger import SqlLedger


def _blocked(path, action):
    return _emit_capsule(
        action=action,
        operator="test-org",
        developer="agent@v1",
        verdict="blocked",
        effect={"type": action, "status": "planned"},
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
