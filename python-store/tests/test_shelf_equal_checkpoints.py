"""A shelf keeps each of two checkpoints of one root and size (#1119). The case
and its expected rows are shared with the Rust tests."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from types import SimpleNamespace

from capsule_evidence_store import OBSERVED_EVENT, Entry
from capsule_evidence_store.shelf import SqliteStore

from test_equal_size_checkpoint import signed
from test_shelf_sent import AT, open_shelf, script

CASE = json.loads((Path(__file__).resolve().parents[2] / "rust" / "capsule-emit-store" / "tests"
                   / "fixtures" / "shelf-equal-checkpoints.json").read_text())
PUTS = [bytes.fromhex(p) for p in CASE["puts"]]


def rows(shelf) -> list:
    with shelf._read() as db:
        return [list(row) for row in db.execute(
            "SELECT n, checkpoint_id, checkpoint FROM book_checkpoints ORDER BY n").fetchall()]


def test_the_shared_case(tmp_path) -> None:
    with open_shelf(str(tmp_path / "shelf.db")) as shelf:
        store = SqliteStore(shelf, "book")
        for put in PUTS:
            store.put_checkpoint(put)
        got = rows(shelf)
        # Every put again changes no row.
        for put in PUTS:
            store.put_checkpoint(put)
        assert rows(shelf) == got
        assert store.checkpoints() == [bytes.fromhex(row[2]) for row in CASE["rows"]]
    held = [[n, column, base64.b64decode(json.loads(encoded)["statement"]).hex()] for n, column, encoded in got]
    assert held == CASE["rows"]


def test_a_reopened_book_lists_both_and_rewrites_no_row(tmp_path) -> None:
    path = str(tmp_path / "shelf.db")
    with open_shelf(path) as shelf:
        a = shelf.open("deal/a")
        a.append(Entry("observation", OBSERVED_EVENT))
        first = a.checkpoint()
        before = rows(shelf)
        log = SimpleNamespace(log_id="deal/a", _key=script.CHECKPOINT_KEY)
        second = signed(log, first, first.tree_size, list(first.peaks), AT)
        SqliteStore(shelf, "deal/a").put_checkpoint(second.statement)
        assert rows(shelf)[:len(before)] == before
    with open_shelf(path) as shelf:
        assert [c.statement for c in shelf.open("deal/a").checkpoints()] == [first.statement, second.statement]


def test_a_book_keeps_a_second_checkpoint_of_one_size(tmp_path, monkeypatch) -> None:
    """Through ``Book.checkpoint``, with a log that signs again while unchanged."""
    path = str(tmp_path / "shelf.db")
    with open_shelf(path) as shelf:
        a = shelf.open("deal/a")
        a.append(Entry("observation", OBSERVED_EVENT))
        first = a.checkpoint()
        assert a.checkpoint().statement == first.statement  # the log's last one again
        log = SimpleNamespace(log_id="deal/a", _key=script.CHECKPOINT_KEY)
        second = signed(log, first, first.tree_size, list(first.peaks), AT)
        monkeypatch.setattr(a._substrate, "checkpoint", lambda now: second)
        a.checkpoint()
        a.checkpoint()
        assert [c.statement for c in a.checkpoints()] == [first.statement, second.statement]
    with open_shelf(path) as shelf:
        assert [c.statement for c in shelf.open("deal/a").checkpoints()] == [first.statement, second.statement]
