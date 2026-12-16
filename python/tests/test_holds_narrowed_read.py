# SPDX-License-Identifier: Apache-2.0
"""Item 11: the holds sum reads a SQL ledger through the index, with the full scan's result."""

from __future__ import annotations

import pytest

from capsule_evidence import seal
from capsule_evidence.artifact.sqlite import SqliteArtifactStore
from capsule_evidence.holds import Action, HoldEngine
from capsule_evidence.holds.aggregate import active_exposure_minor
from capsule_evidence.ledger import read_ledger

ME, OTHER = "procurement-agent@v1", "other-agent@v1"


def _action(developer, amount, action_class="money.transfer"):
    return Action(
        verb="transfer_funds", operator="acme", developer=developer, action_class=action_class,
        amount_minor=amount, currency="EUR",
    )


@pytest.fixture()
def engine(tmp_path, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    path = tmp_path / "led"
    for i in range(10):
        seal({"n": i}, action="plain", operator="acme", developer=OTHER, anchor=False, ledger=path)
    engine = HoldEngine(
        ledger_path=str(path), cap_minor={"money.transfer": 100_000_000, "money.refund": 100_000_000}
    )
    first = engine.evaluate_and_reserve(_action(ME, 1_000))
    engine.evaluate_and_reserve(_action(ME, 250, "money.refund"))
    engine.evaluate_and_reserve(_action(OTHER, 99))
    engine.release(first.capsule["capsule_id"])
    engine.evaluate_and_reserve(_action(ME, 7))
    return engine


@pytest.mark.parametrize("action_class", [None, "money.transfer", "money.refund"])
def test_the_narrowed_sum_equals_the_full_scan(engine, action_class):
    narrow = active_exposure_minor(engine._exposure_records(ME), ME, action_class=action_class)
    full = active_exposure_minor(read_ledger(engine._ledger_path), ME, action_class=action_class)
    assert narrow == full and (action_class is not None or full > 0)


def test_the_narrowed_sum_reads_few_records(engine, monkeypatch):
    gets: list[str] = []
    real = SqliteArtifactStore.get

    def counting(self, capsule_id):
        gets.append(capsule_id)
        return real(self, capsule_id)

    monkeypatch.setattr(SqliteArtifactStore, "get", counting)
    engine._exposure_records(ME)
    narrow = len(gets)
    gets.clear()
    read_ledger(engine._ledger_path)
    assert narrow < len(gets) / 2 and narrow <= 6
