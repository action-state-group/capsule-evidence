# SPDX-License-Identifier: Apache-2.0
"""What ``verify`` says where a pass leaves something open (capsule-evidence#1492, #1497)."""

from __future__ import annotations

import json

import pytest
from test_evidence_file import build_bundle

from capsule_evidence import push, seal
from capsule_evidence.cli import main

_UNKNOWN = "whether it took effect is not known"


@pytest.fixture
def stored_errored(monkeypatch):
    """Such a record as earlier releases stored it: agent-action-capsule now
    refuses to produce one."""
    from agent_action_capsule.canonical import compute_capsule_id
    from agent_action_capsule.parse import Capsule

    monkeypatch.setattr(Capsule, "seal", lambda self: {**self.to_dict(), "capsule_id": compute_capsule_id(self.to_dict())})
    monkeypatch.setattr("capsule_evidence.builder._require_errored_effect", lambda effect, disposition: None)
    monkeypatch.setattr("capsule_evidence.core._require_errored_status", lambda verdict, effect: None)


def _json(capsys, path) -> dict:
    main(["verify", "--bundle", str(path), "--json"])
    return json.loads(capsys.readouterr().out)


def test_an_earlier_form_pass_is_named_not_independently_verified(tmp_path, capsys):
    old, new = tmp_path / "old.json", tmp_path / "new.json"
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    old.write_text(json.dumps(build_bundle(tmp_path / "a", legacy=True)))
    new.write_text(json.dumps(build_bundle(tmp_path / "b")))

    result = _json(capsys, old)
    named = result["not_independently_verified"]
    assert "interval_coverage" in named and "per_record_membership" in named
    by_name = {c["name"]: c for c in result["checks"]}
    assert all(by_name[n]["status"] == "pass" for n in named)
    assert result["verdict"] == "VALID" and result["proven"] is True

    assert "not_independently_verified" not in _json(capsys, new)


def test_an_errored_record_without_effect_says_it_is_not_known(tmp_path, capsys, stored_errored):
    ledger = tmp_path / "led"
    seal(None, action="run_failed", operator="acme", verdict="errored", anchor=False, ledger=ledger)
    assert main(["verify", "--store", str(ledger)]) == 0
    out = capsys.readouterr().out
    assert _UNKNOWN in out and "VALID" in out and "INVALID" not in out


def test_an_errored_record_that_states_its_effect_says_nothing_new(tmp_path, capsys):
    ledger = tmp_path / "led"
    effect = {"type": "http", "status": "dispatched", "effect_attestation": "runtime_claimed", "irreversibility_class": "two_way"}
    seal(None, action="run_failed", operator="acme", verdict="errored", effect=effect, anchor=False, ledger=ledger)
    assert main(["verify", "--store", str(ledger)]) == 0
    assert _UNKNOWN not in capsys.readouterr().out


@pytest.mark.parametrize("effect", [None, {"type": "http", "status": "dispatched", "effect_attestation": "runtime_claimed", "irreversibility_class": "two_way"}])
def test_bundle_json_carries_the_code_for_an_unknown_effect(tmp_path, capsys, monkeypatch, stored_errored, effect):
    monkeypatch.setenv("CAPSULE_WITNESS", "stub")
    ledger, path = tmp_path / "led", tmp_path / "b.json"
    seal(None, action="run_failed", operator="acme", verdict="errored", effect=effect, anchor=False, ledger=ledger)
    push(ledger)
    assert main(["bundle", "--all", str(ledger), "-o", str(path)]) == 0
    capsys.readouterr()
    (record,) = _json(capsys, path)["records"]
    assert ("errored_effect_unknown" in record["messages"]) is (effect is None)


def test_a_repeated_id_marks_only_the_record_without_an_effect(tmp_path, capsys, monkeypatch, stored_errored):
    monkeypatch.setenv("CAPSULE_WITNESS", "stub")
    ledger, path = tmp_path / "led", tmp_path / "b.json"
    seal(None, action="run_failed", operator="acme", verdict="errored", anchor=False, ledger=ledger)
    push(ledger)
    assert main(["bundle", "--all", str(ledger), "-o", str(path)]) == 0
    capsys.readouterr()
    bundle = json.loads(path.read_text())
    (record,) = bundle["records"]
    stated = {**record, "effect": {"type": "http", "status": "dispatched", "irreversibility_class": "two_way"}}
    bundle["records"] = [record, stated]
    path.write_text(json.dumps(bundle))
    first, second = _json(capsys, path)["records"]
    assert "errored_effect_unknown" in first["messages"]
    assert "errored_effect_unknown" not in second["messages"]
