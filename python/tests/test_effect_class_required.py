# SPDX-License-Identifier: Apache-2.0
"""Whether an action can be undone, and whether a failed check stops it, is said
by the caller: sealing refuses a record that leaves it out and fills nothing in.
A caller that does not know the class says so, and the record then has none."""
from __future__ import annotations

import warnings

import pytest
from agent_action_capsule.contracts import ConstraintRecord, EffectRecord, InvariantError

import capsule_evidence
from capsule_evidence import bilateral, gate
from capsule_evidence.adapters._base import CapsuleEmitterBase
from capsule_evidence.builder import build_capsule
from capsule_evidence.ledger import read_ledger
from capsule_evidence.verification import verify_capsule

EFFECT = {"type": "pay", "status": "dispatched"}


@pytest.fixture(autouse=True)
def _nothing_warned_yet(monkeypatch):
    monkeypatch.setattr(gate, "_warned_class_not_stated", set())


def _seal(ledger, effect):
    return capsule_evidence.seal({"n": 1}, action="pay", operator="org", ledger=ledger, witness=False, effect=effect)


def _build(effect=None, **kw):
    return build_capsule(action_type="decide", operator="o", developer="d", effect=effect, **kw)


@pytest.mark.parametrize("given", [{}, {"irreversibility_class": ""}])
def test_seal_refuses_an_effect_without_its_class_and_writes_nothing(tmp_path, given):
    ledger = tmp_path / "ledger"
    with pytest.raises(InvariantError, match="'one_way_terminal', or None if you do not know"):
        _seal(ledger, {**EFFECT, **given})
    assert not ledger.exists() or read_ledger(ledger) == []


@pytest.mark.parametrize("value", ["two_way", None])
def test_seal_writes_the_class_or_leaves_out_one_not_known(tmp_path, value):
    capsule = _seal(tmp_path / "ledger", {**EFFECT, "irreversibility_class": value}).capsule
    assert capsule["effect"].get("irreversibility_class", None) == value
    assert ("irreversibility_class" in capsule["effect"]) == (value is not None)
    assert verify_capsule(capsule).ok


def test_the_builder_refuses_a_class_left_out_empty_or_stated_twice():
    with pytest.raises(InvariantError, match="irreversibility_not_stated=True"):
        _build(EffectRecord(**EFFECT))
    for bad in ("", 1):
        with pytest.raises(InvariantError, match="non-empty string"):
            _build(EffectRecord(**EFFECT, irreversibility_class=bad))
    with pytest.raises(InvariantError, match="is stated"):
        _build(EffectRecord(**EFFECT, irreversibility_class="two_way"), irreversibility_not_stated=True)
    assert "irreversibility_class" not in _build(EffectRecord(**EFFECT), irreversibility_not_stated=True)["effect"]


def test_the_builder_refuses_a_constraint_that_does_not_say_whether_it_blocks():
    for bad in (None, "true", 1):
        with pytest.raises(InvariantError, match="'spend_cap' needs blocking=True or blocking=False"):
            _build(constraints=(ConstraintRecord(id="spend_cap", result="fail", blocking=bad),))
    for blocking in (True, False):
        built = _build(constraints=(ConstraintRecord(id="spend_cap", result="fail", blocking=blocking),))
        assert built["constraints"][0]["blocking"] is blocking


def _emitter(tmp_path, **kw):
    return CapsuleEmitterBase(operator="org", developer="d", ledger=tmp_path / "ledger", anchor=False, **kw)


def _warned(call):
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        call()
    return [str(w.message) for w in caught if "can be undone" in str(w.message)]


def test_an_adapter_names_a_tool_without_a_class_once_and_keeps_its_record(tmp_path):
    emitter = _emitter(tmp_path, irreversibility_classes={"note": "two_way", "odd": None})
    first = _warned(lambda: emitter.emit_capsule("pay", effect=dict(EFFECT)))
    assert len(first) == 1 and "'pay'" in first[0] and "irreversibility_classes" in first[0]
    assert _warned(lambda: emitter.emit_capsule("pay", effect=dict(EFFECT))) == []
    said = {**EFFECT, "type": "refund", "irreversibility_class": None}
    assert _warned(lambda: emitter.emit_capsule("refund", effect=said)) == []
    for named in ("note", "odd"):
        assert _warned(lambda n=named: emitter.emit_capsule(n, effect={"status": "dispatched"})) == []
    records = read_ledger(tmp_path / "ledger")
    assert [r["effect"].get("irreversibility_class") for r in records] == [None, None, None, "two_way", None]


def test_a_warning_made_an_error_does_not_cost_the_record(tmp_path):
    emitter = _emitter(tmp_path)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        emitter.emit_capsule("pay", effect=dict(EFFECT))
    assert len(read_ledger(tmp_path / "ledger")) == 1


def test_the_gate_takes_the_class_from_the_emitters_setting(tmp_path):
    emitter = _emitter(tmp_path, irreversibility_classes={"pay": "one_way_consequential"})
    assert _warned(lambda: gate.gate_and_emit("pay", [], {}, {}, emitter)) == []
    (record,) = read_ledger(tmp_path / "ledger")
    assert record["effect"]["irreversibility_class"] == "one_way_consequential"


def test_a_handshake_without_a_class_warns_once(tmp_path):
    party = ("org", "agent@v1", "pay", "ab" * 32)
    seal = lambda **kw: bilateral.seal_request(*party, ledger=str(tmp_path / "ledger"), **kw)  # noqa: E731
    assert _warned(lambda: seal(irreversibility_class="two_way")) == []
    assert len(_warned(seal)) == 1
    assert _warned(seal) == []
