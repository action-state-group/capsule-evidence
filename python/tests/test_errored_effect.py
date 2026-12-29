# SPDX-License-Identifier: Apache-2.0
"""An ``errored`` record says what the action did: no producer fills it in."""
from __future__ import annotations

from collections import UserDict
from types import MappingProxyType

import pytest
from agent_action_capsule.contracts import Disposition, EffectRecord, InvariantError

import capsule_evidence
from capsule_evidence.builder import build_capsule
from capsule_evidence.produce.build import Disposition as ProducedDisposition
from capsule_evidence.produce.build import Effect, Input, build
from capsule_evidence.verification import verify_capsule

# The call each message shows, with real values.
_EFFECT = {"status": "dispatched", "irreversibility_class": "two_way"}
_FULL = {"type": "pay", "status": "dispatched", "irreversibility_class": "reversible",
         "effect_attestation": "runtime_claimed"}


def _build_capsule(**kwargs):
    return build_capsule(
        action_id="a", action_type="decide", operator="o", developer="d",
        disposition=Disposition(decision="accept", approver="policy", human_disposed=False, verdict_class="errored"),
        **kwargs,
    )


def test_seal_refuses_errored_without_an_effect(tmp_path, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    ledger = str(tmp_path / "ledger")
    for effect in (None, {}, {"type": "pay"}, MappingProxyType({}), UserDict({"type": "pay"})):
        with pytest.raises(InvariantError, match='effect={"status": "dispatched", "irreversibility_class"'):
            capsule_evidence.seal({"n": 1}, ledger=ledger, verdict="errored", effect=effect)
    sealed = capsule_evidence.seal({"n": 1}, ledger=ledger, verdict="errored", effect=_EFFECT).capsule
    assert sealed["effect"]["status"] == "dispatched"
    assert verify_capsule(sealed).ok


def test_build_capsule_refuses_errored_without_an_effect():
    with pytest.raises(InvariantError, match="needs an effect"):
        _build_capsule()
    assert verify_capsule(_build_capsule(effect=EffectRecord(**_FULL))).ok


def test_produce_build_refuses_errored_without_an_effect():
    def produced(effect):
        return build(Input(
            action_id="a", action_type="decide", operator="o", developer="d", timestamp="2026-12-29T00:00:00Z",
            disposition=ProducedDisposition(decision="accept", approver="policy", verdict_class="errored"),
            effect=effect,
        ))

    with pytest.raises(ValueError, match="needs an effect"):
        produced(None)
    assert verify_capsule(dict(produced(Effect(**_FULL)).value, capsule_id=produced(Effect(**_FULL)).capsule_id)).ok


# Draft -07 5.5.2: an errored record derives effect_mode dispatched_unconfirmed.
# "planned" derives not_applicable and "confirmed" derives confirmed.
def _produced(effect, verdict="errored"):
    return build(Input(
        action_id="a", action_type="decide", operator="o", developer="d", timestamp="2026-12-29T00:00:00Z",
        disposition=ProducedDisposition(decision="accept", approver="policy", verdict_class=verdict), effect=effect,
    ))


@pytest.mark.parametrize("status", ["planned", "confirmed"])
def test_errored_refuses_a_status_of_another_effect_mode(status, tmp_path, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    extra = {"response_digest": "a" * 64, "effect_attestation": "runtime_claimed"} if status == "confirmed" else {}
    with pytest.raises(InvariantError, match="needs an effect"):
        capsule_evidence.seal({"n": 1}, ledger=str(tmp_path / "l"), verdict="errored", effect={"status": status, "irreversibility_class": "two_way"})
    with pytest.raises(InvariantError, match="needs an effect"):
        _build_capsule(effect=EffectRecord(type="pay", status=status, irreversibility_class="reversible", **extra))
    with pytest.raises(ValueError, match="needs an effect"):
        _produced(Effect(type="pay", status=status, irreversibility_class="reversible", **extra))


@pytest.mark.parametrize("status", ["dispatched", "failed", "reverted"])
def test_errored_states_a_dispatched_status(status, tmp_path, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    sealed = capsule_evidence.seal(
        {"n": 1}, ledger=str(tmp_path / "l"), verdict="errored", effect={"status": status, "irreversibility_class": "two_way"},
    ).capsule
    assert verify_capsule(sealed).ok
    full = dict(_FULL, status=status)
    assert verify_capsule(_build_capsule(effect=EffectRecord(**full))).ok
    built = _produced(Effect(**full))
    assert verify_capsule(dict(built.value, capsule_id=built.capsule_id)).ok


def test_the_errored_refusal_comes_before_the_effects_own_checks():
    with pytest.raises(InvariantError, match="needs an effect"):
        _build_capsule(effect=EffectRecord(
            type="pay", status="planned", irreversibility_class="reversible", effect_attestation="runtime_claimed",
        ))
