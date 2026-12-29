# SPDX-License-Identifier: Apache-2.0
"""An ``errored`` record says what the action did: no producer fills it in."""
from __future__ import annotations

import pytest
from agent_action_capsule.contracts import Disposition, EffectRecord, InvariantError

import capsule_evidence
from capsule_evidence.builder import build_capsule
from capsule_evidence.produce.build import Disposition as ProducedDisposition
from capsule_evidence.produce.build import Effect, Input, build

_EFFECT = {"type": "pay", "status": "dispatched"}


def _build_capsule(**kwargs):
    return build_capsule(
        action_id="a", action_type="decide", operator="o", developer="d",
        disposition=Disposition(decision="accept", approver="policy", human_disposed=False, verdict_class="errored"),
        **kwargs,
    )


def test_seal_refuses_errored_without_an_effect(tmp_path, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    ledger = str(tmp_path / "ledger")
    with pytest.raises(InvariantError, match="needs an effect"):
        capsule_evidence.seal({"n": 1}, ledger=ledger, verdict="errored")
    sealed = capsule_evidence.seal({"n": 1}, ledger=ledger, verdict="errored", effect=_EFFECT).capsule
    assert sealed["effect"]["status"] == "dispatched"


def test_build_capsule_refuses_errored_without_an_effect():
    with pytest.raises(InvariantError, match="needs an effect"):
        _build_capsule()
    assert _build_capsule(effect=EffectRecord(type="pay", status="dispatched"))["effect"]["type"] == "pay"


def test_produce_build_refuses_errored_without_an_effect():
    def produced(effect):
        return build(Input(
            action_id="a", action_type="decide", operator="o", developer="d", timestamp="2026-12-29T00:00:00Z",
            disposition=ProducedDisposition(decision="accept", approver="policy", verdict_class="errored"),
            effect=effect,
        ))

    with pytest.raises(ValueError, match="needs an effect"):
        produced(None)
    assert produced(Effect(type="pay", status="dispatched", irreversibility_class="reversible",
                           effect_attestation="runtime_claimed")).capsule_id
