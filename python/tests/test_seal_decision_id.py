# SPDX-License-Identifier: Apache-2.0
"""``decision_id``: one opaque id a multi-step decision's capsules carry at the top level (#985)."""
from __future__ import annotations

import dataclasses
import importlib.metadata
import json
from unittest import mock

import pytest

from capsule_evidence import can, received, seal, who
from capsule_evidence import produce as p
from capsule_evidence.signing import verify_capsule_signature
from capsule_evidence.verification import verify_capsule


@pytest.fixture(autouse=True)
def _offline(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CAPSULE_WITNESS", "off")


def test_a_no_effect_capsule_carries_decision_id_and_verifies():
    capsule = seal({"step": 1}, action="reserve", anchor=False, decision_id="purchase-7f3a").capsule
    assert capsule["decision_id"] == "purchase-7f3a"
    assert "effect" not in capsule
    result = verify_capsule(capsule)
    assert result.ok, result.findings
    assert verify_capsule_signature(capsule)


def test_the_pinned_verifier_version_is_the_one_tested():
    # python/pyproject.toml floors agent-action-capsule at 0.24.0; the test above ran against this one.
    assert tuple(int(x) for x in importlib.metadata.version("agent-action-capsule").split(".")[:2]) >= (0, 24)


def test_changing_the_id_after_sealing_breaks_verification():
    capsule = seal({"step": 1}, anchor=False, decision_id="purchase-7f3a").capsule
    tampered = {**capsule, "decision_id": "purchase-other"}
    assert not verify_capsule_signature(tampered)
    assert not verify_capsule(tampered).ok


def test_the_id_rides_with_an_effect_and_leaves_external_ref_alone():
    capsule = seal(
        {"step": 2},
        anchor=False,
        decision_id="purchase-7f3a",
        effect={"type": "payment", "status": "planned", "external_ref": "psp-991", "irreversibility_class": "two_way"},
    ).capsule
    assert capsule["decision_id"] == "purchase-7f3a"
    assert capsule["effect"]["external_ref"] == "psp-991"
    assert verify_capsule_signature(capsule)


def test_without_decision_id_the_member_is_absent():
    assert "decision_id" not in seal({"a": 1}, anchor=False).capsule


@pytest.mark.parametrize("bad", [None, 7, True, 1.5, b"x", ["a"], {"a": 1}])
def test_a_non_string_is_refused_not_dropped(bad):
    with pytest.raises(TypeError, match="decision_id"):
        seal({"a": 1}, anchor=False, decision_id=bad)


def test_an_empty_string_is_refused():
    with pytest.raises(ValueError, match="decision_id"):
        seal({"a": 1}, anchor=False, decision_id="")


def test_an_empty_id_on_a_composition_writes_no_member():
    import capsule_evidence.surface as surface

    with mock.patch.object(surface, "_emit_capsule") as emit:
        with pytest.raises(ValueError, match="decision_id"):
            seal(who({"a": 1}), can({"b": 2}), anchor=False, decision_id="")
    emit.assert_not_called()


def test_a_composition_payload_member_decision_id_names_the_composition_and_conflicts_before_any_write():
    import capsule_evidence.surface as surface

    real = surface._emit_capsule
    minted: list[dict] = []

    def spy(*args, **kwargs):
        result = real(*args, **kwargs)
        minted.append(result.capsule)
        return result

    with mock.patch.object(surface, "_emit_capsule", spy):
        composed = seal(who({"a": 1}), can({"b": 2}), anchor=False, payload_members={"decision_id": "purchase-7f3a"}).capsule
    assert composed["decision_id"] == "purchase-7f3a"
    assert all("decision_id" not in m for m in minted if m["capsule_id"] != composed["capsule_id"])
    with mock.patch.object(surface, "_emit_capsule") as emit:
        with pytest.raises(ValueError, match="decision_id"):
            seal(who({"a": 1}), anchor=False, decision_id="a", payload_members={"decision_id": "b"})
    emit.assert_not_called()


def test_a_payload_member_decision_id_follows_the_same_rules():
    from capsule_evidence.core import _emit_capsule

    for bad in (7, "", None):
        with pytest.raises((TypeError, ValueError), match="decision_id"):
            _emit_capsule("x", anchor=False, payload_members={"decision_id": bad})
    ok = _emit_capsule("x", anchor=False, payload_members={"decision_id": "purchase-7f3a"})
    assert ok.capsule["decision_id"] == "purchase-7f3a"


def test_a_payload_member_cannot_supply_a_second_decision_id():
    from capsule_evidence.core import _emit_capsule

    with pytest.raises(ValueError, match="decision_id"):
        _emit_capsule("x", anchor=False, decision_id="a", payload_members={"decision_id": "b"})


def test_a_composition_carries_it_and_its_members_do_not():
    import capsule_evidence.surface as surface

    real = surface._emit_capsule
    minted: list[dict] = []

    def spy(*args, **kwargs):
        result = real(*args, **kwargs)
        minted.append(result.capsule)
        return result

    with mock.patch.object(surface, "_emit_capsule", spy):
        composed = seal(who({"a": 1}), can({"b": 2}), anchor=False, decision_id="purchase-7f3a").capsule
    assert composed["decision_id"] == "purchase-7f3a"
    assert verify_capsule_signature(composed)
    members = [c for c in minted if c["capsule_id"] != composed["capsule_id"]]
    assert len(members) == 2 and all("decision_id" not in m for m in members)


def test_an_outer_decision_id_on_a_carried_capsule_is_refused():
    carried = received(b'{"iss": "x"}', type="machine-mandate", anchor=False)
    with pytest.raises(TypeError, match="decision_id"):
        seal(carried, decision_id="purchase-7f3a")


def test_received_takes_decision_id_itself():
    carried = received(b'{"iss": "x"}', type="machine-mandate", anchor=False, decision_id="purchase-7f3a")
    assert carried.capsule["decision_id"] == "purchase-7f3a"


# -- the producer package -------------------------------------------------------------------


def _input(**changes):
    base = p.Input(
        action_id="a/1",
        action_type="fyi",
        operator="example-org",
        developer="example-agent@v1",
        timestamp="2026-10-01T08:00:00Z",
    )
    return dataclasses.replace(base, **changes)


def test_produce_writes_decision_id_and_commits_it_to_the_capsule_id():
    identity = p.new_ed25519_signing_identity(bytes(range(32)))
    with_id = p.seal(p.SealInput(capsule=_input(decision_id="purchase-7f3a"), identity=identity))
    without = p.seal(p.SealInput(capsule=_input(), identity=identity))
    assert json.loads(with_id.payload)["decision_id"] == "purchase-7f3a"
    assert "decision_id" not in json.loads(without.payload)
    assert with_id.capsule_id != without.capsule_id


def test_produce_refuses_a_non_string_and_a_duplicate_extension():
    identity = p.new_ed25519_signing_identity(bytes(range(32)))
    with pytest.raises(ValueError, match="decision id"):
        p.seal(p.SealInput(capsule=_input(decision_id=7), identity=identity))
    with pytest.raises(ValueError, match="decision id"):
        p.seal(p.SealInput(capsule=_input(decision_id=""), identity=identity))
    for bad in ("7", "[1]", '""'):
        with pytest.raises(ValueError, match="decision_id"):
            p.seal(p.SealInput(capsule=_input(extensions=[p.Extension(name="decision_id", value=bad)]), identity=identity))
    dup = _input(decision_id="a", extensions=[p.Extension(name="decision_id", value='"b"')])
    with pytest.raises(ValueError, match="decision_id"):
        p.seal(p.SealInput(capsule=dup, identity=identity))
