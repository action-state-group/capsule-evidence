"""seal(effect=...) carries the Effect Record keys it accepts and refuses the rest (#967)."""

from __future__ import annotations

import pytest
from agent_action_capsule.contracts import InvariantError

from capsule_evidence import seal
from capsule_evidence.core import EFFECT_KEYS
from capsule_evidence.verification import verify_capsule as verify


def _seal(tmp_path, effect, **kw):
    return seal(
        {"order": 1},
        action="place_order",
        operator="acme",
        anchor=False,
        witness=False,
        ledger=tmp_path / "ledger.jsonl",
        effect=effect,
        **kw,
    )


def test_external_ref_and_record_fields_reach_the_capsule(tmp_path):
    capsule = _seal(
        tmp_path,
        {
            "type": "write_order",
            "status": "dispatched",
            "external_ref": "PO-42",
            "irreversibility_class": "irreversible",
            "effect_attestation": "operator-attested",
        },
    )
    eff = capsule.capsule["effect"]
    assert eff["external_ref"] == "PO-42"
    assert eff["irreversibility_class"] == "irreversible"
    assert eff["effect_attestation"] == "operator-attested"
    assert eff["type"] == "write_order" and eff["status"] == "dispatched"
    assert verify(capsule.capsule).ok


def test_keys_left_out_and_a_class_not_known_stay_absent(tmp_path):
    capsule = _seal(tmp_path, {"type": "write_order", "status": "dispatched", "irreversibility_class": None})
    eff = capsule.capsule["effect"]
    # effect_attestation is not left out: the builder defaults it to runtime_claimed.
    for key in ("external_ref", "irreversibility_class"):
        assert key not in eff


@pytest.mark.parametrize("key", ["autonomy", "response_digest", "extrnal_ref"])
def test_unknown_key_is_refused_naming_it_and_nothing_is_appended(tmp_path, key):
    ledger = tmp_path / "ledger.jsonl"
    with pytest.raises(ValueError, match=key):
        _seal(tmp_path, {"type": "write_order", "status": "dispatched", key: "x"})
    assert not ledger.exists() or ledger.read_text() == ""


def test_error_lists_every_unknown_key(tmp_path):
    with pytest.raises(ValueError, match="alpha, beta"):
        _seal(tmp_path, {"status": "dispatched", "beta": 1, "alpha": 2})


@pytest.mark.parametrize("key", ["external_ref", "irreversibility_class", "effect_attestation"])
def test_non_string_value_is_refused(tmp_path, key):
    with pytest.raises(TypeError, match=key):
        _seal(tmp_path, {"type": "write_order", "status": "dispatched", key: 42})


def test_confirmed_still_derives_a_response_digest(tmp_path):
    capsule = _seal(
        tmp_path,
        {"type": "write_order", "status": "confirmed", "external_ref": "PO-42", "irreversibility_class": "two_way"},
        agent_output={"ok": True},
    )
    eff = capsule.capsule["effect"]
    assert len(eff["response_digest"]) == 64 and eff["external_ref"] == "PO-42"
    assert verify(capsule.capsule).ok


def test_accepted_keys_are_the_documented_set():
    assert EFFECT_KEYS == {
        "type",
        "status",
        "request_digest",
        "external_ref",
        "irreversibility_class",
        "effect_attestation",
    }


def test_planned_effect_with_an_attestation_is_refused_through_seal(tmp_path):
    with pytest.raises(InvariantError, match="effect_attestation"):
        _seal(tmp_path, {"type": "write_order", "status": "planned", "effect_attestation": "a", "irreversibility_class": "two_way"})
