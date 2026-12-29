# SPDX-License-Identifier: Apache-2.0
"""Disclosure Envelope builder — reuses the same JCS-SHA256 canonicalization
verify_input_digest uses; no second hashing path."""
from __future__ import annotations

import tempfile
from pathlib import Path

import pytest
from agent_action_capsule.canonical import json_digest

import capsule_evidence
from capsule_evidence import DisclosureError, build_disclosure_envelope
from capsule_evidence.verify import verify_input_digest


def _emit_sealed(agent_input=None, agent_output=None) -> dict:
    with tempfile.TemporaryDirectory() as d:
        ledger = str(Path(d) / "ledger.jsonl")
        capsule_evidence.seal(
            agent_input,
            action="purchase",
            operator="did:key:zOperator",
            developer="agent@v1",
            agent_output=agent_output,
            anchor=False,
            ledger=ledger,
        )
        return capsule_evidence.read_ledger(ledger)[0]


def test_build_envelope_with_matching_disclosure():
    payload = {"vendor": "Frobozz Supply", "total": "1240.19"}
    capsule = _emit_sealed(agent_input=payload)

    envelope = build_disclosure_envelope(capsule, agent_input=payload)

    assert envelope["capsule"] == capsule  # anchored bytes untouched
    assert envelope["disclosures"] == {"agent_input": payload}


def test_capsule_is_byte_identical_not_copied_or_mutated():
    payload = {"a": 1}
    capsule = _emit_sealed(agent_input=payload)
    original = dict(capsule)

    build_disclosure_envelope(capsule, agent_input=payload)

    assert capsule == original  # builder never mutates its input


def test_both_artifacts_disclosable_independently():
    agent_input = {"a": 1}
    agent_output = {"b": 2}
    capsule = _emit_sealed(agent_input=agent_input, agent_output=agent_output)

    envelope = build_disclosure_envelope(capsule, agent_output=agent_output)

    assert envelope["disclosures"] == {"agent_output": agent_output}  # agent_input stays WITHHELD


def test_no_disclosures_by_default():
    capsule = _emit_sealed(agent_input={"a": 1})
    envelope = build_disclosure_envelope(capsule)
    assert envelope["disclosures"] == {}


def test_strict_mode_rejects_mismatched_value():
    capsule = _emit_sealed(agent_input={"a": 1})

    with pytest.raises(DisclosureError, match="does not match"):
        build_disclosure_envelope(capsule, agent_input={"a": 999})


def test_strict_mode_rejects_missing_committed_digest():
    capsule = _emit_sealed()  # no agent_input at all

    with pytest.raises(DisclosureError, match="no agent_input_digest committed"):
        build_disclosure_envelope(capsule, agent_input={"a": 1})


def test_non_strict_allows_deliberate_mismatch_for_fixtures():
    capsule = _emit_sealed(agent_input={"a": 1})

    envelope = build_disclosure_envelope(capsule, agent_input={"a": 999}, strict=False)

    assert envelope["disclosures"] == {"agent_input": {"a": 999}}


def test_envelope_disclosure_matches_verify_input_digest_result():
    """The envelope's disclosed value is exactly what verify_input_digest would accept."""
    payload = {"vendor": "Acme", "qty": 3}
    capsule = _emit_sealed(agent_input=payload)

    envelope = build_disclosure_envelope(capsule, agent_input=payload)

    assert verify_input_digest(envelope["capsule"], envelope["disclosures"]["agent_input"])


@pytest.mark.parametrize("value", [1.5, 2**60])
def test_a_value_that_cannot_be_canonicalized_is_named(value):
    import json

    from agent_action_capsule.canonical import json_digest

    capsule = {"model_attestation": {"compute_attestation": {"agent_input_digest": json_digest({"q": 1})}}}
    with pytest.raises(DisclosureError, match="cannot be canonicalized"):
        build_disclosure_envelope(capsule, agent_input={"q": value})
    assert json.dumps({"q": 1})  # the committed value itself still discloses
    assert build_disclosure_envelope(capsule, agent_input={"q": 1})["disclosures"] == {"agent_input": {"q": 1}}


@pytest.mark.parametrize(
    "mark,match", [("salted-pair/2", "disclosure_unchecked"), ("salted-pair/1", "not the salted pair")]
)
def test_a_marked_field_is_refused_by_its_mark(mark, match):
    value = {"n": 1}
    capsule = {
        "model_attestation": {
            "compute_attestation": {"agent_input_digest": json_digest(value), "agent_input_commitment": mark}
        }
    }
    with pytest.raises(DisclosureError, match=match):
        build_disclosure_envelope(capsule, agent_input=value)


@pytest.mark.parametrize("value", [1.5, 2**53])
def test_an_unknown_mark_is_unchecked_before_the_value_is_read(value):
    capsule = {
        "model_attestation": {
            "compute_attestation": {"agent_input_digest": "ab" * 32, "agent_input_commitment": "salted-pair/2"}
        }
    }
    with pytest.raises(DisclosureError, match="disclosure_unchecked"):
        build_disclosure_envelope(capsule, agent_input={"n": value})
