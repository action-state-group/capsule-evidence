# SPDX-License-Identifier: Apache-2.0
"""``seal(salt_digests=True)``: a digest-committed field as a salted pair.

Opt-in (default ``False``). The digest is over ``{"salt", "value"}`` with a new
salt per field, the capsule carries the mark ``<field>_commitment``, and the
pair is returned to the caller rather than stored.
"""
from __future__ import annotations

import json
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import pytest
from agent_action_capsule.canonical import json_digest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import capsule_evidence
from capsule_evidence import produce as p
from capsule_evidence.artifact.record import (
    PAYLOAD_DIGEST,
    PRESENT,
    Artifact,
    DigestMismatchError,
    Record,
    verify,
)
from capsule_evidence.verify import VerifyReason, verify_input_digest


def _emit_and_read(receipt: dict, *, salt_digests: bool) -> dict:
    with tempfile.TemporaryDirectory() as d:
        ledger = str(Path(d) / "ledger.jsonl")
        capsule_evidence.seal(
            receipt,
            action="purchase",
            operator="did:key:zOperator",
            anchor=False,
            ledger=ledger,
            salt_digests=salt_digests,
        )
        return capsule_evidence.read_ledger(ledger)[0]


def test_unsalted_by_default_carries_no_mark():
    capsule = _emit_and_read({"amount": "10.00"}, salt_digests=False)
    assert "agent_input_commitment" not in capsule["model_attestation"]["compute_attestation"]


def test_salted_digest_differs_across_two_calls_with_identical_input():
    receipt = {"amount": "10.00", "vendor": "acme"}
    c1 = _emit_and_read(receipt, salt_digests=True)
    c2 = _emit_and_read(receipt, salt_digests=True)
    d1 = c1["model_attestation"]["compute_attestation"]["agent_input_digest"]
    d2 = c2["model_attestation"]["compute_attestation"]["agent_input_digest"]
    assert d1 != d2, "same logical input must not produce the same digest across calls"


def test_the_pair_is_returned_and_is_not_in_the_capsule(tmp_path):
    receipt = {"note": None, "extra": {}, "amount": "10.00", "vendor": "acme"}
    result = capsule_evidence.seal(
        receipt, action="purchase", operator="did:key:zOperator", anchor=False,
        ledger=str(tmp_path / "ledger.jsonl"), salt_digests=True,
    )
    pair = result.agent_input_pair
    att = result.capsule["model_attestation"]["compute_attestation"]
    assert pair["value"] == receipt
    assert re.fullmatch(r"[0-9a-f]{32}", pair["salt"])
    assert att["agent_input_commitment"] == "salted-pair/1"
    assert att["agent_input_digest"] == json_digest(pair)
    assert pair["salt"] not in (tmp_path / "ledger.jsonl").read_text()
    assert verify_input_digest(result.capsule, pair).ok
    assert not verify_input_digest(result.capsule, receipt).ok
    assert not verify_input_digest(result.capsule, {**pair, "extra": 1}).ok
    att["agent_input_commitment"] = "salted-pair/2"
    assert verify_input_digest(result.capsule, pair).reason is VerifyReason.UNKNOWN_COMMITMENT


def test_a_mark_cannot_be_passed_in(tmp_path):
    with pytest.raises(ValueError, match="agent_input_commitment"):
        capsule_evidence.seal(
            {"a": "b"}, action="purchase", operator="did:key:zOperator", anchor=False,
            ledger=str(tmp_path / "ledger.jsonl"), extra_compute={"agent_input_commitment": "salted-pair/1"},
        )


def test_salted_digest_still_diverges_for_actually_different_input():
    c1 = _emit_and_read({"amount": "10.00"}, salt_digests=True)
    c2 = _emit_and_read({"amount": "20.00"}, salt_digests=True)
    assert (
        c1["model_attestation"]["compute_attestation"]["agent_input_digest"]
        != c2["model_attestation"]["compute_attestation"]["agent_input_digest"]
    )


def test_confirmed_effect_response_digest_uses_the_same_salt_as_agent_output():
    """response_digest is auto-derived from agent_output on a confirmed
    effect — it must be salted with the SAME salt so it matches
    agent_output_digest, not a second, independently-salted digest."""
    with tempfile.TemporaryDirectory() as d:
        ledger = str(Path(d) / "ledger.jsonl")
        capsule_evidence.seal(
            None,
            action="purchase",
            operator="did:key:zOperator",
            agent_output={"status": "shipped", "irreversibility_class": "two_way"},
            effect={"type": "purchase", "status": "confirmed", "irreversibility_class": "two_way"},
            anchor=False,
            ledger=ledger,
            salt_digests=True,
        )
        capsule = capsule_evidence.read_ledger(ledger)[0]
    att = capsule["model_attestation"]["compute_attestation"]
    assert att["agent_output_digest"] == capsule["effect"]["response_digest"]




@pytest.mark.parametrize("name", ["agent_input_digest", "agent_output_digest"])
def test_a_salted_digest_cannot_be_overwritten(tmp_path, name):
    with pytest.raises(ValueError, match=name):
        capsule_evidence.seal(
            {"a": "b"}, action="purchase", operator="did:key:zOperator", anchor=False,
            ledger=str(tmp_path / "ledger.jsonl"), salt_digests=True, extra_compute={name: "0" * 64},
        )


def test_a_composition_refuses_to_salt_a_member_it_would_mint(tmp_path):
    with pytest.raises(ValueError, match="sealed first"):
        capsule_evidence.seal(
            capsule_evidence.did({"a": "b"}), operator="did:key:zOperator", anchor=False,
            ledger=str(tmp_path / "ledger.jsonl"), salt_digests=True,
        )


def test_the_artifact_reader_takes_only_the_pair_for_a_marked_digest():
    from capsule_evidence.artifact.record import _is_salted_pair

    assert _is_salted_pair(b'{"salt":"000102030405060708090a0b0c0d0e0f","value":"yes"}')
    assert not _is_salted_pair(b'"yes"')
    assert not _is_salted_pair(b'{"salt":"00","value":"yes"}')


_PAIR = b'{"salt":"000102030405060708090a0b0c0d0e0f","value":"yes"}'
_BARE = b'"yes"'


@pytest.mark.parametrize(
    "mark,committed,content,verified",
    [
        ("salted-pair/1", _PAIR, _PAIR, True),
        ("salted-pair/1", _BARE, _BARE, None),  # refused
        (None, _BARE, _BARE, True),
        ("other/1", _BARE, _BARE, False),
        ("other/1", _PAIR, _BARE, False),
    ],
)
def test_the_artifact_reader_follows_the_mark(mark, committed, content, verified):
    identity = p.new_ed25519_signing_identity(Ed25519PrivateKey.generate())
    sealed = p.seal(
        p.SealInput(
            capsule=p.Input(
                action_id="a", action_type="fyi", operator="o", developer="d",
                timestamp=datetime(2026, 9, 8, tzinfo=timezone.utc),
            ),
            identity=identity,
            payload=json.loads(committed),
        )
    )
    capsule = json.loads(sealed.payload)
    del capsule["capsule_id"]
    if mark is not None:
        capsule["model_attestation"]["compute_attestation"]["agent_input_commitment"] = mark
    capsule["capsule_id"] = p.digest_json(capsule)
    encoded = json.dumps(capsule).encode()
    record = Record(
        capsule_id=capsule["capsule_id"],
        capsule=encoded,
        producer_envelope=p.sign(p.BuiltPayload(capsule["capsule_id"], capsule, encoded), identity),
        artifacts=[Artifact(name="payload", binding=PAYLOAD_DIGEST, state=PRESENT, content=content)],
    )
    if verified is None:
        with pytest.raises(DigestMismatchError):
            verify(record, [identity.public_key])
    else:
        assert verify(record, [identity.public_key])["payload"].verified is verified
