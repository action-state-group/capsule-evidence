# SPDX-License-Identifier: Apache-2.0
"""The rules of docs/json-rules.md: the other languages test the same inputs."""
from __future__ import annotations

import dataclasses

import pytest

from capsule_evidence import produce as p

BOM = b"\xef\xbb\xbf"


def _input(**changes) -> p.Input:
    base = p.Input(
        action_id="json-rules",
        action_type=p.ActionType.FYI,
        operator="example-org",
        developer="example-agent@v1",
        timestamp="2026-10-01T08:00:00Z",
    )
    return dataclasses.replace(base, **changes)


def _nested(depth: int) -> str:
    """JSON text of arrays nested ``depth`` levels deep."""
    return "[" * depth + "]" * depth


def test_byte_order_mark_is_refused():
    built = p.build(_input())
    assert p.verify_capsule(built.json).ok
    for marked in (BOM + built.json, "\ufeff" + built.json.decode("utf-8")):
        with pytest.raises(ValueError, match="BOM"):
            p.decode_payload(marked)
        with pytest.raises(ValueError, match="BOM"):
            p.verify_capsule(marked)


def test_nesting_past_128_levels_is_refused_by_seal_and_verify():
    # The object around the arrays is one level.
    p.digest_json(p.decode_payload('{"x":' + _nested(127) + "}"))
    with pytest.raises(ValueError, match="nest"):
        p.digest_json(p.decode_payload('{"x":' + _nested(128) + "}"))

    built = p.build(_input(extensions=(p.Extension("deep", _nested(127)),)))
    assert p.verify_capsule(built.json).ok
    with pytest.raises(ValueError, match="nest"):
        p.build(_input(extensions=(p.Extension("deep", _nested(128)),)))

    # A Capsule one level too deep, made from the valid one: depth is the only
    # finding, before any other check.
    too_deep = built.json.replace(_nested(127).encode(), _nested(128).encode())
    with pytest.raises(p.Class1Error) as refused:
        p.verify_capsule(too_deep)
    assert [f.code for f in refused.value.result.findings] == ["verifier_internal_error"]
    # The bare decoder reads deeper than a Capsule may nest.
    assert p.decode_payload(too_deep)


@pytest.mark.parametrize("text", ["1.0", "1e0", "1.00000000000000001"])
def test_a_number_written_with_a_fraction_or_exponent_is_not_sealed(text):
    payload = p.decode_payload('{"x":[' + text + "]}")
    with pytest.raises(ValueError, match="float"):
        p.digest_json(payload)
    with pytest.raises(ValueError, match="float"):
        p.seal(p.SealInput(_input(), p.generate_signing_identity(), payload=payload))


def test_a_native_whole_number_digests_as_the_integer():
    assert p.digest_json({"x": 1.0}) == p.digest_json(p.decode_payload('{"x":1}'))


#: Sealed by capsule-evidence before this rule, from the payload text ``{"price":1.0}``.
SEALED_FROM_A_FRACTION = (
    b'{"action_id":"json-rules","action_type":"fyi","assurance":{"attestation_mode":"self_attested",'
    b'"effect_mode":"not_applicable","ledger_mode":"standalone"},"canonicalization_id":"jcs",'
    b'"capsule_id":"bb5d243eab98a5a08a21c86383e7b65396aaa120979731f60204a97d0f0247f7",'
    b'"developer":"example-agent@v1","format_version":"4","model_attestation":{"compute_attestation":'
    b'{"agent_input_digest":"ed5e399cb2eb7b4955d3c4a3692db0f618cb23217ac4b1abaeb88c31669d98d3"}},'
    b'"operator":"example-org","spec_version":"draft-mih-scitt-agent-action-capsule-05",'
    b'"timestamp":"2026-10-01T08:00:00Z"}'
)


def test_a_record_sealed_from_a_fraction_still_verifies():
    assert p.verify_capsule(SEALED_FROM_A_FRACTION).ok
    attestation = p.decode_payload(SEALED_FROM_A_FRACTION)["model_attestation"]["compute_attestation"]
    # Its input still matches as the integer it was digested as.
    assert attestation["agent_input_digest"] == p.digest_json({"price": 1})
