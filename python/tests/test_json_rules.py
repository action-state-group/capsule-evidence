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
