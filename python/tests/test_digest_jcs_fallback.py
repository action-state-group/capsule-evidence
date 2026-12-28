# SPDX-License-Identifier: Apache-2.0
"""A committed digest is plain JCS of the value, also for a payload holding a
value JSON has no type for."""
import datetime
import hashlib

import pytest
from agent_action_capsule.canonical import jcs, json_digest

from capsule_evidence.core import _digest

_DAY = datetime.date(2026, 1, 2)


def test_a_payload_holding_a_non_json_value_is_digested_as_plain_jcs():
    # JCS of the JSON value the fallback makes, so a holder of that JSON
    # verifies it: nulls, empty containers and non-ASCII too.
    value = {"when": _DAY, "none": None, "empty": [], "name": "é", "pair": (1, 2)}
    as_json = {"when": "2026-01-02", "none": None, "empty": [], "name": "é", "pair": [1, 2]}
    assert _digest(value) == json_digest(as_json)
    assert _digest(value, "salt") == hashlib.sha256(jcs(as_json) + b"|salt").hexdigest()


def test_a_salted_digest_is_the_same_plain_jcs_followed_by_the_salt():
    value = {"none": None, "empty": {}}
    assert _digest(value, "salt") == hashlib.sha256(jcs(value) + b"|salt").hexdigest()


@pytest.mark.parametrize("odd", [2**70, "\ud800", "\ud800\udc00", {"\ud800\udc00": 1, "\U00010000": 2}])
def test_a_value_jcs_refuses_is_refused_beside_a_non_json_one_too(odd):
    with pytest.raises(ValueError):
        _digest({"when": _DAY, "odd": odd})
