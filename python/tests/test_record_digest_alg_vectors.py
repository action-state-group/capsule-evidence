# SPDX-License-Identifier: Apache-2.0
"""agent-action-capsule's ``vectors/cnsa-sha384/record`` (python/v0.29.0) through
this package's readers of a record signature. This package does not implement
SHA-384 Capsules, so each case has its ``without_profile`` verdict: a signature
over the SHA-256 id says nothing of a record that declares another digest."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from agent_action_capsule import cosekey

from capsule_evidence._record_class import classify, held_apart
from capsule_evidence.disclose import Disclosure, verify_disclosure_detailed
from capsule_evidence.signing import verify_capsule_signature_tristate

CASES = json.loads((Path(__file__).parent / "data/aac-record-sha384/vectors.json").read_text(encoding="utf-8"))["cases"]


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_a_record_signature_has_the_shared_verdict_in_every_reader(case):
    record, want = case["record"], case["expected"]["without_profile"]
    keys = [cosekey.parse(bytes.fromhex(key)).pub for key in case["keys"]]

    verdict, _ = verify_capsule_signature_tristate(record, keys=keys)
    assert verdict.value == want
    # What `ledger view` counts and marks.
    assert (held_apart(record, keys) is None) is (want == "authored")
    (position,) = classify([record], {}, keys=keys)
    assert (position.apart is None) is (want == "authored")

    # The check of a disclosure's own record.
    sent = Disclosure(1, "auditor", (), {}, {}, {}, (), record)
    _, errors, _ = verify_disclosure_detailed(sent, keys=keys)
    assert ("disclosure record signature does not verify" in errors) is (want != "authored")
