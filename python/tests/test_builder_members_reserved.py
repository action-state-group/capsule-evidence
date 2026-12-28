# SPDX-License-Identifier: BSD-3-Clause
"""The builder's digest members cannot be passed in (capsule-evidence#1457)."""
from __future__ import annotations

import pytest

from capsule_evidence import log, received, seal

SEAL_NAMES = (
    "agent_input_digest",
    "agent_output_digest",
    "digest_salt",
    "agent_input_commitment",
    "agent_output_commitment",
)


@pytest.mark.parametrize("source", ["extra_compute", "model"])
@pytest.mark.parametrize("name", SEAL_NAMES)
def test_seal_refuses_a_builder_member(tmp_path, name, source):
    ledger = tmp_path / "ledger.jsonl"
    with pytest.raises(ValueError, match=f"{name} is written by the builder, not passed in {source}"):
        seal({"a": 1}, action="act", ledger=str(ledger), **{source: {name: "0" * 64}})
    assert not ledger.exists()


@pytest.mark.parametrize("name", ["log_digest", "digest_alg", *SEAL_NAMES])
def test_log_refuses_a_builder_member(tmp_path, name):
    with pytest.raises(ValueError, match=f"{name} is written by the builder"):
        log(b"bytes", action="act", ledger=str(tmp_path / "ledger.jsonl"), extra_compute={name: "x"})


@pytest.mark.parametrize("source", ["extra_compute", "model"])
@pytest.mark.parametrize("name", ["carried_artifact", "carried_input_digest"])
def test_received_refuses_a_member_it_writes(tmp_path, name, source):
    with pytest.raises(ValueError, match=f"{name} is written by the builder, not passed in {source}"):
        received(b"bytes", type="x.test/artifact", ledger=str(tmp_path / "ledger.jsonl"), **{source: {name: "x"}})


@pytest.mark.parametrize("call", [seal, log])
def test_members_given_as_pairs_are_refused_too(tmp_path, call):
    payload = {"a": 1} if call is seal else b"bytes"
    name = "agent_input_digest" if call is seal else "log_digest"
    with pytest.raises(ValueError, match=f"{name} is written by the builder"):
        call(payload, action="act", ledger=str(tmp_path / "ledger.jsonl"), extra_compute=[(name, "0" * 64)])
