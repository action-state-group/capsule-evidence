# SPDX-License-Identifier: Apache-2.0
"""seal() states no decision the caller did not (capsule-evidence#1563)."""

from __future__ import annotations

import io

import pytest
from agent_action_capsule.contracts import InvariantError
from agent_action_capsule.verify import verify

from capsule_evidence import did, log, received, seal
from capsule_evidence import ledger as ledger_module
from capsule_evidence.builder import build_capsule
from capsule_evidence.core import _emit_capsule
from capsule_evidence.viewer import render_table

ACCEPTED = {"decision": "accept", "approver": "policy", "human_disposed": False, "verdict_class": "executed"}


def _seal(tmp_path, *payload, **kwargs):
    return seal(*(payload or ({"a": "1"},)), ledger=tmp_path / "ledger.jsonl", anchor=False, **kwargs).capsule


@pytest.mark.parametrize(
    "stated",
    [
        {},
        {"verdict": None},
        {"decision": None, "approver": None, "verdict": None},
        {"action_type": "fyi"},
    ],
)
def test_a_plain_seal_records_no_disposition(tmp_path, stated):
    capsule = _seal(tmp_path, **stated)
    assert "disposition" not in capsule
    assert capsule["action_type"] == "fyi"
    assert verify(capsule).ok


@pytest.mark.parametrize(
    ("stated", "want"),
    [
        ({"verdict": "executed"}, ACCEPTED),
        ({"verdict": "blocked"}, {**ACCEPTED, "verdict_class": "blocked"}),
        ({"decision": "accept"}, ACCEPTED),
        ({"decision": "reject"}, {**ACCEPTED, "decision": "reject"}),
        ({"decision": "accept", "approver": "human"}, {**ACCEPTED, "approver": "human"}),
        ({"decision": "reject", "approver": "human", "verdict": "blocked"},
         {**ACCEPTED, "decision": "reject", "approver": "human", "verdict_class": "blocked"}),
        ({"verdict": "executed", "disposition_authority": "grant-1"}, {**ACCEPTED, "authority": "grant-1"}),
    ],
)
def test_a_seal_that_states_something_is_unchanged(tmp_path, stated, want):
    capsule = _seal(tmp_path, **stated)
    assert capsule["disposition"] == want
    assert capsule["action_type"] == "decide"


@pytest.mark.parametrize(
    "stated",
    [
        {"approver": "human"},
        {"approver": "policy", "decision": None},
        {"approver": "human", "human_disposed": True},
        {"approver": "policy", "verdict": "blocked"},
    ],
)
@pytest.mark.parametrize("payload", [{"a": "1"}, did({"a": "1"})])
def test_an_approver_without_a_decision_is_refused(tmp_path, payload, stated):
    with pytest.raises(ValueError, match="approver needs a decision"):
        _seal(tmp_path, payload, **stated)
    assert not (tmp_path / "ledger.jsonl").exists()


def test_a_plain_decide_is_refused(tmp_path):
    with pytest.raises(ValueError, match="requires a disposition"):
        _seal(tmp_path, action_type="decide")


def test_a_confirmation_that_states_nothing_has_no_disposition(tmp_path):
    first = _seal(tmp_path, verdict="executed")
    capsule = _seal(tmp_path, confirms=first["capsule_id"], effect={"type": "write_po", "status": "confirmed", "irreversibility_class": "two_way"})
    assert "disposition" not in capsule
    assert capsule["action_type"] == "fyi"
    assert verify(capsule).ok


@pytest.mark.parametrize("stated", [
        {"disposition_authority": "grant-1"},
        {"disposition_authority": ""},
        {"human_disposed": True},
        {"payload_members": {"disposition": dict(ACCEPTED)}},
    ])
def test_a_plain_seal_that_would_lose_what_it_states_is_refused(tmp_path, stated):
    with pytest.raises((ValueError, InvariantError), match="disposition_authority|approver|would replace"):
        _seal(tmp_path, **stated)
    assert not (tmp_path / "ledger.jsonl").exists()


def test_other_callers_that_pass_none_are_still_refused(tmp_path):
    nothing = {"decision": None, "approver": None, "verdict": None}
    with pytest.raises(InvariantError):
        _emit_capsule("tool", ledger=tmp_path / "ledger.jsonl", anchor=False, **nothing)
    with pytest.raises(InvariantError):
        received(b"abc", type="example", ledger=tmp_path / "ledger.jsonl", anchor=False, **nothing)


def test_a_callers_own_value_cannot_drop_what_it_states(tmp_path):
    capsule = _seal(tmp_path, decision="reject", verdict=None, _states_nothing=True)
    assert capsule["disposition"]["decision"] == "reject"


def test_a_plain_slot_composition_records_no_disposition(tmp_path):
    ledger = tmp_path / "ledger.jsonl"
    capsule = seal(did({"a": "1"}), ledger=ledger, anchor=False).capsule
    assert "disposition" not in capsule
    assert '"disposition"' not in ledger.read_text()


def test_other_callers_of_the_same_code_are_unchanged(tmp_path):
    emitted = _emit_capsule("tool", ledger=tmp_path / "ledger.jsonl", anchor=False).capsule
    assert emitted["disposition"] == ACCEPTED
    assert build_capsule(operator="o", developer="d", default_disposition=True)["disposition"] == ACCEPTED


def test_a_log_entry_records_no_disposition(tmp_path):
    ledger = tmp_path / "ledger.jsonl"
    entry = log(b"a line", ledger=ledger, operator="o", developer="d").capsule
    assert "disposition" not in entry
    assert entry["action_type"] == "fyi"
    assert verify(entry).ok
    assert '"disposition"' not in ledger.read_text()


@pytest.mark.parametrize("read", ["view", "view_chains", "show"])
def test_the_ledger_readers_show_a_record_without_a_disposition(tmp_path, read):
    capsule = _seal(tmp_path)
    args = (capsule["capsule_id"],) if read == "show" else ()
    out = io.StringIO()
    getattr(ledger_module, read)(tmp_path / "ledger.jsonl", *args, out=out)
    assert out.getvalue()
    assert "policy" not in out.getvalue()


def test_the_viewer_table_shows_a_record_without_a_disposition(tmp_path):
    out = io.StringIO()
    render_table([_seal(tmp_path)], out=out)
    assert out.getvalue()
    assert "policy" not in out.getvalue()
