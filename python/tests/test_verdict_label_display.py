# SPDX-License-Identifier: Apache-2.0
"""Adjudications and log entries carry no verdict_class. An adjudication's
decision, and that of a log entry of an earlier release, is "accept"; a log
entry has none now. The three readers that fall back to the decision (terminal
table, verification-comment row, permalink summary) must label them by record
type instead, never "accept"."""
from __future__ import annotations

import io

import pytest

from capsule_evidence import log
from capsule_evidence.adjudication import contradicted, seal_adjudication
from capsule_evidence.core import _emit_capsule
from capsule_evidence.display import verdict_label
from capsule_evidence.permalink import summarize
from capsule_evidence.verification_comment import _row as comment_row
from capsule_evidence.viewer import render_table

CONTRADICTED = contradicted("owner-b")


@pytest.fixture(scope="module")
def records(tmp_path_factory):
    ledger = tmp_path_factory.mktemp("display") / "ledger"
    half_a = _emit_capsule(action="serve_a", operator="example-org", developer="agent@v1",
                           anchor=False, ledger=ledger)
    half_b = _emit_capsule(action="serve_b", operator="example-org", developer="agent@v1",
                           anchor=False, ledger=ledger)
    adjudication = seal_adjudication(
        half_a.capsule_id, half_b.capsule_id, CONTRADICTED,
        margin=0.5, margin_tau=0.9, ledger=ledger, operator="example-org", developer="referee@v1",
    ).capsule
    log_entry = log(b"an event", ledger=ledger, witness=False).capsule
    plain = half_a.capsule
    earlier_log = dict(log_entry, disposition={"decision": "accept", "approver": "policy", "human_disposed": False})
    for cap in (adjudication, earlier_log):
        assert "verdict_class" not in cap["disposition"]
        assert cap["disposition"]["decision"] == "accept"
    assert "disposition" not in log_entry
    return {"adjudication": adjudication, "log": log_entry, "earlier log": earlier_log, "plain": plain}


EXPECTED = {"adjudication": CONTRADICTED, "log": "logged", "earlier log": "logged"}


@pytest.mark.parametrize("kind", list(EXPECTED))
def test_viewer_labels_by_record_type(records, kind):
    out = io.StringIO()
    render_table([records[kind]], out=out)
    # the table truncates the verdict column, so check the label's first word
    assert EXPECTED[kind].split(":")[0] in out.getvalue()
    assert "accept" not in out.getvalue()


@pytest.mark.parametrize("kind", list(EXPECTED))
def test_comment_row_labels_by_record_type(records, kind):
    row = comment_row(1, records[kind])
    assert f"| {EXPECTED[kind]} |" in row
    assert "accept" not in row


@pytest.mark.parametrize("kind", list(EXPECTED))
def test_permalink_summary_labels_by_record_type(records, kind):
    line = summarize([records[kind]])
    assert EXPECTED[kind] in line
    assert "accept" not in line


def test_registered_verdict_class_still_wins(records):
    assert verdict_label(records["plain"]) == "executed"


def test_other_capsules_without_verdict_class_fall_back_to_decision(records):
    capsule = dict(records["plain"], disposition={"decision": "reject", "approver": "policy"})
    assert verdict_label(capsule) == "reject"


def test_log_label_is_never_written_to_the_capsule(records):
    assert "logged" not in str(records["log"])


def test_adjudication_label_is_one_line_and_survives_a_malformed_block(records):
    hostile = contradicted("a|b\nsecond line")
    capsule = {"disposition": {"decision": "accept"}, "chain": {"relation": "adjudicates"},
               "model_attestation": {"compute_attestation": {"adjudication": {"verdict": hostile}}}}
    assert verdict_label(capsule) == "contradicted:a|b second line"
    assert "\n" not in comment_row(1, capsule) and "a\\|b" in comment_row(1, capsule)
    assert "\n" not in summarize([capsule])
    # a record from an earlier release whose adjudication block is not a dict
    capsule["model_attestation"]["compute_attestation"]["adjudication"] = "corroborated"
    assert verdict_label(capsule) == "adjudication"


@pytest.mark.parametrize(
    "disposition, label",
    [
        ({"decision": "reject", "approver": "policy", "verdict_class": "executed"}, "executed, policy refused"),
        ({"decision": "reject", "approver": "human", "verdict_class": "errored"}, "errored, human refused"),
        ({"decision": "reject", "approver": ["policy"], "verdict_class": "executed"}, "executed, refused"),
        ({"decision": "reject", "approver": "policy", "verdict_class": "blocked"}, "blocked"),
        ({"decision": "accept", "approver": "policy", "verdict_class": "executed"}, "executed"),
    ],
)
def test_a_refused_action_that_ran_shows_both_facts(disposition, label):
    capsule = {"capsule_id": "ab" * 32, "action_id": "pay/1", "disposition": disposition}
    assert verdict_label(capsule) == label
    assert f"| {label} |" in comment_row(1, capsule)
    assert label in summarize([capsule])
