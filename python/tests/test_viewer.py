# SPDX-License-Identifier: Apache-2.0
"""Tests for capsule_evidence.viewer — capsule-native ledger viewer.

Covers:
- _category(): rule_change for root memory_write, acknowledge_info_only for memory_delta, apply_candidate default
- _actor(): authority-grant root, REFUSED label, acted_under_authority, confirms, memory_delta, fallback
- render_table(): empty ledger, refusal marked with ⊛, verify column
- CLI default view: calls render_table, verify column populated
- ledger view --html and render_html are gone (moved to capsule-viewer)
- Works on wicket-style ledger (gate_checks in compute_attestation)
"""
from __future__ import annotations

import importlib.util
import io
import json
from types import SimpleNamespace

import pytest

from capsule_evidence import viewer
from capsule_evidence.viewer import _actor, _category, render_table

# ---------------------------------------------------------------------------
# _category
# ---------------------------------------------------------------------------


def test_category_rule_change():
    assert _category("memory_write", None, "approved") == "rule_change"


def test_category_memory_delta():
    assert _category("spend", "memory_delta", "approved") == "acknowledge_info_only"


def test_category_apply_candidate_default():
    assert _category("spend", None, "approved") == "apply_candidate"
    assert _category("spend", "acted_under_authority", "approved") == "apply_candidate"


# ---------------------------------------------------------------------------
# _actor
# ---------------------------------------------------------------------------


def _cap(**kw) -> dict:
    base: dict = {"operator": "acme-co", "developer": "agent@v1"}
    base.update(kw)
    return base


def test_actor_authority_grant():
    cap = _cap(effect={"type": "memory_write"})
    assert "authority-grant" in _actor(cap, "confirmed", "approved", None, None)


def test_actor_refused():
    cap = _cap()
    result = _actor(cap, "planned", "denied", "acted_under_authority", "aabbccdd1234")
    assert "REFUSED" in result
    assert "aabbccdd" in result


def test_actor_acted_under_authority():
    cap = _cap()
    result = _actor(cap, "confirmed", "approved", "acted_under_authority", "aabbccdd1234")
    assert "↑ grant:aabbccdd" in result
    assert "REFUSED" not in result


def test_actor_confirms():
    cap = _cap()
    result = _actor(cap, "confirmed", "approved", "confirms", "aabbccdd1234")
    assert "dispatched:aabbccdd" in result
    assert "confirmed" in result


def test_actor_confirms_link_without_a_confirmed_effect():
    result = _actor(_cap(), "dispatched", "approved", "confirms", "aabbccdd1234")
    assert result == "agent [↑ dispatched:aabbccdd]"


def test_a_confirmed_status_with_no_response_digest_is_not_applied():
    row = viewer._row(
        {"capsule_id": "ab" * 32, "effect": {"type": "write_order", "status": "confirmed", "irreversibility_class": "two_way"}, "chain": {"relation": "confirms", "parent_capsule_id": "cd" * 32}}
    )
    assert row["effect_status"] == "dispatched_unconfirmed"
    assert "(confirmed)" not in row["actor"]


def test_a_raw_status_of_applied_is_not_shown_as_applied():
    row = viewer._row({"capsule_id": "ab" * 32, "effect": {"type": "write_order", "status": "applied", "response_digest": "cd" * 32, "irreversibility_class": "two_way"}})
    assert row["effect_status"] == "dispatched_unconfirmed"


def test_actor_memory_delta():
    cap = _cap()
    result = _actor(cap, "confirmed", "approved", "memory_delta", "aabbccdd1234")
    assert "memory-delta" in result


def test_actor_fallback():
    cap = _cap()
    result = _actor(cap, "confirmed", "approved", None, None)
    assert result == "agent@v1"


def test_actor_fallback_no_developer():
    cap = {"operator": "acme-co"}
    result = _actor(cap, "confirmed", "approved", None, None)
    assert result == "agent"


# ---------------------------------------------------------------------------
# Capsule fixture helpers
# ---------------------------------------------------------------------------


def _make_capsule(
    cid: str = "aaaa",
    action: str = "write_po",
    verdict: str = "executed",
    decision: str = "approved",
    effect_type: str = "spend",
    effect_status: str = "confirmed",
    chain_relation: str | None = None,
    chain_parent: str | None = None,
    gate_checks: list | None = None,
) -> dict:
    cap: dict = {
        "capsule_id": cid,
        "action_id": f"{action}/v1",
        "operator": "acme-co",
        "developer": "agent@v1",
        "ts": "2026-07-06T00:00:00Z",
        "effect": {"type": effect_type, "status": effect_status, "irreversibility_class": "two_way"},
        "disposition": {"decision": decision, "verdict_class": verdict},
    }
    if chain_relation or chain_parent:
        cap["chain"] = {"relation": chain_relation, "parent_capsule_id": chain_parent}
    if gate_checks is not None:
        cap.setdefault("model_attestation", {})["compute_attestation"] = {
            "gate_checks": gate_checks
        }
    return cap


# ---------------------------------------------------------------------------
# render_table
# ---------------------------------------------------------------------------


def test_render_table_empty():
    out = io.StringIO()
    render_table([], out=out, path="test.jsonl")
    assert "empty" in out.getvalue()


def test_render_table_refusal_marked():
    caps = [
        _make_capsule("bbbb", verdict="blocked", decision="denied", effect_status="planned"),
    ]
    out = io.StringIO()
    render_table(caps, out=out)
    text = out.getvalue()
    assert "⊛" in text  # refusal marker


def test_render_table_no_refusal_marker_for_executed():
    caps = [_make_capsule("cccc", verdict="executed", decision="approved")]
    out = io.StringIO()
    render_table(caps, out=out)
    text = out.getvalue()
    assert "⊛" not in text


def test_render_table_verify_column_present():
    caps = [_make_capsule("dddd")]
    out = io.StringIO()
    render_table(caps, out=out)
    assert "verify" in out.getvalue()


def test_render_table_verify_ok_shown():
    caps = [_make_capsule("eeee")]

    class _FakeResult:
        ok = True
        capsule_id = "eeee"

    out = io.StringIO()
    render_table(caps, verify_results=[_FakeResult()], out=out)
    assert "✓" in out.getvalue()


def test_render_table_verify_fail_shown():
    caps = [_make_capsule("ffff")]

    class _FakeResult:
        ok = False
        capsule_id = "ffff"

    out = io.StringIO()
    render_table(caps, verify_results=[_FakeResult()], out=out)
    assert "✗" in out.getvalue()


def test_render_table_actor_lineage_label():
    caps = [
        _make_capsule(
            "gggg",
            chain_relation="acted_under_authority",
            chain_parent="aabbccdd1234",
        )
    ]
    out = io.StringIO()
    render_table(caps, out=out)
    assert "↑ grant:aabbccdd" in out.getvalue()


def test_render_table_chain_label_shown():
    caps = [
        _make_capsule(
            "hhhh",
            chain_relation="confirms",
            chain_parent="1234567890ab",
        )
    ]
    out = io.StringIO()
    render_table(caps, out=out)
    text = out.getvalue()
    assert "12345678" in text  # chain parent short


# ---------------------------------------------------------------------------
# CLI integration
# ---------------------------------------------------------------------------


@pytest.fixture()
def wicket_ledger(tmp_path):
    """A JSONL ledger with one passing and one blocked capsule."""
    caps = [
        _make_capsule(
            "ssss1234",
            gate_checks=[{"name": "AmountUnderCap", "passed": True, "reason": None}],
        ),
        _make_capsule(
            "tttt1234",
            verdict="blocked",
            decision="denied",
            effect_status="planned",
            gate_checks=[{"name": "AmountUnderCap", "passed": False, "reason": "over cap"}],
        ),
    ]
    path = tmp_path / "ledger.jsonl"
    with open(path, "w") as fh:
        for cap in caps:
            fh.write(json.dumps(cap) + "\n")
    return path


def test_cli_default_view_enhanced(wicket_ledger, capsys):
    from capsule_evidence.cli import main

    rc = main(["ledger", "view", str(wicket_ledger)])
    assert rc == 0
    captured = capsys.readouterr()
    assert "⊛" in captured.out  # refusal marker for blocked capsule
    assert "verify" in captured.out


def test_the_html_pages_moved_to_capsule_viewer(wicket_ledger, capsys):
    """``ledger view --html`` and ``render_html`` are capsule-viewer's
    (``python -m capsule_viewer.ledger``), and so is ``report``; the terminal
    table stays."""
    from capsule_evidence.cli import main

    with pytest.raises(SystemExit) as exc:
        main(["ledger", "view", str(wicket_ledger), "--html", "out.html"])
    assert exc.value.code == 2
    assert "--html" in capsys.readouterr().err
    assert not hasattr(viewer, "render_html") and viewer.__all__ == ["render_table"]
    # So did the evidence report page (python -m capsule_viewer.evidence_report).
    with pytest.raises(SystemExit) as exc:
        main(["report", str(wicket_ledger)])
    assert exc.value.code == 2
    assert importlib.util.find_spec("capsule_evidence.evidence_report") is None


def _quickstart_seal(ledger, **over):
    """The README quickstart's seal() call, into ``ledger``."""
    from capsule_evidence import seal

    return seal(
        {"vendor": "Frobozz Supply", "total": "1240.19"},
        action="write_order",
        operator="acme-co",
        developer="po-agent@v1",
        agent_output={"po_id": "PO-7781"},
        model={"provider": "anthropic", "model_id": "claude-sonnet-4-6"},
        ledger=ledger,
        witness=False,
        **over,
    )


def test_quickstart_view_never_calls_a_dispatched_effect_applied(tmp_path, capsys):
    from capsule_evidence.cli import main

    ledger = str(tmp_path / "capsule-ledger")
    sent = _quickstart_seal(ledger, verdict="executed", effect={"type": "write_order", "status": "dispatched", "irreversibility_class": "two_way"})
    assert main(["ledger", "view", ledger]) == 0
    row = next(line for line in capsys.readouterr().out.splitlines() if sent.capsule_id[:14] in line)
    assert "write_order:dispatched_unconfirmed" in row
    assert "applied" not in row

    confirmed = _quickstart_seal(
        ledger,
        verdict="confirmed",
        effect={"type": "write_order", "status": "confirmed", "irreversibility_class": "two_way"},
        confirms=sent.capsule_id,
    )
    assert main(["ledger", "view", ledger]) == 0
    lines = capsys.readouterr().out.splitlines()
    first = next(line for line in lines if line.split()[:1] == [sent.capsule_id[:14]])
    second = next(line for line in lines if line.split()[:1] == [confirmed.capsule_id[:14]])
    # The confirmation does not rewrite what the first record says.
    assert "write_order:dispatched_unconfirmed" in first
    assert "write_order:applied" in second


# ---------------------------------------------------------------------------
# A changed record whose fields were retyped (#835)
# ---------------------------------------------------------------------------

_RETYPED = [
    ("effect", "not-an-object"),
    ("disposition", ["x"]),
    ("chain", 7),
    ("model_attestation", "not-an-object"),
    ("action_id", 12),
    ("operator", {"a": 1}),
    ("developer", ["d"]),
    ("effect", {"status": ["x"], "type": 7, "irreversibility_class": "two_way"}),
    ("disposition", {"verdict_class": 3, "decision": 4}),
    ("chain", {"relation": 5, "parent_capsule_id": 6}),
    ("model_attestation", {"compute_attestation": "not-an-object"}),
]


def _retyped_ledger(tmp_path, monkeypatch, field, value):
    from capsule_evidence import seal

    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    path = tmp_path / "ledger.jsonl"
    cid = seal({"n": 0}, action="write_order", operator="acme-co", developer="po@v1", ledger=path).capsule_id
    line = json.loads(path.read_text().split("\n")[0])
    # The line holds the capsule as a dict in `capsule` or at the top level.
    target = line.get("capsule") if isinstance(line.get("capsule"), dict) else line
    target[field] = value
    path.write_text(json.dumps(line) + "\n")
    return path, cid


@pytest.mark.parametrize(("field", "value"), _RETYPED)
def test_ledger_view_prints_a_retyped_record_with_its_failure_line(tmp_path, monkeypatch, capsys, field, value):
    from capsule_evidence.cli import main

    path, cid = _retyped_ledger(tmp_path, monkeypatch, field, value)
    try:
        main(["ledger", "view", str(path)])
    except SystemExit:
        pass
    out = capsys.readouterr().out
    assert cid[:12] in out
    assert "✗" in out, out


@pytest.mark.parametrize(("field", "value"), _RETYPED)
def test_ledger_show_prints_a_retyped_record_with_its_failure_line(tmp_path, monkeypatch, capsys, field, value):
    from capsule_evidence.cli import main

    path, cid = _retyped_ledger(tmp_path, monkeypatch, field, value)
    try:
        main(["ledger", "show", str(path), cid[:12]])
    except SystemExit:
        pass
    out = capsys.readouterr().out
    assert "this record fails verification" in out, out
    assert f"capsule {cid}" in out


def test_ledger_show_keeps_a_retyped_compute_attestation_visible(tmp_path, monkeypatch, capsys):
    from capsule_evidence.cli import main

    path, cid = _retyped_ledger(tmp_path, monkeypatch, "model_attestation", {"compute_attestation": "changed-value"})
    try:
        main(["ledger", "show", str(path), cid[:12]])
    except SystemExit:
        pass
    assert "changed-value" in capsys.readouterr().out


@pytest.mark.parametrize("value", [False, 0, [], ""])
def test_ledger_show_keeps_an_empty_retyped_block_visible(tmp_path, monkeypatch, capsys, value):
    from capsule_evidence.cli import main

    path, cid = _retyped_ledger(tmp_path, monkeypatch, "model_attestation", {"compute_attestation": value})
    try:
        main(["ledger", "show", str(path), cid[:12]])
    except SystemExit:
        pass
    out = capsys.readouterr().out
    assert "compute_attestation:" in out
    assert (f"    {value}" if isinstance(value, str) else f"    {value!r}") in out


def test_ledger_view_shows_a_refusal_beside_what_became_of_the_action(tmp_path, capsys):
    from capsule_evidence.adapters.mcp import MCPCapsuleEmitter
    from capsule_evidence.cli import main
    from capsule_evidence.constraints.apache import AmountUnderCap
    from capsule_evidence.gate import GateBlockedError, gate_and_emit

    ledger = tmp_path / "ledger.jsonl"
    emitter = MCPCapsuleEmitter(operator="acme", developer="agent@v1", ledger=ledger, anchor=False)

    @emitter.tool(constraints=[AmountUnderCap(100)], on_block=lambda action, gate: None)
    def pay(amount: int) -> dict:
        return {"paid": amount}

    pay(amount=50)
    with pytest.raises(GateBlockedError):
        pay(amount=5000)
    gate_and_emit("ship", [AmountUnderCap(100)], {"amount": 5000}, None, emitter, on_block=lambda a, g: None, ran=True)
    emitter.emit_capsule("send", verdict="errored", effect={"type": "send", "status": "failed", "irreversibility_class": "two_way"})
    capsys.readouterr()
    main(["ledger", "view", str(ledger)])
    lines = capsys.readouterr().out.strip().splitlines()
    assert lines[-1] == "dispatched_unconfirmed: the call went out; whether it took effect is not known."
    allowed, stopped, refused, failed = lines[-6:-2]
    assert "blocked" in stopped and "pay:" in stopped and "executed" not in stopped and stopped.startswith("⊛")
    assert "executed, policy refused  ship:dispatched_unconfirmed" in refused and refused.startswith("⊛")
    assert "refused" not in allowed and not allowed.startswith("⊛")
    assert "send:failed" in failed and "rejected" not in failed


@pytest.mark.parametrize("link", ["chain", "call id"])
def test_a_later_record_that_fails_verification_is_not_quoted(tmp_path, link):
    from capsule_evidence.adapters._base import CapsuleEmitterBase

    e = CapsuleEmitterBase(operator="acme", developer="a@v1", ledger=tmp_path / "ledger.jsonl", anchor=False)
    call = {"openai_tool_call_id": "c1"} if link == "call id" else {}
    first = e.emit_capsule("pay", effect={"type": "pay", "status": "dispatched", "irreversibility_class": "two_way"},
                           extra_compute={"openai_span_no_output": True, **call}).capsule
    later = e.emit_capsule("pay", verdict="blocked", effect={"type": "pay", "status": "planned", "irreversibility_class": "two_way"}, extra_compute=call,
                           prior_capsule_id=first["capsule_id"] if link == "chain" else None).capsule
    for ok in (True, False):
        out = io.StringIO()
        results = [SimpleNamespace(capsule_id=r["capsule_id"], ok=o) for r, o in ((first, True), (later, ok))]
        render_table([first, later], verify_results=results, out=out)
        assert "the listener cannot tell whether the call went out." in out.getvalue()
        assert ("A later record" in out.getvalue()) is ok


def test_view_points_to_a_later_record_and_scopes_the_general_line(tmp_path, capsys):
    from capsule_evidence.adapters._base import CapsuleEmitterBase
    from capsule_evidence.cli import main

    ledger = tmp_path / "ledger.jsonl"

    def seal(developer, status, verdict="executed", **notes):
        e = CapsuleEmitterBase(operator="acme", developer=developer, ledger=ledger, anchor=False)
        return e.emit_capsule("pay", verdict=verdict, effect={"type": "pay", "status": status, "irreversibility_class": "two_way"},
                              extra_compute=notes).capsule_id[:14]

    first = seal("a@v1", "dispatched", openai_span_no_output=True, openai_tool_call_id="c1")
    seal("b@v1", "planned", "blocked", openai_tool_call_id="c1")  # another agent's call
    second = seal("b@v1", "dispatched", openai_span_no_output=True, openai_tool_call_id="c2")
    later = seal("b@v1", "planned", "blocked", openai_tool_call_id="c2")
    seal("a@v1", "dispatched", "errored")
    capsys.readouterr()
    main(["ledger", "view", str(ledger)])
    lines = [x for x in capsys.readouterr().out.splitlines() if x][-3:]
    seal("a@v1", "dispatched", openai_outcome_unknown=True)  # it went out: the general line is right for it
    capsys.readouterr()
    main(["ledger", "view", str(ledger)])
    assert [x for x in capsys.readouterr().out.splitlines() if x][-3:] == lines
    cannot = "the listener cannot tell whether the call went out."
    assert lines == [
        f"{first}: {cannot}",
        f"{second}: {cannot} A later record with the same call id, {later}, says blocked, pending.",
        "dispatched_unconfirmed in the other rows: the call went out; whether it took effect is not known.",
    ]


def test_an_errored_record_without_an_effect_does_not_read_as_nothing_happened(tmp_path, capsys, monkeypatch):
    """The listeners' record of a failed run before 0.28.0. A null effect is another
    record, which the verifier refuses, and gets no label here."""
    record = {"capsule_id": "a" * 64, "action_id": "crew_kickoff_failed/1", "operator": "acme",
              "disposition": {"decision": "accept", "verdict_class": "errored"}}
    assert viewer._row(record)["effect_status"] == "dispatched_unconfirmed"
    assert viewer._row({**record, "effect": None})["effect_status"] == ""
    ran = {**record, "disposition": {"decision": "accept", "verdict_class": "executed"}}
    assert viewer._row(ran)["effect_status"] == ""

    from agent_action_capsule.canonical import compute_capsule_id
    from agent_action_capsule.parse import Capsule

    from capsule_evidence import seal
    from capsule_evidence.cli import main

    # As a library wrote it that did not yet refuse such a record.
    monkeypatch.setattr(Capsule, "seal", lambda self: {**self.to_dict(), "capsule_id": compute_capsule_id(self.to_dict())})
    monkeypatch.setattr("capsule_evidence.builder._require_errored_effect", lambda effect, disposition: None)
    monkeypatch.setattr("capsule_evidence.core._require_errored_status", lambda verdict, effect: None)
    ledger = tmp_path / "ledger"
    failed = seal(None, action="crew_kickoff_failed", operator="acme", verdict="errored", anchor=False, ledger=ledger)
    done = seal(None, action="crew_kickoff_completed", operator="acme", anchor=False, ledger=ledger)
    capsys.readouterr()
    main(["ledger", "view", str(ledger)])
    lines = capsys.readouterr().out.strip().splitlines()
    assert ["dispatched_unconfirmed" in line for line in lines[-4:-2]] == [True, False]
    assert lines[-1] == "dispatched_unconfirmed: the call went out; whether it took effect is not known."

    said = "No effect is stated. The action ended in an error; whether it took effect is not known."
    main(["ledger", "show", str(ledger), failed.capsule["capsule_id"]])
    assert said in capsys.readouterr().out
    main(["ledger", "show", str(ledger), done.capsule["capsule_id"]])
    assert said not in capsys.readouterr().out
