# SPDX-License-Identifier: Apache-2.0
"""Tests for the capsule-evidence gate (wicket) module.

Covers:
- run_gate: all pass -> GateResult.passed True
- run_gate: one fail -> GateResult.passed False, reason captured in CheckResult
- gate_and_emit pass case: emitter.emit_capsule called with verdict="executed", gate_checks in capsule
- gate_and_emit block + no callback: raises GateBlockedError
- gate_and_emit records what happened for ran=True, ran=False and ran left out
- a failed check is recorded before the callback or GateBlockedError, and a sealing
  failure changes neither
- Constraint protocol: duck-typed class satisfies isinstance(obj, Constraint)
- AmountUnderCap: under cap -> (True, None); over cap -> (False, reason_str)
- VendorKnown: known -> (True, None); unknown -> (False, reason_str)
- MCP adapter: @emitter.tool(constraints=[AmountUnderCap(5000)]) passing input -> gate_checks in capsule
- MCP adapter: a check that fails or raises stops the call, sync and async, with and without a
  callback, also when the callback or the record fails; the record says blocked
"""
from __future__ import annotations

import asyncio
import collections
import functools
import warnings

import pytest

from capsule_evidence import gate, read_ledger
from capsule_evidence.adapters.mcp import MCPCapsuleEmitter
from capsule_evidence.constraints.apache import AmountUnderCap, VendorKnown
from capsule_evidence.gate import (
    Constraint,
    GateBlockedError,
    GateResult,
    gate_and_emit,
    run_gate,
)
from capsule_evidence.verification import verify_capsule as verify

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _emitter(tmp_path, **kw) -> MCPCapsuleEmitter:
    return MCPCapsuleEmitter(
        operator="test-org",
        developer="agent@v1",
        ledger=tmp_path / "ledger.jsonl",
        anchor=False,
        **kw,
    )


def _ca(emitter: MCPCapsuleEmitter) -> dict:
    return emitter.last.capsule["model_attestation"]["compute_attestation"]


# ---------------------------------------------------------------------------
# Simple constraint fixtures
# ---------------------------------------------------------------------------


class _AlwaysPass:
    name = "always_pass"

    def check(self, inputs, output):
        return (True, None)


class _AlwaysFail:
    name = "always_fail"

    def check(self, inputs, output):
        return (False, "deliberate failure")


class _Raises:
    name = "raises_on_check"

    def check(self, inputs, output):
        raise RuntimeError("boom")


# ---------------------------------------------------------------------------
# run_gate: basic pass / fail
# ---------------------------------------------------------------------------


def test_run_gate_all_pass():
    """All-pass constraints -> GateResult.passed is True."""
    result = run_gate([_AlwaysPass(), _AlwaysPass()], inputs={}, output=None)
    assert result.passed is True
    assert all(r.passed for r in result.results)
    assert len(result.results) == 2


def test_run_gate_one_fail():
    """One failing constraint -> GateResult.passed is False."""
    result = run_gate([_AlwaysPass(), _AlwaysFail()], inputs={}, output=None)
    assert result.passed is False


def test_run_gate_fail_reason_captured():
    """Failing constraint's reason is captured in CheckResult."""
    result = run_gate([_AlwaysFail()], inputs={}, output=None)
    assert len(result.results) == 1
    cr = result.results[0]
    assert cr.name == "always_fail"
    assert cr.passed is False
    assert "deliberate failure" in (cr.reason or "")


def test_run_gate_empty_constraints():
    """Zero constraints -> trivially passes."""
    result = run_gate([], inputs={"amount": 1e9}, output=None)
    assert result.passed is True
    assert result.results == []


def test_run_gate_constraint_raises_treated_as_fail():
    """A constraint that raises is treated as a failure, not a crash."""
    result = run_gate([_Raises()], inputs={}, output=None)
    assert result.passed is False
    assert result.results[0].reason is not None
    assert "boom" in result.results[0].reason


def test_run_gate_all_evaluated_no_short_circuit():
    """All constraints run even when an earlier one fails."""
    result = run_gate(
        [_AlwaysFail(), _AlwaysPass(), _AlwaysFail()],
        inputs={},
        output=None,
    )
    assert len(result.results) == 3
    names = [r.name for r in result.results]
    assert "always_pass" in names


# ---------------------------------------------------------------------------
# GateResult helpers
# ---------------------------------------------------------------------------


def test_gate_result_to_gate_checks_serialises():
    """to_gate_checks() returns a list of dicts with name/passed(/reason)."""
    result = run_gate([_AlwaysPass(), _AlwaysFail()], inputs={}, output=None)
    checks = result.to_gate_checks()
    assert len(checks) == 2
    assert all(isinstance(c, dict) for c in checks)
    assert all("name" in c and "passed" in c for c in checks)
    # Passing check should not have 'reason' key (or reason is None)
    passing = next(c for c in checks if c["passed"])
    assert "reason" not in passing or passing.get("reason") is None
    # Failing check should have reason
    failing = next(c for c in checks if not c["passed"])
    assert "reason" in failing
    assert failing["reason"] is not None


# ---------------------------------------------------------------------------
# gate_and_emit: pass case
# ---------------------------------------------------------------------------


def test_gate_and_emit_pass_calls_emit_with_executed(tmp_path):
    """All constraints pass -> emit_capsule called with verdict='executed'."""
    emitter = _emitter(tmp_path)
    output = gate_and_emit(
        action="write_po",
        constraints=[_AlwaysPass()],
        inputs={"vendor": "Acme", "amount": 100},
        output={"po_id": "PO-001"},
        emitter=emitter,
    )
    assert output == {"po_id": "PO-001"}  # pass-through
    assert emitter.last is not None
    assert emitter.last.capsule["disposition"]["verdict_class"] == "executed"


def test_gate_and_emit_pass_gate_checks_in_compute_attestation(tmp_path):
    """Passed gate puts gate_checks into compute_attestation."""
    emitter = _emitter(tmp_path)
    gate_and_emit(
        action="write_po",
        constraints=[_AlwaysPass()],
        inputs={"vendor": "Acme"},
        output=None,
        emitter=emitter,
    )
    ca = _ca(emitter)
    assert "gate_checks" in ca
    checks = ca["gate_checks"]
    assert isinstance(checks, list)
    assert len(checks) == 1
    assert checks[0]["name"] == "always_pass"
    assert checks[0]["passed"] is True


def test_gate_and_emit_pass_capsule_verifies(tmp_path):
    """Passed gate seals a verifiable capsule."""
    emitter = _emitter(tmp_path)
    gate_and_emit(
        action="write_po",
        constraints=[_AlwaysPass()],
        inputs={"vendor": "Acme", "amount": 100},
        output={"status": "ok"},
        emitter=emitter,
    )
    assert verify(emitter.last.capsule).ok


# ---------------------------------------------------------------------------
# gate_and_emit: blocked, no callback -> GateBlockedError
# ---------------------------------------------------------------------------


def test_gate_and_emit_block_no_callback_raises(tmp_path):
    """Blocked gate + no on_block -> raises GateBlockedError."""
    emitter = _emitter(tmp_path)
    with pytest.raises(GateBlockedError) as exc_info:
        gate_and_emit(
            action="write_po",
            constraints=[_AlwaysFail()],
            inputs={"vendor": "EvilCorp", "amount": 9999},
            output=None,
            emitter=emitter,
            on_block=None,
        )
    err = exc_info.value
    assert err.action == "write_po"
    assert err.gate_result.passed is False


# ---------------------------------------------------------------------------
# gate_and_emit: blocked + callback
# ---------------------------------------------------------------------------


def test_gate_and_emit_block_with_callback_fires_callback(tmp_path):
    """Blocked gate + on_block -> callback is called."""
    emitter = _emitter(tmp_path)
    callback_calls: list[tuple] = []

    def _on_block(action, gate_result):
        callback_calls.append((action, gate_result))

    gate_and_emit(
        action="write_po",
        constraints=[_AlwaysFail()],
        inputs={},
        output=None,
        emitter=emitter,
        on_block=_on_block,
    )

    assert len(callback_calls) == 1
    assert callback_calls[0][0] == "write_po"
    assert isinstance(callback_calls[0][1], GateResult)
    assert callback_calls[0][1].passed is False


def test_gate_and_emit_block_with_callback_gate_checks_in_capsule(tmp_path):
    """Blocked capsule carries gate_checks in compute_attestation."""
    emitter = _emitter(tmp_path)

    gate_and_emit(
        action="write_po",
        constraints=[_AlwaysFail()],
        inputs={"vendor": "EvilCorp"},
        output=None,
        emitter=emitter,
        on_block=lambda a, gr: None,
    )

    ca = _ca(emitter)
    assert "gate_checks" in ca
    checks = ca["gate_checks"]
    assert len(checks) == 1
    assert checks[0]["passed"] is False


def test_gate_and_emit_block_returns_output(tmp_path):
    """Blocked gate with callback returns output unchanged."""
    emitter = _emitter(tmp_path)
    result = gate_and_emit(
        action="write_po",
        constraints=[_AlwaysFail()],
        inputs={},
        output={"status": "pending"},
        emitter=emitter,
        on_block=lambda a, gr: None,
    )
    assert result == {"status": "pending"}


# ---------------------------------------------------------------------------
# Constraint protocol: duck-typing
# ---------------------------------------------------------------------------


def test_constraint_protocol_duck_type_passes():
    """A duck-typed class with name + check() satisfies isinstance(obj, Constraint)."""
    assert isinstance(_AlwaysPass(), Constraint)
    assert isinstance(_AlwaysFail(), Constraint)


def test_constraint_protocol_rejects_missing_check():
    """An object missing check() does NOT satisfy Constraint."""
    class _NoCheck:
        name = "no_check"

    assert not isinstance(_NoCheck(), Constraint)


def test_constraint_protocol_rejects_missing_name():
    """An object missing name does NOT satisfy Constraint."""
    class _NoName:
        def check(self, inputs, output):
            return (True, None)

    assert not isinstance(_NoName(), Constraint)


# ---------------------------------------------------------------------------
# AmountUnderCap
# ---------------------------------------------------------------------------


def test_amount_under_cap_passes():
    """AmountUnderCap: amount < cap -> (True, None)."""
    c = AmountUnderCap(5000)
    ok, reason = c.check({"amount": 1200}, None)
    assert ok is True
    assert reason is None


def test_amount_under_cap_fails():
    """AmountUnderCap: amount >= cap -> (False, reason_str)."""
    c = AmountUnderCap(5000)
    ok, reason = c.check({"amount": 5000}, None)
    assert ok is False
    assert reason is not None
    assert "5000" in reason


def test_amount_under_cap_strictly_over():
    """AmountUnderCap: amount > cap -> fails."""
    c = AmountUnderCap(100)
    ok, reason = c.check({"amount": 999}, None)
    assert ok is False
    assert "999" in (reason or "")


def test_amount_under_cap_name():
    """AmountUnderCap: name reflects cap."""
    c = AmountUnderCap(5000)
    assert "5000" in c.name


def test_amount_under_cap_missing_amount():
    """AmountUnderCap: no input named amount -> fails, also when one is nested."""
    c = AmountUnderCap(100)
    assert c.check({}, None) == (False, "no input named 'amount'")
    assert c.check({"order": {"amount": 5}}, None) == (False, "no input named 'amount'")


def test_amount_under_cap_satisfies_protocol():
    """AmountUnderCap satisfies Constraint protocol."""
    c = AmountUnderCap(100)
    assert isinstance(c, Constraint)


# ---------------------------------------------------------------------------
# VendorKnown
# ---------------------------------------------------------------------------


def test_vendor_known_passes():
    """VendorKnown: vendor in known set -> (True, None)."""
    c = VendorKnown({"Acme", "Globex"})
    ok, reason = c.check({"vendor": "Acme"}, None)
    assert ok is True
    assert reason is None


def test_vendor_known_fails():
    """VendorKnown: vendor not in known set -> (False, reason_str)."""
    c = VendorKnown({"Acme", "Globex"})
    ok, reason = c.check({"vendor": "EvilCorp"}, None)
    assert ok is False
    assert reason is not None
    assert "EvilCorp" in reason


def test_vendor_known_missing_vendor():
    """VendorKnown: missing vendor key -> fails."""
    c = VendorKnown({"Acme"})
    ok, reason = c.check({}, None)
    assert ok is False


def test_vendor_known_name():
    """VendorKnown: has stable name."""
    c = VendorKnown({"Acme"})
    assert c.name == "vendor_known"


def test_vendor_known_satisfies_protocol():
    """VendorKnown satisfies Constraint protocol."""
    c = VendorKnown({"Acme"})
    assert isinstance(c, Constraint)


# ---------------------------------------------------------------------------
# MCP adapter: @emitter.tool(constraints=[...])
# ---------------------------------------------------------------------------


def test_mcp_tool_with_passing_constraints_gate_checks_in_capsule(tmp_path):
    """@emitter.tool(constraints=[AmountUnderCap(5000)]) with amount=100 -> gate_checks in compute_attestation."""
    emitter = _emitter(tmp_path)

    @emitter.tool(constraints=[AmountUnderCap(5000)])
    def submit_order(vendor: str, amount: int) -> dict:
        return {"status": "ok"}

    submit_order(vendor="Acme", amount=100)

    assert emitter.last is not None
    ca = _ca(emitter)
    assert "gate_checks" in ca
    checks = ca["gate_checks"]
    assert len(checks) == 1
    assert checks[0]["passed"] is True
    assert emitter.last.capsule["disposition"]["verdict_class"] == "executed"
    assert verify(emitter.last.capsule).ok


def test_mcp_tool_with_failing_constraints_raises_gate_blocked_error(tmp_path):
    """@emitter.tool(constraints=[AmountUnderCap(100)]) with amount=999 -> GateBlockedError."""
    emitter = _emitter(tmp_path)

    @emitter.tool(constraints=[AmountUnderCap(100)])
    def submit_order(vendor: str, amount: int) -> dict:
        return {"status": "ok"}

    with pytest.raises(GateBlockedError) as exc_info:
        submit_order(vendor="Acme", amount=999)

    err = exc_info.value
    assert err.action == "submit_order"
    assert err.gate_result.passed is False


def test_mcp_tool_no_constraints_existing_path_unchanged(tmp_path):
    """@emitter.tool() with no constraints: existing emit path runs unchanged."""
    emitter = _emitter(tmp_path)

    @emitter.tool()
    def my_action(x: int) -> int:
        return x * 2

    result = my_action(x=5)
    assert result == 10
    assert emitter.last is not None
    # No gate_checks in capsule
    ca = _ca(emitter)
    assert "gate_checks" not in ca
    assert emitter.last.capsule["disposition"]["verdict_class"] == "executed"
    assert verify(emitter.last.capsule).ok


def test_mcp_tool_multiple_constraints_all_pass(tmp_path):
    """Multiple constraints all pass -> gate_checks has all entries."""
    emitter = _emitter(tmp_path)

    @emitter.tool(
        constraints=[AmountUnderCap(5000), VendorKnown({"Acme", "Globex"})]
    )
    def place_order(vendor: str, amount: int) -> dict:
        return {"ok": True}

    place_order(vendor="Acme", amount=1200)

    ca = _ca(emitter)
    checks = ca["gate_checks"]
    assert len(checks) == 2
    assert all(c["passed"] for c in checks)


def test_mcp_tool_multiple_constraints_one_fails(tmp_path):
    """Multiple constraints, one fails -> both appear in gate_checks."""
    emitter = _emitter(tmp_path)

    @emitter.tool(
        constraints=[AmountUnderCap(5000), VendorKnown({"Acme"})],
        on_block=lambda a, gr: None,
    )
    def place_order(vendor: str, amount: int) -> dict:
        return {"ok": True}

    with pytest.raises(GateBlockedError):
        place_order(vendor="EvilCorp", amount=100)

    ca = _ca(emitter)
    checks = ca["gate_checks"]
    assert len(checks) == 2
    passing = [c for c in checks if c["passed"]]
    failing = [c for c in checks if not c["passed"]]
    assert len(passing) == 1
    assert len(failing) == 1


def test_mcp_tool_gate_checks_in_ledger(tmp_path):
    """gate_checks persisted in the JSONL ledger row."""
    emitter = _emitter(tmp_path)

    @emitter.tool(constraints=[AmountUnderCap(5000)])
    def submit(vendor: str, amount: int) -> dict:
        return {}

    submit(vendor="Acme", amount=100)

    records = read_ledger(tmp_path / "ledger.jsonl")
    assert len(records) == 1
    ca = records[0]["model_attestation"]["compute_attestation"]
    assert "gate_checks" in ca


# ---------------------------------------------------------------------------
# The record says what happened
# ---------------------------------------------------------------------------

EXECUTED = ("reject", "executed", "dispatched", "dispatched_unconfirmed")


def _story(capsule: dict) -> tuple:
    assert verify(capsule).ok
    d = capsule["disposition"]
    return d["decision"], d.get("verdict_class"), capsule["effect"]["status"], capsule["assurance"]["effect_mode"]


@pytest.fixture(autouse=True)
def _fresh_warning(monkeypatch):
    monkeypatch.setattr(gate, "_warned_ran_unstated", False)


@pytest.mark.parametrize(
    "ran, constraint, story",
    [
        (True, _AlwaysPass, ("accept", "executed", "dispatched", "dispatched_unconfirmed")),
        (True, _AlwaysFail, EXECUTED),
        (False, _AlwaysPass, ("accept", None, "planned", "not_applicable")),
        (False, _AlwaysFail, ("reject", "blocked", "planned", "not_applicable")),
    ],
)
@pytest.mark.parametrize("with_callback", [True, False])
def test_gate_and_emit_records_what_happened(tmp_path, ran, constraint, story, with_callback):
    emitter = _emitter(tmp_path)
    call = dict(action="write_po", constraints=[constraint()], inputs={}, output=None, emitter=emitter, ran=ran)
    if constraint is _AlwaysFail and not with_callback:
        with pytest.raises(GateBlockedError):
            gate_and_emit(**call)
    else:
        gate_and_emit(**call, on_block=(lambda a, gr: None) if with_callback else None)
    capsule = emitter.last.capsule
    assert _story(capsule) == story
    assert capsule["action_type"] == "decide"
    assert _ca(emitter)["gate_checks"][0]["passed"] is (constraint is _AlwaysPass)


def test_gate_and_emit_without_ran_warns_once_on_a_failed_check(tmp_path):
    emitter = _emitter(tmp_path)

    def run(constraint, **kw):
        gate_and_emit(
            "write_po", [constraint()], {}, None, emitter, on_block=lambda a, gr: None, **kw
        )
        return _story(emitter.last.capsule)

    with warnings.catch_warnings():
        warnings.simplefilter("error")
        run(_AlwaysPass)
        run(_AlwaysFail, ran=True)
    with pytest.warns(RuntimeWarning, match="ran=False") as caught:
        assert run(_AlwaysFail) == EXECUTED
        run(_AlwaysFail)
    assert len([w for w in caught if "ran=False" in str(w.message)]) == 1


def _mcp_pay(emitter, is_async, calls, **kw):
    if is_async:

        @emitter.tool(constraints=[AmountUnderCap(100)], **kw)
        async def pay(amount: int) -> dict:
            calls.append("ran")
            return {"paid": amount}

        return lambda amount: asyncio.run(pay(amount=amount))

    @emitter.tool(constraints=[AmountUnderCap(100)], **kw)
    def pay(amount: int) -> dict:
        calls.append("ran")
        return {"paid": amount}

    return lambda amount: pay(amount=amount)


STOPPED = ("reject", "blocked", "planned", "not_applicable")


@pytest.mark.parametrize("is_async", [False, True])
def test_mcp_failed_check_stops_the_call_with_a_callback(tmp_path, is_async):
    emitter = _emitter(tmp_path)
    calls: list = []

    def on_block(action, gate_result):
        # The record is there before the callback runs.
        calls.append((action, _story(emitter.last.capsule)))

    pay = _mcp_pay(emitter, is_async, calls, on_block=on_block)
    with pytest.raises(GateBlockedError, match="Gate check failed for 'pay'"):
        pay(5000)
    assert calls == [("pay", STOPPED)]
    assert _ca(emitter)["gate_checks"][0]["passed"] is False
    assert _ca(emitter)["runtime"] == "mcp"
    assert verify(emitter.last.capsule).ok
    assert len(read_ledger(tmp_path / "ledger.jsonl")) == 1

    # The limit is not used up: a call within it still runs, and is recorded once.
    assert pay(50) == {"paid": 50}
    assert calls[1:] == ["ran"]
    assert len(read_ledger(tmp_path / "ledger.jsonl")) == 2


@pytest.mark.parametrize("is_async", [False, True])
def test_mcp_failed_check_stops_the_call_without_a_callback(tmp_path, is_async):
    emitter = _emitter(tmp_path)
    calls: list = []
    with pytest.raises(GateBlockedError):
        _mcp_pay(emitter, is_async, calls)(5000)
    assert calls == []
    assert _story(emitter.last.capsule) == STOPPED


@pytest.mark.parametrize("is_async", [False, True])
def test_mcp_failing_callback_does_not_let_the_call_through(tmp_path, is_async):
    emitter = _emitter(tmp_path)
    calls: list = []

    def on_block(action, gate_result):
        raise ConnectionError("pager down")

    with pytest.raises(ConnectionError):
        _mcp_pay(emitter, is_async, calls, on_block=on_block)(5000)
    assert calls == []
    assert _story(emitter.last.capsule) == STOPPED


@pytest.mark.parametrize("is_async", [False, True])
@pytest.mark.parametrize("on_block", [None, lambda action, gate_result: None])
def test_mcp_failed_check_stops_a_read_that_is_not_sealed(tmp_path, is_async, on_block):
    emitter = _emitter(tmp_path, seal_reads=False)
    calls: list = []
    look = _mcp_pay(emitter, is_async, calls, action_type="fyi", on_block=on_block)
    assert look(50) == {"paid": 50}
    assert calls == ["ran"] and emitter.last is None
    with pytest.raises(GateBlockedError):
        look(5000)
    assert calls == ["ran"]
    assert _story(emitter.last.capsule) == STOPPED
    assert emitter.last.capsule["action_type"] == "fyi"
    assert verify(emitter.last.capsule).ok


def test_mcp_checks_get_none_as_the_output(tmp_path):
    seen: list = []

    class Records(_AlwaysPass):
        def check(self, inputs, output):
            seen.append((inputs, output))
            return (True, None)

    @_emitter(tmp_path).tool(constraints=[Records()])
    def pay(amount, currency="USD", *notes, **more):
        return {"paid": amount}

    pay(5, vendor="Acme")
    assert seen == [
        ({"amount": 5, "currency": "USD", "notes": (), "more": {"vendor": "Acme"}, "vendor": "Acme"}, None)
    ]


def _empty(order: dict) -> None:
    for line in order.get("lines", ()):
        line.clear()
    order.clear()


@pytest.mark.parametrize("is_async", [False, True])
def test_mcp_record_commits_to_the_arguments_that_were_checked(tmp_path, is_async):
    """A tool that empties its argument does not change what the record says was asked."""
    def digest(tool, order):
        emitter = _emitter(tmp_path / tool.__name__)
        wrapped = emitter.tool("pay", constraints=[_AlwaysPass()])(tool)
        assert (asyncio.run(wrapped(order)) if is_async else wrapped(order)) is None
        return _ca(emitter)["agent_input_digest"]

    if is_async:
        async def keeps(order): ...
        async def empties(order): _empty(order)
    else:
        def keeps(order): ...
        def empties(order): _empty(order)

    def asked(kind):
        return kind(amount=50, lines=[kind(sku="a")])

    for kind in (dict, collections.OrderedDict):
        order = asked(kind)
        line = order["lines"][0]
        assert digest(empties, order) == digest(keeps, asked(dict)) != digest(keeps, {})
        assert order == {} and line == {}


def test_mcp_the_tool_gets_its_own_arguments_and_objects_are_not_copied(tmp_path):
    class Client:
        def __deepcopy__(self, memo):
            raise AssertionError("a client was copied")

        __copy__ = __deepcopy__

    loop: list = []
    loop.append(loop)
    seen: list = []

    @_emitter(tmp_path, seal_reads=False).tool(constraints=[_AlwaysPass()], action_type="fyi")
    def look(client, order, loop):
        seen.extend([client, order, loop])

    given = (Client(), {"amount": 5}, loop)
    look(*given)
    assert all(a is b for a, b in zip(seen, given))


def test_mcp_checks_run_on_every_call_from_a_one_shot_iterable(tmp_path):
    calls: list = []

    @_emitter(tmp_path).tool(constraints=(c for c in [AmountUnderCap(100)]))
    def pay(amount):
        calls.append(amount)

    for _ in range(2):
        with pytest.raises(GateBlockedError):
            pay(5000)
    assert calls == []


def _default(amount=9999): ...
def _positional(amount): ...
def _keywords(**order): ...
def _nested(order): ...
def _other_name(total): ...


@pytest.mark.parametrize(
    "tool, args, kwargs",
    [
        (_default, (), {}),
        (_positional, (9999,), {}),
        (_positional, ("50",), {}),
        (_keywords, (), {"amount": 9999}),
        (_keywords, (), {}),
        (_nested, ({"amount": 50},), {}),
        (_other_name, (50,), {}),
    ],
)
def test_mcp_amount_over_the_cap_or_not_found_stops_the_call(tmp_path, tool, args, kwargs):
    calls: list = []

    @functools.wraps(tool)
    def run(*a, **k):
        calls.append((a, k))

    emitter = _emitter(tmp_path)
    with pytest.raises(GateBlockedError):
        emitter.tool("pay", constraints=[AmountUnderCap(100)])(run)(*args, **kwargs)
    assert calls == []
    assert _story(emitter.last.capsule) == STOPPED


def test_mcp_arguments_that_cannot_be_checked_do_not_reach_the_tool(tmp_path):
    calls: list = []
    emitter = _emitter(tmp_path)

    @emitter.tool(constraints=[AmountUnderCap(100)])
    def pay(amount, /, **more):
        calls.append(amount)

    with pytest.raises(TypeError):
        pay()
    with pytest.raises(TypeError, match="'amount' is given twice"):
        pay(5, amount=9999)
    assert calls == [] and emitter.last is None


def test_gate_and_emit_refuses_a_missing_amount(tmp_path):
    emitter = _emitter(tmp_path)
    for inputs in ({}, {"order": {"amount": 50}}):
        with pytest.raises(GateBlockedError, match="no input named 'amount'"):
            gate_and_emit("pay", [AmountUnderCap(100)], inputs, None, emitter, ran=False)
        assert _story(emitter.last.capsule) == STOPPED


def test_warnings_as_errors_lose_neither_record_nor_escalation(tmp_path, monkeypatch):
    emitter = _emitter(tmp_path)
    seen: list = []
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        gate_and_emit("pay", [_AlwaysFail()], {}, None, emitter, on_block=lambda a, gr: seen.append(a))
        assert seen == ["pay"]
        assert _story(emitter.last.capsule) == EXECUTED

        def broken(*args, **kwargs):
            raise OSError("disk full")

        monkeypatch.setattr(emitter, "emit_capsule", broken)
        with pytest.raises(GateBlockedError, match="Gate check failed for 'pay'"):
            gate_and_emit("pay", [_AlwaysFail()], {}, None, emitter, ran=True)


def test_a_failing_log_handler_loses_neither_record_nor_escalation(tmp_path, monkeypatch):
    def no_log(message):
        raise NotADirectoryError("no log file")

    monkeypatch.setattr(gate._log, "warning", no_log)
    emitter = _emitter(tmp_path)
    seen: list = []
    with pytest.warns(RuntimeWarning, match="ran=False"):
        gate_and_emit("pay", [_AlwaysFail()], {}, None, emitter, on_block=lambda a, gr: seen.append(a))
    assert seen == ["pay"]
    assert _story(emitter.last.capsule) == EXECUTED


def test_a_passed_check_asks_an_emitter_for_nothing_new():
    class Emitter:
        def emit_capsule(self, action, *, tool_input, tool_output, verdict, effect, extra_compute):
            self.got = (action, verdict, effect["status"])

    emitter = Emitter()
    gate_and_emit("pay", [_AlwaysPass()], {}, {"ok": True}, emitter)
    assert emitter.got == ("pay", "executed", "dispatched")


def test_a_sealing_failure_changes_no_control_flow(tmp_path, monkeypatch):
    emitter = _emitter(tmp_path)
    monkeypatch.setattr(emitter, "emit_capsule", _disk_full)
    seen: list = []

    def call(on_block):
        return gate_and_emit("pay", [_AlwaysFail()], {}, None, emitter, on_block=on_block, ran=True)

    # With a callback: it runs, then the sealing error is raised.
    with pytest.raises(OSError, match="disk full"):
        call(lambda action, gate_result: seen.append(action))
    assert seen == ["pay"]
    # Without one: the sealing error is a warning, and the gate's error is raised.
    with pytest.warns(RuntimeWarning, match="disk full"), pytest.raises(GateBlockedError):
        call(None)


def _disk_full(*args, **kwargs):
    raise OSError("disk full")


@pytest.mark.parametrize("is_async", [False, True])
def test_mcp_a_refusal_that_cannot_be_sealed_still_stops_the_call(tmp_path, monkeypatch, is_async):
    emitter = _emitter(tmp_path)
    monkeypatch.setattr(emitter, "emit_capsule", _disk_full)
    calls: list = []
    seen: list = []
    for on_block in (None, lambda action, gate_result: seen.append(action)):
        with pytest.warns(RuntimeWarning, match="disk full"), pytest.raises(GateBlockedError):
            _mcp_pay(emitter, is_async, calls, on_block=on_block)(5000)
    assert calls == [] and seen == ["pay"]


# ---------------------------------------------------------------------------
# What a check seals in plain text
# ---------------------------------------------------------------------------


class _Leaky:
    """A user's own check, whose reason names an input value."""

    name = "leaky"

    def check(self, inputs, output):
        return (False, f"refused {inputs['vendor']}")


class _Declared(_Leaky):
    recorded_reason = "refused by the vendor rule"


class _RaisesWithInput:
    name = "raises"

    def check(self, inputs, output):
        raise ValueError(f"bad vendor {inputs['vendor']}")


@pytest.mark.parametrize("through", ["gate_and_emit", "mcp"])
@pytest.mark.parametrize(
    "constraint, sealed, told",
    [
        (AmountUnderCap(100), "amount missing or not under the cap", "amount 98765 >= cap 100"),
        (VendorKnown({"Acme"}), "vendor not in the approved set", "vendor 'EvilCorp' not in approved set"),
        (_RaisesWithInput(), "constraint raised: ValueError", "constraint raised: bad vendor EvilCorp"),
        (_Declared(), "refused by the vendor rule", "refused EvilCorp"),
        (_Leaky(), "refused EvilCorp", "refused EvilCorp"),
    ],
)
def test_sealed_reason_holds_no_input_value(tmp_path, through, constraint, sealed, told):
    emitter = _emitter(tmp_path)
    inputs = {"vendor": "EvilCorp", "amount": 98765}
    if through == "gate_and_emit":
        with pytest.raises(GateBlockedError) as caught:
            gate_and_emit("pay", [constraint], inputs, None, emitter, ran=True)
    else:

        @emitter.tool(constraints=[constraint])
        def pay(vendor: str, amount: int) -> None:
            return None

        with pytest.raises(GateBlockedError) as caught:
            pay(**inputs)
    assert [r.reason for r in caught.value.gate_result.results] == [told]
    assert told in str(caught.value)
    assert _ca(emitter)["gate_checks"] == [{"name": constraint.name, "passed": False, "reason": sealed}]
    if type(constraint) is not _Leaky:
        # Ids, digests, signature and time are left out: they can spell any number.
        made = dict.fromkeys(("signature", "capsule_id", "key_id", "action_id", "timestamp"), "")
        clear = {**emitter.last.capsule, **made}
        compute = clear["model_attestation"]["compute_attestation"]
        clear["model_attestation"] = {k: v for k, v in compute.items() if not k.endswith("_digest")}
        assert "98765" not in str(clear) and "EvilCorp" not in str(clear)


def test_a_passed_check_seals_its_declared_reason():
    class Passes(_Declared):
        def check(self, inputs, output):
            return (True, f"accepted {inputs['vendor']}")

    result = run_gate([Passes()], {"vendor": "EvilCorp"}, None)
    assert result.results[0].reason == "accepted EvilCorp"
    assert result.to_gate_checks() == [{"name": "leaky", "passed": True, "reason": "refused by the vendor rule"}]
