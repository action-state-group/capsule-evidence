# SPDX-License-Identifier: Apache-2.0
"""An adapter records a tool's input as it was before the tool ran (#1466)."""
from __future__ import annotations

import asyncio
import copy
import gc
import weakref
from collections.abc import Iterable
from types import SimpleNamespace
from typing import Any

import pytest
from agent_action_capsule.canonical import json_digest

from capsule_evidence.adapters._base import copy_argument, copy_input
from capsule_evidence.adapters.adk import ADKCapsuleEmitter
from capsule_evidence.adapters.crewai import CrewAICapsuleEmitter
from capsule_evidence.adapters.dapr_agents import DaprAgentsCapsuleEmitter
from capsule_evidence.adapters.mcp import MCPCapsuleEmitter
from capsule_evidence.constraints import VendorKnown

SENT = {"items": [{"sku": "a"}]}


def _emitter(cls: type, tmp_path: Any, **kw: Any) -> Any:
    return cls(operator="acme", developer="agent@v1", ledger=tmp_path / "ledger", witness=False, **kw)


def _change(order: dict) -> dict:
    """A tool that changes its argument in place, at two depths."""
    order["items"][0]["sku"] = "changed"
    order["added"] = True
    return {"ok": True}


async def _change_async(order: dict) -> dict:
    return _change(order)


def _input_digest(emitter: Any) -> str:
    assert len(emitter.results) == 1
    return emitter.last.capsule["model_attestation"]["compute_attestation"]["agent_input_digest"]


def _assert_as_sent(emitter: Any) -> None:
    assert _input_digest(emitter) == json_digest({"order": SENT})


def _call(tool: Any) -> None:
    order = copy.deepcopy(SENT)
    out = tool(order=order)
    if asyncio.iscoroutine(out):
        out = asyncio.run(out)
    assert out == {"ok": True}
    assert order["added"] is True  # the tool got the caller's own object, not the copy


@pytest.mark.parametrize("fn", [_change, _change_async])
@pytest.mark.parametrize("cls", [MCPCapsuleEmitter, DaprAgentsCapsuleEmitter])
def test_decorated_tool(cls: type, fn: Any, tmp_path: Any) -> None:
    emitter = _emitter(cls, tmp_path)
    _call(emitter.tool()(fn))
    _assert_as_sent(emitter)


def test_crewai_callable_and_base_tool(tmp_path: Any) -> None:
    emitter = _emitter(CrewAICapsuleEmitter, tmp_path / "a")
    _call(emitter.wrap(_change))
    _assert_as_sent(emitter)

    emitter = _emitter(CrewAICapsuleEmitter, tmp_path / "b")
    _call(emitter.wrap(SimpleNamespace(name="change", _run=_change))._run)
    _assert_as_sent(emitter)


def test_langchain_callback(tmp_path: Any) -> None:
    tools = pytest.importorskip("langchain_core.tools")
    from capsule_evidence.adapters.langchain import LangChainCapsuleEmitter

    @tools.tool
    def change(order: dict) -> dict:
        """Change the order."""
        return _change(order)

    @tools.tool
    async def change_async(order: dict) -> dict:
        """Change the order."""
        return _change(order)

    emitter = _emitter(LangChainCapsuleEmitter, tmp_path / "a")
    change.invoke({"order": copy.deepcopy(SENT)}, config={"callbacks": [emitter]})
    _assert_as_sent(emitter)

    emitter = _emitter(LangChainCapsuleEmitter, tmp_path / "b")
    asyncio.run(change_async.ainvoke({"order": copy.deepcopy(SENT)}, config={"callbacks": [emitter]}))
    _assert_as_sent(emitter)


TOOL = SimpleNamespace(name="change")


class _Context:
    """ADK's tool context, as far as the adapter reads it: one object for all callbacks of a call."""

    def __init__(self, function_call_id: str | None) -> None:
        self.function_call_id = function_call_id


def _event(calls: list = [], responses: list = []) -> Any:  # noqa: B006 - never changed
    return SimpleNamespace(get_function_calls=lambda: calls, get_function_responses=lambda: responses)


def _adk_call(emitter: Any, before: Any, call_id: str | None = "c1", finish: Any = None) -> None:
    ctx = _Context(call_id)
    args = {"order": copy.deepcopy(SENT)}
    if before is not None:
        assert before(TOOL, args, ctx) is None
    out = _change(args["order"])
    (finish or (lambda a, c: emitter.after_tool_callback(TOOL, a, c, out)))(args, ctx)


def test_adk_before_callback(tmp_path: Any) -> None:
    emitter = _emitter(ADKCapsuleEmitter, tmp_path)
    _adk_call(emitter, emitter.before_tool_callback)
    _assert_as_sent(emitter)
    assert not emitter._submitted


def test_adk_before_callback_of_a_call_without_an_id(tmp_path: Any) -> None:
    emitter = _emitter(ADKCapsuleEmitter, tmp_path)
    _adk_call(emitter, emitter.before_tool_callback, call_id=None)
    _assert_as_sent(emitter)


def test_adk_guard(tmp_path: Any) -> None:
    emitter = _emitter(ADKCapsuleEmitter, tmp_path)
    _adk_call(emitter, emitter.guard(lambda name, args: True))
    _assert_as_sent(emitter)


def test_adk_tool_that_changed_its_input_and_raised(tmp_path: Any) -> None:
    emitter = _emitter(ADKCapsuleEmitter, tmp_path)
    _adk_call(
        emitter, emitter.before_tool_callback,
        finish=lambda args, ctx: emitter.emit_errored(TOOL, args, ValueError("x"), ctx),
    )
    _assert_as_sent(emitter)


def test_adk_event_tap(tmp_path: Any) -> None:
    emitter = _emitter(ADKCapsuleEmitter, tmp_path)
    args = {"order": copy.deepcopy(SENT)}
    call = SimpleNamespace(name="change", id="c1", args=args)
    emitter.tap_event(_event(calls=[call]))
    response = SimpleNamespace(name="change", id="c1", response=_change(args["order"]))
    emitter.tap_event(_event(responses=[response]))
    _assert_as_sent(emitter)


def test_adk_after_callback_alone_records_what_it_sees(tmp_path: Any) -> None:
    emitter = _emitter(ADKCapsuleEmitter, tmp_path)
    _adk_call(emitter, None)
    assert _input_digest(emitter) == json_digest({"order": {"items": [{"sku": "changed"}], "added": True}})


def test_adk_calls_that_overlap_keep_their_own_copy(tmp_path: Any) -> None:
    emitter = _emitter(ADKCapsuleEmitter, tmp_path, max_pending=1)
    calls = [(_Context(f"c{i}"), {"order": copy.deepcopy(SENT)}) for i in range(5)]
    for ctx, args in calls:
        emitter.before_tool_callback(TOOL, args, ctx)
    for ctx, args in calls:
        emitter.after_tool_callback(TOOL, args, ctx, _change(args["order"]))
        assert emitter.last.capsule["model_attestation"]["compute_attestation"]["agent_input_digest"] == (
            json_digest({"order": SENT}))
    assert len(emitter.results) == 5


def test_adk_copy_goes_away_with_the_call(tmp_path: Any) -> None:
    emitter = _emitter(ADKCapsuleEmitter, tmp_path)
    ctx = _Context("c1")
    emitter.before_tool_callback(TOOL, {"order": 1}, ctx)
    assert len(emitter._submitted) == 1
    del ctx
    gc.collect()
    assert len(emitter._submitted) == 0


def _refuse(emitter: Any, how: str, ctx: Any, args: dict) -> Any:
    if how == "guard":
        return emitter.guard(lambda name, a: False)(TOOL, args, ctx)
    getattr(emitter, how)(TOOL, args, ctx, reason="policy")
    return {"error": "blocked by policy"}


def test_adk_refused_call_without_an_id(tmp_path: Any) -> None:
    emitter = _emitter(ADKCapsuleEmitter, tmp_path)
    ctx, args = _Context(None), {"order": SENT}
    emitter.after_tool_callback(TOOL, args, ctx, _refuse(emitter, "guard", ctx, args))
    assert [r.capsule["disposition"]["verdict_class"] for r in emitter.results] == ["blocked"]


@pytest.mark.parametrize("how", ["guard", "emit_blocked", "emit_denied"])
def test_adk_refused_call_is_not_also_recorded_as_run(how: str, tmp_path: Any) -> None:
    """ADK gives the refusal to the after-callback and to the event stream too."""
    emitter = _emitter(ADKCapsuleEmitter, tmp_path)
    ctx, args = _Context("c1"), {"order": SENT}
    emitter.tap_event(_event(calls=[SimpleNamespace(name="change", id="c1", args=args)]))
    refusal = _refuse(emitter, how, ctx, args)
    emitter.after_tool_callback(TOOL, args, ctx, refusal)
    for _ in range(2):  # a stream may be replayed
        emitter.tap_event(_event(responses=[SimpleNamespace(name="change", id="c1", response=refusal)]))
    assert [r.capsule["disposition"]["verdict_class"] for r in emitter.results] == [
        "denied" if how == "emit_denied" else "blocked"]

    # The same call, approved afterwards, is a call that ran.
    ctx = _Context("c1")
    assert emitter.guard(lambda name, a: True)(TOOL, args, ctx) is None
    emitter.after_tool_callback(TOOL, args, ctx, {"ok": True})
    emitter.tap_event(_event(responses=[SimpleNamespace(name="change", id="c1", response={"ok": True})]))
    assert [r.capsule["disposition"]["verdict_class"] for r in emitter.results][1:] == ["executed"]


def test_adk_refusal_that_could_not_be_sealed_is_not_recorded_as_run(tmp_path: Any, monkeypatch: Any) -> None:
    emitter = _emitter(ADKCapsuleEmitter, tmp_path)
    ctx, args = _Context("c1"), {"order": SENT}
    with monkeypatch.context() as m, pytest.warns(RuntimeWarning, match="failed to seal blocked"):
        m.setattr(emitter, "emit_capsule", lambda *a, **k: 1 / 0)
        refusal = emitter.guard(lambda name, a: False)(TOOL, args, ctx)
    emitter.after_tool_callback(TOOL, args, ctx, refusal)
    assert not emitter.results


class _NoCopy(dict):
    """A dict that refuses to be read."""

    def items(self) -> Any:
        raise RuntimeError("cannot be copied")


class _NoHash(str):
    """A key that stops being hashable."""

    refuse = False

    def __hash__(self) -> int:
        if self.refuse:
            raise RuntimeError("cannot be hashed")
        return str.__hash__(self)


def test_an_argument_that_cannot_be_copied_stays_itself() -> None:
    bad = _NoCopy(a=1)
    loop: list = []
    loop.append(loop)
    assert copy_argument(bad) is bad
    assert copy_argument(loop) is loop
    good = {"n": [1]}
    copied = copy_input({"bad": bad, "good": good})
    assert copied["bad"] is bad
    key = _NoHash("order")
    refusing = {key: 1}
    key.refuse = True
    assert copy_input(refusing) is refusing
    gone = weakref.proxy(_Context("c1"))  # raises on any use, isinstance included
    assert copy_input(gone) is gone and copy_argument(gone) is gone
    assert copied["good"] == good and copied["good"]["n"] is not good["n"]


def test_a_tool_runs_when_its_argument_cannot_be_copied(tmp_path: Any) -> None:
    ran = []

    def tool(order: Any) -> str:
        ran.append(order)
        return "ok"

    bad = _NoCopy(a=1)
    for cls in (MCPCapsuleEmitter, DaprAgentsCapsuleEmitter):
        with pytest.warns(RuntimeWarning, match="cannot be copied"):
            assert _emitter(cls, tmp_path).tool()(tool)(order=bad) == "ok"
    # CrewAI's wrapper lets a failed seal reach the caller, after the tool ran.
    crewai = _emitter(CrewAICapsuleEmitter, tmp_path)
    for wrapped in (crewai.wrap(tool), crewai.wrap(SimpleNamespace(name="t", _run=tool))._run):
        with pytest.raises(RuntimeError, match="cannot be copied"):
            wrapped(order=bad)
        with pytest.raises(RuntimeError, match="cannot be copied"):
            wrapped(bad)
    assert len(ran) == 6 and all(order is bad for order in ran)


@pytest.mark.parametrize("constraints", [None, [VendorKnown({"acme"})]])
def test_the_tool_still_reads_an_iterator_in_a_model(constraints: Any, tmp_path: Any) -> None:
    pydantic = pytest.importorskip("pydantic")

    class Order(pydantic.BaseModel):
        items: Iterable[int]

    def read(order: Any, vendor: str) -> list:
        return list(order.items)

    for tool in (
        _emitter(MCPCapsuleEmitter, tmp_path).tool(constraints=constraints)(read),
        _emitter(DaprAgentsCapsuleEmitter, tmp_path).tool()(read),
        _emitter(CrewAICapsuleEmitter, tmp_path).wrap(read),
    ):
        assert tool(order=Order(items=[1, 2]), vendor="acme") == [1, 2]


def test_a_model_the_tool_changes_is_recorded_as_sent(tmp_path: Any) -> None:
    pydantic = pytest.importorskip("pydantic")

    class Order(pydantic.BaseModel):
        items: list

    def add(order: Any) -> str:
        order.items.append("added")
        return "ok"

    emitter = _emitter(MCPCapsuleEmitter, tmp_path)
    emitter.tool()(add)(Order(items=["a"]))
    assert _input_digest(emitter) == json_digest({"order": {"items": ["a"]}})


def test_a_call_the_signature_refuses_still_fails_in_the_tool(tmp_path: Any) -> None:
    class Context:
        """The adapter finds the MCP context by its annotation."""

    Context.__module__ = "mcp.server"

    def tool(order: dict, ctx: Context) -> str:
        return "ok"

    emitter = _emitter(MCPCapsuleEmitter, tmp_path)
    with pytest.raises(TypeError, match="tool"):
        emitter.tool()(tool)(1, 2, 3)
    assert not emitter.results
