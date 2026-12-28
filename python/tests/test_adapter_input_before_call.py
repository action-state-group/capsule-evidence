# SPDX-License-Identifier: Apache-2.0
"""An adapter records a tool's input as it was before the tool ran (#1466)."""
from __future__ import annotations

import asyncio
import copy
from types import SimpleNamespace
from typing import Any

import pytest
from agent_action_capsule.canonical import json_digest

from capsule_evidence.adapters._base import copy_argument, copy_input
from capsule_evidence.adapters.adk import ADKCapsuleEmitter
from capsule_evidence.adapters.crewai import CrewAICapsuleEmitter
from capsule_evidence.adapters.dapr_agents import DaprAgentsCapsuleEmitter
from capsule_evidence.adapters.mcp import MCPCapsuleEmitter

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


def _adk_call(emitter: Any, before: Any, call_id: str | None = "c1", finish: Any = None) -> None:
    ctx = SimpleNamespace(function_call_id=call_id)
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
    emitter.tap_event(SimpleNamespace(get_function_calls=lambda: [call], get_function_responses=lambda: []))
    response = SimpleNamespace(name="change", id="c1", response=_change(args["order"]))
    emitter.tap_event(SimpleNamespace(get_function_calls=lambda: [], get_function_responses=lambda: [response]))
    _assert_as_sent(emitter)


@pytest.mark.parametrize("before,call_id", [(False, "c1"), (True, None)])
def test_adk_without_a_kept_copy_records_what_the_after_callback_sees(
    before: bool, call_id: str | None, tmp_path: Any
) -> None:
    emitter = _emitter(ADKCapsuleEmitter, tmp_path)
    _adk_call(emitter, emitter.before_tool_callback if before else None, call_id)
    assert _input_digest(emitter) == json_digest({"order": {"items": [{"sku": "changed"}], "added": True}})


def test_adk_kept_copies_are_bounded(tmp_path: Any) -> None:
    emitter = _emitter(ADKCapsuleEmitter, tmp_path, max_pending=2)
    for i in range(5):
        emitter.before_tool_callback(TOOL, {"i": i}, SimpleNamespace(function_call_id=f"c{i}"))
    assert list(emitter._submitted) == ["c3", "c4"]


class _NoCopy(dict):
    """A dict that refuses to be read."""

    def items(self) -> Any:
        raise RuntimeError("cannot be copied")


def test_an_argument_that_cannot_be_copied_stays_itself() -> None:
    bad = _NoCopy(a=1)
    loop: list = []
    loop.append(loop)
    assert copy_argument(bad) is bad
    assert copy_argument(loop) is loop
    good = {"n": [1]}
    copied = copy_input({"bad": bad, "good": good})
    assert copied["bad"] is bad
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
    with pytest.raises(RuntimeError, match="cannot be copied"):
        _emitter(CrewAICapsuleEmitter, tmp_path).wrap(tool)(order=bad)
    assert len(ran) == 3 and all(order is bad for order in ran)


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
