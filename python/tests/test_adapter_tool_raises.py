# SPDX-License-Identifier: Apache-2.0
"""A tool that ran and raised leaves an ``errored`` record (#1464)."""
from __future__ import annotations

import asyncio
import functools
import importlib
import logging
import subprocess
import sys
import warnings
from types import SimpleNamespace
from typing import Any

import pytest
from agent_action_capsule import verify
from agent_action_capsule.canonical import json_digest

from capsule_evidence.adapters._base import reached_tool
from capsule_evidence.adapters.crewai import CrewAICapsuleEmitter
from capsule_evidence.adapters.dapr_agents import DaprAgentsCapsuleEmitter
from capsule_evidence.adapters.mcp import MCPCapsuleEmitter
from capsule_evidence.constraints import AmountUnderCap
from capsule_evidence.gate import GateBlockedError

SENT = {"lines": ["book"]}
ERROR = TimeoutError("no answer for card 4111")


def _emitter(cls: type, tmp_path: Any, **kw: Any) -> Any:
    return cls(operator="acme", developer="agent@v1", ledger=tmp_path / "ledger", witness=False, **kw)


def _pay(order: dict, amount: int = 5) -> str:
    order["lines"].append("sent")
    raise ERROR


async def _pay_async(order: dict, amount: int = 5) -> str:
    return _pay(order, amount)


WRAPS = {
    "mcp": (MCPCapsuleEmitter, lambda e, fn: e.tool(action="pay")(fn)),
    "dapr": (DaprAgentsCapsuleEmitter, lambda e, fn: e.tool(action="pay")(fn)),
    "crewai callable": (CrewAICapsuleEmitter, lambda e, fn: e.wrap(fn, action="pay")),
    "crewai BaseTool": (CrewAICapsuleEmitter, lambda e, fn: e.wrap(SimpleNamespace(_run=fn), action="pay")._run),
}


def _wrapped(how: str, tmp_path: Any, fn: Any) -> tuple[Any, Any]:
    cls, wrap = WRAPS[how]
    emitter = _emitter(cls, tmp_path)
    return emitter, wrap(emitter, fn)


def _call(tool: Any, *args: Any, **kwargs: Any) -> Any:
    out = tool(*args, **kwargs)
    return asyncio.run(out) if asyncio.iscoroutine(out) else out


def _raises(tool: Any, *args: Any, **kwargs: Any) -> None:
    with pytest.raises(TimeoutError) as caught:
        _call(tool, *args, **kwargs)
    assert caught.value is ERROR


def _assert_errored(emitter: Any, tool_input: Any) -> dict:
    assert len(emitter.results) == 1
    capsule = emitter.last.capsule
    assert verify(capsule).ok
    assert capsule["disposition"]["verdict_class"] == "errored"
    assert capsule["effect"]["status"] == "dispatched" and capsule["effect"]["type"] == "pay"
    assert capsule["assurance"]["effect_mode"] == "dispatched_unconfirmed"
    compute = capsule["model_attestation"]["compute_attestation"]
    assert compute["agent_input_digest"] == json_digest(tool_input)
    assert compute["agent_output_digest"] == json_digest({"error": "TimeoutError"})
    # With its letters and spaces: a digest or signature can spell "4111" alone.
    assert "card 4111" not in str(capsule) and "no answer" not in str(capsule)
    return capsule


@pytest.mark.parametrize("how,fn", [
    ("mcp", _pay), ("mcp", _pay_async), ("dapr", _pay), ("dapr", _pay_async),
    ("crewai callable", _pay), ("crewai callable", _pay_async), ("crewai BaseTool", _pay),
    ("crewai BaseTool", _pay_async),
])
def test_a_tool_that_raises_is_recorded(how: str, fn: Any, tmp_path: Any) -> None:
    emitter, tool = _wrapped(how, tmp_path, fn)
    _raises(tool, order={"lines": ["book"]}, amount=5)
    _assert_errored(emitter, {"order": SENT, "amount": 5})


@pytest.mark.parametrize("fn", [_pay, _pay_async])
def test_with_checks_that_passed(fn: Any, tmp_path: Any) -> None:
    emitter = _emitter(MCPCapsuleEmitter, tmp_path)
    tool = emitter.tool(action="pay", constraints=[AmountUnderCap(100)])(fn)
    _raises(tool, {"lines": ["book"]}, 5)
    capsule = _assert_errored(emitter, {"order": SENT, "amount": 5})
    assert capsule["disposition"]["decision"] == "accept"
    assert "gate_checks" in str(capsule)

    with pytest.raises(GateBlockedError):
        _call(tool, {"lines": ["book"]}, 500)
    assert [r.capsule["disposition"]["verdict_class"] for r in emitter.results] == ["errored", "blocked"]


def test_a_read_left_unrecorded_stays_unrecorded(tmp_path: Any) -> None:
    emitter = _emitter(MCPCapsuleEmitter, tmp_path, seal_reads=False)
    _raises(emitter.tool(action_type="fyi")(_pay), {"lines": []})
    assert not emitter.results


@pytest.mark.parametrize("how", WRAPS)
@pytest.mark.parametrize("as_error", [False, True])
def test_the_tools_exception_comes_first_when_sealing_fails(
    how: str, as_error: bool, tmp_path: Any, monkeypatch: Any
) -> None:
    emitter, tool = _wrapped(how, tmp_path, _pay)
    monkeypatch.setattr(emitter, "emit_capsule", lambda *a, **k: 1 / 0)
    with warnings.catch_warnings(record=True) as seen:
        warnings.simplefilter("error" if as_error else "always")
        _raises(tool, {"lines": []})
    assert as_error or any("failed to seal" in str(w.message) for w in seen)


@pytest.mark.parametrize("how", WRAPS)
def test_a_call_that_did_not_reach_the_tool_is_not_recorded(how: str, tmp_path: Any) -> None:
    emitter, tool = _wrapped(how, tmp_path, _pay)
    with pytest.raises(TypeError):
        tool()
    assert not emitter.results


@pytest.mark.parametrize("how", WRAPS)
def test_a_type_error_inside_the_tool_is_recorded(how: str, tmp_path: Any) -> None:
    def broken(order: dict) -> str:
        return "a" + 1  # type: ignore[operator]

    emitter, tool = _wrapped(how, tmp_path, broken)
    with pytest.raises(TypeError):
        tool({"lines": []})
    assert [r.capsule["disposition"]["verdict_class"] for r in emitter.results] == ["errored"]


@pytest.mark.parametrize("how", WRAPS)
@pytest.mark.parametrize("stop", [KeyboardInterrupt, SystemExit])
def test_the_end_of_the_program_is_not_recorded(how: str, stop: type, tmp_path: Any) -> None:
    def tool(order: dict) -> str:
        raise stop

    emitter, wrapped = _wrapped(how, tmp_path, tool)
    with pytest.raises(stop):
        wrapped({"lines": []})
    assert not emitter.results


async def _cancel_once_entered(call: Any, entered: asyncio.Event) -> None:
    """Start *call*, cancel it in the tool's body, and see that the cancellation comes out."""
    task = asyncio.create_task(call())
    waiter = asyncio.create_task(entered.wait())
    try:
        await asyncio.wait({task, waiter}, timeout=10, return_when=asyncio.FIRST_COMPLETED)
        assert entered.is_set() and not task.done()
    finally:
        waiter.cancel()
        task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert task.cancelled()


@pytest.mark.parametrize("how", [*WRAPS, "mcp with checks"])
def test_a_cancelled_call_is_recorded(how: str, tmp_path: Any) -> None:
    async def run() -> Any:
        entered = asyncio.Event()

        async def slow(order: dict, amount: int = 5) -> str:
            entered.set()
            await asyncio.sleep(60)
            return "ok"

        if how == "mcp with checks":
            emitter = _emitter(MCPCapsuleEmitter, tmp_path)
            tool = emitter.tool(action="pay", constraints=[AmountUnderCap(100)])(slow)
        else:
            emitter, tool = _wrapped(how, tmp_path, slow)
        await _cancel_once_entered(lambda: tool(order={"lines": ["book"]}), entered)
        # One that is cancelled before it starts never reaches the tool.
        task = asyncio.create_task(tool(order={"lines": ["book"]}))
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        return emitter

    emitter = asyncio.run(run())
    assert len(emitter.results) == 1
    capsule = emitter.last.capsule
    assert verify(capsule).ok
    assert (capsule["disposition"]["verdict_class"], capsule["effect"]["status"]) == ("errored", "dispatched")
    assert capsule["model_attestation"]["compute_attestation"]["agent_output_digest"] == (
        json_digest({"error": "CancelledError"}))


@pytest.mark.parametrize("how", ["crewai callable", "crewai BaseTool"])
def test_crewai_awaits_an_async_tool_and_records_every_argument(how: str, tmp_path: Any) -> None:
    async def pay(order: dict, amount: int) -> str:
        order["lines"].append("sent")
        return "paid"

    emitter, tool = _wrapped(how, tmp_path, pay)
    assert asyncio.run(tool({"lines": ["book"]}, amount=5)) == "paid"
    [result] = emitter.results
    compute = result.capsule["model_attestation"]["compute_attestation"]
    assert compute["agent_input_digest"] == json_digest({"order": SENT, "amount": 5})
    assert compute["agent_output_digest"] == json_digest("paid")


@pytest.mark.parametrize("how", WRAPS)
def test_a_decorated_tool_whose_shown_signature_does_not_fit_is_recorded(how: str, tmp_path: Any) -> None:
    def shown(quantity: int) -> str:
        return ""

    @functools.wraps(shown)
    def tool(*args: Any, **kwargs: Any) -> str:
        raise TypeError("from the tool's body")

    emitter, wrapped = _wrapped(how, tmp_path, tool)
    with pytest.raises(TypeError):
        wrapped(5, 6)
    assert len(emitter.results) == 1


def test_reached_tool_for_builtins() -> None:
    def reached(tool: Any, *args: Any) -> bool:
        try:
            tool(*args)
        except Exception as exc:
            return reached_tool(tool, args, {}, exc)
        raise AssertionError

    assert reached(int, "x")
    assert reached(len, 5)  # it fits, so the builtin itself refused the value
    assert not reached(len)


class _NoText(Exception):
    def __str__(self) -> str:
        raise ValueError("no text")


@pytest.mark.parametrize("how", WRAPS)
def test_a_sealing_error_without_text_does_not_replace_the_tools_exception(
    how: str, tmp_path: Any, monkeypatch: Any
) -> None:
    emitter, tool = _wrapped(how, tmp_path, _pay)

    def refuse(*a: Any, **k: Any) -> None:
        raise _NoText

    monkeypatch.setattr(emitter, "emit_capsule", refuse)
    with pytest.warns(RuntimeWarning, match="_NoText"):
        _raises(tool, {"lines": []})


@pytest.mark.parametrize("run_async", [False, True])
def test_langchain_callback(run_async: bool, tmp_path: Any) -> None:
    tools = pytest.importorskip("langchain_core.tools")
    from capsule_evidence.adapters.langchain import LangChainCapsuleEmitter

    @tools.tool("pay")
    def pay(order: dict) -> str:
        """Pay."""
        return _pay(order)

    @tools.tool("pay")
    async def pay_async(order: dict) -> str:
        """Pay."""
        return _pay(order)

    emitter = _emitter(LangChainCapsuleEmitter, tmp_path)
    config = {"callbacks": [emitter]}
    if run_async:
        _raises(lambda: pay_async.ainvoke({"order": {"lines": ["book"]}}, config=config))
    else:
        _raises(pay.invoke, {"order": {"lines": ["book"]}}, config=config)
    _assert_errored(emitter, {"order": SENT})
    assert not emitter._pending


@pytest.mark.parametrize("run_async", [False, True])
def test_langchain_arguments_it_refuses_never_reach_the_tool(run_async: bool, tmp_path: Any) -> None:
    tools = pytest.importorskip("langchain_core.tools")
    from pydantic import BaseModel, ValidationError

    from capsule_evidence.adapters.langchain import LangChainCapsuleEmitter

    class Order(BaseModel):
        amount: int

    @tools.tool("pay")
    def pay(amount: int) -> str:
        """Pay."""
        Order(amount="not a number")  # the tool's own validation error: it ran
        return "ok"

    @tools.tool("outer")
    def outer(amount: int) -> str:
        """Calls another tool with bad arguments."""
        return pay.invoke({"amount": "bad"})

    emitter = _emitter(LangChainCapsuleEmitter, tmp_path)
    config = {"callbacks": [emitter]}

    def call(tool: Any, args: dict) -> None:
        with pytest.raises(ValidationError):
            _call(tool.ainvoke if run_async else tool.invoke, args, config=config)

    call(pay, {"amount": "bad"})
    assert not emitter.results and not emitter._pending
    call(pay, {"amount": 5})
    assert len(emitter.results) == 1
    call(outer, {"amount": 5})  # the outer tool ran; the inner one did not
    assert [r.capsule["effect"]["type"] for r in emitter.results] == ["pay", "outer"]


@pytest.mark.parametrize("run_async", [False, True])
@pytest.mark.parametrize("listener", [False, True])
def test_langchain_schema_that_does_not_fit_the_function(run_async: bool, listener: bool, tmp_path: Any) -> None:
    """The arguments pass the schema and LangChain's own call of the function fails."""
    tools = pytest.importorskip("langchain_core.tools")
    from pydantic import BaseModel

    from capsule_evidence.adapters.langchain import LangChainCapsuleEmitter
    from capsule_evidence.adapters.langchain_listener import LangChainCapsuleListener

    class Order(BaseModel):
        amount: int

    def wrong(quantity: int) -> str:
        return "ok"

    def right(amount: int) -> str:
        return len()  # type: ignore[call-arg]  # a TypeError from the tool's own body

    target = _emitter(LangChainCapsuleListener if listener else LangChainCapsuleEmitter, tmp_path)
    for fn, name in ((wrong, "wrong"), (functools.partial(wrong), "wrong"), (right, "right")):
        tool = tools.StructuredTool.from_function(func=fn, name=name, description="d", args_schema=Order)
        with pytest.raises(TypeError):
            _call(tool.ainvoke if run_async else tool.invoke, {"amount": 5}, config={"callbacks": [target]})
    records = [r.capsule for r in (target.core if listener else target).results]
    assert [r["action_id"].split("/")[0] for r in records if r["disposition"]["verdict_class"] == "errored"] == ["right"]


def test_langchain_cancelled_call(tmp_path: Any) -> None:
    tools = pytest.importorskip("langchain_core.tools")
    from capsule_evidence.adapters.langchain import LangChainCapsuleEmitter

    emitter = _emitter(LangChainCapsuleEmitter, tmp_path)

    async def run() -> None:
        entered = asyncio.Event()

        @tools.tool("pay")
        async def pay(amount: int) -> str:
            """Pay."""
            entered.set()
            await asyncio.sleep(60)
            return "ok"

        await _cancel_once_entered(lambda: pay.ainvoke({"amount": 5}, config={"callbacks": [emitter]}), entered)

    asyncio.run(run())
    from langchain_core import __version__

    if tuple(int(part) for part in __version__.split(".")[:3]) < (1, 7, 5):
        assert emitter.last is None  # it does not call on_tool_error for a cancelled call
        return
    capsule = emitter.last.capsule
    assert (capsule["disposition"]["verdict_class"], capsule["effect"]["status"]) == ("errored", "dispatched")


def test_agno_cancelled_call(tmp_path: Any) -> None:
    from capsule_evidence.adapters.agno_listener import AgnoListenerCore

    core = _emitter(AgnoListenerCore, tmp_path)

    async def run() -> None:
        entered = asyncio.Event()

        async def pay(amount: int) -> str:
            entered.set()
            await asyncio.sleep(60)
            return "ok"

        await _cancel_once_entered(lambda: core.wrap_call_async("pay", pay, {"amount": 5}), entered)

    asyncio.run(run())
    assert [r.capsule["effect"]["status"] for r in core.results] == ["planned", "dispatched"]


@pytest.mark.parametrize("module,name", [
    ("agno_listener", "AgnoListenerCore"), ("msft_agent_framework", "AgentFrameworkCore")])
def test_a_listener_that_cannot_seal_never_raises(module: str, name: str, tmp_path: Any, monkeypatch: Any) -> None:
    core = _emitter(getattr(importlib.import_module(f"capsule_evidence.adapters.{module}"), name), tmp_path)

    def refuse(*a: Any, **k: Any) -> None:
        raise _NoText

    monkeypatch.setattr(core, "emit_capsule", refuse)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert core._seal(action="pay") is None


def test_the_langchain_listener_imports_without_langchain() -> None:
    code = (
        "import sys; sys.modules['langchain_core'] = None\n"
        "import capsule_evidence.adapters.langchain_listener as m; m.LangChainListenerCore"
    )
    subprocess.run([sys.executable, "-c", code], check=True, timeout=60)


@pytest.mark.parametrize("listener", [True, False])
def test_langchain_a_builtin_that_raised_is_recorded(tmp_path: Any, listener: bool) -> None:
    """It leaves no frame of its own, as a call that does not fit; it did run."""
    tools = pytest.importorskip("langchain_core.tools")
    from capsule_evidence.adapters.langchain import LangChainCapsuleEmitter
    from capsule_evidence.adapters.langchain_listener import LangChainCapsuleListener

    target = _emitter(LangChainCapsuleListener if listener else LangChainCapsuleEmitter, tmp_path)
    with pytest.raises(TypeError):
        tools.Tool(name="len", func=len, description="d").run({"x": 5}, callbacks=[target])
    records = [r.capsule for r in (target.core if listener else target).results]
    assert [r["effect"]["status"] for r in records if r["disposition"]["verdict_class"] == "errored"] == ["dispatched"]


def test_an_exception_that_cannot_be_printed_stays_the_callers(tmp_path: Any) -> None:
    from capsule_evidence.adapters.agno_listener import AgnoListenerCore
    from capsule_evidence.adapters.litellm_listener import LiteLLMListenerCore
    from capsule_evidence.adapters.llamaindex_listener import LlamaIndexListenerCore
    from capsule_evidence.adapters.msft_agent_framework import AgentFrameworkCore
    from capsule_evidence.adapters.strands_listener import StrandsListenerCore

    class Unprintable(Exception):
        def __str__(self) -> str:
            raise RuntimeError("no text")

    def tool() -> None:
        raise Unprintable

    core = _emitter(AgnoListenerCore, tmp_path)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        with pytest.raises(Unprintable):
            core.wrap_call("pay", tool)
        assert core.last.capsule["disposition"]["verdict_class"] == "errored"
        framework = _emitter(AgentFrameworkCore, tmp_path)
        framework.function_failed(object(), None, Unprintable())
        assert framework.last.capsule["disposition"]["verdict_class"] == "errored"
        litellm = _emitter(LiteLLMListenerCore, tmp_path)
        litellm.on_failure_core({"model": "m"}, Unprintable())
        assert litellm.last.capsule["disposition"]["verdict_class"] == "errored"
        strands = _emitter(StrandsListenerCore, tmp_path)
        event = SimpleNamespace(
            tool_use={"name": "pay", "input": {}, "toolUseId": "t1"}, selected_tool=object(), agent=None,
            result={"status": "error", "content": []}, exception=Unprintable(), cancel_message=None,
        )
        strands.on_before_tool_call(event)
        strands.on_after_tool_call(event)
        assert strands.last.capsule["disposition"]["verdict_class"] == "errored"
        llamaindex = _emitter(LlamaIndexListenerCore, tmp_path)
        call = SimpleNamespace(tool_name="pay", tool_id="t1", tool_kwargs={})
        llamaindex.on_span_enter("s1", {"ev": call})
        llamaindex.on_span_drop("s1", Unprintable())
        assert llamaindex.last.capsule["disposition"]["verdict_class"] == "errored"


def test_a_failed_seal_never_raises_with_warnings_as_errors(tmp_path: Any, monkeypatch: Any) -> None:
    class Broken(logging.Handler):
        def emit(self, record: Any) -> None:
            raise RuntimeError("log")

    monkeypatch.setattr(logging.getLogger(), "handlers", [Broken()])

    from capsule_evidence.adapters.adk import ADKCapsuleEmitter
    from capsule_evidence.adapters.openai_agents_listener import OpenAIAgentsListenerCore

    class Unprintable(Exception):
        def __str__(self) -> str:
            raise RuntimeError("no text")

    def broken(*args: Any, **kwargs: Any) -> None:
        raise Unprintable

    adk, openai = _emitter(ADKCapsuleEmitter, tmp_path), _emitter(OpenAIAgentsListenerCore, tmp_path)
    monkeypatch.setattr(adk, "emit_capsule", broken)
    monkeypatch.setattr(openai, "emit_capsule", broken)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert adk.after_tool_callback(object(), {}) is None
        assert openai.open_call("pay", {}) is None
        assert adk.guard(lambda *_: False, reason="r")(object(), {}) == {"error": "blocked by r"}
